"""Transport, peer discovery, and authentication (Tailscale Mesh + LAN Bearer Token)."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .config import normalize_fingerprint

CLIP_HEADER = "X-Magic-Clipboard"
LEGACY_CLIP_HEADER = "X-Tailclip"
CSRF_HEADERS = (CLIP_HEADER, LEGACY_CLIP_HEADER)
CLIP_CHUNK_BYTES = 64 * 1024


@dataclasses.dataclass(frozen=True)
class Peer:
    """A reachable Magic Clipboard peer."""

    name: str
    base_url: str
    address: str
    os: str = "unknown"
    is_self: bool = False
    # True for Tailscale and paired/configured peers; False for unpaired UDP LAN beacons.
    trusted: bool = True
    tls: bool = False
    cert_fingerprint: Optional[str] = None
    # Tailscale already authenticates/encrypts transport, so HTTPS to a Tailscale peer may rely on
    # the tailnet instead of a pinned self-signed certificate.
    allow_unpinned_tls: bool = False
    via_tailscale: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "address": self.address,
            "url": self.base_url,
            "os": self.os,
            "self": self.is_self,
        }


@dataclasses.dataclass(frozen=True)
class AuthResult:
    """Decision returned by the request authenticator."""

    allowed: bool
    reason: str
    device_name: Optional[str] = None
    device_os: Optional[str] = None
    via: str = "denied"  # "tailscale" | "token" | "loopback" | "denied"


def short_name(dns_name: Optional[str]) -> str:
    return (dns_name or "").strip().rstrip(".").split(".")[0]


_TAILSCALE_IPV4_NET = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_IPV6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return address in ("127.0.0.1", "::1", "localhost")


def is_tailscale_ip(address: str) -> bool:
    """Return True if [address] is a Tailscale CGNAT IPv4 or Tailscale IPv6 address."""
    try:
        ip = ipaddress.ip_address((address or "").strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _TAILSCALE_IPV4_NET
    return ip in _TAILSCALE_IPV6_NET


def is_tailscale_host(host: str) -> bool:
    """Return True if [host] is a Tailscale IP or *.ts.net MagicDNS hostname."""
    cleaned = (host or "").strip().rstrip(".").lower()
    if not cleaned:
        return False
    return is_tailscale_ip(cleaned) or cleaned.endswith(".ts.net")


def is_safe_host_header(host: Optional[str]) -> bool:
    """Reject DNS-rebinding Host headers from arbitrary websites.

    Allows IPv4/IPv6 literals, localhost, single-label LAN hostnames, and *.ts.net / *.local names.
    """
    value = (host or "").strip().lower()
    if not value:
        return False
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return False
        literal = value[1:end]
        try:
            ipaddress.ip_address(literal)
            return True
        except ValueError:
            return False
    if value.count(":") == 1:
        host_only, port_str = value.rsplit(":", 1)
        if not port_str.isdigit():
            return False
        value = host_only
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if value == "localhost":
        return True
    if re.fullmatch(r"[a-z0-9-]+", value):
        return True
    if value.endswith(".ts.net") or value.endswith(".local"):
        return bool(re.fullmatch(r"[a-z0-9.-]+", value))
    return False


def has_csrf_guard(headers: Dict[str, str], token_authenticated: bool = False) -> bool:
    """Ensure browser forms / simple CORS requests cannot access clipboard or pairing endpoints."""
    if token_authenticated:
        return True
    lower = {k.lower(): v.strip() for k, v in headers.items()}
    return any(lower.get(h.lower()) == "1" for h in CSRF_HEADERS)


# Backwards-compatible alias
has_clip_csrf_guard = has_csrf_guard


def normalize_peer_url(raw: str, default_port: int) -> Tuple[str, str]:
    """Normalize a static peer spec ('100.64.0.2', 'host:8488', or 'http://host:8488').

    Returns (base_url, address).
    """
    text = raw.strip().rstrip("/")
    if not text:
        raise ValueError("empty peer specification")
    if "://" not in text:
        text = f"http://{text}"
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid peer URL: {raw!r}")
    port = parsed.port or default_port
    host = parsed.hostname
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return f"{parsed.scheme}://{netloc}", host


def looks_like_address_or_url(raw: str) -> bool:
    """Return True if [raw] is already a URL, IP address, or explicit host:port."""
    text = raw.strip()
    if not text:
        return False
    if "://" in text or ":" in text:
        return True
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def resolve_peer_target(target: str, peers: Sequence[Peer], default_port: int) -> Tuple[str, str]:
    """Resolve a target device name, IP, or URL into (base_url, display_name)."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("target device cannot be empty")
    if looks_like_address_or_url(cleaned):
        base_url, host = normalize_peer_url(cleaned, default_port)
        return base_url, host

    needle = cleaned.lower()
    exact = [p for p in peers if p.name.lower() == needle]
    if len(exact) == 1:
        return exact[0].base_url, exact[0].name

    prefix = [p for p in peers if p.name.lower().startswith(needle) and not p.is_self]
    if len(prefix) == 1:
        return prefix[0].base_url, prefix[0].name
    if len(prefix) > 1:
        names = ", ".join(p.name for p in prefix)
        raise ValueError(f"ambiguous device name {target!r}; matches: {names}")

    # Fall back to treating it as a hostname (e.g. Tailscale MagicDNS short name)
    base_url, host = normalize_peer_url(cleaned, default_port)
    return base_url, host


def find_tailscale_cli() -> Optional[str]:
    """Locate the tailscale CLI across macOS, Linux, and Windows."""
    candidates = [
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        shutil.which("tailscale"),
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
        "/usr/bin/tailscale",
        r"C:\Program Files\Tailscale\tailscale.exe",
    ]
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return None


def default_tailscale_exec(args: List[str], timeout: float = 5.0) -> str:
    cli = find_tailscale_cli()
    if not cli:
        raise RuntimeError("tailscale CLI not found")
    env = dict(os.environ, TERM=os.environ.get("TERM") or "dumb")
    proc = subprocess.run([cli, *args], capture_output=True, text=True, timeout=timeout, env=env)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip() or f"tailscale {' '.join(args)} failed"
        raise RuntimeError(msg)
    return proc.stdout


def tailscale_ipv4(ts_exec: Callable[[List[str], float], str] = default_tailscale_exec) -> Optional[str]:
    """Return this node's Tailscale IPv4 address (100.64.0.0/10), or None."""
    try:
        out = ts_exec(["ip", "-4"], 5.0)
        for line in out.splitlines():
            ip = line.strip()
            if ip.startswith("100."):
                return ip
    except Exception:
        pass
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("100.100.100.100", 53))
        addr = probe.getsockname()[0]
        return addr if addr.startswith("100.") else None
    except OSError:
        return None
    finally:
        probe.close()


class TailscaleIdentity:
    """Verifies peers via `tailscale whois` and discovers online peers via `tailscale status --json`."""

    def __init__(
        self,
        port: int,
        ts_exec: Callable[[List[str], float], str] = default_tailscale_exec,
        now: Callable[[], float] = time.time,
        cache_ttl: float = 600.0,
        device_ttl: float = 20.0,
        probe_peer: Optional[Callable[[str, int], Optional[dict]]] = None,
        tls: bool = False,
    ) -> None:
        self.port = port
        self.tls = tls
        self._exec = ts_exec
        self._now = now
        self._cache_ttl = cache_ttl
        self._device_ttl = device_ttl
        if probe_peer is not None:
            self._probe = probe_peer
        else:
            self._probe = lambda ip, port: self._default_probe(ip, port, tls=tls)
        self._lock = threading.Lock()
        self._whois_cache: Dict[str, Tuple[bool, Optional[str], Optional[str], float]] = {}
        self._self_login: Optional[str] = None
        self._self_user_id: Optional[str] = None
        self._self_name: Optional[str] = None
        self._self_ip: Optional[str] = None
        self._devices_cache: Tuple[Optional[List[Peer]], float] = (None, 0.0)
        self._taildrop_cache: Tuple[Optional[List[Peer]], float, Tuple[Tuple[str, ...], Tuple[str, ...]]] = (
            None,
            0.0,
            ((), ()),
        )

    def status(self) -> dict:
        raw = json.loads(self._exec(["status", "--json"], 5.0))
        self_info = raw.get("Self") or {}
        user_id = self_info.get("UserID")
        users = raw.get("User") or {}
        user_entry = users.get(str(user_id)) if user_id is not None else None
        login = (user_entry or {}).get("LoginName")
        ips = self_info.get("TailscaleIPs") or []
        ipv4 = next((ip for ip in ips if ":" not in ip), ips[0] if ips else None)
        with self._lock:
            self._self_user_id = str(user_id) if user_id is not None else None
            self._self_login = login
            self._self_name = short_name(self_info.get("DNSName")) or self_info.get("HostName")
            self._self_ip = ipv4
        return raw

    @property
    def self_name(self) -> Optional[str]:
        with self._lock:
            return self._self_name

    @property
    def self_ip(self) -> Optional[str]:
        with self._lock:
            return self._self_ip

    def verify_peer(self, address: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """Verify that [address] belongs to the exact same Tailscale user as Self."""
        with self._lock:
            hit = self._whois_cache.get(address)
            if hit and (self._now() - hit[3]) < self._cache_ttl:
                return hit[0], hit[1], hit[2]

        allowed = False
        device_name: Optional[str] = None
        device_os: Optional[str] = None
        try:
            with self._lock:
                login = self._self_login
                self_uid = self._self_user_id
            if not login and not self_uid:
                self.status()
                with self._lock:
                    login = self._self_login
                    self_uid = self._self_user_id

            who = json.loads(self._exec(["whois", "--json", address], 5.0))
            profile = who.get("UserProfile") or {}
            node = who.get("Node") or {}
            peer_login = profile.get("LoginName")
            peer_uid = profile.get("ID")

            if login and peer_login:
                allowed = peer_login == login
            elif self_uid and peer_uid is not None:
                allowed = str(peer_uid) == self_uid
            else:
                allowed = False

            device_name = short_name(node.get("Name")) or node.get("ComputedName")
            device_os = (node.get("Hostinfo") or {}).get("OS")
        except Exception:
            allowed = False

        with self._lock:
            self._whois_cache[address] = (allowed, device_name, device_os, self._now())
        return allowed, device_name, device_os

    def is_offline(self, address: str) -> bool:
        """True only when Tailscale knows [address] and reports it offline right now."""
        try:
            peers = (self.status().get("Peer") or {}).values()
        except Exception:
            return False
        return any(address in (p.get("TailscaleIPs") or []) and p.get("Online") is False for p in peers)

    @staticmethod
    def _probe_scheme(ip: str, port: int, scheme: str) -> Tuple[Optional[dict], bool]:
        """Probe one scheme. Returns (health_dict_or_None, should_try_other_scheme)."""
        url = f"{scheme}://{ip}:{port}/v1/health"
        req = urllib.request.Request(url, headers={CLIP_HEADER: "1"})
        try:
            if scheme == "https":
                # Over Tailscale the tailnet already authenticates the peer; self-signed certs
                # cannot be verified by a public CA, so use the tailnet trust boundary.
                with urllib.request.urlopen(
                    req, timeout=2.0, context=_insecure_client_context()
                ) as resp:
                    if resp.status == 200:
                        return json.loads(resp.read().decode("utf-8")), False
            else:
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    if resp.status == 200:
                        return json.loads(resp.read().decode("utf-8")), False
            return None, True
        except urllib.error.HTTPError as err:
            try:
                err.close()
            except Exception:
                pass
            return None, True
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (ConnectionRefusedError, TimeoutError, socket.timeout)):
                return None, False
            return None, True
        except (ConnectionRefusedError, TimeoutError, socket.timeout):
            return None, False
        except Exception:
            return None, True

    @staticmethod
    def _default_probe(ip: str, port: int, *, tls: bool = False) -> Optional[dict]:
        schemes = ("https", "http") if tls else ("http", "https")
        for scheme in schemes:
            info, try_next = TailscaleIdentity._probe_scheme(ip, port, scheme)
            if info is not None and isinstance(info, dict):
                result = dict(info)
                result.setdefault("_scheme", scheme)
                return result
            if not try_next:
                break
        return None

    def discover_peers(self, force: bool = False) -> List[Peer]:
        """Return online Tailscale peers owned by the same user running Magic Clipboard."""
        with self._lock:
            cached, when = self._devices_cache
            if not force and cached is not None and (self._now() - when) < self._device_ttl:
                return list(cached)

        raw = self.status()
        self_info = raw.get("Self") or {}
        my_uid = self_info.get("UserID")
        my_ips = self_info.get("TailscaleIPs") or []
        my_ip = next((ip for ip in my_ips if ":" not in ip), my_ips[0] if my_ips else "127.0.0.1")
        my_name = short_name(self_info.get("DNSName")) or self_info.get("HostName") or "self"
        my_os = self_info.get("OS") or "unknown"

        candidates = []
        for peer in (raw.get("Peer") or {}).values():
            if not peer.get("Online"):
                continue
            if my_uid is not None and peer.get("UserID") != my_uid:
                continue
            peer_ips = peer.get("TailscaleIPs") or []
            peer_ip = next((ip for ip in peer_ips if ":" not in ip), None)
            if not peer_ip:
                continue
            candidates.append(
                (
                    short_name(peer.get("DNSName")) or peer.get("HostName") or peer_ip,
                    peer_ip,
                    peer.get("OS") or "unknown",
                )
            )

        def check(entry: Tuple[str, str, str]) -> Optional[Peer]:
            name, ip, os_name = entry
            info = self._probe(ip, self.port)
            if not info:
                return None
            resolved_name = info.get("name") or name
            peer_scheme = info.get("_scheme")
            if peer_scheme not in ("http", "https"):
                peer_scheme = "https" if self.tls else "http"
            peer_tls = peer_scheme == "https"
            return Peer(
                name=resolved_name,
                base_url=f"{peer_scheme}://{ip}:{self.port}",
                address=ip,
                os=os_name,
                is_self=False,
                tls=peer_tls,
                allow_unpinned_tls=peer_tls,
                via_tailscale=True,
            )

        others: List[Peer] = []
        if candidates:
            with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as pool:
                others = sorted(
                    (p for p in pool.map(check, candidates) if p is not None),
                    key=lambda p: p.name.lower(),
                )

        scheme = "https" if self.tls else "http"
        result = [
            Peer(
                name=my_name,
                base_url=f"{scheme}://{my_ip}:{self.port}",
                address=my_ip,
                os=my_os,
                is_self=True,
                tls=self.tls,
                allow_unpinned_tls=self.tls,
                via_tailscale=True,
            ),
            *others,
        ]
        with self._lock:
            self._devices_cache = (result, self._now())
        return list(result)

    def discover_taildrop_peers(
        self,
        os_filters: Sequence[str] = (),
        explicit_peers: Sequence[str] = (),
        force: bool = False,
    ) -> List[Peer]:
        """Return online same-user Tailscale peers configured for Taildrop clipboard push."""
        os_key = tuple(sorted({o.strip().lower() for o in os_filters if o and o.strip()}))
        name_key = tuple(sorted({n.strip().lower() for n in explicit_peers if n and n.strip()}))
        if not os_key and not name_key:
            return []

        cache_key = (os_key, name_key)
        with self._lock:
            cached, when, prev_key = self._taildrop_cache
            if not force and cached is not None and prev_key == cache_key and (self._now() - when) < self._device_ttl:
                return list(cached)

        raw = self.status()
        self_info = raw.get("Self") or {}
        my_uid = self_info.get("UserID")
        my_name = (short_name(self_info.get("DNSName")) or self_info.get("HostName") or "").lower()

        os_set = set(os_key)
        name_set = set(name_key)
        found: List[Peer] = []
        seen: set[str] = set()
        for peer in (raw.get("Peer") or {}).values():
            if not peer.get("Online"):
                continue
            if my_uid is not None and peer.get("UserID") != my_uid:
                continue
            peer_name = short_name(peer.get("DNSName")) or peer.get("HostName") or ""
            if not peer_name or peer_name.lower() == my_name or peer_name.lower() in seen:
                continue
            peer_os = (peer.get("OS") or "unknown").strip()
            if peer_os.lower() not in os_set and peer_name.lower() not in name_set:
                continue
            peer_ips = peer.get("TailscaleIPs") or []
            peer_ip = next((ip for ip in peer_ips if ":" not in ip), peer_ips[0] if peer_ips else peer_name)
            seen.add(peer_name.lower())
            found.append(
                Peer(
                    name=peer_name,
                    base_url=f"taildrop://{peer_name}",
                    address=peer_ip,
                    os=peer_os,
                    is_self=False,
                )
            )

        found.sort(key=lambda p: p.name.lower())
        with self._lock:
            self._taildrop_cache = (found, self._now(), cache_key)
        return list(found)


def _ensure_png_bytes(data: bytes, mime: str) -> bytes:
    """Convert JPEG bytes to PNG if Pillow is installed; otherwise return original bytes."""
    if data.startswith(b"\x89PNG\r\n\x1a\n") or mime == "image/png":
        return data
    try:
        from PIL import Image  # type: ignore[import-not-found]

        with Image.open(io.BytesIO(data)) as img:
            out = io.BytesIO()
            img.save(out, format="PNG")
            return out.getvalue()
    except Exception:
        return data


def push_taildrop_clip(
    peer: Peer,
    kind: str,
    mime: str,
    data: bytes,
    at_ms: int,
    origin: str,
    *,
    ts_exec: Callable[[List[str], float], str] = default_tailscale_exec,
    timeout: float = 60.0,
) -> dict:
    """Deliver a clipboard snapshot via `tailscale file cp` using the clip-auto-* naming convention."""
    safe_origin = re.sub(r"[^A-Za-z0-9_-]", "-", (origin or "").strip()).strip("-") or "peer"
    ext = "txt" if kind == "text" else "png"
    payload = data if kind == "text" else _ensure_png_bytes(data, mime)
    folder = tempfile.mkdtemp(prefix="mc-clip-")
    try:
        try:
            os.chmod(folder, 0o700)
        except OSError:
            pass
        filename = f"clip-auto-{at_ms}-from-{safe_origin}.{ext}"
        path = os.path.join(folder, filename)
        with open(path, "wb") as handle:
            handle.write(payload)
        ts_exec(["file", "cp", path, f"{peer.name}:"], timeout)
        return {"status": "sent", "via": "taildrop", "peer": peer.name, "filename": filename}
    finally:
        shutil.rmtree(folder, ignore_errors=True)


class RequestAuthenticator:
    """Authenticates incoming HTTP requests in tailscale, token, or both modes."""

    def __init__(
        self,
        auth_mode: str = "tailscale",
        token: Optional[str] = None,
        tailscale: Optional[TailscaleIdentity] = None,
        self_name: str = "self",
        server_bind_ip: Optional[str] = None,
    ) -> None:
        if auth_mode not in ("tailscale", "token", "both"):
            raise ValueError(f"invalid auth_mode: {auth_mode!r}")
        self.auth_mode = auth_mode
        self.token = token
        self.tailscale = tailscale
        self.self_name = self_name
        self.server_bind_ip = server_bind_ip

    def _bearer_matches(self, headers: Dict[str, str]) -> bool:
        if not self.token:
            return False
        auth = ""
        for k, v in headers.items():
            if k.lower() == "authorization":
                auth = v.strip()
                break
        if not auth.lower().startswith("bearer "):
            return False
        supplied = auth[7:].strip()
        if not supplied:
            return False
        return hmac.compare_digest(supplied, self.token)

    def authenticate(
        self,
        client_ip: str,
        headers: Dict[str, str],
        *,
        require_clip_guard: bool = True,
    ) -> AuthResult:
        host = next((v for k, v in headers.items() if k.lower() == "host"), None)
        if not is_safe_host_header(host):
            return AuthResult(False, "invalid or unsafe Host header")

        token_ok = self._bearer_matches(headers)
        if require_clip_guard and not has_csrf_guard(headers, token_authenticated=token_ok):
            return AuthResult(False, f"missing {CLIP_HEADER}: 1 or Authorization Bearer header")

        if self.auth_mode in ("token", "both") and token_ok:
            claimed = next(
                (v.strip() for k, v in headers.items() if k.lower() == "x-clip-device"),
                None,
            )
            if claimed and not (len(claimed) <= 64 and re.fullmatch(r"[A-Za-z0-9 ._-]+", claimed)):
                claimed = None
            return AuthResult(True, "bearer token verified", device_name=claimed or client_ip, via="token")

        if is_loopback(client_ip) or (self.server_bind_ip and client_ip == self.server_bind_ip):
            if self.auth_mode == "token" and not token_ok and not is_loopback(client_ip):
                return AuthResult(False, "missing or invalid bearer token")
            if self.auth_mode == "token" and is_loopback(client_ip):
                if self.token and not token_ok:
                    return AuthResult(False, "missing or invalid bearer token")
            return AuthResult(True, "local loopback", device_name=self.self_name, via="loopback")

        if self.auth_mode in ("tailscale", "both"):
            if self.tailscale is None:
                return AuthResult(False, "tailscale identity verifier not configured")
            ok, name, os_name = self.tailscale.verify_peer(client_ip)
            if ok:
                return AuthResult(
                    True,
                    "tailscale whois verified",
                    device_name=name or client_ip,
                    device_os=os_name,
                    via="tailscale",
                )
            return AuthResult(False, "tailscale whois rejected peer (different user or non-tailnet)")

        return AuthResult(False, "unauthorized: valid bearer token required")


class TLSPinError(RuntimeError):
    """Raised when a TLS peer's certificate does not match its pinned fingerprint."""


def _insecure_client_context() -> ssl.SSLContext:
    """TLS client context that leaves identity verification to explicit cert pinning."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that verifies the pinned cert fingerprint on the request connection itself."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        *,
        expected_fingerprint: str,
        **kwargs: object,
    ) -> None:
        kwargs.pop("context", None)
        super().__init__(host, port=port, context=_insecure_client_context(), **kwargs)
        norm_fp = normalize_fingerprint(expected_fingerprint)
        if not norm_fp:
            raise TLSPinError("missing pinned TLS certificate fingerprint")
        self._expected_fingerprint = norm_fp

    def connect(self) -> None:
        super().connect()
        sock = self.sock
        cert_der = sock.getpeercert(binary_form=True) if sock is not None else None
        if not cert_der:
            try:
                if sock is not None:
                    sock.close()
            finally:
                self.sock = None
            raise TLSPinError("peer did not present a TLS certificate")
        actual = hashlib.sha256(cert_der).hexdigest()
        if not hmac.compare_digest(actual, self._expected_fingerprint):
            try:
                if sock is not None:
                    sock.close()
            finally:
                self.sock = None
            raise TLSPinError("TLS certificate fingerprint mismatch")


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib handler using _PinnedHTTPSConnection for same-connection cert pinning."""

    def __init__(self, expected_fingerprint: str) -> None:
        super().__init__(context=_insecure_client_context())
        self._expected_fingerprint = expected_fingerprint

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._make_connection, req)

    def _make_connection(self, host: str, **kwargs: object) -> _PinnedHTTPSConnection:
        kwargs.pop("context", None)
        return _PinnedHTTPSConnection(
            host,
            expected_fingerprint=self._expected_fingerprint,
            **kwargs,
        )


def pinned_urlopen(
    req: urllib.request.Request,
    *,
    timeout: float,
    fingerprint: Optional[str],
    allow_unpinned: bool = False,
) -> http.client.HTTPResponse:
    """Open an HTTP(S) URL; HTTPS requests are pinned to [fingerprint] on the same connection."""
    scheme = urllib.parse.urlsplit(req.full_url).scheme.lower()
    if scheme == "https":
        norm_fp = normalize_fingerprint(fingerprint)
        if norm_fp:
            opener = urllib.request.build_opener(_PinnedHTTPSHandler(norm_fp))
            return opener.open(req, timeout=timeout)
        if allow_unpinned:
            # Only for Tailscale peers: the tailnet already authenticates the connection.
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=_insecure_client_context())
            )
            return opener.open(req, timeout=timeout)
        raise TLSPinError(
            f"no pinned TLS certificate fingerprint for {req.full_url}; "
            "pair with this peer again or add its fingerprint to fingerprints.json"
        )
    return urllib.request.urlopen(req, timeout=timeout)


class PeerTransport:
    """HTTP client helpers for pushing and pulling clips between Magic Clipboard peers."""

    def __init__(self, token: Optional[str] = None, timeout: float = 10.0, *, tls: bool = False) -> None:
        self.token = token
        self.timeout = timeout
        self.tls = tls

    def _is_tailscale_peer(self, peer: Peer) -> bool:
        if getattr(peer, "via_tailscale", False):
            return True
        parsed = urllib.parse.urlsplit(peer.base_url)
        host = parsed.hostname or peer.address
        return is_tailscale_host(host)

    def _check_transport_policy(self, peer: Peer) -> None:
        if self.tls and not peer.base_url.lower().startswith("https://") and not self._is_tailscale_peer(peer):
            raise TLSPinError(
                f"refusing to contact plain HTTP LAN peer {peer.base_url} while TLS is enabled"
            )

    def _should_send_token(self, peer: Peer) -> bool:
        if not bool(getattr(peer, "trusted", True)):
            return False
        if self.tls and not peer.base_url.lower().startswith("https://"):
            # Never send the LAN bearer token over plain HTTP when TLS is enabled
            # (Tailscale peers authenticate via tailscale whois instead).
            return False
        return True

    def _headers(self, extra: Optional[Dict[str, str]] = None, *, include_token: bool = True) -> Dict[str, str]:
        headers = {CLIP_HEADER: "1"}
        if include_token and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def push_clip(self, peer: Peer, kind: str, mime: str, data: bytes, at_ms: int, origin: str) -> dict:
        self._check_transport_policy(peer)
        query = urllib.parse.urlencode({"kind": kind, "at": str(at_ms)})
        url = f"{peer.base_url}/v1/clip?{query}"
        headers = self._headers(
            {
                "Content-Type": mime,
                "X-Clip-Device": origin,
            },
            include_token=self._should_send_token(peer),
        )
        # A socket timeout covers one whole sendall(), so a body sent in one piece must finish within
        # it however large it is. Sent in chunks, the timeout means "no progress" instead.
        headers["Content-Length"] = str(len(data))
        view = memoryview(data)
        body = (view[i : i + CLIP_CHUNK_BYTES] for i in range(0, len(view), CLIP_CHUNK_BYTES))
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        with pinned_urlopen(
            req,
            timeout=self.timeout,
            fingerprint=getattr(peer, "cert_fingerprint", None),
            allow_unpinned=bool(getattr(peer, "allow_unpinned_tls", False)),
        ) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8")) if raw else {}

    def fetch_latest(self, peer: Peer) -> Optional[dict]:
        self._check_transport_policy(peer)
        url = f"{peer.base_url}/v1/clip/latest"
        req = urllib.request.Request(
            url,
            method="GET",
            headers=self._headers(include_token=self._should_send_token(peer)),
        )
        with pinned_urlopen(
            req,
            timeout=self.timeout,
            fingerprint=getattr(peer, "cert_fingerprint", None),
            allow_unpinned=bool(getattr(peer, "allow_unpinned_tls", False)),
        ) as resp:
            if resp.status == 204:
                return None
            if resp.status != 200:
                return None
            kind = resp.headers.get("X-Clip-Kind") or "text"
            mime = resp.headers.get("X-Clip-Mime") or resp.headers.get("Content-Type") or "text/plain; charset=utf-8"
            at_raw = resp.headers.get("X-Clip-At") or "0"
            origin = resp.headers.get("X-Clip-From") or peer.name
            data = resp.read()
            if not data:
                return None
            return {
                "kind": kind,
                "mime": mime.split(";")[0].strip() if kind == "image" else "text/plain; charset=utf-8",
                "at": int(at_raw) if at_raw.isdigit() else 0,
                "from": origin,
                "data": data,
            }
