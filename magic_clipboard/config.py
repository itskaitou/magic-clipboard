"""Configuration, paths, and token management for The Magic Clipboard."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional

DEFAULT_PORT = 8488
DEFAULT_MAX_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_ALLOWED_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
DEFAULT_POLL_INTERVAL = 0.4
DEFAULT_HOLD_SECONDS = 5.0
DEFAULT_WAKE_GAP_SECONDS = 30.0
DEFAULT_AUTH_MODE = "tailscale"  # "tailscale" | "token" | "both"


def default_config_dir() -> Path:
    """Return the user's Magic Clipboard config directory."""
    env_dir = os.environ.get("MAGIC_CLIPBOARD_CONFIG_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "magic-clipboard"
    return Path.home() / ".config" / "magic-clipboard"


def default_device_name() -> str:
    """Return a clean short hostname for this device."""
    env_name = os.environ.get("MAGIC_CLIPBOARD_NAME")
    if env_name:
        return env_name.strip()
    return socket.gethostname().split(".")[0] or "device"


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclasses.dataclass
class Config:
    """Runtime configuration for a Magic Clipboard node."""

    port: int = DEFAULT_PORT
    bind: Optional[str] = None
    auth_mode: str = DEFAULT_AUTH_MODE
    device_name: str = dataclasses.field(default_factory=default_device_name)
    config_dir: Path = dataclasses.field(default_factory=default_config_dir)
    peers: List[str] = dataclasses.field(default_factory=list)
    max_bytes: int = DEFAULT_MAX_BYTES
    poll_interval: float = DEFAULT_POLL_INTERVAL
    hold_seconds: float = DEFAULT_HOLD_SECONDS
    wake_gap_seconds: float = DEFAULT_WAKE_GAP_SECONDS
    token: Optional[str] = None
    backend: str = "auto"
    extra_skip_types: List[str] = dataclasses.field(default_factory=list)
    extra_hold_paths: List[Path] = dataclasses.field(default_factory=list)
    # Optional Taildrop clipboard push targets (e.g. mobile peers watching clip-auto-* files)
    taildrop_clip_os: List[str] = dataclasses.field(default_factory=list)
    taildrop_clip_peers: List[str] = dataclasses.field(default_factory=list)
    # Shared Wi-Fi / LAN discovery settings
    lan_discovery: bool = True
    discovery_port: int = 8489
    # Optional TLS for LAN mode (auto-generates a self-signed cert)
    tls: bool = False
    # None = auto (allow over encrypted Tailscale, skip over plain-HTTP Wi-Fi)
    skip_passwords: Optional[bool] = None

    def effective_skip_passwords(self) -> bool:
        if self.skip_passwords is not None:
            return self.skip_passwords
        return self.auth_mode != "tailscale"

    @property
    def token_path(self) -> Path:
        return self.config_dir / "token"

    @property
    def config_path(self) -> Path:
        return self.config_dir / "config.json"

    @property
    def pause_path(self) -> Path:
        return self.config_dir / "paused"

    @property
    def cert_path(self) -> Path:
        return self.config_dir / "server.crt"

    @property
    def key_path(self) -> Path:
        return self.config_dir / "server.key"

    @property
    def fingerprint_path(self) -> Path:
        return self.config_dir / "server.fingerprint"

    @property
    def fingerprints_path(self) -> Path:
        return self.config_dir / "fingerprints.json"

    @property
    def daemon_state_path(self) -> Path:
        return self.config_dir / "daemon.json"

    @property
    def hold_path(self) -> Path:
        return self.config_dir / "hold"

    def is_paused(self) -> bool:
        return self.pause_path.exists()

    def is_held(self, now: Optional[float] = None) -> bool:
        current = time.time() if now is None else now
        for candidate in (self.hold_path, *self.extra_hold_paths):
            try:
                mtime = candidate.stat().st_mtime
            except OSError:
                continue
            if 0.0 <= (current - mtime) <= self.hold_seconds:
                return True
        return False

    def set_paused(self, paused: bool) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        if paused:
            self.pause_path.touch()
        else:
            try:
                self.pause_path.unlink()
            except FileNotFoundError:
                pass

    def touch_hold(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.hold_path.touch()

    def load_token(self) -> Optional[str]:
        """Return explicit token, environment token, or token read from disk."""
        if self.token:
            return self.token.strip()
        env_tok = os.environ.get("MAGIC_CLIPBOARD_TOKEN")
        if env_tok:
            return env_tok.strip()
        try:
            text = self.token_path.read_text(encoding="utf-8").strip()
            return text or None
        except OSError:
            return None

    def ensure_token(self, rotate: bool = False) -> str:
        """Read existing bearer token or generate a new 0600 token file."""
        if not rotate:
            existing = self.load_token()
            if existing:
                return existing
        new_token = secrets.token_urlsafe(32)
        save_token(self.config_dir, new_token)
        self.token = new_token
        return new_token


def load_config(config_dir: Optional[Path] = None) -> Config:
    """Load config from ~/.config/magic-clipboard/config.json plus env overrides."""
    cfg = Config(config_dir=config_dir or default_config_dir())
    if cfg.config_path.exists():
        try:
            raw = json.loads(cfg.config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if isinstance(raw, dict):
            if isinstance(raw.get("port"), int) and 1 <= raw["port"] <= 65535:
                cfg.port = raw["port"]
            if isinstance(raw.get("bind"), str) and raw["bind"].strip():
                cfg.bind = raw["bind"].strip()
            if raw.get("auth_mode") in ("tailscale", "token", "both"):
                cfg.auth_mode = raw["auth_mode"]
            if isinstance(raw.get("device_name"), str) and raw["device_name"].strip():
                cfg.device_name = raw["device_name"].strip()
            if isinstance(raw.get("peers"), list):
                cfg.peers = [str(p).strip() for p in raw["peers"] if str(p).strip()]
            max_clip = raw.get("max_clip_bytes", raw.get("max_bytes"))
            if isinstance(max_clip, int) and 1024 <= max_clip <= MAX_ALLOWED_BYTES:
                cfg.max_bytes = max_clip
            if isinstance(raw.get("poll_interval"), (int, float)) and raw["poll_interval"] >= 0.1:
                cfg.poll_interval = float(raw["poll_interval"])
            if isinstance(raw.get("hold_seconds"), (int, float)) and raw["hold_seconds"] >= 0.5:
                cfg.hold_seconds = float(raw["hold_seconds"])
            if isinstance(raw.get("backend"), str) and raw["backend"].strip():
                cfg.backend = raw["backend"].strip()
            if isinstance(raw.get("extra_skip_types"), list):
                cfg.extra_skip_types = [str(t).strip() for t in raw["extra_skip_types"] if str(t).strip()]
            if isinstance(raw.get("extra_hold_paths"), list):
                cfg.extra_hold_paths = [
                    Path(str(p).strip()).expanduser()
                    for p in raw["extra_hold_paths"]
                    if str(p).strip()
                ]
            if isinstance(raw.get("taildrop_clip_os"), list):
                cfg.taildrop_clip_os = [
                    str(v).strip().lower()
                    for v in raw["taildrop_clip_os"]
                    if str(v).strip()
                ]
            if isinstance(raw.get("taildrop_clip_peers"), list):
                cfg.taildrop_clip_peers = [
                    str(v).strip()
                    for v in raw["taildrop_clip_peers"]
                    if str(v).strip()
                ]
            if isinstance(raw.get("lan_discovery"), bool):
                cfg.lan_discovery = raw["lan_discovery"]
            if isinstance(raw.get("discovery_port"), int) and 1 <= raw["discovery_port"] <= 65535:
                cfg.discovery_port = raw["discovery_port"]
            if isinstance(raw.get("skip_passwords"), bool):
                cfg.skip_passwords = raw["skip_passwords"]
            if isinstance(raw.get("tls"), bool):
                cfg.tls = raw["tls"]

    if os.environ.get("MAGIC_CLIPBOARD_PORT"):
        try:
            port = int(os.environ["MAGIC_CLIPBOARD_PORT"])
            if 1 <= port <= 65535:
                cfg.port = port
        except ValueError:
            pass
    if os.environ.get("MAGIC_CLIPBOARD_BIND"):
        cfg.bind = os.environ["MAGIC_CLIPBOARD_BIND"].strip() or None
    if os.environ.get("MAGIC_CLIPBOARD_AUTH") in ("tailscale", "token", "both"):
        cfg.auth_mode = os.environ["MAGIC_CLIPBOARD_AUTH"]
    if os.environ.get("MAGIC_CLIPBOARD_PEERS"):
        cfg.peers = [
            p.strip()
            for p in os.environ["MAGIC_CLIPBOARD_PEERS"].split(",")
            if p.strip()
        ]
    if _env_truthy("MAGIC_CLIPBOARD_NO_LAN_DISCOVERY"):
        cfg.lan_discovery = False
    if os.environ.get("MAGIC_CLIPBOARD_TAILDROP_CLIP_OS"):
        cfg.taildrop_clip_os = [
            v.strip().lower()
            for v in os.environ["MAGIC_CLIPBOARD_TAILDROP_CLIP_OS"].split(",")
            if v.strip()
        ]
    if os.environ.get("MAGIC_CLIPBOARD_TAILDROP_CLIP_PEERS"):
        cfg.taildrop_clip_peers = [
            v.strip()
            for v in os.environ["MAGIC_CLIPBOARD_TAILDROP_CLIP_PEERS"].split(",")
            if v.strip()
        ]
    return cfg


def save_token(config_dir: Path, token: str) -> Path:
    """Persist a bearer token with strict 0600 permissions."""
    # Refuse to write through a symlinked or foreign-owned config directory.
    if config_dir.exists() or config_dir.is_symlink():
        if config_dir.is_symlink():
            raise ValueError("config directory must not be a symlink")
        if hasattr(os, "getuid"):
            try:
                if os.stat(config_dir).st_uid != os.getuid():
                    raise ValueError("config directory must be owned by the current user")
            except OSError:
                pass
    config_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir, 0o700)
    except OSError:
        pass
    token_path = config_dir / "token"
    if token_path.is_symlink():
        raise ValueError("token file must not be a symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(token_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token.strip() + "\n")
    finally:
        try:
            os.chmod(token_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    return token_path


def update_config_json(config_dir: Path, updates: dict) -> Path:
    """Merge [updates] into ~/.config/magic-clipboard/config.json cleanly."""
    config_dir.mkdir(parents=True, exist_ok=True)
    path = config_dir / "config.json"
    existing: dict = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}
    existing.update(updates)
    path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return path
class TLSConfigError(RuntimeError):
    """Raised when a TLS certificate cannot be loaded or generated."""


_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
    re.DOTALL,
)


def normalize_fingerprint(value: object) -> Optional[str]:
    """Return a lowercase SHA-256 hex fingerprint, or None if invalid."""
    if not isinstance(value, str):
        return None
    cleaned = re.sub(r"[\s:]+", "", value).strip().lower()
    return cleaned if _FINGERPRINT_RE.fullmatch(cleaned) else None


def read_cert_fingerprint(cert_path: Path) -> str:
    """Compute SHA-256 of a PEM certificate's DER bytes using only the stdlib."""
    text = Path(cert_path).read_text(encoding="utf-8")
    match = _PEM_CERT_RE.search(text)
    if not match:
        raise TLSConfigError(f"invalid PEM certificate: {cert_path}")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except ValueError as exc:
        raise TLSConfigError(f"invalid PEM certificate: {cert_path}") from exc
    if not der:
        raise TLSConfigError(f"empty PEM certificate: {cert_path}")
    return hashlib.sha256(der).hexdigest()


def _write_private(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    finally:
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass


def _generate_cert_with_cryptography(cert_path: Path, key_path: Path) -> bool:
    """Generate a self-signed cert using the optional cryptography package, if installed."""
    try:
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except Exception:
        return False

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "magic-clipboard")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    _write_private(key_path, key_bytes.decode("ascii"))
    cert_path.write_text(cert_bytes.decode("ascii"), encoding="utf-8")
    return True


def _generate_cert_with_openssl(cert_path: Path, key_path: Path) -> None:
    """Generate a self-signed cert with the OpenSSL CLI; raise TLSConfigError if unavailable."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise TLSConfigError(
            "Cannot generate TLS certificate: OpenSSL CLI ('openssl') was not found on PATH "
            "and the optional 'cryptography' package is not installed. "
            "Install OpenSSL, or run `pip install cryptography`, then retry."
        )
    try:
        proc = subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-days", "3650", "-subj", "/CN=magic-clipboard",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip()
        suffix = f": {detail}" if detail else ""
        raise TLSConfigError(f"OpenSSL failed to generate TLS certificate{suffix}") from exc
    except OSError as exc:
        raise TLSConfigError(f"Could not run OpenSSL to generate TLS certificate: {exc}") from exc
    try:
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def ensure_tls_cert(config_dir: Path) -> tuple[Path, Path, str]:
    """Return (cert_path, key_path, sha256 fingerprint), generating a self-signed cert if needed."""
    config_dir = Path(config_dir)
    config_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir, 0o700)
    except OSError:
        pass
    cert_path = config_dir / "server.crt"
    key_path = config_dir / "server.key"
    fp_path = config_dir / "server.fingerprint"
    if cert_path.exists() and key_path.exists():
        fp = read_cert_fingerprint(cert_path)
        if not fp_path.exists() or fp_path.read_text(encoding="utf-8").strip() != fp:
            _write_private(fp_path, fp + "\n")
        try:
            os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        return cert_path, key_path, fp
    # Avoid leaving one half of an existing pair around.
    for path in (cert_path, key_path, fp_path):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    try:
        generated = _generate_cert_with_cryptography(cert_path, key_path)
        if not generated:
            _generate_cert_with_openssl(cert_path, key_path)
        fp = read_cert_fingerprint(cert_path)
    except Exception:
        for path in (cert_path, key_path, fp_path):
            try:
                path.unlink()
            except OSError:
                pass
        raise
    try:
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    _write_private(fp_path, fp + "\n")
    return cert_path, key_path, fp


def load_peer_fingerprints(config_dir: Path) -> Dict[str, str]:
    """Load persisted pinned TLS fingerprints from fingerprints.json (URL -> SHA-256)."""
    path = Path(config_dir) / "fingerprints.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    result: Dict[str, str] = {}
    for url, fp in raw.items():
        if not isinstance(url, str) or not url.strip():
            continue
        norm_fp = normalize_fingerprint(fp)
        if norm_fp:
            result[url.strip().rstrip("/")] = norm_fp
    return result


def save_peer_fingerprint(config_dir: Path, peer_url: str, fingerprint: str) -> Path:
    """Merge a pinned peer fingerprint into fingerprints.json without dropping other peers."""
    norm_fp = normalize_fingerprint(fingerprint)
    if not norm_fp:
        raise ValueError("invalid TLS certificate fingerprint")
    config_dir = Path(config_dir)
    config_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir, 0o700)
    except OSError:
        pass
    fingerprints = load_peer_fingerprints(config_dir)
    fingerprints[peer_url.strip().rstrip("/")] = norm_fp
    path = config_dir / "fingerprints.json"
    if path.is_symlink():
        raise ValueError("fingerprints file must not be a symlink")
    _write_private(path, json.dumps(fingerprints, indent=2, sort_keys=True) + "\n")
    return path


def _pid_is_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.OpenProcess(0x1000, False, pid)
            if handle:
                kernel32.CloseHandle(handle)
                return True
            # ERROR_ACCESS_DENIED (5) means the process exists.
            return kernel32.GetLastError() == 5
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def write_daemon_state(
    config_dir: Path,
    *,
    scheme: str,
    bind: str,
    port: int,
    auth_mode: str,
    tls: bool,
) -> Path:
    """Record the active local daemon's listen scheme/address for local CLI commands."""
    config_dir = Path(config_dir)
    config_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir, 0o700)
    except OSError:
        pass
    path = config_dir / "daemon.json"
    if path.is_symlink():
        raise ValueError("daemon state file must not be a symlink")
    payload = {
        "pid": os.getpid(),
        "scheme": scheme,
        "bind": bind,
        "port": int(port),
        "auth_mode": auth_mode,
        "tls": bool(tls),
    }
    _write_private(path, json.dumps(payload, indent=2) + "\n")
    return path


def load_daemon_state(config_dir: Path) -> Optional[dict]:
    """Return the active local daemon state if recorded and its PID is still alive."""
    path = Path(config_dir) / "daemon.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    pid = raw.get("pid")
    if not isinstance(pid, int) or not _pid_is_alive(pid):
        return None
    return raw


def clear_daemon_state(config_dir: Path, *, pid: Optional[int] = None) -> None:
    """Remove daemon.json on clean shutdown (only if owned by [pid] when specified)."""
    path = Path(config_dir) / "daemon.json"
    if pid is not None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("pid") != pid:
                return
        except (OSError, ValueError):
            pass
    try:
        path.unlink()
    except OSError:
        pass
