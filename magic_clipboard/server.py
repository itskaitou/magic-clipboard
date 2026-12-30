"""HTTP server and background watcher loop for The Magic Clipboard."""

from __future__ import annotations

import base64
import errno
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, List, Optional, Tuple

from . import __version__
from .backends import ClipboardSnapshot, detect_image_mime
from .pairing import PairingManager
from .sync import ClipItem, SyncEngine
from .transport import Peer, RequestAuthenticator, has_csrf_guard, is_loopback, is_safe_host_header


def _parse_incoming_payload(
    raw_body: bytes,
    content_type: str,
    query: dict[str, list[str]],
    max_bytes: int,
) -> Tuple[ClipboardSnapshot, int, Optional[str]]:
    """Decode either raw binary/text or JSON clip payload.

    Returns (snapshot, at_ms, claimed_origin).
    Raises ValueError (HTTP 400), LookupError (HTTP 415), or OverflowError (HTTP 413).
    """
    ct = (content_type or "").split(";")[0].strip().lower()
    claimed_origin: Optional[str] = None

    at_raw = (query.get("at") or ["0"])[0]
    try:
        at_ms = int(at_raw) if at_raw else 0
    except ValueError as exc:
        raise ValueError("query parameter 'at' must be unix milliseconds") from exc

    if ct == "application/json":
        try:
            obj = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("invalid JSON body") from exc
        if not isinstance(obj, dict):
            raise ValueError("JSON body must be an object")

        if obj.get("at") is not None:
            try:
                at_ms = int(obj["at"])
            except (TypeError, ValueError) as exc:
                raise ValueError("'at' must be unix milliseconds") from exc

        if isinstance(obj.get("from"), str) and obj["from"].strip():
            candidate = obj["from"].strip()
            if len(candidate) <= 64 and re.fullmatch(r"[A-Za-z0-9 ._-]+", candidate):
                claimed_origin = candidate

        kind = (obj.get("kind") or "").strip().lower()
        if not kind:
            kind = "image" if "data_b64" in obj else "text"

        if kind == "text":
            text = obj.get("text")
            if not isinstance(text, str) or not text:
                raise ValueError("JSON text clip requires non-empty 'text' string")
            data = text.encode("utf-8")
            mime = "text/plain; charset=utf-8"
        elif kind == "image":
            b64 = obj.get("data_b64")
            if not isinstance(b64, str) or not b64:
                raise ValueError("JSON image clip requires non-empty 'data_b64' string")
            try:
                data = base64.b64decode(b64, validate=True)
            except ValueError as exc:
                raise ValueError("invalid base64 in 'data_b64'") from exc
            mime = detect_image_mime(data)
            if not mime:
                raise LookupError("image payload must be valid PNG or JPEG")
        else:
            raise ValueError("kind must be 'text' or 'image'")
    else:
        kind = (query.get("kind") or [""])[0].strip().lower()
        if not kind:
            if ct in ("image/png", "image/jpeg", "image/jpg") or detect_image_mime(raw_body):
                kind = "image"
            else:
                kind = "text"

        if kind == "image":
            mime = detect_image_mime(raw_body)
            if not mime:
                raise LookupError("image payload must be valid PNG or JPEG")
            data = raw_body
        elif kind == "text":
            try:
                raw_body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("text payload must be valid UTF-8") from exc
            data = raw_body
            mime = "text/plain; charset=utf-8"
        else:
            raise ValueError("kind must be 'text' or 'image'")

    if len(data) > max_bytes:
        raise OverflowError(f"payload exceeds max_bytes ({len(data)} > {max_bytes})")

    snap = ClipboardSnapshot(kind=kind, mime=mime, data=data)
    snap.validate(max_bytes)
    return snap, at_ms, claimed_origin


class MagicClipboardHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server carrying SyncEngine, RequestAuthenticator, and optional PairingManager."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        engine: SyncEngine,
        auth: RequestAuthenticator,
        device_name: Callable[[], str],
        list_devices: Callable[[], List[Peer]],
        is_paused: Callable[[], bool],
        *,
        pairing: Optional[PairingManager] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        allow_plain_http: Optional[Callable[[str], bool]] = None,
        log: Callable[[str], None] = lambda _msg: None,
    ) -> None:
        self.engine = engine
        self.auth = auth
        self.device_name = device_name
        self.list_devices = list_devices
        self.is_paused = is_paused
        self.pairing = pairing
        self.ssl_context = ssl_context
        self.allow_plain_http = allow_plain_http
        self.log = log
        super().__init__(server_address, MagicClipboardHandler)

    def process_request_thread(self, request: object, client_address: object) -> None:
        if self.ssl_context is None:
            super().process_request_thread(request, client_address)
            return
        # Perform protocol detection and TLS handshake per connection in the worker thread so a
        # plain-HTTP probe or failed handshake only closes that client connection and never stops
        # the server. In hybrid (auto) mode, verified Tailscale peers may still speak plain HTTP
        # over the already-encrypted tailnet.
        conn = request
        use_tls = True
        try:
            request.settimeout(10.0)  # type: ignore[attr-defined]
            if self.allow_plain_http is not None:
                peek = request.recv(1, socket.MSG_PEEK)  # type: ignore[attr-defined]
                if not peek:
                    request.close()  # type: ignore[attr-defined]
                    return
                if peek[0] != 0x16:
                    client_ip = (
                        str(client_address[0])
                        if isinstance(client_address, tuple) and client_address
                        else ""
                    )
                    allowed = False
                    try:
                        allowed = bool(self.allow_plain_http(client_ip))
                    except Exception:
                        allowed = False
                    if allowed:
                        use_tls = False
                    else:
                        request.close()  # type: ignore[attr-defined]
                        return
            if use_tls:
                conn = self.ssl_context.wrap_socket(request, server_side=True)
            conn.settimeout(None)  # type: ignore[attr-defined]
        except (ssl.SSLError, OSError, ValueError):
            try:
                request.close()  # type: ignore[attr-defined]
            except OSError:
                pass
            return
        try:
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.shutdown_request(conn)

    def handle_error(self, request: object, client_address: object) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        if isinstance(exc, OSError) and exc.errno in (errno.EPIPE, errno.ECONNRESET, errno.ECONNABORTED):
            return
        super().handle_error(request, client_address)


class MagicClipboardHandler(BaseHTTPRequestHandler):
    server_version = f"magic-clipboard/{__version__}"
    protocol_version = "HTTP/1.1"
    server: MagicClipboardHTTPServer  # type: ignore[assignment]

    def log_message(self, fmt: str, *args: object) -> None:
        # Keep stdout clean and never log request query details unnecessarily.
        pass

    def _headers_dict(self) -> dict[str, str]:
        return {k: v for k, v in self.headers.items()}

    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        self.close_connection = True

    def _send_clip(self, item: Optional[ClipItem], *, as_json: bool = False) -> None:
        if item is None:
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return
        if as_json:
            payload: dict = {
                "kind": item.kind,
                "mime": item.mime,
                "at": item.at_ms,
                "from": item.origin,
                "sha256": item.sha256,
                "size": len(item.data),
            }
            if item.kind == "text":
                payload["text"] = item.data.decode("utf-8")
            else:
                payload["data_b64"] = base64.b64encode(item.data).decode("ascii")
            self._send_json(200, payload)
            return

        self.send_response(200)
        self.send_header("Content-Type", item.mime)
        self.send_header("Content-Length", str(len(item.data)))
        self.send_header("X-Clip-Kind", item.kind)
        self.send_header("X-Clip-Mime", item.mime)
        self.send_header("X-Clip-At", str(item.at_ms))
        self.send_header("X-Clip-From", item.origin)
        self.send_header("X-Clip-Sha256", item.sha256)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(item.data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        self.close_connection = True

    def _content_length(self) -> int:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return -1
        try:
            return int(raw)
        except ValueError:
            return -1

    def _wants_json(self, query: dict[str, list[str]]) -> bool:
        if (query.get("format") or [""])[0].lower() == "json":
            return True
        accept = (self.headers.get("Accept") or "").lower()
        return "application/json" in accept

    def _is_local_caller(self) -> bool:
        # A connection from this computer to one of its own addresses has that address at both ends.
        # The server's own address is no guide: it is 0.0.0.0 in Wi-Fi mode.
        client = self.client_address[0]
        return is_loopback(client) or client == self.connection.getsockname()[0]

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        headers = self._headers_dict()

        if path in ("/v1/health", "/v1/hello"):
            auth = self.server.auth.authenticate(
                self.client_address[0],
                headers,
                require_clip_guard=False,
            )
            if not auth.allowed:
                self._send_json(403, {"error": auth.reason})
                return
            last = self.server.engine.latest()
            caps = ["clip"]
            if self.server.pairing is not None:
                caps.append("pair")
            self._send_json(
                200,
                {
                    "ok": True,
                    "name": self.server.device_name(),
                    "version": __version__,
                    "auth": self.server.auth.auth_mode,
                    "capabilities": caps,
                    "paused": self.server.is_paused(),
                    "has_clip": last is not None,
                    "last_kind": last.kind if last else None,
                    "last_from": last.origin if last else None,
                    "last_at": last.at_ms if last else None,
                },
            )
            return

        if path == "/v1/devices":
            auth = self.server.auth.authenticate(
                self.client_address[0],
                headers,
                require_clip_guard=False,
            )
            if not auth.allowed:
                self._send_json(403, {"error": auth.reason})
                return
            try:
                devices = [p.to_dict() for p in self.server.list_devices()]
            except Exception as exc:
                self._send_json(500, {"error": f"device discovery failed: {exc}"})
                return
            self._send_json(200, {"self": self.server.device_name(), "devices": devices})
            return

        if path in ("/v1/clip", "/v1/clip/latest"):
            auth = self.server.auth.authenticate(
                self.client_address[0],
                headers,
                require_clip_guard=True,
            )
            if not auth.allowed:
                self._send_json(403, {"error": auth.reason})
                return
            item = None if self.server.is_paused() else self.server.engine.latest()
            self._send_clip(item, as_json=self._wants_json(query))
            return

        if path == "/v1/clip/next":
            auth = self.server.auth.authenticate(
                self.client_address[0],
                headers,
                require_clip_guard=True,
            )
            if not auth.allowed:
                self._send_json(403, {"error": auth.reason})
                return
            try:
                after = int((query.get("after") or ["0"])[0])
                wait = min(60.0, max(0.1, float((query.get("wait") or ["50"])[0])))
            except ValueError:
                self._send_json(400, {"error": "invalid 'after' or 'wait' parameter"})
                return
            forwarded_device = (self.headers.get("X-Clip-Device") or "").strip()
            if auth.via == "loopback":
                exclude_origin = forwarded_device or self.server.device_name()
            elif auth.device_name:
                exclude_origin = auth.device_name
            else:
                exclude_origin = forwarded_device or (query.get("from") or [""])[0].strip()
            item = self.server.engine.wait_next(after, timeout_s=wait, exclude_origin=exclude_origin)
            self._send_clip(item, as_json=self._wants_json(query))
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        headers = self._headers_dict()

        if path in ("/v1/clip", "/v1/clip/local"):
            self._handle_post_clip(path, query, headers)
            return

        if path == "/v1/pair/start":
            self._handle_post_pair_start(headers)
            return

        if path == "/v1/pair/claim":
            self._handle_post_pair_claim(headers)
            return

        self._send_json(404, {"error": "not found"})

    def _handle_post_clip(self, path: str, query: dict[str, list[str]], headers: dict[str, str]) -> None:
        auth = self.server.auth.authenticate(
            self.client_address[0],
            headers,
            require_clip_guard=True,
        )
        if not auth.allowed:
            self._send_json(403, {"error": auth.reason})
            return

        size = self._content_length()
        max_body = self.server.engine.max_bytes
        # Allow base64 JSON overhead (~4/3 + 4 KiB) when Content-Type is JSON.
        is_json = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() == "application/json"
        wire_limit = (max_body * 4 // 3 + 4096) if is_json else max_body

        if size <= 0:
            self._send_json(411, {"error": f"Content-Length required (1..{wire_limit} bytes)"})
            return
        if size > wire_limit:
            self._send_json(413, {"error": f"payload too large (max {max_body} bytes)"})
            return

        raw_body = self.rfile.read(size)
        if len(raw_body) != size:
            self._send_json(400, {"error": "request body truncated"})
            return

        try:
            snapshot, at_ms, claimed_origin = _parse_incoming_payload(
                raw_body,
                self.headers.get("Content-Type") or "",
                query,
                max_body,
            )
        except OverflowError as exc:
            self._send_json(413, {"error": str(exc)})
            return
        except LookupError as exc:
            self._send_json(415, {"error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        if self.headers.get("X-Clip-Test") == "1" or self.headers.get("X-Tailclip-Test") == "1":
            self._send_json(200, {"status": "test", "clip": "test"})
            return

        if path == "/v1/clip/local":
            # Judge by address: the CLI sends its token even to its own server, so auth.via says "token".
            if not self._is_local_caller():
                self._send_json(403, {"error": "/v1/clip/local is restricted to the local machine"})
                return
            try:
                status = self.server.engine.handle_local(snapshot, force=True, write_local=True)
            except Exception as exc:
                self._send_json(500, {"error": f"failed to broadcast local clip: {exc}"})
                return
            self._send_json(200, {"status": status, "clip": status, "kind": snapshot.kind})
            return

        # Remote push via POST /v1/clip
        forwarded_origin = (self.headers.get("X-Clip-Device") or "").strip()
        origin = auth.device_name or claimed_origin or self.client_address[0]
        if auth.via == "token" and claimed_origin:
            origin = claimed_origin
        elif auth.via == "loopback" and (forwarded_origin or claimed_origin):
            origin = forwarded_origin or claimed_origin
        relay_requested = (
            (query.get("relay") or [""])[0] in ("1", "true", "yes")
            or self.headers.get("X-Clip-Relay") == "1"
            or (auth.device_os or "").lower() in ("ios", "android")
        )
        try:
            status = self.server.engine.receive_remote(
                snapshot,
                at_ms=at_ms,
                origin=origin,
                relay=relay_requested,
            )
        except Exception as exc:
            self._send_json(500, {"error": f"failed to apply clipboard: {exc}"})
            return
        self._send_json(
            200,
            {
                "status": status,
                "clip": status,
                "kind": snapshot.kind,
                "from": origin,
            },
        )

    def _handle_post_pair_start(self, headers: dict[str, str]) -> None:
        auth = self.server.auth.authenticate(self.client_address[0], headers, require_clip_guard=True)
        if not auth.allowed or not self._is_local_caller():
            self._send_json(403, {"error": "/v1/pair/start is restricted to the local machine"})
            return
        if self.server.pairing is None:
            self._send_json(501, {"error": "pairing is not enabled on this server"})
            return
        ttl = None
        size = self._content_length()
        if 0 < size <= 4096:
            try:
                obj = json.loads(self.rfile.read(size).decode("utf-8"))
                if isinstance(obj, dict) and obj.get("ttl"):
                    ttl = float(obj["ttl"])
            except (UnicodeDecodeError, ValueError, TypeError):
                pass
        info = self.server.pairing.start(ttl_seconds=ttl)
        self._send_json(200, info)

    def _handle_post_pair_claim(self, headers: dict[str, str]) -> None:
        host = next((v for k, v in headers.items() if k.lower() == "host"), None)
        if not is_safe_host_header(host):
            self._send_json(403, {"error": "invalid or unsafe Host header"})
            return
        if not has_csrf_guard(headers, token_authenticated=False):
            self._send_json(403, {"error": "missing X-Magic-Clipboard: 1 header"})
            return
        if self.server.pairing is None:
            self._send_json(501, {"error": "pairing is not enabled on this server"})
            return
        size = self._content_length()
        if size <= 0 or size > 4096:
            self._send_json(400, {"error": "pairing claim requires JSON body"})
            return
        try:
            obj = json.loads(self.rfile.read(size).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "invalid JSON body"})
            return
        if not isinstance(obj, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return
        raw_code = str(obj.get("code") or "")
        peer_name = str(obj.get("name") or "").strip() or None
        peer_port = obj.get("port") if isinstance(obj.get("port"), int) else None
        peer_tls = bool(obj.get("tls"))
        raw_peer_fp = obj.get("fingerprint")
        peer_fingerprint = raw_peer_fp if isinstance(raw_peer_fp, str) else None
        _ok, status, payload = self.server.pairing.claim(
            raw_code,
            client_ip=self.client_address[0],
            peer_name=peer_name,
            peer_port=peer_port,
            peer_tls=peer_tls,
            peer_fingerprint=peer_fingerprint,
        )
        self._send_json(status, payload)


class WatcherLoop:
    """Polls local clipboard for changes and triggers wake catch-up after system sleep."""

    def __init__(
        self,
        engine: SyncEngine,
        *,
        poll_interval: float = 0.4,
        wake_gap_seconds: float = 30.0,
        now: Callable[[], float] = time.time,
        log: Callable[[str], None] = lambda _msg: None,
    ) -> None:
        self._engine = engine
        self._poll_interval = poll_interval
        self._wake_gap_seconds = wake_gap_seconds
        self._now = now
        self._log = log
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._engine.seed_initial_clipboard()
        self._thread = threading.Thread(target=self._run, name="magic-clipboard-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        # Catch up once on startup in case another peer copied while this device was offline.
        try:
            res = self._engine.catch_up()
            if res == "taken":
                self._log("startup catch-up applied latest peer clipboard")
        except Exception as exc:
            self._log(f"startup catch-up skipped: {exc}")

        last_tick = self._now()
        while not self._stop.wait(self._poll_interval):
            current = self._now()
            if (current - last_tick) >= self._wake_gap_seconds:
                self._log("detected system wake; checking peers for newer clipboard")
                try:
                    self._engine.catch_up()
                except Exception as exc:
                    self._log(f"wake catch-up failed: {exc}")
            last_tick = current
            try:
                self._engine.poll_once()
            except Exception as exc:
                self._log(f"clipboard poll error: {exc}")
