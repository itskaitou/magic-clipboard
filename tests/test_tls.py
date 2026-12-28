"""Tests for optional TLS: cert generation, same-connection pinning, and HTTPS CLI flows."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import ssl
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from magic_clipboard import cli
from magic_clipboard.backends import MemoryBackend
from magic_clipboard.config import (
    Config,
    TLSConfigError,
    ensure_tls_cert,
    load_peer_fingerprints,
    save_peer_fingerprint,
)
from magic_clipboard.lan import decode_beacon, encode_beacon
from magic_clipboard.pairing import PairingManager
from magic_clipboard.server import MagicClipboardHTTPServer
from magic_clipboard.sync import SyncEngine
from magic_clipboard.transport import (
    CLIP_HEADER,
    Peer,
    PeerTransport,
    RequestAuthenticator,
    TLSPinError,
)


def _server_tls_context(config_dir: Path) -> tuple[ssl.SSLContext, str]:
    try:
        cert_path, key_path, fp = ensure_tls_cert(config_dir)
    except TLSConfigError as exc:
        raise unittest.SkipTest(f"TLS certificate generation unavailable: {exc}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx, fp


def _make_tls_server(config_dir: Path, token: str, *, name: str = "tls-host"):
    ctx, fp = _server_tls_context(config_dir)
    backend = MemoryBackend()
    engine = SyncEngine(
        backend=backend,
        device_name=lambda: name,
        list_peers=lambda: [],
        push_peer=lambda *a, **k: {},
        fetch_peer=lambda *a, **k: None,
    )
    auth = RequestAuthenticator(
        auth_mode="token",
        token=token,
        self_name=name,
        server_bind_ip="127.0.0.1",
    )
    pairing = PairingManager(
        ensure_token=lambda: token,
        device_name=lambda: name,
        cert_fingerprint=lambda: fp,
    )
    server = MagicClipboardHTTPServer(
        ("127.0.0.1", 0),
        engine=engine,
        auth=auth,
        device_name=lambda: name,
        list_devices=lambda: [],
        is_paused=lambda: False,
        pairing=pairing,
        ssl_context=ctx,
    )
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    return server, thread, backend, fp


class TLSConfigTests(unittest.TestCase):
    def test_ensure_tls_cert_generates_reuses_and_matches_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "cfg"
            try:
                cert, key, fp = ensure_tls_cert(cfg_dir)
            except TLSConfigError as exc:
                self.skipTest(f"TLS certificate generation unavailable: {exc}")
            self.assertTrue(cert.exists())
            self.assertTrue(key.exists())
            self.assertEqual(len(fp), 64)
            self.assertEqual(fp, (cfg_dir / "server.fingerprint").read_text().strip())
            self.assertEqual((cert, key, fp), ensure_tls_cert(cfg_dir))
            if os.name == "posix":
                mode = stat.S_IMODE(key.stat().st_mode)
                self.assertEqual(mode, 0o600)

    def test_missing_openssl_and_cryptography_has_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            from magic_clipboard import config as config_mod

            with mock.patch.object(config_mod, "_generate_cert_with_cryptography", return_value=False), \
                 mock.patch.object(config_mod.shutil, "which", return_value=None):
                with self.assertRaises(TLSConfigError) as caught:
                    ensure_tls_cert(Path(tmp) / "cfg")
            msg = str(caught.exception).lower()
            self.assertIn("openssl", msg)
            self.assertIn("cryptography", msg)

    def test_fingerprints_are_merged_per_peer_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            fp1 = "a" * 64
            fp2 = "b" * 64
            save_peer_fingerprint(cfg_dir, "https://192.0.2.10:8488", fp1)
            save_peer_fingerprint(cfg_dir, "https://192.0.2.11:8488", fp2)
            pins = load_peer_fingerprints(cfg_dir)
            self.assertEqual(pins["https://192.0.2.10:8488"], fp1)
            self.assertEqual(pins["https://192.0.2.11:8488"], fp2)

    def test_beacon_fingerprint_is_never_used_for_pinning(self) -> None:
        beacon = encode_beacon(
            node_id="node-x",
            name="peer",
            port=8488,
            os_name="linux",
            capabilities=["clip"],
            tls=True,
            fingerprint="f" * 64,
        )
        parsed = decode_beacon(beacon, "192.0.2.20", 100.0)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertTrue(parsed.tls)
        self.assertIsNone(parsed.to_peer().cert_fingerprint)


class TLSTransportAndCLITests(unittest.TestCase):
    def test_pinned_request_succeeds_and_mismatched_pin_is_rejected_before_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "host"
            token = "tls-secret-token-0123456789"
            server, thread, backend, fp = _make_tls_server(cfg_dir, token)
            port = server.server_address[1]
            try:
                transport = PeerTransport(token=token, timeout=5.0)
                good = Peer(
                    "host",
                    f"https://127.0.0.1:{port}",
                    "127.0.0.1",
                    "linux",
                    tls=True,
                    cert_fingerprint=fp,
                )
                transport.push_clip(good, "text", "text/plain; charset=utf-8", b"pinned ok", 1000, "guest")
                self.assertEqual(backend.writes[-1].data, b"pinned ok")

                writes_before = len(backend.writes)
                bad = Peer(
                    "host",
                    f"https://127.0.0.1:{port}",
                    "127.0.0.1",
                    "linux",
                    tls=True,
                    cert_fingerprint="0" * 64,
                )
                with self.assertRaises(TLSPinError):
                    transport.push_clip(bad, "text", "text/plain; charset=utf-8", b"must not arrive", 2000, "guest")
                self.assertEqual(len(backend.writes), writes_before)

                with self.assertRaises(TLSPinError):
                    transport.fetch_latest(Peer("host", f"https://127.0.0.1:{port}", "127.0.0.1"))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_https_pair_join_status_roundtrip_and_preserves_other_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            guest_dir = Path(tmp) / "guest"
            host_dir.mkdir()
            guest_dir.mkdir()
            token = "host-token-abcdef0123456789"
            server, thread, _backend, fp = _make_tls_server(host_dir, token)
            port = server.server_address[1]
            try:
                (host_dir / "token").write_text(token + "\n", encoding="utf-8")
                (host_dir / "config.json").write_text(
                    json.dumps({"tls": True, "auth_mode": "token", "bind": "127.0.0.1", "port": port}),
                    encoding="utf-8",
                )
                other_url = "https://192.0.2.99:8488"
                save_peer_fingerprint(guest_dir, other_url, "c" * 64)

                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main(["--config-dir", str(host_dir), "--port", str(port), "pair"])
                self.assertEqual(rc, 0, out.getvalue())
                code = None
                for line in out.getvalue().splitlines():
                    if "One-time pairing code:" in line:
                        code = line.split("One-time pairing code:")[1].strip().split()[0]
                self.assertIsNotNone(code)

                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    # Explicit http:// against a TLS host should fall back to HTTPS and pin via the pairing response.
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "--name", "guest-laptop",
                        "join", str(code),
                        "--host", f"http://127.0.0.1:{port}",
                    ])
                self.assertEqual(rc, 0, out.getvalue())
                saved_cfg = json.loads((guest_dir / "config.json").read_text(encoding="utf-8"))
                target_url = f"https://127.0.0.1:{port}"
                self.assertIn(target_url, saved_cfg["peers"])
                pins = load_peer_fingerprints(guest_dir)
                self.assertEqual(pins[target_url], fp)
                self.assertEqual(pins[other_url], "c" * 64)

                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "--token", token,
                        "status",
                        "--target", target_url,
                    ])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertIn("online (tls-host", out.getvalue())

                # Local CLI status against our own --tls daemon works via HTTPS + local cert pin.
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(host_dir),
                        "--port", str(port),
                        "status",
                    ])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertIn("online (tls-host", out.getvalue())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_plain_http_probe_does_not_stop_tls_server(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "host"
            token = "probe-token-0123456789"
            server, thread, backend, fp = _make_tls_server(cfg_dir, token)
            port = server.server_address[1]
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as raw:
                    raw.sendall(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    try:
                        raw.recv(1024)
                    except OSError:
                        pass

                transport = PeerTransport(token=token, timeout=5.0)
                peer = Peer(
                    "host",
                    f"https://127.0.0.1:{port}",
                    "127.0.0.1",
                    tls=True,
                    cert_fingerprint=fp,
                )
                # Server is still serving valid HTTPS requests after the plain-HTTP probe.
                transport.push_clip(peer, "text", "text/plain; charset=utf-8", b"still alive", 1000, "guest")
                self.assertEqual(backend.writes[-1].data, b"still alive")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
