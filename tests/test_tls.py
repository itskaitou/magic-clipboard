"""Tests for optional TLS: cert generation, same-connection pinning, and HTTPS CLI flows."""

from __future__ import annotations

import contextlib
import http.server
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
    load_config,
    load_daemon_state,
    load_peer_fingerprints,
    read_cert_fingerprint,
    save_peer_fingerprint,
    update_config_json,
    write_daemon_state,
)
from magic_clipboard.lan import DiscoveredLanPeer, decode_beacon, encode_beacon
from magic_clipboard.pairing import PairingManager
from magic_clipboard.server import MagicClipboardHTTPServer
from magic_clipboard.sync import ClipItem, SyncEngine
from magic_clipboard.transport import (
    CLIP_HEADER,
    Peer,
    PeerTransport,
    RequestAuthenticator,
    TLSPinError,
    TailscaleIdentity,
)


def _server_tls_context(config_dir: Path) -> tuple[ssl.SSLContext, str]:
    try:
        cert_path, key_path, fp = ensure_tls_cert(config_dir)
    except TLSConfigError as exc:
        raise unittest.SkipTest(f"TLS certificate generation unavailable: {exc}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx, fp


def _make_tls_server(
    config_dir: Path,
    token: str,
    *,
    name: str = "tls-host",
    auth_mode: str = "token",
    on_peer_joined=None,
):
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
        auth_mode=auth_mode,
        token=token,
        self_name=name,
        server_bind_ip="127.0.0.1",
    )
    pairing = PairingManager(
        ensure_token=lambda: token,
        device_name=lambda: name,
        cert_fingerprint=lambda: fp,
        on_peer_joined=on_peer_joined,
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
                self.assertIn("--fingerprint", out.getvalue())
                self.assertIn(fp, out.getvalue())

                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "--name", "guest-laptop",
                        "join", str(code),
                        "--host", f"https://127.0.0.1:{port}",
                        "--fingerprint", fp,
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

                # A bare --target IP with a stored pin must use HTTPS (not plain HTTP).
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "--port", str(port),
                        "--token", token,
                        "status",
                        "--target", "127.0.0.1",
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

class TLSReviewHardeningTests(unittest.TestCase):
    def _write_host_config(self, host_dir: Path, port: int, token: str) -> None:
        (host_dir / "token").write_text(token + "\n", encoding="utf-8")
        (host_dir / "config.json").write_text(
            json.dumps({"tls": True, "auth_mode": "token", "bind": "127.0.0.1", "port": port}),
            encoding="utf-8",
        )

    def _pair_code(self, host_dir: Path, port: int) -> tuple[str, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(["--config-dir", str(host_dir), "--port", str(port), "pair"])
        self.assertEqual(rc, 0, out.getvalue())
        code = None
        for line in out.getvalue().splitlines():
            if "One-time pairing code:" in line:
                code = line.split("One-time pairing code:")[1].strip().split()[0]
        self.assertIsNotNone(code)
        return str(code), out.getvalue()

    def test_join_mismatched_fingerprint_never_sends_or_burns_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            guest_dir = Path(tmp) / "guest"
            host_dir.mkdir()
            guest_dir.mkdir()
            token = "host-token-mismatch-0123456789"
            server, thread, _backend, fp = _make_tls_server(host_dir, token)
            port = server.server_address[1]
            try:
                self._write_host_config(host_dir, port, token)
                code, _pair_out = self._pair_code(host_dir, port)
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "join", code,
                        "--host", f"https://127.0.0.1:{port}",
                        "--fingerprint", "0" * 64,
                    ])
                self.assertNotEqual(rc, 0)
                self.assertIn("fingerprint", out.getvalue().lower())
                self.assertFalse((guest_dir / "token").exists())
                self.assertEqual(load_peer_fingerprints(guest_dir), {})

                # The code must still be unconsumed/usable, proving nothing was sent before pinning.
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "join", code,
                        "--host", f"https://127.0.0.1:{port}",
                        "--fingerprint", fp,
                    ])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertEqual(load_peer_fingerprints(guest_dir)[f"https://127.0.0.1:{port}"], fp)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_join_never_uses_http_when_tls_is_expected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            guest_dir = Path(tmp) / "guest"
            host_dir.mkdir()
            guest_dir.mkdir()
            token = "host-token-http-only-0123456789"
            server, thread, _backend, fp = _make_tls_server(host_dir, token)
            port = server.server_address[1]
            try:
                self._write_host_config(host_dir, port, token)
                code, _pair_out = self._pair_code(host_dir, port)
                seen_urls: list[str] = []
                real_claim = cli._claim_pairing_once

                def spy(target_url, req_body, *, expected_fingerprint=None):
                    seen_urls.append(target_url)
                    return real_claim(target_url, req_body, expected_fingerprint=expected_fingerprint)

                out = io.StringIO()
                with mock.patch.object(cli, "_claim_pairing_once", side_effect=spy):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        # Even an explicit http:// host must be upgraded to HTTPS when a pin is supplied.
                        rc = cli.main([
                            "--config-dir", str(guest_dir),
                            "join", code,
                            "--host", f"http://127.0.0.1:{port}",
                            "--fingerprint", fp,
                        ])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertEqual(seen_urls, [f"https://127.0.0.1:{port}"])

                # Discovered TLS peer without a fingerprint must fail before any claim connection.
                guest2 = Path(tmp) / "guest2"
                guest2.mkdir()
                discovered = DiscoveredLanPeer(
                    node_id="n1",
                    name="tls-host",
                    address="127.0.0.1",
                    port=port,
                    os="linux",
                    pairing_active=True,
                    capabilities=["clip", "pair"],
                    last_seen=0.0,
                    tls=True,
                )
                out = io.StringIO()
                with mock.patch.object(cli, "scan_lan_peers", return_value=[discovered]), \
                     mock.patch.object(cli, "_claim_pairing_once", side_effect=AssertionError("connected")):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        rc = cli.main(["--config-dir", str(guest2), "join", "123-456"])
                self.assertNotEqual(rc, 0)
                self.assertIn("fingerprint", out.getvalue().lower())
                self.assertFalse((guest2 / "token").exists())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_join_advertises_guest_tls_and_host_pins_https_peer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            guest_dir = Path(tmp) / "guest"
            host_dir.mkdir()
            guest_dir.mkdir()
            token = "host-token-guest-tls-0123456789"
            server, thread, _backend, host_fp = _make_tls_server(host_dir, token)
            port = server.server_address[1]
            try:
                self._write_host_config(host_dir, port, token)
                guest_fp = ensure_tls_cert(guest_dir)[2]
                update_config_json(guest_dir, {"tls": True})
                code, _pair_out = self._pair_code(host_dir, port)
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "--name", "guest-laptop",
                        "--port", "18500",
                        "join", code,
                        "--host", f"https://127.0.0.1:{port}",
                        "--fingerprint", host_fp,
                    ])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertNotIn("one way", out.getvalue().lower())

                host_cfg = load_config(host_dir)
                peer = cli._joined_peer(
                    host_cfg,
                    "guest-laptop",
                    "127.0.0.1",
                    18500,
                    True,
                    guest_fp,
                )
                self.assertTrue(peer.trusted)
                self.assertTrue(peer.tls)
                self.assertEqual(peer.base_url, "https://127.0.0.1:18500")
                self.assertEqual(peer.cert_fingerprint, guest_fp)

                # A non-TLS guest must not be trusted by a TLS host, so no token is sent over HTTP.
                plain = cli._joined_peer(host_cfg, "plain-guest", "127.0.0.1", 18501, False, None)
                self.assertFalse(plain.trusted)
                self.assertEqual(plain.base_url, "http://127.0.0.1:18501")
                plain_on_plain_host = cli._joined_peer(
                    Config(config_dir=Path(tmp) / "plain-host"),
                    "plain-guest",
                    "127.0.0.1",
                    18501,
                    False,
                    None,
                )
                self.assertTrue(plain_on_plain_host.trusted)
                self.assertFalse(
                    cli._joined_peer(host_cfg, "liar", "127.0.0.1", 18502, True, None).trusted
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_claim_carries_guest_tls_info_and_tls_host_never_sends_token_or_clip_to_http_guest(self) -> None:
        joined: list[tuple] = []
        mgr = PairingManager(
            ensure_token=lambda: "tok",
            device_name=lambda: "host",
            on_peer_joined=lambda *args: joined.append(args),
        )
        sess = mgr.start()
        ok, status, _ = mgr.claim(
            sess["code"],
            client_ip="192.0.2.50",
            peer_name="guest",
            peer_port=8488,
            peer_tls=True,
            peer_fingerprint="A" * 64,
        )
        self.assertTrue(ok)
        self.assertEqual(status, 200)
        self.assertEqual(joined, [("guest", "192.0.2.50", 8488, True, "a" * 64)])

        # Neither the bearer token nor the clip may ever reach a plain-HTTP LAN server when TLS is on.
        received: list[tuple[str, dict, bytes]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                data = self.rfile.read(size)
                received.append(("POST", {k.lower(): v for k, v in self.headers.items()}, data))
                body = b'{"status": "ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                received.append(("GET", {k.lower(): v for k, v in self.headers.items()}, b""))
                self.send_response(204)
                self.end_headers()

        plain_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        plain_port = plain_server.server_address[1]
        plain_thread = threading.Thread(target=plain_server.serve_forever, daemon=True)
        plain_thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cfg_dir = Path(tmp)
                # Pre-populate a stale http:// peer from before TLS was enabled.
                update_config_json(cfg_dir, {"peers": [f"http://127.0.0.1:{plain_port}"]})
                captured: dict = {}

                class FakePairing:
                    def __init__(self, **kwargs):
                        captured.update(kwargs)

                    def is_active(self):
                        return False

                _FakeHTTPServer.instances.clear()
                with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                     mock.patch.object(cli, "PairingManager", FakePairing):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        rc = cli.main([
                            "--config-dir", str(cfg_dir),
                            "--port", "19337",
                            "--token", "super-secret-token",
                            "serve", "--tls", "--mode", "lan",
                            "--no-watch", "--backend", "memory", "--no-lan-discovery",
                        ])
                self.assertEqual(rc, 0, out.getvalue())
                srv = _FakeHTTPServer.instances[0]
                # Stale http:// LAN peer must not be in the active peer list.
                self.assertFalse(
                    any(p.base_url == f"http://127.0.0.1:{plain_port}" for p in srv.list_devices())
                )
                # A plain-HTTP guest joining a TLS host is skipped completely (never added to peer list).
                captured["on_peer_joined"]("plain-guest", "127.0.0.1", plain_port, False, None)
                self.assertFalse(
                    any(p.base_url == f"http://127.0.0.1:{plain_port}" for p in srv.list_devices())
                )
                # Broadcasting and catch-up must send neither token nor clip to the plain-HTTP server.
                srv.engine.broadcast(
                    ClipItem("text", "text/plain; charset=utf-8", b"secret clip", 1000, "host", "h1")
                )
                srv.engine.catch_up()
                self.assertEqual(received, [])

                # Even a direct PeerTransport(tls=True) call refuses plain-HTTP LAN peers before connecting.
                tls_transport = PeerTransport(token="super-secret-token", timeout=5.0, tls=True)
                stale_peer = Peer(
                    "stale-http", f"http://127.0.0.1:{plain_port}", "127.0.0.1", "lan", trusted=True, tls=False
                )
                with self.assertRaises(TLSPinError):
                    tls_transport.push_clip(
                        stale_peer, "text", "text/plain; charset=utf-8", b"secret clip", 1000, "host"
                    )
                with self.assertRaises(TLSPinError):
                    tls_transport.fetch_latest(stale_peer)
                self.assertEqual(received, [])
        finally:
            plain_server.shutdown()
            plain_server.server_close()
            plain_thread.join(timeout=2.0)

    def test_join_over_https_replaces_old_http_peer_and_warns_without_guest_tls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            guest_dir = Path(tmp) / "guest"
            host_dir.mkdir()
            guest_dir.mkdir()
            token = "host-token-upgrade-0123456789"
            server, thread, _backend, fp = _make_tls_server(host_dir, token)
            port = server.server_address[1]
            try:
                self._write_host_config(host_dir, port, token)
                # Guest previously paired over plain HTTP before TLS was turned on.
                other_peer = "https://192.0.2.99:8488"
                update_config_json(
                    guest_dir,
                    {"peers": [f"http://127.0.0.1:{port}", other_peer]},
                )
                code, _pair_out = self._pair_code(host_dir, port)
                out = io.StringIO()
                err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "--name", "guest-laptop",
                        "join", code,
                        "--host", f"https://127.0.0.1:{port}",
                        "--fingerprint", fp,
                    ])
                self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
                saved_cfg = json.loads((guest_dir / "config.json").read_text(encoding="utf-8"))
                self.assertEqual(saved_cfg["peers"], [f"https://127.0.0.1:{port}", other_peer])
                self.assertNotIn(f"http://127.0.0.1:{port}", saved_cfg["peers"])
                # Guest without TLS gets a clear warning about one-way sync.
                self.assertIn("tls is not enabled", err.getvalue().lower())
                self.assertIn("one way", err.getvalue().lower())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_host_persists_joined_tls_guest_pin_and_replaces_on_repair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            update_config_json(cfg_dir, {"peers": ["http://192.0.2.44:18500"]})
            captured: dict = {}

            class FakePairing:
                def __init__(self, **kwargs):
                    captured.update(kwargs)

                def is_active(self):
                    return False

            _FakeHTTPServer.instances.clear()
            with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                 mock.patch.object(cli, "PairingManager", FakePairing):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(cfg_dir),
                        "--port", "19336",
                        "serve", "--tls", "--mode", "lan",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertEqual(rc, 0, out.getvalue())
            srv = _FakeHTTPServer.instances[0]
            guest_fp_1 = "d" * 64
            captured["on_peer_joined"]("guest-laptop", "192.0.2.44", 18500, True, guest_fp_1)
            guest_url = "https://192.0.2.44:18500"
            self.assertEqual(load_peer_fingerprints(cfg_dir)[guest_url], guest_fp_1)
            saved = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["peers"], [guest_url])
            self.assertNotIn("http://192.0.2.44:18500", saved["peers"])
            peers_after_1 = [p for p in srv.list_devices() if p.base_url == guest_url]
            self.assertEqual(len(peers_after_1), 1)
            self.assertEqual(peers_after_1[0].cert_fingerprint, guest_fp_1)

            # Re-pairing the same guest with a new cert replaces the in-memory and saved pin.
            guest_fp_2 = "e" * 64
            captured["on_peer_joined"]("guest-laptop", "192.0.2.44", 18500, True, guest_fp_2)
            self.assertEqual(load_peer_fingerprints(cfg_dir)[guest_url], guest_fp_2)
            peers_after_2 = [p for p in srv.list_devices() if p.base_url == guest_url]
            self.assertEqual(len(peers_after_2), 1)
            self.assertEqual(peers_after_2[0].cert_fingerprint, guest_fp_2)

            # A plain-HTTP guest on a TLS host is skipped completely (neither in-memory nor persisted).
            captured["on_peer_joined"]("plain-guest", "192.0.2.45", 18501, False, None)
            self.assertNotIn("http://192.0.2.45:18501", load_peer_fingerprints(cfg_dir))
            self.assertFalse(any(p.base_url == "http://192.0.2.45:18501" for p in srv.list_devices()))
            saved = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
            self.assertNotIn("http://192.0.2.45:18501", saved["peers"])

    def test_tailscale_tls_discovery_and_mixed_auto_mode(self) -> None:
        from tests.test_auth import _fake_tailscale_exec

        # Probe discovers both HTTPS and plain-HTTP peers regardless of local TLS setting.
        with tempfile.TemporaryDirectory() as tmp:
            tls_srv, tls_thread, tls_backend, tls_fp = _make_tls_server(
                Path(tmp) / "tls", "ts-token", name="tls-node", auth_mode="both"
            )
            tls_port = tls_srv.server_address[1]

            plain_backend = MemoryBackend()
            plain_engine = SyncEngine(
                backend=plain_backend,
                device_name=lambda: "plain-node",
                list_peers=lambda: [],
                push_peer=lambda *a, **k: {},
                fetch_peer=lambda *a, **k: None,
            )
            plain_auth = RequestAuthenticator(
                auth_mode="both",
                token="ts-token",
                self_name="plain-node",
                server_bind_ip="127.0.0.1",
            )
            plain_srv = MagicClipboardHTTPServer(
                ("127.0.0.1", 0),
                engine=plain_engine,
                auth=plain_auth,
                device_name=lambda: "plain-node",
                list_devices=lambda: [],
                is_paused=lambda: False,
            )
            plain_port = plain_srv.server_address[1]
            plain_thread = threading.Thread(
                target=plain_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            plain_thread.start()
            try:
                tls_probe_of_plain = TailscaleIdentity._default_probe("127.0.0.1", plain_port, tls=True)
                self.assertIsNotNone(tls_probe_of_plain)
                assert tls_probe_of_plain is not None
                self.assertEqual(tls_probe_of_plain["name"], "plain-node")
                self.assertEqual(tls_probe_of_plain["_scheme"], "http")

                plain_probe_of_tls = TailscaleIdentity._default_probe("127.0.0.1", tls_port, tls=False)
                self.assertIsNotNone(plain_probe_of_tls)
                assert plain_probe_of_tls is not None
                self.assertEqual(plain_probe_of_tls["name"], "tls-node")
                self.assertEqual(plain_probe_of_tls["_scheme"], "https")

                # Tailscale discover_peers assigns the actual probed scheme per peer.
                ts = TailscaleIdentity(
                    port=8488,
                    tls=True,
                    ts_exec=_fake_tailscale_exec([]),
                    probe_peer=lambda ip, port: {"ok": True, "name": "laptop", "_scheme": "http"}
                    if ip == "100.64.0.11"
                    else None,
                )
                peers = ts.discover_peers()
                by_name = {p.name: p for p in peers}
                self.assertEqual(by_name["workstation"].base_url, "https://100.64.0.10:8488")
                self.assertEqual(by_name["laptop"].base_url, "http://100.64.0.11:8488")
                self.assertFalse(by_name["laptop"].tls)
                self.assertTrue(by_name["laptop"].via_tailscale)

                # TLS node can push to both HTTPS Tailscale peers (unpinned) and plain-HTTP Tailscale peers.
                transport = PeerTransport(token="lan-token", timeout=5.0, tls=True)
                ts_https_peer = Peer(
                    "tls-node",
                    f"https://127.0.0.1:{tls_port}",
                    "127.0.0.1",
                    "linux",
                    tls=True,
                    allow_unpinned_tls=True,
                    via_tailscale=True,
                )
                transport.push_clip(
                    ts_https_peer, "text", "text/plain; charset=utf-8", b"over tailnet tls", 1000, "self"
                )
                self.assertEqual(tls_backend.writes[-1].data, b"over tailnet tls")

                ts_http_peer = Peer(
                    "plain-node",
                    f"http://127.0.0.1:{plain_port}",
                    "127.0.0.1",
                    "linux",
                    tls=False,
                    via_tailscale=True,
                )
                transport.push_clip(
                    ts_http_peer, "text", "text/plain; charset=utf-8", b"over tailnet http", 1001, "self"
                )
                self.assertEqual(plain_backend.writes[-1].data, b"over tailnet http")

                # Verify cmd_serve --mode auto --tls wires allow_plain_http for verified Tailscale peers only.
                cfg_dir = Path(tmp) / "auto-serve"
                _FakeHTTPServer.instances.clear()
                fake_ts_calls: list[list[str]] = []
                with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                     mock.patch.object(
                         cli,
                         "TailscaleIdentity",
                         lambda port, tls=False: TailscaleIdentity(
                             port=port, tls=tls, ts_exec=_fake_tailscale_exec(fake_ts_calls)
                         ),
                     ):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        rc = cli.main([
                            "--config-dir", str(cfg_dir),
                            "--port", "19338",
                            "serve", "--mode", "auto", "--tls",
                            "--no-watch", "--backend", "memory", "--no-lan-discovery",
                        ])
                self.assertEqual(rc, 0, out.getvalue())
                allow_fn = _FakeHTTPServer.instances[0].allow_plain_http
                self.assertIsNotNone(allow_fn)
                assert allow_fn is not None
                self.assertTrue(allow_fn("100.64.0.11"))   # same-user Tailscale peer
                self.assertFalse(allow_fn("100.64.0.99"))  # different Tailscale user
                self.assertFalse(allow_fn("192.0.2.50"))   # LAN IP
                self.assertFalse(allow_fn("127.0.0.1"))    # loopback
            finally:
                tls_srv.shutdown()
                tls_srv.server_close()
                tls_thread.join(timeout=2.0)
                plain_srv.shutdown()
                plain_srv.server_close()
                plain_thread.join(timeout=2.0)

    def test_tls_server_accepts_plain_http_only_when_allowed_for_tailscale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx, fp = _server_tls_context(Path(tmp) / "host")
            backend = MemoryBackend()
            engine = SyncEngine(
                backend=backend,
                device_name=lambda: "auto-tls-host",
                list_peers=lambda: [],
                push_peer=lambda *a, **k: {},
                fetch_peer=lambda *a, **k: None,
            )
            token = "auto-mode-token-0123456789"
            auth = RequestAuthenticator(
                auth_mode="both",
                token=token,
                self_name="auto-tls-host",
                server_bind_ip="127.0.0.1",
            )
            allow_plain = [True]
            server = MagicClipboardHTTPServer(
                ("127.0.0.1", 0),
                engine=engine,
                auth=auth,
                device_name=lambda: "auto-tls-host",
                list_devices=lambda: [],
                is_paused=lambda: False,
                ssl_context=ctx,
                allow_plain_http=lambda _ip: allow_plain[0],
            )
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                # Verified Tailscale peer (allowed) can probe and push over plain HTTP.
                health = TailscaleIdentity._default_probe("127.0.0.1", port, tls=False)
                self.assertIsNotNone(health)
                assert health is not None
                self.assertEqual(health["name"], "auto-tls-host")
                self.assertEqual(health["_scheme"], "http")

                PeerTransport(timeout=5.0).push_clip(
                    Peer("auto-tls-host", f"http://127.0.0.1:{port}", "127.0.0.1", via_tailscale=True),
                    "text",
                    "text/plain; charset=utf-8",
                    b"from plain tailscale peer",
                    1000,
                    "ts-plain",
                )
                self.assertEqual(backend.writes[-1].data, b"from plain tailscale peer")

                # Unverified/LAN peer (not allowed) is rejected on plain HTTP, while HTTPS still works.
                allow_plain[0] = False
                import urllib.request

                with self.assertRaises(Exception):
                    urllib.request.urlopen(
                        urllib.request.Request(f"http://127.0.0.1:{port}/v1/health", headers={CLIP_HEADER: "1"}),
                        timeout=2.0,
                    )

                PeerTransport(token=token, timeout=5.0, tls=True).push_clip(
                    Peer("auto-tls-host", f"https://127.0.0.1:{port}", "127.0.0.1", tls=True, cert_fingerprint=fp),
                    "text",
                    "text/plain; charset=utf-8",
                    b"from pinned lan peer",
                    2000,
                    "lan-tls",
                )
                self.assertEqual(backend.writes[-1].data, b"from pinned lan peer")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_join_with_local_tls_refuses_plain_http_except_tailscale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guest_dir = Path(tmp) / "guest"
            guest_dir.mkdir()
            update_config_json(guest_dir, {"tls": True})

            # Discovered LAN peer advertising tls=False (e.g. spoofed UDP beacon) must be refused
            # before any connection or pairing code is sent.
            spoofed_beacon = DiscoveredLanPeer(
                node_id="spoof-1",
                name="spoof-host",
                address="192.0.2.20",
                port=8488,
                os="linux",
                pairing_active=True,
                capabilities=["clip", "pair"],
                last_seen=0.0,
                tls=False,
            )
            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(cli, "scan_lan_peers", return_value=[spoofed_beacon]), \
                 mock.patch.object(cli, "_claim_pairing_once", side_effect=AssertionError("must not connect")):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main(["--config-dir", str(guest_dir), "join", "123-456"])
            self.assertNotEqual(rc, 0)
            self.assertIn("tls is enabled", err.getvalue().lower())
            self.assertFalse((guest_dir / "token").exists())

            # Explicit plain-HTTP LAN host without fingerprint must also be refused when cfg.tls is on.
            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(cli, "_claim_pairing_once", side_effect=AssertionError("must not connect")):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "join", "123-456",
                        "--host", "http://192.0.2.20:8488",
                    ])
            self.assertNotEqual(rc, 0)
            self.assertIn("tls is enabled", err.getvalue().lower())
            self.assertFalse((guest_dir / "token").exists())

            # Plain HTTP over a Tailscale host remains allowed even when local LAN TLS is enabled.
            seen_urls: list[str] = []

            def fake_claim(target_url, req_body, *, expected_fingerprint=None):
                seen_urls.append(target_url)
                return 200, "{}", {"token": "ts-join-token", "device": "ts-host"}, None

            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(cli, "_claim_pairing_once", side_effect=fake_claim):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "join", "123-456",
                        "--host", "http://100.64.0.10:8488",
                    ])
            self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
            self.assertEqual(seen_urls, ["http://100.64.0.10:8488"])

    def test_join_with_local_tls_refuses_discovered_tailscale_beacon(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guest_dir = Path(tmp) / "guest"
            guest_dir.mkdir()
            update_config_json(guest_dir, {"tls": True})

            # A spoofed UDP beacon from a Tailscale range IP must not downgrade join to plain HTTP
            # while our own TLS is on.
            ts_beacon = DiscoveredLanPeer(
                node_id="spoof-ts",
                name="spoof-ts-host",
                address="100.64.0.10",
                port=8488,
                os="linux",
                pairing_active=True,
                capabilities=["clip", "pair"],
                last_seen=0.0,
                tls=False,
            )
            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(cli, "scan_lan_peers", return_value=[ts_beacon]), \
                 mock.patch.object(cli, "_claim_pairing_once", side_effect=AssertionError("must not connect")):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main(["--config-dir", str(guest_dir), "join", "123-456"])
            self.assertNotEqual(rc, 0)
            self.assertIn("tls is enabled", err.getvalue().lower())
            self.assertFalse((guest_dir / "token").exists())

            # Explicit --host to a Tailscale address still allows plain HTTP (Tailscale is encrypted).
            seen_urls: list[str] = []

            def fake_claim(target_url, req_body, *, expected_fingerprint=None):
                seen_urls.append(target_url)
                return 200, "{}", {"token": "ts-join-token", "device": "ts-host"}, None

            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(cli, "_claim_pairing_once", side_effect=fake_claim):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main([
                        "--config-dir", str(guest_dir),
                        "join", "123-456",
                        "--host", "http://100.64.0.10:8488",
                    ])
            self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
            self.assertEqual(seen_urls, ["http://100.64.0.10:8488"])

    def test_plain_mode_does_not_persist_guests_and_tls_mode_does_not_persist_cli_peers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Plain HTTP mode: paired guest stays in-memory only; config.json peers untouched
            #    and CLI --peers values are never written to config.json.
            plain_dir = Path(tmp) / "plain"
            update_config_json(plain_dir, {"peers": ["http://192.0.2.10:8488"]})
            captured_plain: dict = {}

            class FakePairingPlain:
                def __init__(self, **kwargs):
                    captured_plain.update(kwargs)

                def is_active(self):
                    return False

            _FakeHTTPServer.instances.clear()
            with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                 mock.patch.object(cli, "PairingManager", FakePairingPlain):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(plain_dir),
                        "--port", "19340",
                        "serve", "--mode", "lan",
                        "--peers", "http://192.0.2.77:8488",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertEqual(rc, 0, out.getvalue())
            captured_plain["on_peer_joined"]("plain-guest", "192.0.2.44", 18500, False, None)
            self.assertTrue(
                any(p.base_url == "http://192.0.2.44:18500" for p in _FakeHTTPServer.instances[0].list_devices())
            )
            saved_plain = json.loads((plain_dir / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_plain["peers"], ["http://192.0.2.10:8488"])

            # 2. TLS mode: only the newly paired TLS guest is persisted into config.json,
            #    not peers passed via CLI --peers.
            tls_dir = Path(tmp) / "tls"
            update_config_json(tls_dir, {"peers": ["https://192.0.2.10:8488"]})
            captured_tls: dict = {}

            class FakePairingTLS:
                def __init__(self, **kwargs):
                    captured_tls.update(kwargs)

                def is_active(self):
                    return False

            _FakeHTTPServer.instances.clear()
            with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                 mock.patch.object(cli, "PairingManager", FakePairingTLS):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(tls_dir),
                        "--port", "19341",
                        "serve", "--tls", "--mode", "lan",
                        "--peers", "https://192.0.2.77:8488",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertEqual(rc, 0, out.getvalue())
            captured_tls["on_peer_joined"]("tls-guest", "192.0.2.44", 18500, True, "f" * 64)
            saved_tls = json.loads((tls_dir / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_tls["peers"], ["https://192.0.2.10:8488", "https://192.0.2.44:18500"])
            self.assertNotIn("https://192.0.2.77:8488", saved_tls["peers"])
            self.assertEqual(load_peer_fingerprints(tls_dir)["https://192.0.2.44:18500"], "f" * 64)


class _FakeHTTPServer:
    instances: list["_FakeHTTPServer"] = []

    def __init__(self, address, **kwargs):
        self.server_address = address
        self.ssl_context = kwargs.get("ssl_context")
        self.engine = kwargs.get("engine")
        self.list_devices = kwargs.get("list_devices")
        self.allow_plain_http = kwargs.get("allow_plain_http")
        self.__class__.instances.append(self)

    def serve_forever(self, poll_interval=0.5):
        pass

    def server_close(self):
        pass

    def shutdown(self):
        pass


class TLSSettingPersistenceTests(unittest.TestCase):
    def test_failed_cert_generation_does_not_persist_tls_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            with mock.patch.object(cli, "ensure_tls_cert", side_effect=TLSConfigError("no openssl")), \
                 mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(cfg_dir),
                        "--port", "19333",
                        "serve", "--tls", "--mode", "lan",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertNotEqual(rc, 0)
            self.assertIn("tls", out.getvalue().lower())
            config_path = cfg_dir / "config.json"
            if config_path.exists():
                raw = json.loads(config_path.read_text(encoding="utf-8"))
                self.assertNotEqual(raw.get("tls"), True)

    def test_no_tls_clears_saved_setting_and_serves_plain_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            update_config_json(cfg_dir, {"tls": True, "auth_mode": "token", "bind": "127.0.0.1", "port": 19334})
            _FakeHTTPServer.instances.clear()
            with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                 mock.patch.object(cli, "ensure_tls_cert", side_effect=AssertionError("must not use TLS")):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(cfg_dir),
                        "serve", "--no-tls", "--mode", "lan",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIsNone(_FakeHTTPServer.instances[0].ssl_context)
            raw = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
            self.assertIs(raw.get("tls"), False)

    def test_saved_tls_true_is_ignored_in_tailscale_mode_without_clearing_setting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            update_config_json(cfg_dir, {"tls": True, "auth_mode": "token", "bind": "127.0.0.1", "port": 19335})

            class FakeTailscale:
                self_name = "self-node"

                def __init__(self, port, tls=False):
                    self.tls = tls

                def status(self):
                    return {}

                def discover_peers(self):
                    return []

                def is_offline(self, address):
                    return False

            _FakeHTTPServer.instances.clear()
            with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer), \
                 mock.patch.object(cli, "TailscaleIdentity", FakeTailscale), \
                 mock.patch.object(cli, "ensure_tls_cert", side_effect=AssertionError("must not use TLS")):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(cfg_dir),
                        "serve", "--mode", "tailscale",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIsNone(_FakeHTTPServer.instances[0].ssl_context)
            # Saved setting must remain True so the next LAN run still uses TLS.
            raw = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
            self.assertIs(raw.get("tls"), True)
            self.assertIsNone(load_daemon_state(cfg_dir))

            # Next LAN run picks up the saved tls: true automatically.
            _FakeHTTPServer.instances.clear()
            with mock.patch.object(cli, "MagicClipboardHTTPServer", _FakeHTTPServer):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main([
                        "--config-dir", str(cfg_dir),
                        "serve", "--mode", "lan",
                        "--no-watch", "--backend", "memory", "--no-lan-discovery",
                    ])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIsNotNone(_FakeHTTPServer.instances[0].ssl_context)

    def test_local_status_uses_http_for_tailscale_run_even_when_tls_saved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            backend = MemoryBackend()
            engine = SyncEngine(
                backend=backend,
                device_name=lambda: "ts-box",
                list_peers=lambda: [],
                push_peer=lambda *a, **k: {},
                fetch_peer=lambda *a, **k: None,
            )
            auth = RequestAuthenticator(
                auth_mode="tailscale",
                self_name="ts-box",
                server_bind_ip="127.0.0.1",
            )
            server = MagicClipboardHTTPServer(
                ("127.0.0.1", 0),
                engine=engine,
                auth=auth,
                device_name=lambda: "ts-box",
                list_devices=lambda: [],
                is_paused=lambda: False,
            )
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                # Case 1: config.json has tls=True & auth_mode=token (from LAN), but active daemon.json is tailscale/http.
                update_config_json(cfg_dir, {"tls": True, "auth_mode": "token", "bind": "127.0.0.1", "port": port})
                write_daemon_state(
                    cfg_dir,
                    scheme="http",
                    bind="127.0.0.1",
                    port=port,
                    auth_mode="tailscale",
                    tls=False,
                )
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main(["--config-dir", str(cfg_dir), "status"])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertIn("online (ts-box", out.getvalue())

                # Case 2: no daemon.json, config.json has tls=True & auth_mode=tailscale.
                (cfg_dir / "daemon.json").unlink()
                update_config_json(cfg_dir, {"tls": True, "auth_mode": "tailscale", "bind": "127.0.0.1", "port": port})
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = cli.main(["--config-dir", str(cfg_dir), "status"])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertIn("online (ts-box", out.getvalue())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
