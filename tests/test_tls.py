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
    load_peer_fingerprints,
    read_cert_fingerprint,
    save_peer_fingerprint,
    update_config_json,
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
        auth_mode="token",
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

    def test_claim_carries_guest_tls_info_and_host_omits_token_for_http_guest(self) -> None:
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

        # PeerTransport must not attach the bearer token to an untrusted (non-TLS on TLS host) peer.
        received: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(size)
                received.append({k.lower(): v for k, v in self.headers.items()})
                body = b'{"status": "ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        plain_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        plain_thread = threading.Thread(target=plain_server.serve_forever, daemon=True)
        plain_thread.start()
        try:
            host_cfg = Config(config_dir=Path(tempfile.mkdtemp()), tls=True)
            peer = cli._joined_peer(
                host_cfg, "plain-guest", "127.0.0.1", plain_server.server_address[1], False, None
            )
            PeerTransport(token="super-secret-token", timeout=5.0).push_clip(
                peer, "text", "text/plain; charset=utf-8", b"hello", 1000, "host"
            )
            self.assertEqual(len(received), 1)
            self.assertNotIn("authorization", received[0])
        finally:
            plain_server.shutdown()
            plain_server.server_close()
            plain_thread.join(timeout=2.0)

    def test_tailscale_tls_discovery_and_unpinned_transport(self) -> None:
        from tests.test_auth import _fake_tailscale_exec

        ts = TailscaleIdentity(
            port=8488,
            tls=True,
            ts_exec=_fake_tailscale_exec([]),
            probe_peer=lambda ip, port: {"ok": True, "name": "laptop"}
            if ip == "100.64.0.11"
            else None,
        )
        peers = ts.discover_peers()
        by_name = {p.name: p for p in peers}
        self.assertEqual(by_name["workstation"].base_url, "https://100.64.0.10:8488")
        self.assertEqual(by_name["laptop"].base_url, "https://100.64.0.11:8488")
        self.assertTrue(by_name["laptop"].tls)
        self.assertTrue(by_name["laptop"].allow_unpinned_tls)

        # Tailscale peers may use HTTPS without a self-signed pin because the tailnet is trusted.
        with tempfile.TemporaryDirectory() as tmp:
            server, thread, backend, _fp = _make_tls_server(Path(tmp) / "host", "ts-token")
            port = server.server_address[1]
            try:
                peer = Peer(
                    "host",
                    f"https://127.0.0.1:{port}",
                    "127.0.0.1",
                    "linux",
                    tls=True,
                    allow_unpinned_tls=True,
                )
                PeerTransport(token="ts-token", timeout=5.0).push_clip(
                    peer, "text", "text/plain; charset=utf-8", b"over tailnet tls", 1000, "self"
                )
                self.assertEqual(backend.writes[-1].data, b"over tailnet tls")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


class _FakeHTTPServer:
    instances: list["_FakeHTTPServer"] = []

    def __init__(self, address, **kwargs):
        self.server_address = address
        self.ssl_context = kwargs.get("ssl_context")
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

    def test_saved_tls_true_is_ignored_in_tailscale_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            update_config_json(cfg_dir, {"tls": True, "auth_mode": "tailscale", "bind": "127.0.0.1", "port": 19335})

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
            raw = json.loads((cfg_dir / "config.json").read_text(encoding="utf-8"))
            self.assertIs(raw.get("tls"), False)


if __name__ == "__main__":
    unittest.main()
