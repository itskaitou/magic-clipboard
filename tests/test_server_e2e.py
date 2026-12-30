"""HTTP API tests and live 2-peer loopback end-to-end clipboard sync tests."""

from __future__ import annotations

import base64
import json
import threading
import time
import unittest
import urllib.error
import urllib.request

from magic_clipboard.backends import ClipboardSnapshot, MemoryBackend
from magic_clipboard.server import MagicClipboardHTTPServer, WatcherLoop
from magic_clipboard.sync import SyncEngine
from magic_clipboard.transport import CLIP_HEADER, Peer, PeerTransport, RequestAuthenticator

TINY_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"


def _http_call(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, dict(err.headers.items()), err.read()
        finally:
            err.close()


class _LoopbackPeerNode:
    """Self-contained live HTTP + Watcher node on an ephemeral 127.0.0.1 port."""

    def __init__(self, name: str, token: str, max_bytes: int = 1024 * 1024, bind: str = "127.0.0.1") -> None:
        self.name = name
        self.token = token
        self.backend = MemoryBackend()
        self.peers: list[Peer] = []
        self.paused = False
        self.transport = PeerTransport(token=token, timeout=5.0)
        self.engine = SyncEngine(
            backend=self.backend,
            device_name=lambda: self.name,
            list_peers=lambda: list(self.peers),
            push_peer=self.transport.push_clip,
            fetch_peer=self.transport.fetch_latest,
            is_paused=lambda: self.paused,
            max_bytes=max_bytes,
        )
        self.auth = RequestAuthenticator(auth_mode="token", token=token, self_name=name, server_bind_ip=bind)
        self.server = MagicClipboardHTTPServer(
            (bind, 0),
            engine=self.engine,
            auth=self.auth,
            device_name=lambda: self.name,
            list_devices=lambda: list(self.peers),
            is_paused=lambda: self.paused,
        )
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.self_peer = Peer(name=name, base_url=self.base_url, address="127.0.0.1", os="linux", is_self=True)
        self.peers = [self.self_peer]
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._started = False
        self.watcher = WatcherLoop(self.engine, poll_interval=0.05)

    def start(self, watch: bool = True) -> None:
        self._started = True
        self._thread.start()
        if watch:
            self.watcher.start()

    def stop(self) -> None:
        self.watcher.stop()
        if self._started:
            self.server.shutdown()
        self.server.server_close()


class TestLiveTwoPeerSyncAndHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self.token = "test-mesh-token-0123456789"
        self.peer_a = _LoopbackPeerNode("alpha", self.token, max_bytes=4096)
        self.peer_b = _LoopbackPeerNode("beta", self.token, max_bytes=4096)

        # Wire A <-> B
        self.peer_a.peers = [
            self.peer_a.self_peer,
            Peer("beta", self.peer_b.base_url, "127.0.0.1", "macOS", is_self=False),
        ]
        self.peer_b.peers = [
            self.peer_b.self_peer,
            Peer("alpha", self.peer_a.base_url, "127.0.0.1", "linux", is_self=False),
        ]
        self.peer_a.start(watch=True)
        self.peer_b.start(watch=True)

    def tearDown(self) -> None:
        self.peer_a.stop()
        self.peer_b.stop()

    def _wait_for(self, predicate, timeout: float = 3.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.03)
        return False

    def test_two_peer_text_and_png_live_sync_no_echo_loop(self) -> None:
        # 1. Alpha copies text locally -> Beta receives it over live HTTP
        self.peer_a.backend.set_local(
            ClipboardSnapshot("text", "text/plain; charset=utf-8", b"copied on alpha")
        )
        ok = self._wait_for(
            lambda: bool(self.peer_b.backend.writes) and self.peer_b.backend.writes[-1].data == b"copied on alpha"
        )
        self.assertTrue(ok, "beta should receive alpha's text copy")

        # Wait briefly to confirm Beta does NOT echo back to Alpha
        time.sleep(0.25)
        self.assertEqual(len(self.peer_a.backend.writes), 0, "alpha must not receive its own text back")

        # 2. Beta copies a PNG screenshot locally -> Alpha receives exact PNG bytes
        self.peer_b.backend.set_local(ClipboardSnapshot("image", "image/png", TINY_PNG))
        ok_img = self._wait_for(
            lambda: bool(self.peer_a.backend.writes) and self.peer_a.backend.writes[-1].data == TINY_PNG
        )
        self.assertTrue(ok_img, "alpha should receive beta's PNG image")

        # 3. Third peer (gamma) wakes up and catches up via GET /v1/clip/latest
        gamma = _LoopbackPeerNode("gamma", self.token)
        try:
            gamma.peers = [
                gamma.self_peer,
                Peer("alpha", self.peer_a.base_url, "127.0.0.1", "linux", is_self=False),
            ]
            res = gamma.engine.catch_up()
            self.assertEqual(res, "taken")
            self.assertEqual(gamma.backend.writes[-1].data, TINY_PNG)
        finally:
            gamma.stop()

    def test_mobile_json_push_with_relay_fans_out_to_other_peer(self) -> None:
        body = json.dumps({"kind": "text", "text": "from mobile shortcut", "from": "iphone"}).encode("utf-8")
        status, _, resp = _http_call(
            f"{self.peer_a.base_url}/v1/clip?relay=1",
            method="POST",
            data=body,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(status, 200)
        parsed = json.loads(resp.decode("utf-8"))
        self.assertEqual(parsed["status"], "taken")
        self.assertEqual(parsed["clip"], "taken")

        # Alpha applied it AND relayed it to Beta
        self.assertEqual(self.peer_a.backend.writes[-1].data, b"from mobile shortcut")
        ok = self._wait_for(
            lambda: bool(self.peer_b.backend.writes)
            and self.peer_b.backend.writes[-1].data == b"from mobile shortcut"
        )
        self.assertTrue(ok, "beta should receive relayed mobile clip")

        # GET /v1/clip/latest in OPad raw format
        st, hdrs, raw = _http_call(
            f"{self.peer_b.base_url}/v1/clip/latest",
            headers={"Authorization": f"Bearer {self.token}", "X-Tailclip": "1"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(raw, b"from mobile shortcut")
        self.assertEqual(hdrs.get("X-Clip-Kind"), "text")
        self.assertEqual(hdrs.get("X-Clip-From"), "iphone")

        # GET /v1/clip?format=json returns structured JSON
        st_j, _, raw_j = _http_call(
            f"{self.peer_b.base_url}/v1/clip?format=json",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        self.assertEqual(st_j, 200)
        obj = json.loads(raw_j.decode("utf-8"))
        self.assertEqual(obj["text"], "from mobile shortcut")
        self.assertEqual(obj["kind"], "text")

    def test_json_image_roundtrip_and_validation_errors(self) -> None:
        auth_hdr = {"Authorization": f"Bearer {self.token}"}

        # Empty daemon returns 204
        st_empty, _, _ = _http_call(f"{self.peer_a.base_url}/v1/clip/latest", headers=auth_hdr)
        self.assertEqual(st_empty, 204)

        # JSON base64 PNG push
        img_json = json.dumps(
            {"kind": "image", "data_b64": base64.b64encode(TINY_PNG).decode("ascii"), "from": "tablet"}
        ).encode("utf-8")
        st_img, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip",
            method="POST",
            data=img_json,
            headers={**auth_hdr, "Content-Type": "application/json"},
        )
        self.assertEqual(st_img, 200)
        self.assertEqual(self.peer_a.backend.writes[-1].data, TINY_PNG)

        # Invalid image magic bytes -> 415
        st_415, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip?kind=image",
            method="POST",
            data=b"definitely not a png",
            headers={**auth_hdr, "Content-Type": "image/png"},
        )
        self.assertEqual(st_415, 415)

        # Invalid UTF-8 text -> 400
        st_400, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip?kind=text",
            method="POST",
            data=b"\xff\xfe\xfd",
            headers={**auth_hdr, "Content-Type": "text/plain"},
        )
        self.assertEqual(st_400, 400)

        # Payload exceeding max_bytes (4096) -> 413
        st_413, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip?kind=text",
            method="POST",
            data=b"x" * 5000,
            headers={**auth_hdr, "Content-Type": "text/plain"},
        )
        self.assertEqual(st_413, 413)

        # Wrong token -> 403
        st_403, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip/latest",
            headers={"Authorization": "Bearer wrong", CLIP_HEADER: "1"},
        )
        self.assertEqual(st_403, 403)

        # Test probe header X-Clip-Test: 1 checks and drops without writing clipboard
        before = len(self.peer_a.backend.writes)
        st_test, _, body_test = _http_call(
            f"{self.peer_a.base_url}/v1/clip?kind=text",
            method="POST",
            data=b"probe payload",
            headers={**auth_hdr, "X-Clip-Test": "1"},
        )
        self.assertEqual(st_test, 200)
        self.assertEqual(json.loads(body_test)["status"], "test")
        self.assertEqual(len(self.peer_a.backend.writes), before)

        # /v1/health and /v1/devices work cleanly
        st_h, _, body_h = _http_call(f"{self.peer_a.base_url}/v1/health", headers=auth_hdr)
        self.assertEqual(st_h, 200)
        health = json.loads(body_h)
        self.assertTrue(health["ok"])
        self.assertIn("clip", health["capabilities"])

        st_d, _, body_d = _http_call(f"{self.peer_a.base_url}/v1/devices", headers=auth_hdr)
        self.assertEqual(st_d, 200)
        self.assertEqual(len(json.loads(body_d)["devices"]), 2)

    def test_local_push_writes_os_clipboard_without_watcher_rebound(self) -> None:
        auth_hdr = {"Authorization": f"Bearer {self.token}"}
        # Seed stale local clipboard on alpha
        self.peer_a.backend.set_local(ClipboardSnapshot("text", "text/plain; charset=utf-8", b"stale local"))
        self.assertTrue(
            self._wait_for(
                lambda: bool(self.peer_b.backend.writes) and self.peer_b.backend.writes[-1].data == b"stale local"
            )
        )
        # Explicit POST /v1/clip/local pushes new text and writes alpha's OS clipboard so watcher never rebounds stale text
        st, _, body = _http_call(
            f"{self.peer_a.base_url}/v1/clip/local?kind=text",
            method="POST",
            data=b"pushed via cli",
            headers={**auth_hdr, "Content-Type": "text/plain; charset=utf-8"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["status"], "sent")
        self.assertEqual(self.peer_a.backend.writes[-1].data, b"pushed via cli")
        self.assertTrue(
            self._wait_for(
                lambda: bool(self.peer_b.backend.writes) and self.peer_b.backend.writes[-1].data == b"pushed via cli"
            )
        )
        time.sleep(0.25)
        self.assertEqual(self.peer_b.backend.writes[-1].data, b"pushed via cli")

    def test_remote_long_poll_excludes_caller_origin(self) -> None:
        auth_hdr = {"Authorization": f"Bearer {self.token}", "X-Clip-Device": "phone"}
        # Push from alpha locally -> phone polling /v1/clip/next receives it
        self.peer_a.backend.set_local(ClipboardSnapshot("text", "text/plain; charset=utf-8", b"for phone"))
        self.assertTrue(
            self._wait_for(
                lambda: self.peer_a.engine.latest() is not None and self.peer_a.engine.latest().data == b"for phone"
            )
        )
        st, hdrs, raw = _http_call(
            f"{self.peer_a.base_url}/v1/clip/next?after=0&wait=0.5",
            headers=auth_hdr,
        )
        self.assertEqual(st, 200)
        self.assertEqual(raw, b"for phone")
        self.assertEqual(hdrs.get("X-Clip-From"), "alpha")

        # Now phone pushes its own clip -> phone polling /v1/clip/next must NOT get its own clip back (204)
        now_ms = int(time.time() * 1000) + 5000
        st_p, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip?kind=text&at={now_ms}",
            method="POST",
            data=b"from phone itself",
            headers={**auth_hdr, "Content-Type": "text/plain; charset=utf-8"},
        )
        self.assertEqual(st_p, 200)
        st_n, _, _ = _http_call(
            f"{self.peer_a.base_url}/v1/clip/next?after=0&wait=0.2",
            headers=auth_hdr,
        )
        self.assertEqual(st_n, 204)


if __name__ == "__main__":
    unittest.main()
