"""A failed push to a device Tailscale reports offline is a note; any other failure is an error."""

from __future__ import annotations

import json
import unittest
import urllib.error

from magic_clipboard.backends import ClipboardSnapshot, MemoryBackend
from magic_clipboard.sync import SyncEngine
from magic_clipboard.transport import Peer, TailscaleIdentity

LAPTOP = "100.64.0.5"
DESKTOP = "100.64.0.6"
STATUS = {
    "Self": {"UserID": 42, "DNSName": "me.example.ts.net.", "TailscaleIPs": ["100.64.0.1"]},
    "Peer": {
        "a": {"Online": False, "UserID": 42, "TailscaleIPs": [LAPTOP]},
        "b": {"Online": True, "UserID": 42, "TailscaleIPs": [DESKTOP]},
    },
}
TIMEOUT = urllib.error.URLError(TimeoutError("timed out"))


def _identity(fail: bool = False) -> TailscaleIdentity:
    def ts_exec(_args, _timeout):
        if fail:
            raise RuntimeError("tailscale is down")
        return json.dumps(STATUS)

    return TailscaleIdentity(port=8488, ts_exec=ts_exec)


class OfflinePeerLogTests(unittest.TestCase):
    def _copy(self, addresses, exc=TIMEOUT, identity=None):
        """Copy text locally with every push failing; return (addresses tried, failure log lines)."""
        ident = identity or _identity()
        tried, logs = [], []

        def push(peer, *_args):
            tried.append(peer.address)
            raise exc

        SyncEngine(
            backend=MemoryBackend(),
            device_name=lambda: "me",
            list_peers=lambda: [Peer(a, f"http://{a}:8488", a) for a in addresses],
            push_peer=push,
            fetch_peer=lambda _peer: None,
            is_offline=lambda peer: ident.is_offline(peer.address),
            spawn=lambda fn: fn(),
            log=logs.append,
        ).handle_local(ClipboardSnapshot("text", "text/plain; charset=utf-8", b"hi"))
        return tried, [line for line in logs if "broadcasting" not in line]

    def test_offline_peer_is_tried_and_logged_without_error_words(self) -> None:
        tried, logs = self._copy([LAPTOP])
        self.assertEqual(tried, [LAPTOP])
        self.assertEqual(logs, [f"clip not sent to {LAPTOP} (http://{LAPTOP}:8488): device is offline"])
        self.assertNotRegex(logs[0].lower(), r"timed out|timeout|error|failed|refused")

    def test_online_peer_failure_stays_an_error(self) -> None:
        for exc in (TIMEOUT, ConnectionRefusedError(111, "Connection refused")):
            _, logs = self._copy([DESKTOP], exc)
            self.assertEqual(logs, [f"http push to {DESKTOP} (http://{DESKTOP}:8488) failed: {exc}"])

    def test_one_copy_reports_each_peer_separately(self) -> None:
        _, logs = self._copy([LAPTOP, DESKTOP])
        self.assertEqual(sum("device is offline" in line for line in logs), 1)
        self.assertEqual(sum("failed: " in line for line in logs), 1)

    def test_http_error_reply_is_an_error_even_if_marked_offline(self) -> None:
        exc = urllib.error.HTTPError("http://x", 500, "boom", None, None)
        self.addCleanup(exc.close)
        self.assertIn("failed: ", self._copy([LAPTOP], exc)[1][0])

    def test_unknown_peer_or_no_tailscale_status_stays_an_error(self) -> None:
        self.assertIn("failed: ", self._copy(["192.168.1.9"])[1][0])
        self.assertIn("failed: ", self._copy([LAPTOP], identity=_identity(fail=True))[1][0])


if __name__ == "__main__":
    unittest.main()
