"""A large clip on a slow link must arrive; a peer that stops reading must still time out."""

from __future__ import annotations

import socket
import threading
import time
import unittest

from magic_clipboard.transport import Peer, PeerTransport


class _SlowPeer:
    """Minimal HTTP peer that reads the body at a chosen pace, or stops reading after the headers."""

    def __init__(self, seconds: float, stall: bool = False) -> None:
        self.seconds = seconds
        self.stall = stall
        self.body = b""
        self.done = threading.Event()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(4096)
            head, body = buf.split(b"\r\n\r\n", 1)
            if self.stall:
                self.done.wait(10)
                return
            size = next(
                int(line.split(b":")[1]) for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:")
            )
            got = bytearray(body)
            start = time.monotonic()
            while len(got) < size:
                got += conn.recv(65536)
                ahead = len(got) / size * self.seconds - (time.monotonic() - start)
                if ahead > 0:
                    time.sleep(ahead)
            self.body = bytes(got)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n" + b'{"status":"taken"}')

    def close(self) -> None:
        self.done.set()
        self.thread.join(timeout=5)
        self.sock.close()


class ClipPushTimeoutTests(unittest.TestCase):
    def _push(self, peer: _SlowPeer, data: bytes, timeout: float) -> dict:
        self.addCleanup(peer.close)
        return PeerTransport(timeout=timeout).push_clip(
            Peer(name="slow", base_url=peer.url, address="127.0.0.1"), "image", "image/png", data, 1, "me"
        )

    def test_slow_but_moving_upload_outlasts_the_timeout(self) -> None:
        data = bytes(range(256)) * (12 * 1024 * 4)  # 12 MB
        peer = _SlowPeer(seconds=4.0)
        self.assertEqual(self._push(peer, data, timeout=1.5), {"status": "taken"})
        self.assertEqual(peer.body, data)

    def test_peer_that_stops_reading_still_times_out(self) -> None:
        start = time.monotonic()
        with self.assertRaises(OSError):
            self._push(_SlowPeer(seconds=0, stall=True), b"x" * (16 * 1024 * 1024), timeout=1.0)
        self.assertLess(time.monotonic() - start, 4.0)


if __name__ == "__main__":
    unittest.main()
