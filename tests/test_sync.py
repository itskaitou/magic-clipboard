"""Unit tests for SyncEngine: loop prevention, image echo guard, fan-out, relay, wake catch-up."""

from __future__ import annotations

import unittest

from magic_clipboard.backends import ClipboardSnapshot, MemoryBackend
from magic_clipboard.sync import SyncEngine
from magic_clipboard.transport import Peer

TINY_PNG_A = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
TINY_PNG_B = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\x00\x00\x00\xfd\xd4\x9as"


class TestSyncEngine(unittest.TestCase):
    def _make_engine(
        self,
        *,
        name: str = "workstation",
        peers: list[Peer] | None = None,
        clock: list[float] | None = None,
        paused: list[bool] | None = None,
        held: list[bool] | None = None,
        remote_clips: dict[str, dict | None] | None = None,
    ):
        backend = MemoryBackend()
        sent: list[tuple[str, str, bytes, int, str]] = []
        clock_ref = clock if clock is not None else [1000.0]
        paused_ref = paused if paused is not None else [False]
        held_ref = held if held is not None else [False]
        peer_list = peers or [
            Peer("workstation", "http://100.64.0.10:8488", "100.64.0.10", "linux", is_self=True),
            Peer("laptop", "http://100.64.0.11:8488", "100.64.0.11", "macOS", is_self=False),
            Peer("desktop", "http://100.64.0.12:8488", "100.64.0.12", "windows", is_self=False),
        ]

        def push_peer(peer: Peer, kind: str, mime: str, data: bytes, at_ms: int, origin: str) -> dict:
            if peer.name == "failing":
                raise OSError("peer unreachable")
            sent.append((peer.name, kind, data, at_ms, origin))
            return {"status": "taken"}

        def fetch_peer(peer: Peer):
            if remote_clips and peer.name in remote_clips:
                return remote_clips[peer.name]
            return None

        engine = SyncEngine(
            backend=backend,
            device_name=lambda: name,
            list_peers=lambda: peer_list,
            push_peer=push_peer,
            fetch_peer=fetch_peer,
            is_paused=lambda: paused_ref[0],
            is_held=lambda: held_ref[0],
            now=lambda: clock_ref[0],
            spawn=lambda fn: fn(),  # synchronous in unit tests for determinism
        )
        return engine, backend, sent, clock_ref, paused_ref, held_ref

    def test_multi_peer_fanout_and_loop_prevention(self) -> None:
        engine, backend, sent, clock, _, _ = self._make_engine()

        # Local copy broadcasts to both remote peers (never self)
        snap = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"hello mesh")
        self.assertEqual(engine.handle_local(snap), "sent")
        self.assertEqual(sorted(s[0] for s in sent), ["desktop", "laptop"])

        # Same content again is ignored (loop prevention)
        self.assertEqual(engine.handle_local(snap), "same")
        self.assertEqual(len(sent), 2)

        # Remote peer echoing the same content back is ignored
        clock[0] += 1.0
        self.assertEqual(engine.receive_remote(snap, at_ms=int(clock[0] * 1000), origin="laptop"), "same")
        self.assertEqual(len(backend.writes), 0)

        # Remote peer sending newer content applies locally; polling local does NOT re-broadcast
        clock[0] += 1.0
        remote_snap = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"from laptop")
        self.assertEqual(engine.receive_remote(remote_snap, at_ms=int(clock[0] * 1000), origin="laptop"), "taken")
        self.assertEqual(len(backend.writes), 1)
        self.assertEqual(backend.writes[0].data, b"from laptop")
        self.assertEqual(engine.handle_local(remote_snap), "same")
        self.assertEqual(len(sent), 2)

    def test_timestamp_ordering_rejects_old_clips(self) -> None:
        engine, backend, _, clock, _, _ = self._make_engine()
        s1 = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"newer")
        s2 = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"older")
        self.assertEqual(engine.receive_remote(s1, at_ms=2_000_000, origin="laptop"), "taken")
        self.assertEqual(engine.receive_remote(s2, at_ms=1_999_000, origin="desktop"), "old")
        self.assertEqual(len(backend.writes), 1)

    def test_image_echo_prevention_local_and_remote(self) -> None:
        engine, backend, sent, clock, _, _ = self._make_engine()

        # Receive PNG from laptop
        img1 = ClipboardSnapshot("image", "image/png", TINY_PNG_A)
        self.assertEqual(engine.receive_remote(img1, at_ms=int(clock[0] * 1000), origin="laptop"), "taken")

        # OS re-encodes PNG 1 second later with slightly different bytes -> caught as local echo
        clock[0] += 1.0
        img_reencoded = ClipboardSnapshot("image", "image/png", TINY_PNG_B)
        self.assertEqual(engine.handle_local(img_reencoded), "echo")
        self.assertEqual(len(sent), 0)

        # After echo window expires, a new local image IS sent
        clock[0] += 5.0
        self.assertEqual(engine.handle_local(img_reencoded), "sent")
        self.assertEqual(len(sent), 2)

        # Mobile/relay peer re-encodes our image and echoes it back within 10s -> caught as remote echo
        clock[0] += 3.0
        self.assertEqual(engine.receive_remote(img1, at_ms=int(clock[0] * 1000), origin="ipad", relay=True), "echo")
        self.assertEqual(len(backend.writes), 1)

        # Desktop peer (relay=False) sending a distinct new image 3s later is accepted (not dropped as echo)
        clock[0] += 0.5
        self.assertEqual(engine.receive_remote(img1, at_ms=int(clock[0] * 1000), origin="laptop", relay=False), "taken")
        self.assertEqual(len(backend.writes), 2)

        # Receiving text and immediately copying a local image must NOT be treated as an image echo
        clock[0] += 15.0
        txt = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"fresh text")
        self.assertEqual(engine.receive_remote(txt, at_ms=int(clock[0] * 1000), origin="laptop"), "taken")
        clock[0] += 0.2
        self.assertEqual(engine.handle_local(img1), "sent")

    def test_mobile_relay_excludes_origin_and_tolerates_failing_peer(self) -> None:
        peers = [
            Peer("workstation", "http://100.64.0.10:8488", "100.64.0.10", "linux", is_self=True),
            Peer("iphone", "http://100.64.0.15:8488", "100.64.0.15", "iOS", is_self=False),
            Peer("laptop", "http://100.64.0.11:8488", "100.64.0.11", "macOS", is_self=False),
            Peer("failing", "http://100.64.0.19:8488", "100.64.0.19", "linux", is_self=False),
        ]
        engine, _, sent, clock, _, _ = self._make_engine(peers=peers)
        snap = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"from iphone")
        self.assertEqual(
            engine.receive_remote(snap, at_ms=int(clock[0] * 1000), origin="iphone", relay=True),
            "taken",
        )
        # Relayed to laptop, skipped iphone (origin), survived failing peer
        self.assertEqual([s[0] for s in sent], ["laptop"])

    def test_wake_catch_up_picks_newest_peer_clip(self) -> None:
        remote_clips = {
            "laptop": {
                "kind": "text",
                "mime": "text/plain; charset=utf-8",
                "at": 5_000_000,
                "from": "laptop",
                "data": b"older peer clip",
            },
            "desktop": {
                "kind": "text",
                "mime": "text/plain; charset=utf-8",
                "at": 6_000_000,
                "from": "desktop",
                "data": b"newest peer clip",
            },
        }
        engine, backend, _, _, _, _ = self._make_engine(remote_clips=remote_clips)
        self.assertEqual(engine.catch_up(), "taken")
        self.assertEqual(backend.writes[-1].data, b"newest peer clip")
        # Second catch-up sees same hash
        self.assertEqual(engine.catch_up(), "same")

    def test_pause_and_hold_and_sensitive_skip_during_poll(self) -> None:
        engine, backend, sent, _, paused, held = self._make_engine()
        snap = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"secret-ish")

        paused[0] = True
        self.assertEqual(engine.handle_local(snap), "paused")
        self.assertEqual(engine.receive_remote(snap, at_ms=1000, origin="laptop"), "paused")
        paused[0] = False

        held[0] = True
        self.assertEqual(engine.handle_local(snap), "held")
        held[0] = False

        # Sensitive item reported by backend is skipped during poll_once
        backend.set_local(snap, skip_reason="skipped password manager secret")
        self.assertEqual(engine.poll_once(), "skipped")
        self.assertEqual(len(sent), 0)

        # Normal item is sent during poll_once
        backend.set_local(snap, skip_reason=None)
        self.assertEqual(engine.poll_once(), "sent")
        self.assertEqual(len(sent), 2)

    def test_repeated_skip_on_tokenless_backend_logs_once(self) -> None:
        class _TokenlessBackend(MemoryBackend):
            def change_token(self):
                return None

        backend = _TokenlessBackend()
        logs: list[str] = []
        engine = SyncEngine(
            backend=backend,
            device_name=lambda: "workstation",
            list_peers=lambda: [],
            push_peer=lambda *a, **k: {},
            fetch_peer=lambda *a, **k: None,
            spawn=lambda fn: fn(),
            log=logs.append,
        )
        snap = ClipboardSnapshot("text", "text/plain; charset=utf-8", b"pw")
        backend.set_local(snap, skip_reason="skipped password manager secret (x-kde-passwordManagerHint)")
        for _ in range(5):
            self.assertEqual(engine.poll_once(), "skipped")
        self.assertEqual(logs, ["skipped password manager secret (x-kde-passwordManagerHint)"])

        # Once a normal clipboard item appears, a subsequent secret logs once again
        backend.set_local(ClipboardSnapshot("text", "text/plain; charset=utf-8", b"normal"), skip_reason=None)
        self.assertEqual(engine.poll_once(), "sent")
        backend.set_local(snap, skip_reason="skipped password manager secret (x-kde-passwordManagerHint)")
        self.assertEqual(engine.poll_once(), "skipped")
        self.assertEqual(engine.poll_once(), "skipped")
        self.assertEqual(
            [m for m in logs if "skipped password manager" in m],
            [
                "skipped password manager secret (x-kde-passwordManagerHint)",
                "skipped password manager secret (x-kde-passwordManagerHint)",
            ],
        )


if __name__ == "__main__":
    unittest.main()
