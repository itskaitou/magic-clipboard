"""Tests for shared Wi-Fi LAN auto-discovery and 1-time 6-digit pairing."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from magic_clipboard import cli
from magic_clipboard.backends import MemoryBackend
from magic_clipboard.lan import LanDiscovery, decode_beacon, encode_beacon, merge_peers_tailscale_first
from magic_clipboard.pairing import PairingManager, normalize_pair_code
from magic_clipboard.server import MagicClipboardHTTPServer
from magic_clipboard.sync import SyncEngine
from magic_clipboard.transport import CLIP_HEADER, Peer, RequestAuthenticator


class LanDiscoveryTests(unittest.TestCase):
    def test_beacon_encode_decode_and_ttl(self) -> None:
        now = [1000.0]
        disc = LanDiscovery(
            device_name=lambda: "host-a",
            http_port=8488,
            node_id="node-aaa",
            peer_ttl=10.0,
            now=lambda: now[0],
        )
        # Self beacon is ignored
        self_pkt = disc.build_beacon()
        self.assertIsNone(disc.ingest_packet(self_pkt, "192.0.2.10"))

        # Peer beacon is accepted
        other_pkt = encode_beacon(
            node_id="node-bbb",
            name="laptop",
            port=8488,
            os_name="darwin",
            capabilities=["clip", "pair"],
            pairing_active=True,
        )
        parsed = decode_beacon(other_pkt, "192.0.2.20", now[0])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.name, "laptop")
        self.assertTrue(parsed.pairing_active)

        disc.ingest_packet(other_pkt, "192.0.2.20")
        self.assertEqual([p.name for p in disc.peers()], ["laptop"])
        self.assertEqual(len(disc.pairing_peers()), 1)

        # Expires cleanly after TTL
        now[0] += 15.0
        self.assertEqual(disc.peers(), [])

    def test_tailscale_first_merge_dedupes_lan(self) -> None:
        ts_peers = [
            Peer("workstation", "http://100.64.0.10:8488", "100.64.0.10", "linux", is_self=True),
            Peer("laptop", "http://100.64.0.11:8488", "100.64.0.11", "macOS", is_self=False),
        ]
        lan_peers = [
            Peer("laptop", "http://192.0.2.11:8488", "192.0.2.11", "darwin", is_self=False),
            Peer("friend-pc", "http://192.0.2.50:8488", "192.0.2.50", "windows", is_self=False),
        ]
        merged = merge_peers_tailscale_first(ts_peers, lan_peers, [])
        self.assertEqual([p.name for p in merged], ["workstation", "laptop", "friend-pc"])
        # laptop MUST keep its Tailscale URL over LAN URL
        laptop = next(p for p in merged if p.name == "laptop")
        self.assertEqual(laptop.base_url, "http://100.64.0.11:8488")

    def test_paired_static_peer_stays_trusted_over_lan_beacon_and_untrusted_skipped(self) -> None:
        static_peers = [
            Peer("paired-lan", "http://192.0.2.50:8488", "192.0.2.50", "macOS", is_self=False, trusted=True),
        ]
        lan_peers = [
            Peer("paired-lan", "http://192.0.2.50:8488", "192.0.2.50", "darwin", is_self=False, trusted=False),
            Peer("stranger-lan", "http://192.0.2.99:8488", "192.0.2.99", "windows", is_self=False, trusted=False),
        ]
        merged = merge_peers_tailscale_first([], lan_peers, static_peers)
        by_url = {p.base_url: p for p in merged}
        self.assertTrue(by_url["http://192.0.2.50:8488"].trusted)
        self.assertFalse(by_url["http://192.0.2.99:8488"].trusted)

        # SyncEngine must never broadcast or catch_up against untrusted LAN-discovered peers
        pushed: list[str] = []
        fetched: list[str] = []
        engine = SyncEngine(
            backend=MemoryBackend(),
            device_name=lambda: "host-a",
            list_peers=lambda: merged,
            push_peer=lambda peer, *a, **k: pushed.append(peer.base_url) or {},
            fetch_peer=lambda peer: fetched.append(peer.base_url) or None,
        )
        from magic_clipboard.sync import ClipItem

        engine.broadcast(ClipItem("text", "text/plain; charset=utf-8", b"hello", 1000, "host-a", "abc"))
        engine.catch_up()
        self.assertEqual(pushed, ["http://192.0.2.50:8488"])
        self.assertEqual(fetched, ["http://192.0.2.50:8488"])


class PairingTests(unittest.TestCase):
    def test_single_use_expiry_and_brute_force_lockout(self) -> None:
        now = [2000.0]
        joined: list[tuple] = []
        mgr = PairingManager(
            ensure_token=lambda: "minted-0600-token",
            device_name=lambda: "host-a",
            on_peer_joined=lambda n, ip, port, tls, fp: joined.append((n, ip, port, tls, fp)),
            ttl_seconds=60.0,
            max_failures=3,
            per_ip_cooldown_s=1.0,
            now=lambda: now[0],
        )

        # Successful single-use claim
        sess = mgr.start()
        self.assertEqual(len(normalize_pair_code(sess["code"])), 6)
        ok, status, payload = mgr.claim(sess["code"], client_ip="192.0.2.21", peer_name="phone", peer_port=8488)
        self.assertTrue(ok)
        self.assertEqual(status, 200)
        self.assertEqual(payload["token"], "minted-0600-token")
        self.assertEqual(joined, [("phone", "192.0.2.21", 8488, False, None)])

        # Replay of the same code must fail (404 no active session)
        ok2, status2, _ = mgr.claim(sess["code"], client_ip="192.0.2.21")
        self.assertFalse(ok2)
        self.assertEqual(status2, 404)

        # Rate-limit & brute-force lockout destroys session after max_failures
        sess2 = mgr.start()
        wrong = "000000" if sess2["digits"] != "000000" else "999999"
        _, st_a, _ = mgr.claim(wrong, client_ip="192.0.2.99")
        self.assertEqual(st_a, 403)
        # Immediate retry within cooldown -> 429
        _, st_rl, _ = mgr.claim(wrong, client_ip="192.0.2.99")
        self.assertEqual(st_rl, 429)
        now[0] += 2.0
        _, st_b, _ = mgr.claim(wrong, client_ip="192.0.2.99")
        self.assertEqual(st_b, 403)
        now[0] += 2.0
        _, st_lock, _ = mgr.claim(wrong, client_ip="192.0.2.99")
        self.assertEqual(st_lock, 429)
        self.assertFalse(mgr.is_active())

        # Expiry test
        sess3 = mgr.start(ttl_seconds=30.0)
        now[0] += 35.0
        ok_exp, st_exp, _ = mgr.claim(sess3["code"], client_ip="192.0.2.22")
        self.assertFalse(ok_exp)
        self.assertEqual(st_exp, 404)


class PairingHTTPE2ETests(unittest.TestCase):
    def test_http_pair_and_cli_join_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_join = Path(tmp) / "join_cfg"
            host_token = "host-secret-token-xyz"
            auth = RequestAuthenticator(
                auth_mode="token",
                token=host_token,
                self_name="host-box",
                server_bind_ip="127.0.0.1",
            )
            pairing = PairingManager(ensure_token=lambda: host_token, device_name=lambda: "host-box")
            engine = SyncEngine(
                backend=MemoryBackend(),
                device_name=lambda: "host-box",
                list_peers=lambda: [],
                push_peer=lambda *a, **k: {},
                fetch_peer=lambda *a, **k: None,
            )
            server = MagicClipboardHTTPServer(
                ("127.0.0.1", 0),
                engine=engine,
                auth=auth,
                device_name=lambda: "host-box",
                list_devices=lambda: [],
                is_paused=lambda: False,
                pairing=pairing,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/pair/start",
                    data=b"{}",
                    method="POST",
                    headers={"Authorization": f"Bearer {host_token}", CLIP_HEADER: "1"},
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    pair_info = json.loads(resp.read().decode("utf-8"))
                code = pair_info["code"]

                rc = cli.main(
                    [
                        "--config-dir",
                        str(cfg_join),
                        "--name",
                        "guest-laptop",
                        "join",
                        code,
                        "--host",
                        f"http://127.0.0.1:{port}",
                    ]
                )
                self.assertEqual(rc, 0)
                self.assertEqual((cfg_join / "token").read_text(encoding="utf-8").strip(), host_token)
                saved_cfg = json.loads((cfg_join / "config.json").read_text(encoding="utf-8"))
                self.assertIn(f"http://127.0.0.1:{port}", saved_cfg["peers"])
                self.assertTrue(saved_cfg["lan_discovery"])
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
