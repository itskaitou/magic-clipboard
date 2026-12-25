"""Tests for Tailscale whois auth, Bearer token auth, and DNS-rebinding/CSRF guards."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from magic_clipboard.config import Config
from magic_clipboard.transport import (
    RequestAuthenticator,
    TailscaleIdentity,
    has_clip_csrf_guard,
    is_safe_host_header,
    normalize_peer_url,
)


def _fake_tailscale_exec(calls: list[list[str]]):
    status_payload = {
        "Self": {
            "UserID": 1001,
            "DNSName": "workstation.example.ts.net.",
            "HostName": "workstation",
            "OS": "linux",
            "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
        },
        "User": {
            "1001": {"ID": 1001, "LoginName": "alice@example.com"},
            "2002": {"ID": 2002, "LoginName": "bob@example.com"},
        },
        "Peer": {
            "p1": {
                "Online": True,
                "UserID": 1001,
                "DNSName": "laptop.example.ts.net.",
                "HostName": "laptop",
                "OS": "macOS",
                "TailscaleIPs": ["100.64.0.11"],
            },
            "p2": {
                "Online": False,
                "UserID": 1001,
                "DNSName": "sleeping.example.ts.net.",
                "HostName": "sleeping",
                "OS": "linux",
                "TailscaleIPs": ["100.64.0.12"],
            },
            "p3": {
                "Online": True,
                "UserID": 2002,
                "DNSName": "other-user.example.ts.net.",
                "HostName": "other-user",
                "OS": "linux",
                "TailscaleIPs": ["100.64.0.99"],
            },
        },
    }

    whois_map = {
        "100.64.0.11": {
            "UserProfile": {"ID": 1001, "LoginName": "alice@example.com"},
            "Node": {"Name": "laptop.example.ts.net.", "Hostinfo": {"OS": "macOS"}},
        },
        "100.64.0.15": {
            "UserProfile": {"ID": 1001, "LoginName": "alice@example.com"},
            "Node": {"Name": "phone.example.ts.net.", "Hostinfo": {"OS": "iOS"}},
        },
        "100.64.0.99": {
            "UserProfile": {"ID": 2002, "LoginName": "bob@example.com"},
            "Node": {"Name": "other-user.example.ts.net.", "Hostinfo": {"OS": "linux"}},
        },
    }

    def runner(args: list[str], timeout: float = 5.0) -> str:
        calls.append(list(args))
        if args[:2] == ["status", "--json"]:
            return json.dumps(status_payload)
        if args[:2] == ["whois", "--json"]:
            ip = args[2]
            if ip not in whois_map:
                raise RuntimeError(f"no node found for {ip}")
            return json.dumps(whois_map[ip])
        raise RuntimeError(f"unexpected tailscale args: {args}")

    return runner


class TestHostAndCsrfGuards(unittest.TestCase):
    def test_safe_host_headers(self) -> None:
        for ok in [
            "100.64.0.10:8488",
            "127.0.0.1:8488",
            "[::1]:8488",
            "localhost:8488",
            "workstation:8488",
            "workstation.example.ts.net:8488",
            "my-mac.local:8488",
        ]:
            self.assertTrue(is_safe_host_header(ok), f"should accept {ok}")

        for bad in [
            "",
            None,
            "evil.example.com:8488",
            "attacker.org",
            "100.64.0.10:notaport",
            "[not-an-ip]:8488",
        ]:
            self.assertFalse(is_safe_host_header(bad), f"should reject {bad}")

    def test_csrf_guard(self) -> None:
        self.assertFalse(has_clip_csrf_guard({"Host": "100.64.0.10:8488"}))
        self.assertTrue(has_clip_csrf_guard({"X-Magic-Clipboard": "1"}))
        self.assertTrue(has_clip_csrf_guard({"x-tailclip": "1"}))
        self.assertTrue(has_clip_csrf_guard({}, token_authenticated=True))

    def test_normalize_peer_url(self) -> None:
        self.assertEqual(normalize_peer_url("100.64.0.11", 8488), ("http://100.64.0.11:8488", "100.64.0.11"))
        self.assertEqual(normalize_peer_url("https://192.0.2.5:9000/", 8488), ("https://192.0.2.5:9000", "192.0.2.5"))
        with self.assertRaises(ValueError):
            normalize_peer_url("ftp://192.0.2.5", 8488)


class TestTailscaleAuth(unittest.TestCase):
    def test_accepts_own_user_and_rejects_others(self) -> None:
        calls: list[list[str]] = []
        clock = [1000.0]
        ts = TailscaleIdentity(
            port=8488,
            ts_exec=_fake_tailscale_exec(calls),
            now=lambda: clock[0],
            probe_peer=lambda ip, port: {"ok": True, "name": "laptop"} if ip == "100.64.0.11" else None,
        )
        auth = RequestAuthenticator(auth_mode="tailscale", tailscale=ts, self_name="workstation")

        # Own user peer succeeds
        res = auth.authenticate("100.64.0.11", {"Host": "100.64.0.10:8488", "X-Magic-Clipboard": "1"})
        self.assertTrue(res.allowed)
        self.assertEqual(res.device_name, "laptop")
        self.assertEqual(res.device_os, "macOS")
        self.assertEqual(res.via, "tailscale")

        # Second call hits whois cache
        whois_before = sum(1 for c in calls if c[0] == "whois")
        res2 = auth.authenticate("100.64.0.11", {"Host": "100.64.0.10:8488", "X-Magic-Clipboard": "1"})
        self.assertTrue(res2.allowed)
        self.assertEqual(sum(1 for c in calls if c[0] == "whois"), whois_before)

        # Different user on same tailnet is rejected
        other = auth.authenticate("100.64.0.99", {"Host": "100.64.0.10:8488", "X-Magic-Clipboard": "1"})
        self.assertFalse(other.allowed)

        # Non-tailnet IP is rejected
        stranger = auth.authenticate("198.51.100.7", {"Host": "100.64.0.10:8488", "X-Magic-Clipboard": "1"})
        self.assertFalse(stranger.allowed)

        # DNS-rebinding Host header is rejected even from own peer
        rebind = auth.authenticate("100.64.0.11", {"Host": "evil.example.com:8488", "X-Magic-Clipboard": "1"})
        self.assertFalse(rebind.allowed)

        # Missing CSRF header is rejected on /v1/clip
        no_hdr = auth.authenticate("100.64.0.11", {"Host": "100.64.0.10:8488"}, require_clip_guard=True)
        self.assertFalse(no_hdr.allowed)

        # Discovery returns self + own online peer only (excludes offline and other user)
        peers = ts.discover_peers()
        names = [p.name for p in peers]
        self.assertEqual(names, ["workstation", "laptop"])
        self.assertTrue(peers[0].is_self)
        self.assertFalse(peers[1].is_self)


class TestBearerTokenAuth(unittest.TestCase):
    def test_token_file_permissions_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(config_dir=Path(tmp))
            tok1 = cfg.ensure_token()
            self.assertGreaterEqual(len(tok1), 32)
            if os.name == "posix":
                mode = stat.S_IMODE(os.stat(cfg.token_path).st_mode)
                self.assertEqual(mode, 0o600)
            self.assertEqual(cfg.ensure_token(), tok1)

            tok2 = cfg.ensure_token(rotate=True)
            self.assertNotEqual(tok1, tok2)
            self.assertEqual(cfg.load_token(), tok2)

    def test_token_mode_and_hybrid_mode(self) -> None:
        auth = RequestAuthenticator(auth_mode="token", token="super-secret-token-value", self_name="desktop")

        ok = auth.authenticate(
            "192.0.2.50",
            {"Host": "192.0.2.10:8488", "Authorization": "Bearer super-secret-token-value", "X-Clip-Device": "phone"},
        )
        self.assertTrue(ok.allowed)
        self.assertEqual(ok.via, "token")
        self.assertEqual(ok.device_name, "phone")

        wrong = auth.authenticate(
            "192.0.2.50",
            {"Host": "192.0.2.10:8488", "Authorization": "Bearer wrong-token"},
        )
        self.assertFalse(wrong.allowed)

        missing = auth.authenticate(
            "192.0.2.50",
            {"Host": "192.0.2.10:8488", "X-Magic-Clipboard": "1"},
        )
        self.assertFalse(missing.allowed)

        # Hybrid mode accepts BOTH Tailscale peer without token AND LAN peer with token
        calls: list[list[str]] = []
        ts = TailscaleIdentity(port=8488, ts_exec=_fake_tailscale_exec(calls))
        hybrid = RequestAuthenticator(
            auth_mode="both",
            token="lan-token-123",
            tailscale=ts,
            self_name="workstation",
        )
        ts_ok = hybrid.authenticate("100.64.0.11", {"Host": "100.64.0.10:8488", "X-Magic-Clipboard": "1"})
        self.assertTrue(ts_ok.allowed)
        self.assertEqual(ts_ok.via, "tailscale")

        lan_ok = hybrid.authenticate("192.0.2.77", {"Host": "192.0.2.10:8488", "Authorization": "Bearer lan-token-123"})
        self.assertTrue(lan_ok.allowed)
        self.assertEqual(lan_ok.via, "token")

        lan_bad = hybrid.authenticate("192.0.2.77", {"Host": "192.0.2.10:8488", "X-Magic-Clipboard": "1"})
        self.assertFalse(lan_bad.allowed)


if __name__ == "__main__":
    unittest.main()
