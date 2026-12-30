"""Tests for the magic-clipboard CLI commands."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from magic_clipboard.cli import main as cli_main
from magic_clipboard.server import MagicClipboardHandler
from tests.test_server_e2e import _LoopbackPeerNode


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg_dir = Path(self.tmp.name)
        self.token = "cli-test-token-abcdef0123456789"
        self.node = _LoopbackPeerNode("cli-node", self.token)
        self.node.start(watch=False)

    def tearDown(self) -> None:
        self.node.stop()
        self.tmp.cleanup()

    def _run_cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(["--config-dir", str(self.cfg_dir), *args])
        return code, out.getvalue(), err.getvalue()

    def test_pause_resume_hold_and_token(self) -> None:
        code, out, _ = self._run_cli("pause")
        self.assertEqual(code, 0)
        self.assertTrue((self.cfg_dir / "paused").exists())
        self.assertIn("paused", out.lower())

        code, out, _ = self._run_cli("resume")
        self.assertEqual(code, 0)
        self.assertFalse((self.cfg_dir / "paused").exists())

        code, _, _ = self._run_cli("hold")
        self.assertEqual(code, 0)
        self.assertTrue((self.cfg_dir / "hold").exists())

        code, tok1, _ = self._run_cli("token")
        self.assertEqual(code, 0)
        tok1 = tok1.strip()
        self.assertGreaterEqual(len(tok1), 32)

        code, tok2, _ = self._run_cli("token", "--rotate")
        self.assertEqual(code, 0)
        self.assertNotEqual(tok1, tok2.strip())

    def test_push_to_own_wifi_server_with_token(self) -> None:
        # `serve --mode lan` listens on every address, so the server's own address never equals the caller's.
        node = _LoopbackPeerNode("wifi-node", self.token, bind="0.0.0.0")
        node.start(watch=False)
        self.addCleanup(node.stop)
        args = ("--auth", "token", "--bind", "0.0.0.0", "--port", str(node.port), "--token", self.token, "push", "--text")

        code, out, err = self._run_cli(*args, "hello wifi")
        self.assertEqual(code, 0, err)
        self.assertIn("Pushed text", out)
        self.assertEqual(node.backend.writes[-1].data, b"hello wifi")

        # `push` may reach the server on one of this computer's other addresses, such as its Tailscale one.
        with mock.patch("magic_clipboard.server.is_loopback", return_value=False):
            code, _, err = self._run_cli(*args, "own address")
        self.assertEqual(code, 0, err)
        self.assertEqual(node.backend.writes[-1].data, b"own address")

        # Another device is still refused, even with the right token.
        real_setup = MagicClipboardHandler.setup

        def setup_from_elsewhere(handler: MagicClipboardHandler) -> None:
            real_setup(handler)
            handler.client_address = ("192.0.2.7", 50000)

        with mock.patch.object(MagicClipboardHandler, "setup", setup_from_elsewhere):
            code, _, err = self._run_cli(*args, "from elsewhere")
        self.assertEqual(code, 1)
        self.assertIn("restricted to the local machine", err)
        self.assertEqual(len(node.backend.writes), 2)

    def test_status_devices_push_and_pull(self) -> None:
        target = self.node.base_url

        code, out, _ = self._run_cli("--token", self.token, "status", "--target", target)
        self.assertEqual(code, 0)
        self.assertIn("online (cli-node", out)

        code, out, _ = self._run_cli("--token", self.token, "devices", "--target", target)
        self.assertEqual(code, 0)
        self.assertIn("cli-node", out)

        code, out, _ = self._run_cli("--token", self.token, "push", "--target", target, "--text", "hello cli")
        self.assertEqual(code, 0)
        self.assertIn("Pushed text", out)

        out_file = self.cfg_dir / "pulled.txt"
        code, out, _ = self._run_cli("--token", self.token, "pull", "--target", target, "--out", str(out_file))
        self.assertEqual(code, 0)
        self.assertEqual(out_file.read_text(encoding="utf-8"), "hello cli")


if __name__ == "__main__":
    unittest.main()
