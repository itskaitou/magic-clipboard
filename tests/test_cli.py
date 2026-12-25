"""Tests for the magic-clipboard CLI commands."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from magic_clipboard.cli import main as cli_main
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
