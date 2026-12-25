"""Tests for OS clipboard backends and sensitive / password-manager filtering."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import unittest
from unittest import mock

from magic_clipboard.backends import (
    _WINDOWS_READ_PS,
    ClipboardSnapshot,
    MacOSBackend,
    MemoryBackend,
    WaylandBackend,
    WindowsBackend,
    X11Backend,
    _wayland_env,
    detect_image_mime,
    should_skip_linux_types,
    should_skip_macos_types,
    should_skip_windows_formats,
)

TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)
TINY_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


class BackendFilterTests(unittest.TestCase):
    def test_macos_password_manager_markers_skipped(self) -> None:
        self.assertIsNotNone(should_skip_macos_types(["public.utf8-plain-text", "org.nspasteboard.ConcealedType"]))
        self.assertIsNotNone(should_skip_macos_types(["public.file-url"]))
        self.assertIsNotNone(should_skip_macos_types(["public.utf8-plain-text", "custom.local.skip"], ["custom.local.skip"]))
        self.assertIsNone(should_skip_macos_types(["public.utf8-plain-text"]))

    def test_linux_sensitive_and_file_uri_skipped(self) -> None:
        self.assertIsNotNone(
            should_skip_linux_types(
                ["text/plain", "x-kde-passwordManagerHint"],
                read_type=lambda _t: b"secret",
            )
        )
        self.assertIsNotNone(
            should_skip_linux_types(
                ["text/uri-list", "text/plain"],
                read_type=lambda _t: b"file:///home/user/notes.txt\r\n",
            )
        )
        self.assertIsNotNone(
            should_skip_linux_types(
                ["text/plain", "application/x-custom-nosync"],
                extra_skip_types=["application/x-custom-nosync"],
            )
        )
        self.assertIsNone(should_skip_linux_types(["text/plain;charset=utf-8"]))

    def test_windows_sensitive_formats_skipped(self) -> None:
        self.assertIsNotNone(should_skip_windows_formats(["UnicodeText", "ExcludeClipboardContentFromMonitorProcessing"]))
        self.assertIsNone(should_skip_windows_formats(["UnicodeText"]))

    def test_passwords_allowed_when_skip_passwords_is_false(self) -> None:
        from magic_clipboard.config import Config

        # Tailscale default allows passwords; LAN/hybrid default skips them over plain HTTP
        self.assertFalse(Config(auth_mode="tailscale").effective_skip_passwords())
        self.assertTrue(Config(auth_mode="token").effective_skip_passwords())
        self.assertTrue(Config(auth_mode="both").effective_skip_passwords())
        self.assertTrue(Config(auth_mode="tailscale", skip_passwords=True).effective_skip_passwords())
        self.assertFalse(Config(auth_mode="token", skip_passwords=False).effective_skip_passwords())

        # Password markers pass through when skip_passwords=False, while local files and remote echo still skip
        self.assertIsNone(
            should_skip_macos_types(["public.utf8-plain-text", "org.nspasteboard.ConcealedType"], skip_passwords=False)
        )
        self.assertIsNotNone(should_skip_macos_types(["public.file-url"], skip_passwords=False))
        self.assertIsNotNone(should_skip_macos_types(["com.apple.is-remote-clipboard"], skip_passwords=False))

        self.assertIsNone(
            should_skip_linux_types(
                ["text/plain", "x-kde-passwordManagerHint", "sensitive"],
                read_type=lambda _t: b"secret",
                skip_passwords=False,
            )
        )
        self.assertIsNotNone(
            should_skip_linux_types(
                ["text/uri-list", "text/plain"],
                read_type=lambda _t: b"file:///home/user/notes.txt\r\n",
                skip_passwords=False,
            )
        )
        self.assertIsNone(
            should_skip_windows_formats(
                ["UnicodeText", "ExcludeClipboardContentFromMonitorProcessing"],
                skip_passwords=False,
            )
        )

    def test_detect_image_mime(self) -> None:
        self.assertEqual(detect_image_mime(TINY_PNG), "image/png")
        self.assertEqual(detect_image_mime(b"\xff\xd8\xff\xe0hello"), "image/jpeg")
        self.assertIsNone(detect_image_mime(b"plain text"))


class MockedOSBackendTests(unittest.TestCase):
    def test_wayland_read_and_write_detaches(self) -> None:
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            if args == ["wl-paste", "--list-types"]:
                return subprocess.CompletedProcess(args, 0, stdout=b"text/plain;charset=utf-8\n")
            if args[:3] == ["wl-paste", "--no-newline", "--type"]:
                return subprocess.CompletedProcess(args, 0, stdout="hello wayland".encode("utf-8"))
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        backend = WaylandBackend(runner=fake_run)
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.data, b"hello wayland")

        backend.write(ClipboardSnapshot("image", "image/png", TINY_PNG))
        write_args, write_kwargs = calls[-1]
        self.assertEqual(write_args, ["wl-copy", "--type", "image/png"])
        self.assertTrue(write_kwargs.get("start_new_session"))
        self.assertEqual(write_kwargs.get("stdout"), subprocess.DEVNULL)

    def test_x11_xclip_image_roundtrip(self) -> None:
        def fake_run(args, **kwargs):
            if "-t" in args and "TARGETS" in args:
                return subprocess.CompletedProcess(args, 0, stdout=b"image/png\n")
            if "-o" in args and "image/png" in args:
                return subprocess.CompletedProcess(args, 0, stdout=TINY_PNG)
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        backend = X11Backend(tool="xclip", runner=fake_run)
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.data, TINY_PNG)

    def test_macos_backend_uses_isobj_and_preserves_png(self) -> None:
        seen_scripts = []

        def fake_run(args, **kwargs):
            if args[0] == "osascript":
                seen_scripts.append(args[4])
                if "changeCount" in args[4]:
                    out = json.dumps({"changeCount": 7, "types": ["public.png"]}).encode("utf-8")
                    return subprocess.CompletedProcess(args, 0, stdout=out)
                if "data_b64" in args[4]:
                    out = json.dumps(
                        {"mime": "image/png", "data_b64": base64.b64encode(TINY_PNG).decode("ascii")}
                    ).encode("utf-8")
                    return subprocess.CompletedProcess(args, 0, stdout=out)
                return subprocess.CompletedProcess(args, 0, stdout=b"ok")
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        backend = MacOSBackend(runner=fake_run, pasteboard_name="test-pb")
        self.assertEqual(backend.change_token(), "7")
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.data, TINY_PNG)
        backend.write(snap)
        self.assertTrue(any("isObj(" in s for s in seen_scripts))
        self.assertTrue(any("iVBORw0KGgo=" in s for s in seen_scripts))

    def test_windows_backend_mocked_read(self) -> None:
        def fake_run(args, **kwargs):
            payload = json.dumps({"kind": "text", "text": "hello win", "formats": ["UnicodeText"]}).encode("utf-8")
            return subprocess.CompletedProcess(args, 0, stdout=payload)

        backend = WindowsBackend(shell="pwsh", runner=fake_run)
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.data, b"hello win")

    def test_memory_backend(self) -> None:
        mem = MemoryBackend()
        mem.set_local(ClipboardSnapshot("text", "text/plain; charset=utf-8", b"abc"))
        snap, reason = mem.read(1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.data, b"abc")

    def test_wayland_env_safe_without_posix_getuid(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(os, "getuid", None, create=True):
                env = _wayland_env()
                self.assertNotIn("XDG_RUNTIME_DIR", env)


class ImageOverTextPriorityTests(unittest.TestCase):
    """Verify image/png & image/jpeg win over companion text URLs/HTML across OS backends,
    while preserving pure text, rich-document/spreadsheet text, and sensitive MIME skipping."""

    def _make_wayland_runner(self, offers: dict[str, bytes]):
        def fake_run(args, **kwargs):
            if args == ["wl-paste", "--list-types"]:
                out = ("\n".join(offers.keys()) + "\n").encode("utf-8")
                return subprocess.CompletedProcess(args, 0, stdout=out)
            if args[:3] == ["wl-paste", "--no-newline", "--type"]:
                mime = args[3]
                if mime in offers:
                    return subprocess.CompletedProcess(args, 0, stdout=offers[mime])
                return subprocess.CompletedProcess(args, 1, stdout=b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        return fake_run

    def _make_x11_runner(self, offers: dict[str, bytes]):
        def fake_run(args, **kwargs):
            if "-t" in args and "TARGETS" in args:
                out = ("\n".join(offers.keys()) + "\n").encode("utf-8")
                return subprocess.CompletedProcess(args, 0, stdout=out)
            if "-o" in args and "-t" in args:
                mime = args[args.index("-t") + 1]
                if mime in offers:
                    return subprocess.CompletedProcess(args, 0, stdout=offers[mime])
                return subprocess.CompletedProcess(args, 1, stdout=b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        return fake_run

    def test_wayland_image_wins_over_companion_text_and_html(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/plain;charset=utf-8": b"https://example.com/photo.png",
                    "text/html": b'<img src="https://example.com/photo.png"/>',
                    "image/png": TINY_PNG,
                }
            )
        )
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.mime, "image/png")
        self.assertEqual(snap.data, TINY_PNG)

    def test_wayland_image_wins_with_text_html_only(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/html": b'<img src="https://example.com/pic.png"/>',
                    "chromium/x-source-url": b"https://example.com/",
                    "image/png": TINY_PNG,
                }
            )
        )
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.mime, "image/png")
        self.assertEqual(snap.data, TINY_PNG)

    def test_wayland_jpeg_wins_over_companion_text(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/plain": b"/tmp/capture.jpg",
                    "image/jpeg": TINY_JPEG,
                }
            )
        )
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.mime, "image/jpeg")
        self.assertEqual(snap.data, TINY_JPEG)

    def test_wayland_pure_image_and_pure_text_html_selection(self) -> None:
        pure_img = WaylandBackend(runner=self._make_wayland_runner({"image/png": TINY_PNG}))
        snap, reason = pure_img.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.data, TINY_PNG)

        rich_selection = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/html": b"<p>Selected paragraph</p>",
                    "text/plain;charset=utf-8": b"Selected paragraph",
                }
            )
        )
        snap2, reason2 = rich_selection.read(1024 * 1024)
        self.assertIsNone(reason2)
        assert snap2 is not None
        self.assertEqual(snap2.kind, "text")
        self.assertEqual(snap2.data, b"Selected paragraph")

    def test_wayland_spreadsheet_or_rtf_prefers_text_over_preview_image(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/plain;charset=utf-8": b"A1\tB1\n10\t20",
                    "text/html": b"<table><tr><td>A1</td></tr></table>",
                    "text/rtf": b"{\\rtf1 A1}",
                    'application/x-openoffice-embed-source-xml;windows_formatname="Star Embed Source (XML)"': b"<xml/>",
                    "image/png": TINY_PNG,
                }
            )
        )
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "text")
        self.assertEqual(snap.data, b"A1\tB1\n10\t20")

    def test_wayland_oversize_image_does_not_downgrade_to_companion_text(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/plain": b"https://example.com/huge.png",
                    "image/png": TINY_PNG,
                }
            )
        )
        snap, reason = backend.read(max_bytes=16)
        self.assertIsNone(snap)
        self.assertIsNotNone(reason)
        assert reason is not None
        self.assertIn("image clipboard exceeds size limit", reason)

    def test_wayland_empty_image_falls_back_to_companion_text(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "text/plain": b"fallback caption",
                    "image/png": b"",
                }
            )
        )
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "text")
        self.assertEqual(snap.data, b"fallback caption")

    def test_wayland_sensitive_mime_skips_even_with_image(self) -> None:
        backend = WaylandBackend(
            runner=self._make_wayland_runner(
                {
                    "image/png": TINY_PNG,
                    "text/plain": b"secret",
                    "x-kde-passwordManagerHint": b"secret",
                }
            )
        )
        snap, reason = backend.read(1024 * 1024)
        self.assertIsNone(snap)
        self.assertIsNotNone(reason)

    def test_x11_image_wins_over_companion_text_and_respects_rtf_and_sensitive(self) -> None:
        img_backend = X11Backend(
            tool="xclip",
            runner=self._make_x11_runner(
                {
                    "UTF8_STRING": b"https://example.com/pic.png",
                    "text/html": b'<img src="https://example.com/pic.png"/>',
                    "image/png": TINY_PNG,
                }
            ),
        )
        snap, reason = img_backend.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.data, TINY_PNG)

        rtf_backend = X11Backend(
            tool="xclip",
            runner=self._make_x11_runner(
                {
                    "UTF8_STRING": b"Formatted paragraph",
                    "text/rtf": b"{\\rtf1 Formatted paragraph}",
                    "image/png": TINY_PNG,
                }
            ),
        )
        snap_rtf, reason_rtf = rtf_backend.read(1024 * 1024)
        self.assertIsNone(reason_rtf)
        assert snap_rtf is not None
        self.assertEqual(snap_rtf.kind, "text")
        self.assertEqual(snap_rtf.data, b"Formatted paragraph")

        sens_backend = X11Backend(
            tool="xclip",
            runner=self._make_x11_runner({"image/png": TINY_PNG, "sensitive": b"1"}),
        )
        snap_sens, reason_sens = sens_backend.read(1024 * 1024)
        self.assertIsNone(snap_sens)
        self.assertIsNotNone(reason_sens)

    def test_macos_image_wins_over_companion_text_and_respects_office_and_sensitive(self) -> None:
        def make_macos_runner(types: list[str], text: str = "", img_bytes: bytes = TINY_PNG):
            def fake_run(args, **kwargs):
                if args[0] == "osascript":
                    script = args[4]
                    if "changeCount" in script:
                        out = json.dumps({"changeCount": 11, "types": types}).encode("utf-8")
                        return subprocess.CompletedProcess(args, 0, stdout=out)
                    if "data_b64" in script:
                        payload = (
                            {"mime": "image/png", "data_b64": base64.b64encode(img_bytes).decode("ascii")}
                            if img_bytes
                            else {}
                        )
                        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(payload).encode("utf-8"))
                    if "stringForType" in script:
                        payload = {"text": text} if text else {}
                        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(payload).encode("utf-8"))
                return subprocess.CompletedProcess(args, 0, stdout=b"")

            return fake_run

        copy_img = MacOSBackend(
            runner=make_macos_runner(
                ["public.png", "public.tiff", "public.html", "public.utf8-plain-text"],
                text="https://example.com/pic.png",
            ),
            pasteboard_name="test-pb",
        )
        snap, reason = copy_img.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.data, TINY_PNG)

        pure_text = MacOSBackend(
            runner=make_macos_runner(["public.utf8-plain-text", "public.html"], text="hello mac"),
            pasteboard_name="test-pb",
        )
        snap_t, reason_t = pure_text.read(1024 * 1024)
        self.assertIsNone(reason_t)
        assert snap_t is not None
        self.assertEqual(snap_t.kind, "text")
        self.assertEqual(snap_t.data, b"hello mac")

        excel = MacOSBackend(
            runner=make_macos_runner(
                ["public.utf8-plain-text", "public.rtf", "com.microsoft.Excel.biff12", "public.tiff"],
                text="col1\tcol2",
            ),
            pasteboard_name="test-pb",
        )
        snap_x, reason_x = excel.read(1024 * 1024)
        self.assertIsNone(reason_x)
        assert snap_x is not None
        self.assertEqual(snap_x.kind, "text")
        self.assertEqual(snap_x.data, b"col1\tcol2")

        concealed = MacOSBackend(
            runner=make_macos_runner(["public.png", "public.utf8-plain-text", "org.nspasteboard.ConcealedType"], text="pw"),
            pasteboard_name="test-pb",
        )
        snap_s, reason_s = concealed.read(1024 * 1024)
        self.assertIsNone(snap_s)
        self.assertIsNotNone(reason_s)

        fallback = MacOSBackend(
            runner=make_macos_runner(["public.png", "public.utf8-plain-text"], text="fallback url", img_bytes=b""),
            pasteboard_name="test-pb",
        )
        snap_fb, reason_fb = fallback.read(1024 * 1024)
        self.assertIsNone(reason_fb)
        assert snap_fb is not None
        self.assertEqual(snap_fb.kind, "text")
        self.assertEqual(snap_fb.data, b"fallback url")

    def test_windows_read_script_prefers_image_over_companion_text_and_skips_sensitive(self) -> None:
        img_branch = _WINDOWS_READ_PS.index("if ($hasImage -and (-not $preferText))")
        text_branch = _WINDOWS_READ_PS.index("if ($hasText)")
        self.assertLess(img_branch, text_branch)
        self.assertIn("Rich Text Format", _WINDOWS_READ_PS)
        self.assertIn("Biff12", _WINDOWS_READ_PS)

        def fake_img_run(args, **kwargs):
            payload = json.dumps(
                {
                    "kind": "image",
                    "mime": "image/png",
                    "data_b64": base64.b64encode(TINY_PNG).decode("ascii"),
                    "formats": ["Bitmap", "PNG", "HTML Format", "UnicodeText"],
                }
            ).encode("utf-8")
            return subprocess.CompletedProcess(args, 0, stdout=payload)

        win_img = WindowsBackend(shell="pwsh", runner=fake_img_run)
        snap, reason = win_img.read(1024 * 1024)
        self.assertIsNone(reason)
        assert snap is not None
        self.assertEqual(snap.kind, "image")
        self.assertEqual(snap.data, TINY_PNG)

        def fake_sensitive_run(args, **kwargs):
            payload = json.dumps(
                {
                    "kind": "image",
                    "mime": "image/png",
                    "data_b64": base64.b64encode(TINY_PNG).decode("ascii"),
                    "formats": ["Bitmap", "CanIncludeInClipboardHistory"],
                }
            ).encode("utf-8")
            return subprocess.CompletedProcess(args, 0, stdout=payload)

        win_sens = WindowsBackend(shell="pwsh", runner=fake_sensitive_run)
        snap_s, reason_s = win_sens.read(1024 * 1024)
        self.assertIsNone(snap_s)
        self.assertIsNotNone(reason_s)

    def test_timeout_expired_in_os_runners_degrades_quietly(self) -> None:
        def timeout_run(args, **kwargs):
            raise subprocess.TimeoutExpired(cmd=args, timeout=5.0)

        mac = MacOSBackend(runner=timeout_run, pasteboard_name="test-pb")
        self.assertIsNone(mac.change_token())
        self.assertEqual(mac.read(1024 * 1024), (None, None))

        wl = WaylandBackend(runner=timeout_run)
        self.assertEqual(wl.read(1024 * 1024), (None, None))


if __name__ == "__main__":
    unittest.main()
