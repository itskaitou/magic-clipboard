# Changelog

All notable updates to The Magic Clipboard are documented here.

## Unreleased

- **`magic-clipboard push` works on the computer running a Wi-Fi server:** with `serve --mode lan` and a saved token, pushing to your own server failed with HTTP 403 "restricted to the local machine". Other devices are still refused.

## v0.1.1 (2026-12-28)

### Security & Hardening
- **Protect bearer tokens and clipboard contents from unpaired LAN peers ([#1](https://github.com/itskaitou/magic-clipboard/pull/1), thanks @meviusisback):**
  - Marks unpaired UDP-discovered LAN beacons as `trusted=False`, keeps paired/configured `static_peers` (`trusted=True`) ahead of UDP beacons in `merge_peers_tailscale_first()`, omits `Authorization: Bearer` headers when talking to untrusted peers, and skips untrusted peers during `SyncEngine.broadcast()` and `catch_up()`.
  - Validates claimed device/origin names (`X-Clip-Device` and JSON `from`) to safe printable characters (`<= 64` chars).
  - Hardens `save_token()` to refuse symlinked config directories or token files and foreign-owned config directories on POSIX (guarded cleanly for Windows compatibility).
- **Windows CI fix:** Guarded POSIX `0600` file-mode assertion on Windows.

**Full Changelog:** https://github.com/itskaitou/magic-clipboard/compare/e99d28f...v0.1.1

---

## v0.1.0 (2026-12-25)
- Initial public release: universal clipboard across macOS, Linux (Wayland/X11), Windows, Android, and iOS over Tailscale or shared Wi-Fi with 6-digit pairing.
