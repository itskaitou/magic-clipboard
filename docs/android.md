# Android Setup

Android 10+ restricts background clipboard reads for ordinary apps, so The Magic Clipboard gives you **two Day-1 working methods** (no custom APK build required) plus a clean blueprint for a native Kotlin companion app.

---

## Option 1: Automatic Two-Way Sync with Termux (Recommended)

Works on any Android phone over Tailscale or LAN using open-source **Termux** + **Termux:API**:

1. Install **Termux** and **Termux:API** from [F-Droid](https://f-droid.org/) (use F-Droid for both so their signing keys match).
2. Open Termux and install the tiny CLI dependencies:
   ```bash
   pkg update && pkg install -y termux-api curl coreutils
   ```
3. Copy [`android/termux-sync.sh`](../android/termux-sync.sh) to Termux and run it pointing at any desktop peer:
   ```bash
   chmod +x termux-sync.sh
   MAGIC_CLIPBOARD_PEER="http://100.64.0.10:8488" ./termux-sync.sh
   ```
   *(If your peer runs `--auth token` or `--auth both`, also pass `MAGIC_CLIPBOARD_TOKEN="your-token"`.)*

**What it does:**
- Copies made on Android are pushed with `?relay=1` so the receiving desktop peer fans them out to every other machine on your mesh.
- Copies made on macOS, Linux, or Windows land directly on your Android clipboard.
- Tracks SHA-256 hashes locally so clips never echo back in a loop.
- Pause anytime with `mkdir -p ~/.config/magic-clipboard && touch ~/.config/magic-clipboard/paused`.

> **Tip:** You can also run the full Python daemon directly inside Termux with `magic-clipboard serve --backend termux --auth token` if you prefer!

---

## Option 2: One-Tap Quick Settings Tiles with HTTP Shortcuts

If you want zero background battery usage and instant Quick Settings tiles / home-screen widgets:

1. Install **HTTP Shortcuts** (open-source, available on F-Droid and Google Play).
2. Create a **Push Clipboard** shortcut:
   - **Method:** `POST`
   - **URL:** `http://100.64.0.10:8488/v1/clip?kind=text&relay=1`
   - **Headers:** `X-Magic-Clipboard: 1`, `Content-Type: text/plain; charset=utf-8` *(and `Authorization: Bearer YOUR_TOKEN` in token mode)*
   - **Request Body:** Custom Text -> `{clipboard}` (HTTP Shortcuts built-in clipboard variable)
3. Create a **Pull Clipboard** shortcut:
   - **Method:** `GET`
   - **URL:** `http://100.64.0.10:8488/v1/clip/latest`
   - **Headers:** `X-Magic-Clipboard: 1` *(and `Authorization: Bearer YOUR_TOKEN` in token mode)*
   - **Response Handling -> Copy to Clipboard**
4. Pin both shortcuts to your Android **Quick Settings** shade or Home Screen!

---

## Option 3: Native Kotlin Companion App (Architecture & Roadmap)

Want to build or contribute a standalone zero-dependency Android companion APK? The minimal Android architecture that respects Android 10 to 15 clipboard rules is just 3 small classes:

1. **`SendClipActivity` (transparent, `Theme.Translucent.NoTitleBar`):**
   - Triggered from a Quick Settings `TileService` or Share Sheet.
   - Reads `ClipboardManager.getPrimaryClip()` inside `onWindowFocusChanged(hasFocus = true)` (the one moment Android grants foreground clipboard read access), encodes text as UTF-8 or image URIs as PNG via `ImageDecoder`, and `POST`s to `http://<peer>:8488/v1/clip?relay=1`.
2. **`PullClipTileService` (`TileService`):**
   - Calls `GET /v1/clip/latest` on a background thread and writes the returned text/image via `ClipboardManager.setPrimaryClip(...)` (using a `FileProvider` content URI for PNG images), tagging `ClipDescription` label with `"MagicClipboard from <device>"` so loops are impossible.
3. **`PeerDiscovery`:**
   - Queries `GET /v1/devices` on the user's configured bootstrap peer (over Tailscale or LAN with Bearer token) to cache all online desktop peers.

PRs implementing this standalone Kotlin module under `android/` are very welcome!
