# iOS & iPadOS Setup (Apple Shortcuts + OPad)

Because iOS sandboxes background clipboard access, you have two frictionless ways to join your Magic Clipboard mesh from an iPhone or iPad:

1. **Apple Shortcuts (works on any iPhone/iPad in 2 minutes):** Bind **Push Clipboard** and **Pull Clipboard** to your **Action Button**, **Back Tap**, **Lock Screen widget**, or **Control Center**.
2. **OPad native sync:** If you run OPad on iPadOS, point its `ClipboardSync` setting directly at any desktop peer running `magic-clipboard serve` (pass `--port 8480` if using OPad's default port).

---

## Prerequisites

1. Pick one always-on desktop peer on your Tailscale tailnet (for example, `http://100.64.0.10:8488`) or on your LAN (with `--auth token` or `--auth both`).
2. Make sure Tailscale is connected on your iPhone/iPad (or grab your bearer token with `magic-clipboard token` for LAN mode).
3. Remember: because the desktop daemon supports `?relay=1` (and auto-relays iOS Tailscale peers), pushing to **one** desktop peer automatically syncs to **every** other computer in your mesh!

---

## Shortcut 1: Push Clipboard to All Devices

Create a new shortcut in the Apple **Shortcuts** app named **Magic Push**:

1. Add action: **Get Clipboard**
2. Add action: **Get Contents of URL**
   - **URL:** `http://100.64.0.10:8488/v1/clip?relay=1` *(replace `100.64.0.10` with your desktop's Tailscale or LAN IP)*
   - **Method:** `POST`
   - **Headers:**
     - `X-Magic-Clipboard` = `1`
     - `Content-Type` = `text/plain; charset=utf-8` *(or `image/png` for an image-specific shortcut)*
     - *(LAN / token mode only)* `Authorization` = `Bearer YOUR_TOKEN`
   - **Request Body:** `File` -> select **Clipboard**
3. *(Optional)* Add action: **Show Notification** -> `"Sent clipboard to your devices"`

> **Tip for images:** Create a second shortcut (or add an `If Clipboard is Image` branch) that converts the image to PNG (`Convert Image` -> `PNG`) and sends `Content-Type: image/png` to `http://100.64.0.10:8488/v1/clip?kind=image&relay=1`.

---

## Shortcut 2: Pull Clipboard from Your Devices

Create a new shortcut named **Magic Pull**:

1. Add action: **Get Contents of URL**
   - **URL:** `http://100.64.0.10:8488/v1/clip/latest`
   - **Method:** `GET`
   - **Headers:**
     - `X-Magic-Clipboard` = `1`
     - *(LAN / token mode only)* `Authorization` = `Bearer YOUR_TOKEN`
2. Add action: **Copy to Clipboard** -> **Contents of URL**
3. *(Optional)* Add action: **Show Notification** -> `"Pulled latest clipboard"`

---

## Instant Triggers (Zero App Switching)

- **Action Button (iPhone 15 Pro / 16+):** Settings -> Action Button -> Shortcut -> pick a menu shortcut with **Magic Push** / **Magic Pull**.
- **Back Tap (any iPhone):** Settings -> Accessibility -> Touch -> Back Tap -> Double Tap = **Magic Pull**, Triple Tap = **Magic Push**.
- **Control Center / Lock Screen:** Add a Shortcuts control tile for one-tap push or pull from any app.
