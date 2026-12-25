# Wire Protocol Reference

The Magic Clipboard speaks a tiny, stateless HTTP/1.1 API so any device (desktop daemon, Apple Shortcut, Android script, [OPad](https://github.com/itskaitou/opad) client, or a one-line `curl` command) can push and pull clips in milliseconds.

- **Default port:** `8488` (configurable via `--port`, `MAGIC_CLIPBOARD_PORT`, or `~/.config/magic-clipboard/config.json`)
- **LAN discovery:** Optional UDP multicast (`239.255.84.88:8489`) + broadcast beacons announcing public metadata only (device name, port, OS, capabilities, pairing-active flag), never tokens or clipboard contents
- **Storage:** Strictly in-memory (only the single latest clip is held; nothing is ever written to disk)
- **Max payload:** `16 MiB` by default (configurable up to `64 MiB`)

---

## Authentication & Safety Headers

| Mode | How peers authenticate | Bind default |
|------|------------------------|--------------|
| `tailscale` (default) | Peer IP verified via `tailscale whois --json`. It **must belong to the exact same Tailscale user** | Local `100.x.y.z` Tailscale IPv4 |
| `token` (`--mode lan`) | `Authorization: Bearer <token>` (stored with mode `0600` at `~/.config/magic-clipboard/token`) | `0.0.0.0` (or `--bind`) |
| `both` (`--mode auto`) | Accepts either same-user Tailscale peer **or** valid Bearer token | `0.0.0.0` (or `--bind`) |

Every `/v1/clip*` and `/v1/pair*` request also enforces:

1. **DNS-rebinding guard:** `Host` must be an IP literal, `localhost`, a single-label hostname, `*.ts.net`, or `*.local`.
2. **Browser CSRF guard:** Must send either `X-Magic-Clipboard: 1` (or legacy `X-Tailclip: 1`) **or** a valid `Authorization: Bearer <token>`. Plain browser `<form>` posts or simple CORS requests are rejected with `403`.

---

## Endpoints

### `GET /v1/health` (alias `GET /v1/hello`)

Returns daemon health and metadata (never returns clipboard contents).

```json
{
  "ok": true,
  "name": "workstation",
  "version": "0.1.0",
  "auth": "tailscale",
  "capabilities": ["clip", "pair"],
  "paused": false,
  "has_clip": true,
  "last_kind": "text",
  "last_from": "laptop",
  "last_at": 1735689600000
}
```

### `GET /v1/devices`

Lists this device and all reachable online peers (Tailscale-first, merged with shared Wi-Fi and static peers).

```json
{
  "self": "workstation",
  "devices": [
    {"name": "workstation", "address": "100.64.0.10", "url": "http://100.64.0.10:8488", "os": "linux", "self": true},
    {"name": "laptop",      "address": "100.64.0.11", "url": "http://100.64.0.11:8488", "os": "macOS", "self": false}
  ]
}
```

### `GET /v1/clip` (alias `GET /v1/clip/latest`)

Returns the latest clip held by this peer.

- **Empty or paused:** `204 No Content`
- **Default response (raw body):** `200 OK` with raw UTF-8 text or PNG/JPEG bytes and headers:
  - `Content-Type: text/plain; charset=utf-8` (or `image/png` / `image/jpeg`)
  - `X-Clip-Kind: text` (or `image`)
  - `X-Clip-Mime: ...`
  - `X-Clip-At: <unix_ms>`
  - `X-Clip-From: <device_name>`
  - `X-Clip-Sha256: <sha256_hex>`
  - `Cache-Control: no-store`
- **JSON response** (send `Accept: application/json` or `?format=json`):

```json
{
  "kind": "text",
  "mime": "text/plain; charset=utf-8",
  "text": "hello from another machine",
  "at": 1735689600000,
  "from": "laptop",
  "sha256": "e3b0c442...",
  "size": 26
}
```

For images in JSON mode, `"data_b64"` replaces `"text"`.

### `POST /v1/clip`

Pushes a clip from another device to this node's clipboard.

**Option A: Raw body (recommended for `curl`, Shortcuts, and OPad):**
```bash
# Push UTF-8 text
curl -X POST \
  -H "X-Magic-Clipboard: 1" \
  -H "Content-Type: text/plain; charset=utf-8" \
  --data-binary "hello world" \
  "http://100.64.0.10:8488/v1/clip?kind=text"

# Push a PNG image (and relay to all other peers in the mesh)
curl -X POST \
  -H "X-Magic-Clipboard: 1" \
  -H "Content-Type: image/png" \
  --data-binary @screenshot.png \
  "http://100.64.0.10:8488/v1/clip?kind=image&relay=1"
```

**Option B: JSON body:**
```bash
curl -X POST \
  -H "X-Magic-Clipboard: 1" \
  -H "Content-Type: application/json" \
  -d '{"kind":"text","text":"hello from json","from":"iphone"}' \
  "http://100.64.0.10:8488/v1/clip?relay=1"
```

**Relay behavior:** If `?relay=1` or `X-Clip-Relay: 1` is passed, or if `tailscale whois` identifies the caller as `iOS` or `android`, the receiving desktop peer automatically fans the clip out to every other online peer in the mesh! A phone or tablet only ever needs to talk to one computer.

**Response (`200 OK`):**
```json
{"status": "taken", "clip": "taken", "kind": "text", "from": "laptop"}
```

Possible `status` values: `taken`, `same`, `old`, `echo`, `paused`, `test` (when `X-Clip-Test: 1` is sent).

### `GET /v1/clip/next?after=MS&wait=50`

Long-polls up to `wait` seconds (max `60`) for a clip from another device with `at > after` (excluding clips originating from the calling device). Returns `200 OK` with the clip or `204 No Content` on timeout.

### `POST /v1/pair/start` (local machine only)

Starts a single-use 6-digit Wi-Fi pairing session (`{"ttl": 180}` optional). Restricted strictly to loopback / local callers.

```json
{
  "code": "482-915",
  "digits": "482915",
  "expires_in": 180,
  "expires_at": 1735689780000,
  "device": "workstation"
}
```

### `POST /v1/pair/claim`

Exchanges a valid single-use 6-digit pairing code for the host's `0600` bearer token. Requires safe `Host` header + `X-Magic-Clipboard: 1`. Rate-limited per IP and automatically invalidates the code after 5 failed guesses.

```json
// Request
{"code": "482-915", "name": "laptop", "port": 8488}

// Response (200 OK)
{"status": "paired", "token": "...", "device": "workstation"}
```

---

## OPad Compatibility

The wire protocol is natively compatible with [OPad](https://github.com/itskaitou/opad)'s `ClipboardSync` client:

- Supports `GET /v1/clip/latest` with `X-Clip-Kind`, `X-Clip-At`, and `X-Clip-From` headers.
- Supports `POST /v1/clip?kind=text|image&at=MS` with raw UTF-8 text or PNG bytes.
- Accepts both `X-Magic-Clipboard: 1` and `X-Tailclip: 1` headers.
- Automatically relays incoming clips from iOS/iPadOS peers to all other computers in the mesh.
- If your OPad client expects port `8480`, simply start the daemon with `magic-clipboard serve --port 8480`.
