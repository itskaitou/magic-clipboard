<p align="center">
  <img src="assets/hero.webp" alt="Magic Clipboard: copy on one device, paste on another">
</p>

A universal clipboard for Linux, macOS, Windows, Android and iOS. Copy text or a screenshot on one device and paste it on another, straight over your own network with no cloud in between.

<p align="center">
  <img src="assets/demo.webp" alt="Text copied on Omarchy is pasted on a Mac, and a photo copied on the Mac is pasted on Omarchy">
</p>

## Install

On Linux and macOS:

```bash
git clone https://github.com/itskaitou/magic-clipboard.git
cd magic-clipboard
./scripts/install.sh
```

Do the same on your other computers. With [Tailscale](https://tailscale.com) on them they find each other, and there is nothing to set up.

It needs Python 3.9 or newer and nothing from pip. On Linux it also needs `wl-clipboard` on Wayland, or `xclip` or `xsel` on X11. The installer starts it at login; add `--no-service` to run it yourself.

On Windows, run `.\scripts\install.ps1` in PowerShell instead.

## Shared Wi-Fi Pairing

No Tailscale? Install with `--no-service` and pair two computers on the same Wi-Fi with a code.

On the first:

```bash
magic-clipboard serve --mode auto
magic-clipboard pair                # in another terminal, shows a code like 482-915
```

On the second:

```bash
magic-clipboard join 482-915
magic-clipboard serve --mode lan
```

The code works once and runs out after three minutes.

### Optional TLS

To encrypt shared Wi-Fi traffic, start both devices with `--tls`:

```bash
magic-clipboard serve --mode lan --tls     # or --mode auto --tls
magic-clipboard pair                       # prints the code and --fingerprint
```

On the other device (also running with `--tls` for two-way sync), run the join command `pair` prints:

```bash
magic-clipboard join 482-915 --host https://<LAN-IP>:8488 --fingerprint <sha256>
```

If `serve` is already running on the second device, restart it after `join` so it loads the new token and peer pin; a running `serve` only reads them at startup. If it is not running yet, start it with `magic-clipboard serve --mode lan --tls` (or `--mode auto --tls`) after `join`.

Each device generates a self-signed certificate and pins the other's SHA-256 `--fingerprint`. The `--tls` setting is saved in `config.json` (and ignored for `--mode tailscale`, which is already encrypted). Pass `--no-tls` to turn it back off.

When TLS is on, clients using plain HTTP over Wi-Fi (including previously paired `http://` peers and scripts or Shortcuts that talk plain HTTP) stop working until they switch to HTTPS or you turn TLS off with `--no-tls`.

## Use

Copy and paste as you always do. The rest is there when you want it:

| Command | |
|---|---|
| `magic-clipboard status` | is it running, and what kind of clip came last |
| `magic-clipboard devices` | the devices it can reach |
| `magic-clipboard push --text "hi"` | send text, or a picture with `--file shot.png` |
| `magic-clipboard pull` | print the last clip, or save it with `--out shot.png` |
| `magic-clipboard pause`, `resume` | stop sharing on this device, and start again |
| `magic-clipboard hold` | keep what you copy in the next 5 seconds to yourself |
| `magic-clipboard token --rotate` | make a new token for Wi-Fi and phones |

Settings, if you want any, go in `~/.config/magic-clipboard/config.json`:

```json
{
  "port": 8488,
  "max_bytes": 16777216,
  "poll_interval": 0.4,
  "extra_skip_types": []
}
```

## iOS & Android

**iPhone and iPad.** Apple does not let apps read the clipboard in the background, so no app can sync it on its own there. That one is on Apple. There are two ways around it:

- Two Shortcuts, one to send and one to fetch, on the Action Button or Back Tap. [The steps are here](docs/ios-shortcut.md). If your Siri can build shortcuts, give it that page.
- [OPad](https://github.com/itskaitou/opad) on an iPad, which syncs by itself while it is open.

**Android.** Termux syncs both ways by itself, or two Quick Settings tiles do it with a tap. [The steps are here](docs/android.md).

A phone only has to reach one of your computers, which passes the clip on to the rest.

## Good to know

- Clips stay in memory. They are never written to disk by Magic Clipboard, and its log has sizes and device names, never what you copied.
- On Tailscale, only devices signed in as you are let in, and Tailscale encrypts what is sent.
- On shared Wi-Fi, devices need the token they got when pairing. Clips travel as plain HTTP unless you enable `--tls`, so use plain HTTP only on a network you trust.
- Pictures arrive as PNG or JPEG, up to 16 MB. Copied files are not sent.
- A laptop that was asleep picks up the latest clip when it wakes.
- Websites cannot reach it. Requests from a browser page are turned away.

## Work on it

```bash
python3 -W default -m unittest discover -s tests -v
```

The tests use a clipboard of their own and never touch yours. The HTTP API is in [docs/protocol.md](docs/protocol.md).

MIT licensed. The demo is a real sync, driven by a script: Omarchy on one side, macOS in a virtual machine on the other. It shows the Pistachio Dark theme and its leaf wallpaper. The photo is from Omarchy's Tokyo Night.
