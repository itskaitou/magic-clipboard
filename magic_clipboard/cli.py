"""Command-line interface for The Magic Clipboard."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .backends import detect_backend, detect_image_mime
from .config import Config, ensure_tls_cert, load_config, save_token, update_config_json
from .lan import LanDiscovery, detect_lan_ipv4, merge_peers_tailscale_first, scan_lan_peers
from .pairing import PairingManager
from .server import MagicClipboardHTTPServer, WatcherLoop
from .sync import SyncEngine
from .transport import (
    CLIP_HEADER,
    Peer,
    PeerTransport,
    RequestAuthenticator,
    TailscaleIdentity,
    normalize_peer_url,
    push_taildrop_clip,
    tailscale_ipv4,
)


def _log(msg: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    print(f"[{stamp}] magic-clipboard: {msg}", flush=True)


def _resolve_local_url(cfg: Config) -> str:
    if cfg.bind and cfg.bind not in ("0.0.0.0", "::"):
        host = f"[{cfg.bind}]" if ":" in cfg.bind else cfg.bind
        return f"http://{host}:{cfg.port}"
    if cfg.auth_mode in ("tailscale", "both"):
        ts_ip = tailscale_ipv4()
        if ts_ip:
            return f"http://{ts_ip}:{cfg.port}"
    return f"http://127.0.0.1:{cfg.port}"


def _build_static_peers(raw_peers: Sequence[str], default_port: int) -> List[Peer]:
    peers: List[Peer] = []
    for raw in raw_peers:
        base_url, host = normalize_peer_url(raw, default_port)
        peers.append(Peer(name=host, base_url=base_url, address=host, os="unknown", is_self=False))
    return peers


def _api_request(
    cfg: Config,
    method: str,
    path: str,
    *,
    data: Optional[bytes] = None,
    content_type: Optional[str] = None,
    target: Optional[str] = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    if target:
        base_url, _ = normalize_peer_url(target, cfg.port)
    else:
        base_url = _resolve_local_url(cfg)
    url = f"{base_url}{path}"
    headers = {CLIP_HEADER: "1"}
    tok = cfg.load_token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, dict(err.headers.items()), err.read()
        finally:
            err.close()


def cmd_serve(cfg: Config, *, no_watch: bool = False, mode: Optional[str] = None) -> int:
    if mode == "auto":
        cfg.auth_mode = "both"
        cfg.lan_discovery = True
        if not cfg.bind:
            cfg.bind = "0.0.0.0"
    elif mode == "tailscale":
        cfg.auth_mode = "tailscale"
        cfg.lan_discovery = False
    elif mode == "lan":
        cfg.auth_mode = "token"
        cfg.lan_discovery = True
        if not cfg.bind:
            cfg.bind = "0.0.0.0"

    backend = detect_backend(
        cfg.backend,
        extra_skip_types=cfg.extra_skip_types,
        skip_passwords=cfg.effective_skip_passwords(),
    )

    ts_identity: Optional[TailscaleIdentity] = None
    bind_ip = cfg.bind

    if cfg.auth_mode in ("tailscale", "both"):
        ts_identity = TailscaleIdentity(port=cfg.port)
        if not bind_ip:
            if cfg.auth_mode == "tailscale":
                bind_ip = tailscale_ipv4()
                if not bind_ip:
                    print(
                        "Error: Could not find a Tailscale IPv4 address (100.x.y.z).\n"
                        "Start Tailscale, or run with `--mode lan` / `--auth token --bind 0.0.0.0` for shared Wi-Fi.",
                        file=sys.stderr,
                    )
                    return 1
            else:
                bind_ip = "0.0.0.0"
        try:
            ts_identity.status()
        except Exception as exc:
            if cfg.auth_mode == "tailscale":
                print(f"Error: Tailscale is required in --auth tailscale mode: {exc}", file=sys.stderr)
                return 1
            _log(f"tailscale status unavailable in hybrid mode ({exc}); shared Wi-Fi / bearer token auth remains active")
    else:
        bind_ip = bind_ip or "0.0.0.0"

    token: Optional[str] = cfg.load_token()
    if cfg.auth_mode in ("token", "both") and not token:
        token = cfg.ensure_token()
        _log(f"created bearer token at {cfg.token_path} (mode 0600)")

    dynamic_peers: List[Peer] = _build_static_peers(cfg.peers, cfg.port)
    dynamic_peers_lock = threading.Lock()

    def current_name() -> str:
        if ts_identity and ts_identity.self_name:
            return ts_identity.self_name
        return cfg.device_name

    lan_disc: Optional[LanDiscovery] = None

    def on_peer_joined(peer_name: str, peer_ip: str, peer_port: int) -> None:
        url = f"http://{peer_ip}:{peer_port}"
        with dynamic_peers_lock:
            if not any(p.base_url == url for p in dynamic_peers):
                dynamic_peers.append(Peer(name=peer_name, base_url=url, address=peer_ip, os="lan", is_self=False))

    transport = PeerTransport(token=token)
    auth = RequestAuthenticator(
        auth_mode=cfg.auth_mode,
        token=token,
        tailscale=ts_identity,
        self_name=current_name(),
        server_bind_ip=bind_ip,
    )

    def ensure_daemon_token() -> str:
        tok = cfg.ensure_token()
        auth.token = tok
        transport.token = tok
        return tok

    pairing = PairingManager(
        ensure_token=ensure_daemon_token,
        device_name=current_name,
        cert_fingerprint=(lambda: ensure_tls_cert(cfg.config_dir)[2]) if cfg.tls else None,
        on_peer_joined=on_peer_joined,
        log=_log,
    )

    if cfg.lan_discovery and cfg.auth_mode != "tailscale":
        lan_disc = LanDiscovery(
            device_name=current_name,
            http_port=cfg.port,
            capabilities=lambda: ["clip", "pair"],
            is_pairing_active=pairing.is_active,
            tls=cfg.tls,
            fingerprint=(ensure_tls_cert(cfg.config_dir)[2] if cfg.tls else None),
            discovery_port=cfg.discovery_port,
            log=_log,
        )

    def list_peers() -> List[Peer]:
        ts_peers: List[Peer] = []
        if ts_identity is not None:
            try:
                ts_peers = ts_identity.discover_peers()
            except Exception as exc:
                _log(f"tailscale peer discovery error: {exc}")
        if not any(p.is_self for p in ts_peers):
            self_addr = (
                detect_lan_ipv4()
                if bind_ip in ("0.0.0.0", "::", None)
                else bind_ip
            ) or "127.0.0.1"
            self_url = f"http://{self_addr}:{cfg.port}"
            ts_peers.insert(0, Peer(name=current_name(), base_url=self_url, address=self_addr, is_self=True))

        lan_peers = lan_disc.peers() if lan_disc is not None else []
        with dynamic_peers_lock:
            extras = list(dynamic_peers)
        return merge_peers_tailscale_first(ts_peers, lan_peers, extras)

    taildrop_enabled = ts_identity is not None and bool(cfg.taildrop_clip_os or cfg.taildrop_clip_peers)

    def list_taildrop_peers() -> List[Peer]:
        if ts_identity is None or not taildrop_enabled:
            return []
        try:
            return ts_identity.discover_taildrop_peers(
                os_filters=cfg.taildrop_clip_os,
                explicit_peers=cfg.taildrop_clip_peers,
            )
        except Exception as exc:
            _log(f"tailscale taildrop peer discovery error: {exc}")
            return []

    engine = SyncEngine(
        backend=backend,
        device_name=current_name,
        list_peers=list_peers,
        push_peer=transport.push_clip,
        fetch_peer=transport.fetch_latest,
        list_taildrop_peers=list_taildrop_peers if taildrop_enabled else None,
        push_taildrop_peer=push_taildrop_clip if taildrop_enabled else None,
        is_paused=cfg.is_paused,
        is_held=cfg.is_held,
        is_offline=lambda peer: ts_identity is not None and ts_identity.is_offline(peer.address),
        max_bytes=cfg.max_bytes,
        log=_log,
    )

    server = MagicClipboardHTTPServer(
        (bind_ip, cfg.port),
        engine=engine,
        auth=auth,
        device_name=current_name,
        list_devices=list_peers,
        is_paused=cfg.is_paused,
        pairing=pairing,
        log=_log,
    )

    if cfg.tls:
        try:
            cert_path, key_path, _fp = ensure_tls_cert(cfg.config_dir)
            import ssl

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert_path), str(key_path))
            server.socket = context.wrap_socket(server.socket, server_side=True)
            _log(f"TLS enabled (cert={cert_path})")
        except Exception as exc:
            _log(f"TLS disabled: {exc}")
            cfg.tls = False

    if lan_disc is not None:
        lan_disc.start()

    watcher: Optional[WatcherLoop] = None
    if not no_watch:
        watcher = WatcherLoop(
            engine,
            poll_interval=cfg.poll_interval,
            wake_gap_seconds=cfg.wake_gap_seconds,
            log=_log,
        )
        watcher.start()

    def _shutdown(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    _log(
        f"listening on http://{bind_ip}:{cfg.port} "
        f"(device={current_name()}, auth={cfg.auth_mode}, backend={backend.name}, "
        f"lan_discovery={'on' if lan_disc else 'off'})"
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        if watcher:
            watcher.stop()
        if lan_disc:
            lan_disc.stop()
        server.server_close()
    return 0


def cmd_status(cfg: Config, target: Optional[str] = None) -> int:
    paused = cfg.is_paused()
    print(f"Sync state: {'paused' if paused else 'active'} (config: {cfg.config_dir})")
    try:
        status, _, body = _api_request(cfg, "GET", "/v1/health", target=target, timeout=5.0)
    except OSError as exc:
        print(f"Daemon:     offline ({exc})")
        return 1
    if status != 200:
        print(f"Daemon:     HTTP {status} ({body.decode('utf-8', errors='replace')})")
        return 1
    info = json.loads(body.decode("utf-8"))
    print(f"Daemon:     online ({info.get('name')} v{info.get('version')}, auth={info.get('auth')})")
    if info.get("has_clip"):
        age_s = max(0, int(time.time() - (info.get("last_at", 0) / 1000.0)))
        print(f"Last clip:  {info.get('last_kind')} from {info.get('last_from')} ({age_s}s ago)")
    else:
        print("Last clip:  none yet")
    return 0


def cmd_devices(cfg: Config, target: Optional[str] = None) -> int:
    try:
        status, _, body = _api_request(cfg, "GET", "/v1/devices", target=target, timeout=8.0)
    except OSError as exc:
        print(f"Error: cannot reach daemon ({exc})", file=sys.stderr)
        return 1
    if status != 200:
        print(f"Error: HTTP {status} ({body.decode('utf-8', errors='replace')})", file=sys.stderr)
        return 1
    payload = json.loads(body.decode("utf-8"))
    for dev in payload.get("devices") or []:
        tag = " (this device)" if dev.get("self") else ""
        print(f"- {dev.get('name')}  {dev.get('url')}  [{dev.get('os', 'unknown')}]{tag}")
    return 0


def cmd_pair(cfg: Config, *, ttl: int) -> int:
    body_bytes = json.dumps({"ttl": ttl}).encode("utf-8")
    try:
        status, _, body = _api_request(
            cfg,
            "POST",
            "/v1/pair/start",
            data=body_bytes,
            content_type="application/json; charset=utf-8",
            timeout=5.0,
        )
    except OSError as exc:
        print(
            f"Error: cannot reach local Magic Clipboard daemon ({exc}). "
            "Start it with `magic-clipboard serve --mode auto`.",
            file=sys.stderr,
        )
        return 1
    if status != 200:
        print(f"Error: HTTP {status} ({body.decode('utf-8', errors='replace')})", file=sys.stderr)
        return 1
    info = json.loads(body.decode("utf-8"))
    code = info["code"]
    lan_ip = detect_lan_ipv4() or "127.0.0.1"
    host_url = f"http://{lan_ip}:{cfg.port}"
    print(f"One-time pairing code:  {code}  (expires in {info['expires_in']}s, single-use)")
    print("On the other device on the same Wi-Fi, run:")
    print(f"  magic-clipboard join {code}")
    print(f"  (or explicitly: magic-clipboard join {code} --host {host_url})")
    return 0


def cmd_join(cfg: Config, *, code: str, host: Optional[str]) -> int:
    target_url: Optional[str] = None
    if host:
        target_url, _ = normalize_peer_url(host, cfg.port)
    else:
        found = scan_lan_peers(timeout=2.5, discovery_port=cfg.discovery_port)
        active = [p for p in found if p.pairing_active]
        candidates = active or found
        if not candidates:
            print(
                "Error: no Magic Clipboard peer found on local Wi-Fi.\n"
                "Pass --host http://<LAN-IP>:8488 or ensure `magic-clipboard serve --mode auto` is running on the host.",
                file=sys.stderr,
            )
            return 1
        target_url = candidates[0].base_url

    req_body = json.dumps({"code": code, "name": cfg.device_name, "port": cfg.port}).encode("utf-8")
    req = urllib.request.Request(
        f"{target_url.rstrip('/')}/v1/pair/claim",
        data=req_body,
        method="POST",
        headers={
            CLIP_HEADER: "1",
            "Content-Type": "application/json; charset=utf-8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            status = resp.status
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        err.close()
        print(f"Error: pairing rejected (HTTP {err.code}): {raw}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: cannot reach {target_url} ({exc})", file=sys.stderr)
        return 1

    if status != 200 or not payload.get("token"):
        print(f"Error: unexpected pairing response: {payload}", file=sys.stderr)
        return 1

    tok_path = save_token(cfg.config_dir, str(payload["token"]))
    fp = payload.get("fingerprint")
    if fp and target_url.startswith("http://"):
        target_url = target_url.replace("http://", "https://", 1)
    if fp:
        try:
            (cfg.config_dir / "fingerprints.json").write_text(
                json.dumps({target_url: fp}, indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            pass
    peers = list(cfg.peers)
    if target_url not in peers:
        peers.append(target_url)
    auth_mode = "both" if cfg.auth_mode in ("tailscale", "both") else "token"
    cfg_path = update_config_json(cfg.config_dir, {"auth_mode": auth_mode, "peers": peers, "lan_discovery": True})
    print(f"Paired with {payload.get('device', target_url)} ({target_url})")
    print(f"Saved 0600 bearer token -> {tok_path}")
    print(f"Updated config -> {cfg_path} (auth_mode={auth_mode})")
    return 0


def cmd_push(cfg: Config, *, text: Optional[str], file_path: Optional[str], target: Optional[str]) -> int:
    if text is not None:
        data = text.encode("utf-8")
        kind = "text"
        mime = "text/plain; charset=utf-8"
    elif file_path:
        data = Path(file_path).read_bytes()
        img_mime = detect_image_mime(data)
        if img_mime:
            kind, mime = "image", img_mime
        else:
            data.decode("utf-8")
            kind, mime = "text", "text/plain; charset=utf-8"
    else:
        data = sys.stdin.buffer.read()
        if not data:
            print("Error: nothing to push (pass --text, --file, or pipe stdin)", file=sys.stderr)
            return 1
        img_mime = detect_image_mime(data)
        if img_mime:
            kind, mime = "image", img_mime
        else:
            data.decode("utf-8")
            kind, mime = "text", "text/plain; charset=utf-8"

    path = "/v1/clip" if target else "/v1/clip/local"
    query = urllib.parse.urlencode({"kind": kind, "at": str(int(time.time() * 1000))})
    try:
        status, _, body = _api_request(
            cfg,
            "POST",
            f"{path}?{query}",
            data=data,
            content_type=mime,
            target=target,
            timeout=15.0,
        )
    except OSError as exc:
        print(f"Error: push failed ({exc})", file=sys.stderr)
        return 1
    if status != 200:
        print(f"Error: HTTP {status} ({body.decode('utf-8', errors='replace')})", file=sys.stderr)
        return 1
    info = json.loads(body.decode("utf-8"))
    print(f"Pushed {kind} ({len(data)} bytes): {info.get('status')}")
    return 0


def cmd_pull(cfg: Config, *, target: Optional[str], out_file: Optional[str]) -> int:
    try:
        status, headers, body = _api_request(cfg, "GET", "/v1/clip/latest", target=target, timeout=10.0)
    except OSError as exc:
        print(f"Error: pull failed ({exc})", file=sys.stderr)
        return 1
    if status == 204:
        print("No clipboard item available.", file=sys.stderr)
        return 1
    if status != 200:
        print(f"Error: HTTP {status} ({body.decode('utf-8', errors='replace')})", file=sys.stderr)
        return 1
    if out_file:
        Path(out_file).write_bytes(body)
        kind = headers.get("X-Clip-Kind", "data")
        print(f"Saved {kind} ({len(body)} bytes) to {out_file}")
    else:
        sys.stdout.buffer.write(body)
    return 0


def cmd_token(cfg: Config, *, rotate: bool, show_path: bool) -> int:
    if show_path:
        print(str(cfg.token_path))
        return 0
    tok = cfg.ensure_token(rotate=rotate)
    print(tok)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="magic-clipboard",
        description="The Magic Clipboard — universal clipboard for macOS, Linux, Windows, Android, and iOS.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config-dir", type=Path, help="Override config directory (default: ~/.config/magic-clipboard)")
    parser.add_argument("--port", type=int, help="HTTP port (default: 8488)")
    parser.add_argument("--bind", help="Bind IP address (default: Tailscale IP in tailscale mode, 0.0.0.0 in lan/auto mode)")
    parser.add_argument("--auth", choices=("tailscale", "token", "both"), help="Auth mode (default: tailscale)")
    parser.add_argument("--token", help="Explicit bearer token (overrides token file)")
    parser.add_argument("--name", help="Override local device name")

    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="Run the clipboard sync daemon")
    p_serve.add_argument(
        "--mode",
        choices=("auto", "tailscale", "lan"),
        help="Network mode: auto (Tailscale + shared Wi-Fi), tailscale (tailnet only), or lan (shared Wi-Fi + token)",
    )
    p_serve.add_argument("--peers", help="Comma-separated static peer URLs (for LAN / token mode)")
    p_serve.add_argument("--backend", choices=("auto", "macos", "wayland", "x11", "windows", "termux", "memory"), help="Clipboard backend")
    p_serve.add_argument("--poll-interval", type=float, help="Clipboard poll interval in seconds (default: 0.4)")
    p_serve.add_argument("--max-bytes", type=int, help="Maximum clip payload size in bytes (default: 16777216)")
    p_serve.add_argument("--no-watch", action="store_true", help="Serve HTTP API only without local clipboard polling")
    p_serve.add_argument("--no-lan-discovery", action="store_true", help="Disable UDP shared Wi-Fi auto-discovery")
    p_serve.add_argument("--skip-passwords", action="store_true", help="Skip items tagged by password managers")
    p_serve.add_argument("--allow-passwords", action="store_true", help="Allow items tagged by password managers")
    p_serve.add_argument("--tls", action="store_true", help="Enable TLS (self-signed cert) for LAN mode")

    p_status = sub.add_parser("status", help="Show local or remote daemon status")
    p_status.add_argument("--target", help="Optional peer URL/IP (default: local daemon)")

    p_devices = sub.add_parser("devices", help="List reachable devices in your mesh")
    p_devices.add_argument("--target", help="Optional peer URL/IP (default: local daemon)")

    p_pair = sub.add_parser("pair", help="Generate a 1-time 6-digit Wi-Fi pairing code")
    p_pair.add_argument("--ttl", type=int, default=180, help="Pairing code TTL in seconds (default: 180)")

    p_join = sub.add_parser("join", help="Pair with another device on shared Wi-Fi using its 6-digit code")
    p_join.add_argument("code", help="6-digit pairing code printed by `magic-clipboard pair`")
    p_join.add_argument("--host", help="Optional host IP/URL (auto-discovered over Wi-Fi if omitted)")

    p_push = sub.add_parser("push", help="Push text or an image file to your devices")
    p_push.add_argument("--text", help="Text string to push")
    p_push.add_argument("--file", dest="file_path", help="Text or PNG/JPEG file to push")
    p_push.add_argument("--target", help="Optional specific peer URL/IP (default: broadcast via local daemon)")

    p_pull = sub.add_parser("pull", help="Pull the latest synced clipboard item")
    p_pull.add_argument("--target", help="Optional peer URL/IP (default: local daemon)")
    p_pull.add_argument("--out", dest="out_file", help="Write output to a file instead of stdout")

    sub.add_parser("pause", help="Pause clipboard sync on this device")
    sub.add_parser("resume", help="Resume clipboard sync on this device")
    sub.add_parser("hold", help="Suppress outbound sync for 5 seconds (useful for automation scripts)")

    p_token = sub.add_parser("token", help="Show or rotate the 0600 LAN/mobile bearer token")
    p_token.add_argument("--rotate", action="store_true", help="Generate a brand-new bearer token")
    p_token.add_argument("--path", dest="show_path", action="store_true", help="Print the token file path only")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    cfg = load_config(args.config_dir)
    if args.port is not None:
        cfg.port = args.port
    if args.bind is not None:
        cfg.bind = args.bind
    if args.auth is not None:
        cfg.auth_mode = args.auth
    if args.token is not None:
        cfg.token = args.token
    if args.name is not None:
        cfg.device_name = args.name

    if args.command == "serve":
        if args.peers:
            cfg.peers = [p.strip() for p in args.peers.split(",") if p.strip()]
        if args.backend:
            cfg.backend = args.backend
        if args.poll_interval:
            cfg.poll_interval = args.poll_interval
        if args.max_bytes:
            cfg.max_bytes = args.max_bytes
        if args.no_lan_discovery:
            cfg.lan_discovery = False
        if args.skip_passwords:
            cfg.skip_passwords = True
        elif args.allow_passwords:
            cfg.skip_passwords = False
        if getattr(args, "tls", False):
            cfg.tls = True
        return cmd_serve(cfg, no_watch=args.no_watch, mode=args.mode)

    if args.command == "status":
        return cmd_status(cfg, target=args.target)
    if args.command == "devices":
        return cmd_devices(cfg, target=args.target)
    if args.command == "pair":
        return cmd_pair(cfg, ttl=args.ttl)
    if args.command == "join":
        return cmd_join(cfg, code=args.code, host=args.host)
    if args.command == "push":
        return cmd_push(cfg, text=args.text, file_path=args.file_path, target=args.target)
    if args.command == "pull":
        return cmd_pull(cfg, target=args.target, out_file=args.out_file)
    if args.command == "pause":
        cfg.set_paused(True)
        print(f"Magic Clipboard paused on {cfg.device_name}")
        return 0
    if args.command == "resume":
        cfg.set_paused(False)
        print(f"Magic Clipboard resumed on {cfg.device_name}")
        return 0
    if args.command == "hold":
        cfg.touch_hold()
        print(f"Holding outbound sync for {int(cfg.hold_seconds)}s on {cfg.device_name}")
        return 0
    if args.command == "token":
        return cmd_token(cfg, rotate=args.rotate, show_path=args.show_path)

    parser.print_help()
    return 2
