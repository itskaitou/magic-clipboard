"""Configuration, paths, and token management for The Magic Clipboard."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import subprocess
import secrets
import socket
import stat
import time
from pathlib import Path
from typing import List, Optional

DEFAULT_PORT = 8488
DEFAULT_MAX_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_ALLOWED_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
DEFAULT_POLL_INTERVAL = 0.4
DEFAULT_HOLD_SECONDS = 5.0
DEFAULT_WAKE_GAP_SECONDS = 30.0
DEFAULT_AUTH_MODE = "tailscale"  # "tailscale" | "token" | "both"


def default_config_dir() -> Path:
    """Return the user's Magic Clipboard config directory."""
    env_dir = os.environ.get("MAGIC_CLIPBOARD_CONFIG_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "magic-clipboard"
    return Path.home() / ".config" / "magic-clipboard"


def default_device_name() -> str:
    """Return a clean short hostname for this device."""
    env_name = os.environ.get("MAGIC_CLIPBOARD_NAME")
    if env_name:
        return env_name.strip()
    return socket.gethostname().split(".")[0] or "device"


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclasses.dataclass
class Config:
    """Runtime configuration for a Magic Clipboard node."""

    port: int = DEFAULT_PORT
    bind: Optional[str] = None
    auth_mode: str = DEFAULT_AUTH_MODE
    device_name: str = dataclasses.field(default_factory=default_device_name)
    config_dir: Path = dataclasses.field(default_factory=default_config_dir)
    peers: List[str] = dataclasses.field(default_factory=list)
    max_bytes: int = DEFAULT_MAX_BYTES
    poll_interval: float = DEFAULT_POLL_INTERVAL
    hold_seconds: float = DEFAULT_HOLD_SECONDS
    wake_gap_seconds: float = DEFAULT_WAKE_GAP_SECONDS
    token: Optional[str] = None
    backend: str = "auto"
    extra_skip_types: List[str] = dataclasses.field(default_factory=list)
    extra_hold_paths: List[Path] = dataclasses.field(default_factory=list)
    # Optional Taildrop clipboard push targets (e.g. mobile peers watching clip-auto-* files)
    taildrop_clip_os: List[str] = dataclasses.field(default_factory=list)
    taildrop_clip_peers: List[str] = dataclasses.field(default_factory=list)
    # Shared Wi-Fi / LAN discovery settings
    lan_discovery: bool = True
    discovery_port: int = 8489
    # Optional TLS for LAN mode (auto-generates a self-signed cert)
    tls: bool = False
    # None = auto (allow over encrypted Tailscale, skip over plain-HTTP Wi-Fi)
    skip_passwords: Optional[bool] = None

    def effective_skip_passwords(self) -> bool:
        if self.skip_passwords is not None:
            return self.skip_passwords
        return self.auth_mode != "tailscale"

    @property
    def token_path(self) -> Path:
        return self.config_dir / "token"

    @property
    def config_path(self) -> Path:
        return self.config_dir / "config.json"

    @property
    def pause_path(self) -> Path:
        return self.config_dir / "paused"

    @property
    def cert_path(self) -> Path:
        return self.config_dir / "server.crt"

    @property
    def key_path(self) -> Path:
        return self.config_dir / "server.key"

    @property
    def fingerprint_path(self) -> Path:
        return self.config_dir / "server.fingerprint"

    @property
    def hold_path(self) -> Path:
        return self.config_dir / "hold"

    def is_paused(self) -> bool:
        return self.pause_path.exists()

    def is_held(self, now: Optional[float] = None) -> bool:
        current = time.time() if now is None else now
        for candidate in (self.hold_path, *self.extra_hold_paths):
            try:
                mtime = candidate.stat().st_mtime
            except OSError:
                continue
            if 0.0 <= (current - mtime) <= self.hold_seconds:
                return True
        return False

    def set_paused(self, paused: bool) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        if paused:
            self.pause_path.touch()
        else:
            try:
                self.pause_path.unlink()
            except FileNotFoundError:
                pass

    def touch_hold(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.hold_path.touch()

    def load_token(self) -> Optional[str]:
        """Return explicit token, environment token, or token read from disk."""
        if self.token:
            return self.token.strip()
        env_tok = os.environ.get("MAGIC_CLIPBOARD_TOKEN")
        if env_tok:
            return env_tok.strip()
        try:
            text = self.token_path.read_text(encoding="utf-8").strip()
            return text or None
        except OSError:
            return None

    def ensure_token(self, rotate: bool = False) -> str:
        """Read existing bearer token or generate a new 0600 token file."""
        if not rotate:
            existing = self.load_token()
            if existing:
                return existing
        new_token = secrets.token_urlsafe(32)
        save_token(self.config_dir, new_token)
        self.token = new_token
        return new_token


def load_config(config_dir: Optional[Path] = None) -> Config:
    """Load config from ~/.config/magic-clipboard/config.json plus env overrides."""
    cfg = Config(config_dir=config_dir or default_config_dir())
    if cfg.config_path.exists():
        try:
            raw = json.loads(cfg.config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if isinstance(raw, dict):
            if isinstance(raw.get("port"), int) and 1 <= raw["port"] <= 65535:
                cfg.port = raw["port"]
            if isinstance(raw.get("bind"), str) and raw["bind"].strip():
                cfg.bind = raw["bind"].strip()
            if raw.get("auth_mode") in ("tailscale", "token", "both"):
                cfg.auth_mode = raw["auth_mode"]
            if isinstance(raw.get("device_name"), str) and raw["device_name"].strip():
                cfg.device_name = raw["device_name"].strip()
            if isinstance(raw.get("peers"), list):
                cfg.peers = [str(p).strip() for p in raw["peers"] if str(p).strip()]
            max_clip = raw.get("max_clip_bytes", raw.get("max_bytes"))
            if isinstance(max_clip, int) and 1024 <= max_clip <= MAX_ALLOWED_BYTES:
                cfg.max_bytes = max_clip
            if isinstance(raw.get("poll_interval"), (int, float)) and raw["poll_interval"] >= 0.1:
                cfg.poll_interval = float(raw["poll_interval"])
            if isinstance(raw.get("hold_seconds"), (int, float)) and raw["hold_seconds"] >= 0.5:
                cfg.hold_seconds = float(raw["hold_seconds"])
            if isinstance(raw.get("backend"), str) and raw["backend"].strip():
                cfg.backend = raw["backend"].strip()
            if isinstance(raw.get("extra_skip_types"), list):
                cfg.extra_skip_types = [str(t).strip() for t in raw["extra_skip_types"] if str(t).strip()]
            if isinstance(raw.get("extra_hold_paths"), list):
                cfg.extra_hold_paths = [
                    Path(str(p).strip()).expanduser()
                    for p in raw["extra_hold_paths"]
                    if str(p).strip()
                ]
            if isinstance(raw.get("taildrop_clip_os"), list):
                cfg.taildrop_clip_os = [
                    str(v).strip().lower()
                    for v in raw["taildrop_clip_os"]
                    if str(v).strip()
                ]
            if isinstance(raw.get("taildrop_clip_peers"), list):
                cfg.taildrop_clip_peers = [
                    str(v).strip()
                    for v in raw["taildrop_clip_peers"]
                    if str(v).strip()
                ]
            if isinstance(raw.get("lan_discovery"), bool):
                cfg.lan_discovery = raw["lan_discovery"]
            if isinstance(raw.get("discovery_port"), int) and 1 <= raw["discovery_port"] <= 65535:
                cfg.discovery_port = raw["discovery_port"]
            if isinstance(raw.get("skip_passwords"), bool):
                cfg.skip_passwords = raw["skip_passwords"]

    if os.environ.get("MAGIC_CLIPBOARD_PORT"):
        try:
            port = int(os.environ["MAGIC_CLIPBOARD_PORT"])
            if 1 <= port <= 65535:
                cfg.port = port
        except ValueError:
            pass
    if os.environ.get("MAGIC_CLIPBOARD_BIND"):
        cfg.bind = os.environ["MAGIC_CLIPBOARD_BIND"].strip() or None
    if os.environ.get("MAGIC_CLIPBOARD_AUTH") in ("tailscale", "token", "both"):
        cfg.auth_mode = os.environ["MAGIC_CLIPBOARD_AUTH"]
    if os.environ.get("MAGIC_CLIPBOARD_PEERS"):
        cfg.peers = [
            p.strip()
            for p in os.environ["MAGIC_CLIPBOARD_PEERS"].split(",")
            if p.strip()
        ]
    if _env_truthy("MAGIC_CLIPBOARD_NO_LAN_DISCOVERY"):
        cfg.lan_discovery = False
    if os.environ.get("MAGIC_CLIPBOARD_TAILDROP_CLIP_OS"):
        cfg.taildrop_clip_os = [
            v.strip().lower()
            for v in os.environ["MAGIC_CLIPBOARD_TAILDROP_CLIP_OS"].split(",")
            if v.strip()
        ]
    if os.environ.get("MAGIC_CLIPBOARD_TAILDROP_CLIP_PEERS"):
        cfg.taildrop_clip_peers = [
            v.strip()
            for v in os.environ["MAGIC_CLIPBOARD_TAILDROP_CLIP_PEERS"].split(",")
            if v.strip()
        ]
    return cfg


def save_token(config_dir: Path, token: str) -> Path:
    """Persist a bearer token with strict 0600 permissions."""
    # Refuse to write through a symlinked or foreign-owned config directory.
    if config_dir.exists() or config_dir.is_symlink():
        if config_dir.is_symlink():
            raise ValueError("config directory must not be a symlink")
        if hasattr(os, "getuid"):
            try:
                if os.stat(config_dir).st_uid != os.getuid():
                    raise ValueError("config directory must be owned by the current user")
            except OSError:
                pass
    config_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(config_dir, 0o700)
    except OSError:
        pass
    token_path = config_dir / "token"
    if token_path.is_symlink():
        raise ValueError("token file must not be a symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(token_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token.strip() + "\n")
    finally:
        try:
            os.chmod(token_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    return token_path


def update_config_json(config_dir: Path, updates: dict) -> Path:
    """Merge [updates] into ~/.config/magic-clipboard/config.json cleanly."""
    config_dir.mkdir(parents=True, exist_ok=True)
    path = config_dir / "config.json"
    existing: dict = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}
    existing.update(updates)
    path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return path
def ensure_tls_cert(config_dir: Path) -> tuple[Path, Path, str]:
    """Generate a self-signed cert if missing; return (cert, key, sha256 fingerprint)."""
    config_dir.mkdir(parents=True, exist_ok=True)
    cert_path = config_dir / "server.crt"
    key_path = config_dir / "server.key"
    fp_path = config_dir / "server.fingerprint"
    if cert_path.exists() and key_path.exists() and fp_path.exists():
        return cert_path, key_path, fp_path.read_text(encoding="utf-8").strip()
    # Generate with openssl
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "3650", "-subj", "/CN=magic-clipboard",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    # Fingerprint (SHA-256 of DER)
    out = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-outform", "DER"],
        check=True, capture_output=True,
    )
    fp = hashlib.sha256(out.stdout).hexdigest()
    fp_path.write_text(fp + "\n", encoding="utf-8")
    try:
        os.chmod(fp_path, 0o600)
    except OSError:
        pass
    return cert_path, key_path, fp
