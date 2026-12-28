"""Core Magic Clipboard sync state, loop prevention, wake catch-up, and peer fan-out."""

from __future__ import annotations

import dataclasses
import hashlib
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, List, Optional

from .backends import ClipboardBackend, ClipboardSnapshot
from .transport import Peer


@dataclasses.dataclass(frozen=True)
class ClipItem:
    """In-memory representation of the latest synced clipboard item."""

    kind: str  # "text" | "image"
    mime: str
    data: bytes
    at_ms: int
    origin: str
    sha256: str

    def to_snapshot(self) -> ClipboardSnapshot:
        return ClipboardSnapshot(kind=self.kind, mime=self.mime, data=self.data)


def clip_digest(kind: str, data: bytes) -> str:
    return hashlib.sha256(kind.encode("ascii") + b"\x00" + data).hexdigest()


class SyncEngine:
    """Manages clipboard state, loop prevention, multi-peer fan-out, and wake catch-up.

    All clipboard data is kept strictly in memory — never written to disk.
    """

    def __init__(
        self,
        backend: ClipboardBackend,
        device_name: Callable[[], str],
        list_peers: Callable[[], List[Peer]],
        push_peer: Callable[[Peer, str, str, bytes, int, str], dict],
        fetch_peer: Callable[[Peer], Optional[dict]],
        *,
        list_taildrop_peers: Optional[Callable[[], List[Peer]]] = None,
        push_taildrop_peer: Optional[Callable[[Peer, str, str, bytes, int, str], dict]] = None,
        is_paused: Callable[[], bool] = lambda: False,
        is_held: Callable[[], bool] = lambda: False,
        is_offline: Callable[[Peer], bool] = lambda _peer: False,
        max_bytes: int = 16 * 1024 * 1024,
        local_image_echo_s: float = 3.0,
        remote_image_echo_s: float = 10.0,
        now: Callable[[], float] = time.time,
        spawn: Optional[Callable[[Callable[[], None]], None]] = None,
        log: Callable[[str], None] = lambda _msg: None,
    ) -> None:
        self._backend = backend
        self._device_name = device_name
        self._list_peers = list_peers
        self._push_peer = push_peer
        self._fetch_peer = fetch_peer
        self._list_taildrop_peers = list_taildrop_peers
        self._push_taildrop_peer = push_taildrop_peer
        self._is_paused = is_paused
        self._is_held = is_held
        self._is_offline = is_offline
        self.max_bytes = max_bytes
        self._local_image_echo_s = local_image_echo_s
        self._remote_image_echo_s = remote_image_echo_s
        self._now = now
        self._spawn = spawn or (lambda fn: threading.Thread(target=fn, daemon=True).start())
        self._log = log

        self._lock = threading.Lock()
        self._changed = threading.Condition(self._lock)
        self._last: Optional[ClipItem] = None
        self._last_applied_s: float = 0.0
        self._recent_hashes: dict[str, float] = {}
        self._last_change_token: Optional[str] = None
        self._last_skip_reason: Optional[str] = None

    def latest(self) -> Optional[ClipItem]:
        with self._lock:
            return self._last

    def _remember_hash(self, digest: str, ts: float) -> None:
        self._recent_hashes[digest] = ts
        if len(self._recent_hashes) > 64:
            cutoff = ts - 300.0
            self._recent_hashes = {k: v for k, v in self._recent_hashes.items() if v >= cutoff}

    def receive_remote(
        self,
        snapshot: ClipboardSnapshot,
        *,
        at_ms: int,
        origin: str,
        relay: bool = False,
    ) -> str:
        """Accept a clip pushed by another device.

        Returns one of: 'taken', 'same', 'old', 'echo', 'paused'.
        """
        if self._is_paused():
            return "paused"
        snapshot.validate(self.max_bytes)

        digest = clip_digest(snapshot.kind, snapshot.data)
        now_s = self._now()
        effective_at = at_ms if at_ms > 0 else int(now_s * 1000)

        with self._lock:
            if self._last and self._last.sha256 == digest:
                return "same"
            if self._last and effective_at <= self._last.at_ms:
                return "old"
            # Guard against a mobile/polling device (relay=True) re-encoding an image we just sent
            # and echoing it back. Desktop peers already suppress echoes locally via change_token + sha256.
            if (
                relay
                and snapshot.kind == "image"
                and self._last
                and self._last.kind == "image"
                and self._last.origin == self._device_name()
                and (now_s - (self._last.at_ms / 1000.0)) < self._remote_image_echo_s
            ):
                self._log(f"ignored re-encoded image echo from {origin} ({len(snapshot.data)} bytes)")
                return "echo"

            item = ClipItem(
                kind=snapshot.kind,
                mime=snapshot.mime,
                data=snapshot.data,
                at_ms=effective_at,
                origin=origin,
                sha256=digest,
            )
            self._last = item
            self._last_applied_s = now_s
            self._remember_hash(digest, now_s)
            self._changed.notify_all()

        self._backend.write(snapshot)
        with self._lock:
            # Refresh backend change token so the watcher does not re-read our own write.
            self._last_change_token = self._backend.change_token()

        self._log(
            f"applied {snapshot.kind} ({len(snapshot.data)} bytes) from {origin}"
            + (" [relaying]" if relay else "")
        )
        if relay:
            self._spawn(lambda: self.broadcast(item, exclude_origin=origin))
        return "taken"

    def handle_local(
        self,
        snapshot: ClipboardSnapshot,
        *,
        force: bool = False,
        write_local: bool = False,
    ) -> str:
        """Record a local clipboard change and fan it out to peers.

        When [write_local] is True (e.g. explicit CLI `magic-clipboard push` via POST /v1/clip/local),
        also writes [snapshot] to the local OS clipboard and refreshes change_token so the
        watcher loop never rebounds the stale previous local clipboard over the pushed item.

        Returns one of: 'sent', 'same', 'echo', 'paused', 'held'.
        """
        if self._is_paused():
            return "paused"
        if not force and self._is_held():
            return "held"
        snapshot.validate(self.max_bytes)

        digest = clip_digest(snapshot.kind, snapshot.data)
        now_s = self._now()
        me = self._device_name()

        with self._lock:
            if self._last and self._last.sha256 == digest:
                return "same"
            # An incoming image written to the local clipboard can be re-encoded by the OS
            # (e.g. PNG -> TIFF -> PNG), producing different bytes milliseconds later.
            if (
                not force
                and snapshot.kind == "image"
                and self._last
                and self._last.kind == "image"
                and self._last.origin != me
                and (now_s - self._last_applied_s) < self._local_image_echo_s
            ):
                return "echo"

            now_ms = int(now_s * 1000)
            if self._last and now_ms <= self._last.at_ms:
                now_ms = self._last.at_ms + 1

            item = ClipItem(
                kind=snapshot.kind,
                mime=snapshot.mime,
                data=snapshot.data,
                at_ms=now_ms,
                origin=me,
                sha256=digest,
            )
            self._last = item
            self._remember_hash(digest, now_s)
            self._changed.notify_all()

        if write_local:
            self._backend.write(snapshot)
            with self._lock:
                self._last_change_token = self._backend.change_token()

        self._log(f"broadcasting local {snapshot.kind} ({len(snapshot.data)} bytes)")
        self._spawn(lambda: self.broadcast(item))
        return "sent"

    def broadcast(self, item: ClipItem, exclude_origin: Optional[str] = None) -> int:
        """Push [item] to every online HTTP and optional Taildrop peer except self and [exclude_origin]."""
        exclude_lower = exclude_origin.lower() if exclude_origin else None
        http_peers: List[Peer] = []
        try:
            http_peers = [
                p
                for p in self._list_peers()
                if not p.is_self
                and getattr(p, "trusted", True)
                and (not exclude_lower or p.name.lower() != exclude_lower)
            ]
        except Exception as exc:
            self._log(f"peer discovery failed: {exc}")

        http_names = {p.name.lower() for p in http_peers}
        taildrop_peers: List[Peer] = []
        if self._list_taildrop_peers is not None and self._push_taildrop_peer is not None:
            try:
                taildrop_peers = [
                    p
                    for p in self._list_taildrop_peers()
                    if not p.is_self
                    and p.name.lower() not in http_names
                    and (not exclude_lower or p.name.lower() != exclude_lower)
                ]
            except Exception as exc:
                self._log(f"taildrop peer discovery failed: {exc}")

        targets: List[tuple[str, Peer]] = [
            *(("http", p) for p in http_peers),
            *(("taildrop", p) for p in taildrop_peers),
        ]
        if not targets:
            return 0

        def send_one(entry: tuple[str, Peer]) -> bool:
            mode, peer = entry
            try:
                if mode == "taildrop" and self._push_taildrop_peer is not None:
                    self._push_taildrop_peer(peer, item.kind, item.mime, item.data, item.at_ms, item.origin)
                else:
                    self._push_peer(peer, item.kind, item.mime, item.data, item.at_ms, item.origin)
                return True
            except Exception as exc:
                # An HTTP error means the peer answered, so only connection failures can be "offline".
                if not isinstance(exc, urllib.error.HTTPError) and self._is_offline(peer):
                    self._log(f"clip not sent to {peer.name} ({peer.base_url}): device is offline")
                else:
                    self._log(f"{mode} push to {peer.name} ({peer.base_url}) failed: {exc}")
                return False

        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            results = list(pool.map(send_one, targets))
        return sum(1 for ok in results if ok)

    def wait_next(
        self,
        after_ms: int,
        timeout_s: float = 50.0,
        *,
        exclude_origin: Optional[str] = None,
    ) -> Optional[ClipItem]:
        """Long-poll for a clip newer than [after_ms], excluding [exclude_origin] (defaults to self)."""
        if self._is_paused():
            return None
        excluded = self._device_name() if exclude_origin is None else exclude_origin
        excluded_lower = excluded.lower() if excluded else ""

        def ready() -> bool:
            if self._is_paused() or not self._last or self._last.at_ms <= after_ms:
                return False
            if excluded_lower and self._last.origin.lower() == excluded_lower:
                return False
            return True

        with self._changed:
            self._changed.wait_for(ready, timeout=timeout_s)
            return self._last if ready() else None

    def catch_up(self) -> Optional[str]:
        """Pull the newest clip from awake peers (used on startup and after sleep)."""
        if self._is_paused():
            return None
        try:
            peers = [p for p in self._list_peers() if not p.is_self and getattr(p, "trusted", True)]
        except Exception as exc:
            self._log(f"catch-up peer discovery failed: {exc}")
            return None
        if not peers:
            return None

        def fetch_one(peer: Peer) -> Optional[dict]:
            try:
                return self._fetch_peer(peer)
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=min(8, len(peers))) as pool:
            found = [
                c
                for c in pool.map(fetch_one, peers)
                if c and c.get("kind") in ("text", "image") and c.get("data")
            ]
        if not found:
            return None

        best = max(found, key=lambda c: int(c.get("at") or 0))
        if best.get("from") == self._device_name():
            return None

        snap = ClipboardSnapshot(
            kind=best["kind"],
            mime=best.get("mime") or ("text/plain; charset=utf-8" if best["kind"] == "text" else "image/png"),
            data=best["data"],
        )
        return self.receive_remote(
            snap,
            at_ms=int(best.get("at") or 0),
            origin=best.get("from") or "peer",
            relay=False,
        )

    def poll_once(self) -> Optional[str]:
        """Inspect the local clipboard once and broadcast if it changed."""
        if self._is_paused():
            return "paused"

        token = self._backend.change_token()
        with self._lock:
            if token is not None and token == self._last_change_token:
                return None
            self._last_change_token = token

        snapshot, skip_reason = self._backend.read(self.max_bytes)
        if skip_reason:
            with self._lock:
                should_log = token is not None or skip_reason != self._last_skip_reason
                self._last_skip_reason = skip_reason
            if should_log:
                self._log(skip_reason)
            return "skipped"
        with self._lock:
            self._last_skip_reason = None
        if snapshot is None:
            return None
        return self.handle_local(snapshot)

    def seed_initial_clipboard(self) -> None:
        """Record whatever is already on the clipboard at startup so we don't blast stale items."""
        token = self._backend.change_token()
        snapshot, skip_reason = self._backend.read(self.max_bytes)
        with self._lock:
            self._last_change_token = token
            self._last_skip_reason = skip_reason
            if snapshot is not None:
                digest = clip_digest(snapshot.kind, snapshot.data)
                now_s = self._now()
                self._last = ClipItem(
                    kind=snapshot.kind,
                    mime=snapshot.mime,
                    data=snapshot.data,
                    at_ms=int(now_s * 1000),
                    origin=self._device_name(),
                    sha256=digest,
                )
                self._remember_hash(digest, now_s)
