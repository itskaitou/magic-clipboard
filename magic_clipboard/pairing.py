"""One-time 6-digit pairing flow (`magic-clipboard pair` / `magic-clipboard join CODE`) for shared Wi-Fi peers.

Security properties:
- Cryptographically random 6-digit code (`secrets.randbelow(1_000_000)`)
- Short TTL (default 180 seconds)
- Strictly single-use (immediately invalidated upon claim)
- Rate-limited & brute-force locked (locks out and destroys active code after 5 bad guesses)
- Constant-time code comparison (`hmac.compare_digest`)
"""

from __future__ import annotations

import dataclasses
import hmac
import re
import secrets
import threading
import time
from typing import Callable, Dict, Optional, Tuple

from .config import normalize_fingerprint

DEFAULT_PAIR_TTL = 180.0
MAX_FAILED_ATTEMPTS = 5
PER_IP_COOLDOWN_S = 1.0


def normalize_pair_code(raw: str) -> str:
    """Strip dashes/spaces from a human-entered 6-digit code."""
    digits = re.sub(r"[\s-]+", "", (raw or "").strip())
    if not re.fullmatch(r"\d{6}", digits):
        raise ValueError("pairing code must be 6 digits (e.g. 482-915)")
    return digits


def format_pair_code(digits: str) -> str:
    return f"{digits[:3]}-{digits[3:]}"


@dataclasses.dataclass
class PairingSession:
    code: str
    created_at: float
    expires_at: float
    failed_attempts: int = 0
    claimed: bool = False


class PairingManager:
    """Manages a single active one-time pairing session with brute-force protection."""

    def __init__(
        self,
        *,
        ensure_token: Callable[[], str],
        device_name: Callable[[], str],
        cert_fingerprint: Optional[Callable[[], Optional[str]]] = None,
        on_peer_joined: Optional[Callable[[str, str, int, bool, Optional[str]], None]] = None,
        ttl_seconds: float = DEFAULT_PAIR_TTL,
        max_failures: int = MAX_FAILED_ATTEMPTS,
        per_ip_cooldown_s: float = PER_IP_COOLDOWN_S,
        now: Callable[[], float] = time.time,
        log: Callable[[str], None] = lambda _msg: None,
    ) -> None:
        self._ensure_token = ensure_token
        self._device_name = device_name
        self._cert_fingerprint = cert_fingerprint
        self._on_peer_joined = on_peer_joined
        self._ttl_seconds = ttl_seconds
        self._max_failures = max_failures
        self._per_ip_cooldown_s = per_ip_cooldown_s
        self._now = now
        self._log = log

        self._lock = threading.Lock()
        self._session: Optional[PairingSession] = None
        self._ip_last_fail: Dict[str, float] = {}

    def is_active(self) -> bool:
        with self._lock:
            return self._active_locked() is not None

    def _active_locked(self) -> Optional[PairingSession]:
        sess = self._session
        if sess is None:
            return None
        if sess.claimed or self._now() >= sess.expires_at:
            self._session = None
            return None
        return sess

    def start(self, ttl_seconds: Optional[float] = None) -> dict:
        """Create a fresh single-use 6-digit pairing session (replaces any prior session)."""
        ttl = max(15.0, min(600.0, float(ttl_seconds or self._ttl_seconds)))
        ts = self._now()
        code = f"{secrets.randbelow(1_000_000):06d}"
        with self._lock:
            self._session = PairingSession(code=code, created_at=ts, expires_at=ts + ttl)
            self._ip_last_fail.clear()
        self._log(f"pairing code created (valid for {int(ttl)}s, single-use)")
        return {
            "code": format_pair_code(code),
            "digits": code,
            "expires_in": int(ttl),
            "expires_at": int((ts + ttl) * 1000),
            "device": self._device_name(),
            "fingerprint": (self._cert_fingerprint() if self._cert_fingerprint else None),
        }

    def cancel(self) -> None:
        with self._lock:
            self._session = None

    def claim(
        self,
        raw_code: str,
        *,
        client_ip: str,
        peer_name: Optional[str] = None,
        peer_port: Optional[int] = None,
        peer_tls: bool = False,
        peer_fingerprint: Optional[str] = None,
    ) -> Tuple[bool, int, dict]:
        """Validate a 1-time code and return (ok, http_status, json_payload)."""
        ts = self._now()
        with self._lock:
            last_fail = self._ip_last_fail.get(client_ip, 0.0)
            if self._per_ip_cooldown_s > 0 and (ts - last_fail) < self._per_ip_cooldown_s:
                return False, 429, {"error": "too many pairing attempts; slow down"}

            sess = self._active_locked()
            if sess is None:
                return (
                    False,
                    404,
                    {"error": "no active pairing session (run `magic-clipboard pair` on the host first)"},
                )

            try:
                supplied = normalize_pair_code(raw_code)
            except ValueError as exc:
                self._ip_last_fail[client_ip] = ts
                sess.failed_attempts += 1
                if sess.failed_attempts >= self._max_failures:
                    self._session = None
                    self._log("pairing session locked out after repeated invalid codes")
                    return False, 429, {"error": "pairing code invalidated after too many failed attempts"}
                return False, 400, {"error": str(exc)}

            if not hmac.compare_digest(supplied, sess.code):
                self._ip_last_fail[client_ip] = ts
                sess.failed_attempts += 1
                if sess.failed_attempts >= self._max_failures:
                    self._session = None
                    self._log("pairing session locked out after repeated wrong guesses")
                    return False, 429, {"error": "pairing code invalidated after too many failed attempts"}
                return False, 403, {"error": "incorrect pairing code"}

            # Single-use: burn the session immediately before minting/returning the token
            sess.claimed = True
            self._session = None

        token = self._ensure_token()
        clean_peer = (peer_name or client_ip).strip()[:64] or client_ip
        clean_fp = normalize_fingerprint(peer_fingerprint) if peer_tls else None
        if self._on_peer_joined and peer_port and 1 <= peer_port <= 65535:
            try:
                self._on_peer_joined(clean_peer, client_ip, peer_port, bool(peer_tls), clean_fp)
            except Exception:
                pass
        self._log(f"pairing succeeded with {clean_peer} ({client_ip})")
        return (
            True,
            200,
            {
                "status": "paired",
                "token": token,
                "device": self._device_name(),
                "fingerprint": (self._cert_fingerprint() if self._cert_fingerprint else None),
            },
        )
