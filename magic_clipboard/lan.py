"""Pure-stdlib shared Wi-Fi / LAN auto-discovery via UDP multicast + broadcast beacons.

Zero third-party dependencies. Announces ONLY public discovery metadata (device name, HTTP port,
OS, node ID, capabilities) — never transmits tokens, clipboard contents, or private paths.
"""

from __future__ import annotations

import dataclasses
import json
import platform
import secrets
import socket
import struct
import threading
import time
from typing import Callable, Dict, List, Optional

from .transport import Peer

DEFAULT_DISCOVERY_GROUP = "239.255.84.88"
DEFAULT_DISCOVERY_PORT = 8489
DEFAULT_BEACON_INTERVAL = 3.0
DEFAULT_PEER_TTL = 15.0
PROTOCOL_TAG = "magic-clipboard-lan-v1"


def detect_lan_ipv4() -> Optional[str]:
    """Return this machine's best non-loopback, non-Tailscale LAN IPv4 address (or fallback)."""
    # Try routing table probe toward a public/LAN destination (no packet is sent over UDP connect)
    for target in (("192.0.2.1", 80), ("1.1.1.1", 80), ("10.255.255.255", 1)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(target)
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("100."):
                return ip
        except OSError:
            pass
        finally:
            sock.close()

    # Fallback via hostname lookup
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("100."):
                return ip
    except OSError:
        pass
    return None


@dataclasses.dataclass
class DiscoveredLanPeer:
    """A peer discovered on the local Wi-Fi / LAN."""

    node_id: str
    name: str
    address: str
    port: int
    os: str
    pairing_active: bool
    capabilities: List[str]
    last_seen: float
    tls: bool = False
    # Legacy/display only: UDP beacons are unauthenticated and this value is NEVER trusted for pinning.
    fingerprint: Optional[str] = None

    @property
    def base_url(self) -> str:
        scheme = "https" if self.tls else "http"
        return f"{scheme}://{self.address}:{self.port}"

    def to_peer(self) -> Peer:
        # Pinned fingerprints must come from persisted pairing config, never from UDP beacons.
        return Peer(
            name=self.name,
            base_url=self.base_url,
            address=self.address,
            os=self.os,
            is_self=False,
            trusted=False,
            tls=self.tls,
            cert_fingerprint=None,
        )


def encode_beacon(
    *,
    node_id: str,
    name: str,
    port: int,
    os_name: str,
    capabilities: List[str],
    pairing_active: bool = False,
    tls: bool = False,
    fingerprint: Optional[str] = None,
) -> bytes:
    payload = {
        "proto": PROTOCOL_TAG,
        "id": node_id,
        "name": name,
        "port": int(port),
        "os": os_name,
        "caps": list(capabilities),
        "pair": bool(pairing_active),
        "tls": bool(tls),
    }
    # Deliberately do not broadcast [fingerprint]: unauthenticated UDP beacons must not be used for pinning.
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def decode_beacon(raw: bytes, sender_ip: str, now: float) -> Optional[DiscoveredLanPeer]:
    if not raw or len(raw) > 2048:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(obj, dict) or obj.get("proto") != PROTOCOL_TAG:
        return None
    node_id = str(obj.get("id") or "").strip()
    name = str(obj.get("name") or "").strip()
    port = obj.get("port")
    if not node_id or not name or not isinstance(port, int) or not (1 <= port <= 65535):
        return None
    caps = obj.get("caps") if isinstance(obj.get("caps"), list) else []
    fp = obj.get("fp")
    if not isinstance(fp, str):
        fp = None
    return DiscoveredLanPeer(
        node_id=node_id[:64],
        name=name[:64],
        address=sender_ip,
        port=port,
        os=str(obj.get("os") or "unknown")[:32],
        pairing_active=bool(obj.get("pair")),
        capabilities=[str(c)[:24] for c in caps[:12]],
        last_seen=now,
        tls=bool(obj.get("tls")),
        fingerprint=fp,
    )


def merge_peers_tailscale_first(
    tailscale_peers: List[Peer],
    lan_peers: List[Peer],
    static_peers: List[Peer],
) -> List[Peer]:
    """Merge Tailscale, paired/static, and LAN peers while keeping trusted peers ahead of unpaired beacons."""
    result: List[Peer] = []
    seen_urls: set[str] = set()
    seen_names: set[str] = set()

    for p in tailscale_peers:
        result.append(p)
        seen_urls.add(p.base_url)
        seen_names.add(p.name.lower())

    for p in static_peers:
        if p.base_url in seen_urls:
            continue
        result.append(p)
        seen_urls.add(p.base_url)
        seen_names.add(p.name.lower())

    for p in lan_peers:
        if p.base_url in seen_urls or p.name.lower() in seen_names:
            continue
        result.append(p)
        seen_urls.add(p.base_url)
        seen_names.add(p.name.lower())
    return result


class LanDiscovery:
    """Announces this Magic Clipboard node on shared Wi-Fi/LAN and listens for sibling nodes."""

    def __init__(
        self,
        *,
        device_name: Callable[[], str],
        http_port: int,
        capabilities: Callable[[], List[str]] = lambda: ["clip", "pair"],
        is_pairing_active: Callable[[], bool] = lambda: False,
        tls: bool = False,
        fingerprint: Optional[str] = None,
        group: str = DEFAULT_DISCOVERY_GROUP,
        discovery_port: int = DEFAULT_DISCOVERY_PORT,
        beacon_interval: float = DEFAULT_BEACON_INTERVAL,
        peer_ttl: float = DEFAULT_PEER_TTL,
        node_id: Optional[str] = None,
        now: Callable[[], float] = time.time,
        log: Callable[[str], None] = lambda _msg: None,
    ) -> None:
        self._device_name = device_name
        self._http_port = http_port
        self._capabilities = capabilities
        self._is_pairing_active = is_pairing_active
        self._tls = tls
        self._fingerprint = fingerprint
        self._group = group
        self._discovery_port = discovery_port
        self._beacon_interval = beacon_interval
        self._peer_ttl = peer_ttl
        self.node_id = node_id or secrets.token_hex(8)
        self._now = now
        self._log = log
        self._os_name = platform.system().lower() or "unknown"

        self._lock = threading.Lock()
        self._peers: Dict[str, DiscoveredLanPeer] = {}
        self._stop = threading.Event()
        self._recv_sock: Optional[socket.socket] = None
        self._send_sock: Optional[socket.socket] = None
        self._listen_thread: Optional[threading.Thread] = None
        self._announce_thread: Optional[threading.Thread] = None

    def ingest_packet(self, raw: bytes, sender_ip: str) -> Optional[DiscoveredLanPeer]:
        """Parse and store a received UDP beacon (ignoring our own node_id)."""
        peer = decode_beacon(raw, sender_ip, self._now())
        if peer is None or peer.node_id == self.node_id:
            return None
        with self._lock:
            self._peers[peer.node_id] = peer
        return peer

    def discovered_entries(self) -> List[DiscoveredLanPeer]:
        cutoff = self._now() - self._peer_ttl
        with self._lock:
            expired = [k for k, v in self._peers.items() if v.last_seen < cutoff]
            for k in expired:
                del self._peers[k]
            return sorted(self._peers.values(), key=lambda p: p.name.lower())

    def peers(self) -> List[Peer]:
        return [entry.to_peer() for entry in self.discovered_entries()]

    def pairing_peers(self) -> List[DiscoveredLanPeer]:
        return [entry for entry in self.discovered_entries() if entry.pairing_active]

    def build_beacon(self) -> bytes:
        return encode_beacon(
            node_id=self.node_id,
            name=self._device_name(),
            port=self._http_port,
            os_name=self._os_name,
            capabilities=self._capabilities(),
            pairing_active=self._is_pairing_active(),
            tls=self._tls,
            fingerprint=self._fingerprint,
        )

    def _open_sockets(self) -> None:
        recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        recv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                recv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        recv.bind(("", self._discovery_port))
        try:
            mreq = struct.pack("4s4s", socket.inet_aton(self._group), socket.inet_aton("0.0.0.0"))
            recv.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            # Broadcast fallback still receives packets even if multicast join is unavailable.
            pass
        recv.settimeout(0.5)
        self._recv_sock = recv

        send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            send.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        except OSError:
            pass
        try:
            send.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        self._send_sock = send

    def send_once(self) -> None:
        sock = self._send_sock
        if sock is None:
            return
        packet = self.build_beacon()
        for dest in ((self._group, self._discovery_port), ("255.255.255.255", self._discovery_port)):
            try:
                sock.sendto(packet, dest)
            except OSError:
                pass

    def start(self) -> bool:
        try:
            self._open_sockets()
        except OSError as exc:
            self._log(f"LAN discovery disabled (UDP :{self._discovery_port} unavailable: {exc})")
            return False

        self._stop.clear()
        self._listen_thread = threading.Thread(
            target=self._listen_loop, name="magic-clipboard-lan-listen", daemon=True
        )
        self._announce_thread = threading.Thread(
            target=self._announce_loop, name="magic-clipboard-lan-announce", daemon=True
        )
        self._listen_thread.start()
        self._announce_thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        for sock in (self._recv_sock, self._send_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._recv_sock = None
        self._send_sock = None
        for t in (self._listen_thread, self._announce_thread):
            if t is not None:
                t.join(timeout=1.5)

    def _listen_loop(self) -> None:
        while not self._stop.is_set() and self._recv_sock is not None:
            try:
                data, addr = self._recv_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.ingest_packet(data, addr[0])

    def _announce_loop(self) -> None:
        self.send_once()
        while not self._stop.wait(self._beacon_interval):
            self.send_once()


def scan_lan_peers(
    timeout: float = 2.0,
    *,
    group: str = DEFAULT_DISCOVERY_GROUP,
    discovery_port: int = DEFAULT_DISCOVERY_PORT,
) -> List[DiscoveredLanPeer]:
    """Briefly listen for LAN beacons (used by CLI `magic-clipboard join CODE` when no host is specified)."""
    disc = LanDiscovery(
        device_name=lambda: "scanner",
        http_port=1,
        group=group,
        discovery_port=discovery_port,
        beacon_interval=60.0,
    )
    try:
        disc._open_sockets()
    except OSError:
        return []
    deadline = time.time() + timeout
    try:
        while time.time() < deadline and disc._recv_sock is not None:
            try:
                data, addr = disc._recv_sock.recvfrom(4096)
                disc.ingest_packet(data, addr[0])
            except socket.timeout:
                continue
            except OSError:
                break
        return disc.discovered_entries()
    finally:
        disc.stop()
