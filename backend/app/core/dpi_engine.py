"""
Deep packet inspection (DPI) for live capture: application-layer parsing where
payloads are visible (no TLS decryption), header checksum validation, and
protocol/port consistency checks.

TLS: extracts Server Name Indication (SNI) from ClientHello only — encrypted
sessions are not decrypted.
"""

from __future__ import annotations

import logging
import re
import struct
import threading
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

try:
    from scapy.layers.inet import IP, TCP, UDP, in_chksum
except ImportError:  # pragma: no cover
    IP = TCP = UDP = None  # type: ignore
    in_chksum = None


@dataclass
class DPIEvent:
    ts: str
    kind: str
    severity: str
    summary: str
    src_ip: str
    dst_ip: str
    sport: int
    dport: int
    detail: Dict[str, Any]


def _verify_ipv4_header_checksum(ip_bytes: bytes) -> bool:
    """Return True if IPv4 header checksum is valid (or not IPv4)."""
    if len(ip_bytes) < 20 or in_chksum is None:
        return True
    if (ip_bytes[0] >> 4) != 4:
        return True
    ihl = (ip_bytes[0] & 0x0F) * 4
    if ihl < 20 or len(ip_bytes) < ihl:
        return True
    hdr = bytearray(ip_bytes[:ihl])
    old = struct.unpack("!H", hdr[10:12])[0]
    hdr[10:12] = b"\x00\x00"
    calc = in_chksum(bytes(hdr))
    return calc == old


def _parse_tls_client_hello_sni(payload: bytes) -> Optional[str]:
    """Extract SNI hostname from TLS ClientHello (first record)."""
    if len(payload) < 43 or payload[0] != 0x16:
        return None
    rec_len = int.from_bytes(payload[3:5], "big")
    if len(payload) < 5 + rec_len:
        return None
    hs = payload[5 : 5 + rec_len]
    if len(hs) < 4 or hs[0] != 0x01:
        return None
    ch_len = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + ch_len:
        return None
    ch = hs[4 : 4 + ch_len]
    if len(ch) < 34:
        return None
    o = 34
    sid_len = ch[o]
    o += 1 + sid_len
    if o + 2 > len(ch):
        return None
    cs_len = int.from_bytes(ch[o : o + 2], "big")
    o += 2 + cs_len
    if o + 1 > len(ch):
        return None
    comp_len = ch[o]
    o += 1 + comp_len
    if o + 2 > len(ch):
        return None
    ext_len = int.from_bytes(ch[o : o + 2], "big")
    o += 2
    ext_end = o + ext_len
    if ext_end > len(ch):
        ext_end = len(ch)
    while o + 4 <= ext_end:
        etype = int.from_bytes(ch[o : o + 2], "big")
        elen = int.from_bytes(ch[o + 2 : o + 4], "big")
        o += 4
        if o + elen > len(ch):
            break
        edata = ch[o : o + elen]
        if etype == 0 and len(edata) >= 5:
            list_len = int.from_bytes(edata[0:2], "big")
            n = 2
            while n < min(2 + list_len, len(edata)):
                nt = edata[n]
                if n + 3 > len(edata):
                    break
                nl = int.from_bytes(edata[n + 1 : n + 3], "big")
                if n + 3 + nl > len(edata):
                    break
                name = edata[n + 3 : n + 3 + nl]
                if nt == 0:
                    return name.decode("utf-8", errors="replace")
                n += 3 + nl
        o += elen
    return None


def _parse_http_host(payload: bytes) -> tuple[Optional[str], Optional[str]]:
    """Return (method_or_None, host_header) from cleartext HTTP bytes."""
    try:
        head = payload[:4096].split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
    except Exception:
        return None, None
    m = re.match(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s", head, re.I)
    method = m.group(1).upper() if m else None
    host = None
    for line in payload[:8192].split(b"\r\n"):
        if line.lower().startswith(b"host:"):
            host = line.split(b":", 1)[1].strip().decode("utf-8", errors="replace")
            break
    return method, host


def _parse_dns_qname(payload: bytes) -> Optional[str]:
    """Minimal DNS query name from UDP payload (single question)."""
    if len(payload) < 13:
        return None
    flags = int.from_bytes(payload[2:4], "big")
    if flags & 0x8000:
        return None
    qd = int.from_bytes(payload[4:6], "big")
    if qd < 1:
        return None
    o = 12
    labels: List[str] = []
    while o < len(payload):
        ln = payload[o]
        if ln == 0:
            break
        if ln > 63 or o + ln >= len(payload):
            return None
        labels.append(payload[o + 1 : o + 1 + ln].decode("utf-8", errors="replace"))
        o += 1 + ln
    return ".".join(labels) if labels else None


def _parse_ssh_banner(payload: bytes) -> Optional[str]:
    if b"SSH-" in payload[:256]:
        line = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
        if line.startswith(b"SSH-"):
            return line.decode("utf-8", errors="replace")[:200]
    return None


def _suspicious_cleartext_markers(payload: bytes) -> List[str]:
    """Lightweight IDS-style string patterns in cleartext (not encrypted)."""
    low = payload.lower()
    hits: List[str] = []
    for label, pat in (
        ("sql_injection", rb"union\s+select"),
        ("sql_injection", rb"or\s+1\s*=\s*1"),
        ("path_traversal", rb"\.\./\.\./"),
        ("cmd_injection", rb";\s*wget\s"),
        ("cmd_injection", rb"\|\s*sh\s"),
    ):
        if re.search(pat, low):
            hits.append(label)
    return hits


class DPIMonitor:
    """
    Stateful DPI monitor for live capture: counters, recent events, integrity
    checks (IPv4 header checksum), and protocol intelligence.
    """

    def __init__(self, max_recent: int = 80) -> None:
        self._lock = threading.Lock()
        self._recent: deque[DPIEvent] = deque(maxlen=max_recent)
        self._stats: Dict[str, int] = {
            "tcp_payload_bytes": 0,
            "udp_payload_bytes": 0,
            "http_inspected": 0,
            "tls_clienthello": 0,
            "tls_sni_seen": 0,
            "dns_queries": 0,
            "ssh_banners": 0,
            "ipv4_checksum_fail": 0,
            "protocol_port_mismatch": 0,
            "suspicious_payload_hits": 0,
        }
        self._last_alert_ts: Dict[str, float] = {}
        self._alert_cooldown_sec = 45.0

    def reset(self) -> None:
        with self._lock:
            self._recent.clear()
            for k in self._stats:
                self._stats[k] = 0
            self._last_alert_ts.clear()

    def _push(self, ev: DPIEvent) -> None:
        self._recent.appendleft(ev)

    def _inc(self, key: str, n: int = 1) -> None:
        self._stats[key] = self._stats.get(key, 0) + n

    def _maybe_alert(
        self,
        manager: Any,
        *,
        key: str,
        src_ip: str,
        dst_ip: str,
        sport: int,
        dport: int,
        description: str,
        details: Dict[str, Any],
    ) -> None:
        from .enhanced_alerts import AlertType

        import time

        now = time.time()
        ak = f"{key}:{src_ip}"
        last = self._last_alert_ts.get(ak, 0.0)
        if now - last < self._alert_cooldown_sec:
            return
        self._last_alert_ts[ak] = now
        try:
            manager.create_alert(
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=sport,
                destination_port=dport,
                alert_type=AlertType.SUSPICIOUS,
                confidence=0.82,
                description=description,
                details={"dpi": True, **details},
                packet_data={"dpi": "integrity_or_anomaly"},
            )
        except Exception as e:
            logger.debug("DPI alert create skipped: %s", e)

    def inspect(
        self,
        packet: Any,
        *,
        alert_manager: Any,
        src_ip: str,
        dst_ip: str,
        sport: int,
        dport: int,
        proto_name: str,
    ) -> None:
        """Run DPI on one packet; updates stats and may emit alerts."""
        if IP is None or packet is None:
            return
        try:
            if IP not in packet:
                return
            ip = packet[IP]
            ip_layer_bytes = bytes(ip)

            # IPv4 header integrity
            if (ip.version == 4) and not _verify_ipv4_header_checksum(ip_layer_bytes):
                with self._lock:
                    self._inc("ipv4_checksum_fail")
                    self._push(
                        DPIEvent(
                            ts=datetime.now().isoformat(),
                            kind="integrity",
                            severity="high",
                            summary="Invalid IPv4 header checksum",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            sport=sport,
                            dport=dport,
                            detail={"layer": "ipv4"},
                        )
                    )
                self._maybe_alert(
                    alert_manager,
                    key="ip_csum",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    sport=sport,
                    dport=dport,
                    description="DPI: invalid IPv4 header checksum (possible corruption or spoofing)",
                    details={"kind": "ipv4_checksum"},
                )

            raw = None
            if TCP in packet:
                pl = packet[TCP].payload
                if pl is not None and len(pl) > 0:
                    raw = bytes(pl)
            elif UDP in packet:
                pl = packet[UDP].payload
                if pl is not None and len(pl) > 0:
                    raw = bytes(pl)
            if not raw:
                return

            with self._lock:
                self._inc("tcp_payload_bytes" if proto_name == "tcp" else "udp_payload_bytes", len(raw))

            # TLS ClientHello / SNI (TCP, encrypted channel metadata only)
            if raw and raw[0] == 0x16 and dport != 53:
                sni = _parse_tls_client_hello_sni(raw)
                with self._lock:
                    self._inc("tls_clienthello")
                    if sni:
                        self._inc("tls_sni_seen")
                        self._push(
                            DPIEvent(
                                ts=datetime.now().isoformat(),
                                kind="tls",
                                severity="info",
                                summary=f"TLS ClientHello SNI: {sni}",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                sport=sport,
                                dport=dport,
                                detail={"sni": sni},
                            )
                        )
                # Protocol/port mismatch: TLS record on port 80
                if dport == 80 and raw[0] == 0x16:
                    with self._lock:
                        self._inc("protocol_port_mismatch")
                        self._push(
                            DPIEvent(
                                ts=datetime.now().isoformat(),
                                kind="anomaly",
                                severity="medium",
                                summary="TLS handshake on TCP port 80 (expected cleartext HTTP)",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                sport=sport,
                                dport=dport,
                                detail={},
                            )
                        )
                    self._maybe_alert(
                        alert_manager,
                        key="tls_on_80",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        sport=sport,
                        dport=dport,
                        description="DPI: TLS ClientHello seen on port 80 (possible misconfiguration or tunneling)",
                        details={"kind": "protocol_port_mismatch"},
                    )
                return

            # Cleartext HTTP
            if raw[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC", b"CONN"):
                method, host = _parse_http_host(raw)
                with self._lock:
                    self._inc("http_inspected")
                    self._push(
                        DPIEvent(
                            ts=datetime.now().isoformat(),
                            kind="http",
                            severity="info",
                            summary=f"HTTP {method or '?'} Host={host or '—'}",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            sport=sport,
                            dport=dport,
                            detail={"method": method, "host": host},
                        )
                    )
                # Cleartext HTTP on HTTPS port
                if dport == 443:
                    with self._lock:
                        self._inc("protocol_port_mismatch")
                        self._push(
                            DPIEvent(
                                ts=datetime.now().isoformat(),
                                kind="anomaly",
                                severity="high",
                                summary="Cleartext HTTP request on port 443",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                sport=sport,
                                dport=dport,
                                detail={"method": method, "host": host},
                            )
                        )
                    self._maybe_alert(
                        alert_manager,
                        key="http_on_443",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        sport=sport,
                        dport=dport,
                        description="DPI: cleartext HTTP on port 443 (possible SSL stripping or misconfiguration)",
                        details={"kind": "protocol_port_mismatch", "host": host},
                    )
                for marker in _suspicious_cleartext_markers(raw):
                    with self._lock:
                        self._inc("suspicious_payload_hits")
                        self._push(
                            DPIEvent(
                                ts=datetime.now().isoformat(),
                                kind="threat",
                                severity="medium",
                                summary=f"Suspicious cleartext pattern: {marker}",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                sport=sport,
                                dport=dport,
                                detail={"marker": marker},
                            )
                        )
                return

            # DNS (UDP 53)
            if proto_name == "udp" and dport == 53:
                q = _parse_dns_qname(raw)
                if q:
                    with self._lock:
                        self._inc("dns_queries")
                        self._push(
                            DPIEvent(
                                ts=datetime.now().isoformat(),
                                kind="dns",
                                severity="info",
                                summary=f"DNS query: {q}",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                sport=sport,
                                dport=dport,
                                detail={"qname": q},
                            )
                        )
                return

            # SSH banner
            if dport in (22, 2222) or sport in (22, 2222):
                banner = _parse_ssh_banner(raw)
                if banner:
                    with self._lock:
                        self._inc("ssh_banners")
                        self._push(
                            DPIEvent(
                                ts=datetime.now().isoformat(),
                                kind="ssh",
                                severity="info",
                                summary=f"SSH banner: {banner[:80]}",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                sport=sport,
                                dport=dport,
                                detail={"banner": banner},
                            )
                        )

        except Exception as e:
            logger.debug("DPI inspect skipped: %s", e)

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            stats = dict(self._stats)
            recent = [asdict(e) for e in list(self._recent)[:50]]
        return {
            "enabled": True,
            "stats": stats,
            "recent_findings": recent,
            "notes": [
                "TLS SNI is parsed from ClientHello only; application data inside TLS is not decrypted.",
                "IPv4 checksum failures may indicate corruption or crafted packets.",
                "TCP/UDP payload checksums are not validated here (many NICs use offload).",
            ],
        }
