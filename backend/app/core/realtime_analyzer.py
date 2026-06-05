#!/usr/bin/env python3
"""
Real-time Network Traffic Analyzer
Performs real-time analysis of network traffic with protocol detection
"""

import logging
import time
import threading
import json
import ipaddress
from datetime import datetime
from pathlib import Path
from uuid import uuid4
from typing import Dict, List, Optional, Callable, Any
from dataclasses import dataclass
import psutil
from collections import defaultdict

from scapy.all import AsyncSniffer, ARP, Ether, IP, TCP, UDP  # type: ignore
from scapy.utils import PcapWriter  # type: ignore

from .dpi_engine import DPIMonitor
from .enhanced_alerts import EnhancedAlertManager, AlertType, Protocol
from .network_interface import get_network_manager
from .memory_service import get_memory_service
from .prevention_service import get_prevention_service
from .schemas import TrafficSample

logger = logging.getLogger(__name__)

@dataclass
class TrafficFlow:
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: Protocol
    bytes_sent: int
    bytes_received: int
    packets_sent: int
    packets_received: int
    start_time: datetime
    last_seen: datetime
    duration: float
    syn_seen: int = 0

class RealTimeAnalyzer:
    """Real-time network traffic analyzer"""
    
    def __init__(self):
        self.is_running = False
        self.monitoring_thread = None
        self.sniffer: AsyncSniffer | None = None
        self.alert_manager = EnhancedAlertManager()
        self.network_manager = get_network_manager()
        self.core_service = get_memory_service()
        
        # Rate-based flood / DDoS thresholds (per-second windows; tuned for SPAN noise)
        self.ddos_src_pps_threshold = 120
        self.ddos_dst_pps_threshold = 600
        self.ddos_dst_unique_src_threshold = 80
        self.ddos_flow_pps_threshold = 300
        self.scan_threshold = 25
        self.brute_force_threshold = 5

        # Traffic tracking
        self.active_flows: Dict[str, TrafficFlow] = {}
        self.connection_rates: Dict[str, float] = {}
        self.port_scan_tracker: Dict[str, set] = {}
        self.failed_login_tracker: Dict[str, List[datetime]] = {}
        self.flow_last_detected_at: Dict[str, datetime] = {}
        self.src_conn_counter: Dict[str, List[datetime]] = defaultdict(list)
        self.dst_packet_counter: Dict[str, List[datetime]] = defaultdict(list)
        self.dst_src_counter: Dict[str, set] = defaultdict(set)
        self.dst_src_reset_at: Dict[str, datetime] = {}
        self.syn_src_counter: Dict[str, List[datetime]] = defaultdict(list)
        self._flood_alert_last_at: Dict[str, datetime] = {}
        self.flow_lock = threading.Lock()
        self.counter_lock = threading.Lock()
        self.packet_counters: Dict[str, int] = {
            "total": 0,
            "bytes": 0,
            "ip": 0,
            "non_ip": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "arp": 0,
            "lldp": 0,
            "stp": 0,
            "cdp": 0,
            "other_control": 0,
        }
        self.last_packet_seen: datetime | None = None
        self.dpi_monitor = DPIMonitor()
        self._capture_writer: PcapWriter | None = None
        self._capture_file_path: Path | None = None
        self._capture_packets_written: int = 0
        self._pcap_lock = threading.Lock()
        self._pcap_dir = Path(__file__).resolve().parents[3] / "data" / "pcaps"
        self._rules_path = Path(__file__).resolve().parents[3] / "data" / "rules" / "signatures.json"
        self._rule_cache: list[dict] = []
        self._rule_cache_loaded_at: float = 0.0
        self._rule_last_alert_at: Dict[str, datetime] = {}

        # Callbacks for real-time updates
        self.alert_callbacks: List[Callable] = []
        self.flow_callbacks: List[Callable] = []
        
    def start_analysis(self, interface_name: str) -> bool:
        """Start real-time analysis on specified interface"""
        if self.is_running:
            logger.warning("Analysis is already running")
            return False
        
        # Set monitoring interface
        if not self.network_manager.set_monitoring_interface(interface_name):
            logger.error(f"Failed to set monitoring interface to {interface_name}")
            return False

        # Reset counters for a fresh capture session.
        with self.counter_lock:
            for key in self.packet_counters:
                self.packet_counters[key] = 0
            self.last_packet_seen = None
        with self.flow_lock:
            self.active_flows.clear()
            self.flow_last_detected_at.clear()
        self.connection_rates.clear()
        self.src_conn_counter.clear()
        self.dst_packet_counter.clear()
        self.dst_src_counter.clear()
        self.dst_src_reset_at.clear()
        self.syn_src_counter.clear()
        self._flood_alert_last_at.clear()
        self.port_scan_tracker.clear()
        self.failed_login_tracker.clear()
        self.dpi_monitor.reset()
        self._open_capture_file(interface_name)

        # Start packet sniffer first so capture errors surface immediately.
        if not self._start_packet_capture(interface_name):
            logger.error(f"Failed to start packet capture on {interface_name}")
            return False

        # Start analysis thread
        self.is_running = True
        self.monitoring_thread = threading.Thread(
            target=self._analysis_loop,
            daemon=True
        )
        self.monitoring_thread.start()
        
        logger.info(f"Started real-time analysis on {interface_name}")
        return True
    
    def stop_analysis(self) -> None:
        """Stop real-time analysis"""
        self.is_running = False
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception as e:
                logger.warning(f"Error stopping packet sniffer: {e}")
            self.sniffer = None
        if self.monitoring_thread:
            self.monitoring_thread.join(timeout=5)
        self._close_capture_file()
        logger.info("Stopped real-time analysis")

    def _open_capture_file(self, interface_name: str) -> None:
        """Create a forensic pcap file for the current live capture session."""
        try:
            self._pcap_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"live_{interface_name}_{stamp}_{uuid4().hex[:8]}.pcap"
            path = self._pcap_dir / filename
            self._capture_writer = PcapWriter(str(path), append=False, sync=True)
            self._capture_file_path = path
            self._capture_packets_written = 0
            logger.info("PCAP recording started: %s", path)
        except Exception as e:
            logger.warning("Could not start PCAP recording: %s", e)
            self._capture_writer = None
            self._capture_file_path = None
            self._capture_packets_written = 0

    def _close_capture_file(self) -> None:
        """Close current pcap file writer safely."""
        with self._pcap_lock:
            if self._capture_writer:
                try:
                    self._capture_writer.close()
                except Exception as e:
                    logger.debug("PCAP writer close warning: %s", e)
            self._capture_writer = None

    def get_capture_artifact_info(self) -> dict[str, Any]:
        """Return forensic pcap artifact metadata for UI/API download."""
        path = self._capture_file_path
        exists = bool(path and path.exists())
        return {
            "available": exists,
            "filename": path.name if path else None,
            "path": str(path) if path else None,
            "packets_written": int(self._capture_packets_written),
        }
    
    def _analysis_loop(self) -> None:
        """Main analysis loop"""
        logger.info("Starting real-time analysis loop")
        
        while self.is_running:
            try:
                # Analyze traffic patterns
                self._analyze_traffic_patterns()
                
                # Detect anomalies
                self._detect_anomalies()
                
                # Clean up old data
                self._cleanup_old_data()
                
                # Sleep for analysis interval
                time.sleep(1)  # 1-second analysis interval
                
            except Exception as e:
                logger.error(f"Error in analysis loop: {e}")
                time.sleep(5)  # Wait before retrying
    
    def _start_packet_capture(self, interface_name: str) -> bool:
        """Start live packet capture using scapy AsyncSniffer."""
        try:
            self.sniffer = AsyncSniffer(
                iface=interface_name,
                store=False,
                prn=self._on_packet,
                # Intentionally no BPF filter so we can observe non-IP control frames
                # (ARP/LLDP/STP/CDP) from SPAN/mirrored links as well.
            )
            self.sniffer.start()
            logger.info(f"Live packet capture started on interface: {interface_name}")
            return True
        except Exception as e:
            logger.error(
                "Unable to start live packet capture. "
                "Try running with CAP_NET_RAW/CAP_NET_ADMIN or as root. "
                f"Error: {e}"
            )
            self.sniffer = None
            return False

    def _on_packet(self, packet: Any) -> None:
        """Packet callback from AsyncSniffer; converts packets into flow updates."""
        try:
            now = datetime.now()
            packet_len = int(len(packet))

            # Packet-level telemetry for capture health and control-plane visibility.
            with self.counter_lock:
                self.packet_counters["total"] += 1
                self.packet_counters["bytes"] += packet_len
                self.last_packet_seen = now
            with self._pcap_lock:
                if self._capture_writer is not None:
                    try:
                        self._capture_writer.write(packet)
                        self._capture_packets_written += 1
                    except Exception as e:
                        logger.debug("PCAP write skipped: %s", e)

            # Detect non-IP control frames (for SPAN visibility).
            if ARP in packet:
                with self.counter_lock:
                    self.packet_counters["arp"] += 1

            ether_type = int(getattr(packet[Ether], "type", -1)) if Ether in packet else -1
            dst_mac = str(getattr(packet, "dst", "")).lower()
            is_stp_multicast = dst_mac.startswith("01:80:c2:00:00")
            is_lldp = ether_type == 0x88CC
            is_cdp = ether_type == 0x2000

            if is_lldp:
                with self.counter_lock:
                    self.packet_counters["lldp"] += 1
            if is_cdp:
                with self.counter_lock:
                    self.packet_counters["cdp"] += 1
            if is_stp_multicast:
                with self.counter_lock:
                    self.packet_counters["stp"] += 1

            if IP not in packet:
                with self.counter_lock:
                    self.packet_counters["non_ip"] += 1
                    if not (ARP in packet or is_lldp or is_stp_multicast or is_cdp):
                        self.packet_counters["other_control"] += 1
                return

            with self.counter_lock:
                self.packet_counters["ip"] += 1

            ip = packet[IP]
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            self._record_destination_metrics(dst_ip, src_ip, now)

            prevention = get_prevention_service()
            if prevention.should_suppress_source(src_ip):
                prevention.record_suppressed_packet()
                return
            src_port = 0
            dst_port = 0
            protocol = Protocol.UNKNOWN
            is_syn = 0

            if TCP in packet:
                tcp = packet[TCP]
                src_port = int(tcp.sport)
                dst_port = int(tcp.dport)
                protocol = Protocol.TCP
                is_syn = 1 if (int(tcp.flags) & 0x02) else 0
                if is_syn:
                    syn_times = self.syn_src_counter[src_ip]
                    syn_times.append(now)
                    self.syn_src_counter[src_ip] = [
                        t for t in syn_times if (now - t).total_seconds() <= 1.0
                    ]
                with self.counter_lock:
                    self.packet_counters["tcp"] += 1
            elif UDP in packet:
                udp = packet[UDP]
                src_port = int(udp.sport)
                dst_port = int(udp.dport)
                protocol = Protocol.UDP
                with self.counter_lock:
                    self.packet_counters["udp"] += 1
            else:
                proto_num = int(getattr(ip, "proto", -1))
                if proto_num == 1:
                    protocol = Protocol.ICMP
                    with self.counter_lock:
                        self.packet_counters["icmp"] += 1

            flow_data = {
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": protocol,
                "bytes_sent": packet_len,
                "bytes_received": 0,
                "packets_sent": 1,
                "packets_received": 0,
                "syn_flag": is_syn,
            }
            self._process_flow(flow_data)

            # Track per-source connection rate for backend feature extraction.
            attempts = self.src_conn_counter[src_ip]
            attempts.append(now)
            self.src_conn_counter[src_ip] = [
                t for t in attempts if (now - t).total_seconds() <= 1.0
            ]
            self.connection_rates[src_ip] = float(len(self.src_conn_counter[src_ip]))

            if TCP in packet or UDP in packet:
                self.dpi_monitor.inspect(
                    packet,
                    alert_manager=self.alert_manager,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    sport=src_port,
                    dport=dst_port,
                    proto_name="tcp" if TCP in packet else "udp",
                )
        except Exception as e:
            logger.debug(f"Packet parsing skipped: {e}")
    
    def _process_flow(self, flow_data: Dict) -> None:
        """Process a network flow"""
        current_time = datetime.now()
        
        # Create flow key
        flow_key = f"{flow_data['source_ip']}:{flow_data['source_port']}-{flow_data['destination_ip']}:{flow_data['destination_port']}"
        
        with self.flow_lock:
            if flow_key in self.active_flows:
                # Update existing flow
                flow = self.active_flows[flow_key]
                flow.bytes_sent += flow_data['bytes_sent']
                flow.bytes_received += flow_data['bytes_received']
                flow.packets_sent += flow_data['packets_sent']
                flow.packets_received += flow_data['packets_received']
                flow.syn_seen = max(flow.syn_seen, int(flow_data.get('syn_flag', 0)))
                flow.last_seen = current_time
                flow.duration = (current_time - flow.start_time).total_seconds()
            else:
                # Create new flow
                self.active_flows[flow_key] = TrafficFlow(
                    source_ip=flow_data['source_ip'],
                    destination_ip=flow_data['destination_ip'],
                    source_port=flow_data['source_port'],
                    destination_port=flow_data['destination_port'],
                    protocol=flow_data['protocol'],
                    bytes_sent=flow_data['bytes_sent'],
                    bytes_received=flow_data['bytes_received'],
                    packets_sent=flow_data['packets_sent'],
                    packets_received=flow_data['packets_received'],
                    start_time=current_time,
                    last_seen=current_time,
                    duration=0.0,
                    syn_seen=int(flow_data.get('syn_flag', 0)),
                )
                self.flow_last_detected_at[flow_key] = datetime.fromtimestamp(0)
        
        # Notify flow callbacks
        for callback in self.flow_callbacks:
            try:
                callback(self.active_flows[flow_key])
            except Exception as e:
                logger.error(f"Error in flow callback: {e}")

        self._feed_flow_to_detection(self.active_flows[flow_key], flow_key)

    def _feed_flow_to_detection(self, flow: TrafficFlow, flow_key: str) -> None:
        """Convert live flows into TrafficSample and run backend detection."""
        now = datetime.now()
        last = self.flow_last_detected_at.get(flow_key)
        if last and (now - last).total_seconds() < 2.0:
            return

        # Only use real failed-login signals from DPI/payload — not packet counts on SSH
        failed_logins = 0
        src_rate = float(self.connection_rates.get(flow.source_ip, 0.0))
        connection_rate = min(src_rate, 10000.0)
        mean_packet_size = max(40, flow.bytes_sent // max(flow.packets_sent, 1))
        sample = TrafficSample(
            packet_size=max(40, min(mean_packet_size, 65535)),
            dst_port=max(1, min(flow.destination_port or 1, 65535)),
            syn_flag=int(max(0, min(flow.syn_seen, 1))),
            failed_logins=int(max(0, min(failed_logins, 30))),
            connection_rate=float(max(0, min(connection_rate, 10000.0))),
        )
        self.core_service.analyze(
            sample,
            source_ip_override=flow.source_ip,
            destination_ip_override=flow.destination_ip,
        )
        self._apply_signature_rules(flow)
        self.flow_last_detected_at[flow_key] = now

    def _load_rules_cached(self) -> list[dict]:
        now = time.time()
        if now - self._rule_cache_loaded_at < 5:
            return self._rule_cache
        try:
            if self._rules_path.exists():
                payload = json.loads(self._rules_path.read_text(encoding="utf-8"))
                if isinstance(payload, list):
                    self._rule_cache = [p for p in payload if isinstance(p, dict)]
                else:
                    self._rule_cache = []
            else:
                self._rule_cache = []
        except Exception:
            self._rule_cache = []
        self._rule_cache_loaded_at = now
        return self._rule_cache

    @staticmethod
    def _ip_match(ip: str, expr: str | None) -> bool:
        if not expr or expr in ("any", "*"):
            return True
        try:
            if "/" in expr:
                return ipaddress.ip_address(ip) in ipaddress.ip_network(expr, strict=False)
            return ip == expr
        except Exception:
            return False

    @staticmethod
    def _port_match(port: int, expr: str | int | None) -> bool:
        if expr is None:
            return True
        txt = str(expr).strip().lower()
        if txt in ("", "any", "*"):
            return True
        if ":" in txt:
            try:
                a, b = txt.split(":", 1)
                return int(a) <= int(port) <= int(b)
            except Exception:
                return False
        try:
            return int(port) == int(txt)
        except Exception:
            return False

    def _rule_matches_flow(self, rule: dict, flow: TrafficFlow) -> bool:
        if not bool(rule.get("enabled", True)):
            return False
        proto = str(rule.get("protocol", "any")).lower()
        flow_proto = str(flow.protocol.value if hasattr(flow.protocol, "value") else flow.protocol).lower()
        if proto not in ("any", "*") and proto != flow_proto:
            return False
        direction = str(rule.get("direction", "any")).lower()
        if direction == "inbound":
            monitor = self.network_manager.get_monitoring_interface()
            monitor_ip = monitor.ip_address if monitor else None
            if monitor_ip and flow.destination_ip != monitor_ip:
                return False
        if direction == "outbound":
            monitor = self.network_manager.get_monitoring_interface()
            monitor_ip = monitor.ip_address if monitor else None
            if monitor_ip and flow.source_ip != monitor_ip:
                return False

        if not self._ip_match(flow.source_ip, rule.get("source_cidr") or rule.get("source_ip")):
            return False
        if not self._ip_match(flow.destination_ip, rule.get("destination_cidr") or rule.get("destination_ip")):
            return False
        if not self._port_match(flow.source_port, rule.get("source_port")):
            return False
        if not self._port_match(flow.destination_port, rule.get("destination_port")):
            return False
        return True

    def _apply_signature_rules(self, flow: TrafficFlow) -> None:
        rules = self._load_rules_cached()
        if not rules:
            return
        now = datetime.now()
        for r in rules:
            if not self._rule_matches_flow(r, flow):
                continue
            rid = str(r.get("id") or "rule")
            last = self._rule_last_alert_at.get(rid)
            if last and (now - last).total_seconds() < 20:
                continue
            self._rule_last_alert_at[rid] = now
            severity = str(r.get("severity") or "medium").lower()
            classification = "attack" if severity in ("high", "critical") else "suspicious"
            action = str(r.get("action") or "alert").lower()
            reason = (
                f"Rule match [{r.get('name','Unnamed Rule')}] action={action}; "
                f"proto={flow.protocol.value if hasattr(flow.protocol, 'value') else flow.protocol}; "
                f"{flow.source_ip}:{flow.source_port} -> {flow.destination_ip}:{flow.destination_port}; "
                f"pattern={r.get('pattern','n/a')}"
            )
            self.core_service.ingest_external_alert(
                source_ip=flow.source_ip,
                destination_ip=flow.destination_ip,
                classification=classification,
                severity=severity if severity in ("low", "medium", "high", "critical") else "medium",
                confidence=0.91 if classification == "attack" else 0.75,
                reason=reason,
                status="new",
            )
            get_prevention_service().on_rule_prevent_action(
                flow.source_ip,
                str(r.get("name") or rid),
                action,
            )
    
    def _record_destination_metrics(self, dst_ip: str, src_ip: str, now: datetime) -> None:
        """Track inbound packet rate and unique sources per destination (before suppression)."""
        times = self.dst_packet_counter[dst_ip]
        times.append(now)
        self.dst_packet_counter[dst_ip] = [
            t for t in times if (now - t).total_seconds() <= 1.0
        ]
        reset_at = self.dst_src_reset_at.get(dst_ip)
        if reset_at is None or (now - reset_at).total_seconds() >= 1.0:
            self.dst_src_counter[dst_ip] = set()
            self.dst_src_reset_at[dst_ip] = now
        self.dst_src_counter[dst_ip].add(src_ip)

    def _should_emit_flood_alert(self, key: str, cooldown_seconds: float = 45.0) -> bool:
        now = datetime.now()
        last = self._flood_alert_last_at.get(key)
        if last and (now - last).total_seconds() < cooldown_seconds:
            return False
        self._flood_alert_last_at[key] = now
        return True

    def _emit_volume_alert(
        self,
        *,
        source_ip: str,
        destination_ip: str,
        reason: str,
        confidence: float = 0.92,
        dedup_key: str,
    ) -> None:
        if not self._should_emit_flood_alert(dedup_key):
            return
        self.core_service.ingest_external_alert(
            source_ip=source_ip,
            destination_ip=destination_ip,
            classification="attack",
            severity="critical" if confidence >= 0.9 else "high",
            confidence=confidence,
            reason=reason,
            status="new",
            dedup_policy="flood",
        )

    def _analyze_traffic_patterns(self) -> None:
        """Analyze traffic patterns for anomalies"""
        current_time = datetime.now()

        with self.flow_lock:
            flows = list(self.active_flows.values())

        for flow in flows:
            duration = max(flow.duration, 0.1)
            flow_pps = flow.packets_sent / duration
            src_pps = float(self.connection_rates.get(flow.source_ip, 0.0))

            if flow_pps >= self.ddos_flow_pps_threshold:
                self._create_ddos_alert(
                    flow,
                    kind="flow_rate",
                    rate=flow_pps,
                    detail=f"{flow_pps:.1f} pkt/s on flow",
                )
            elif src_pps >= self.ddos_src_pps_threshold:
                self._create_ddos_alert(
                    flow,
                    kind="source_rate",
                    rate=src_pps,
                    detail=f"{src_pps:.1f} pkt/s from source",
                )

            self._check_port_scanning(flow.source_ip, flow.destination_port, current_time)
    
    def _detect_anomalies(self) -> None:
        """Detect various types of anomalies"""
        current_time = datetime.now()
        
        # Check for unusual traffic patterns
        self._detect_traffic_anomalies()
        
        # Check for protocol anomalies
        self._detect_protocol_anomalies()
        
        # Check for geographic anomalies (if GeoIP data available)
        self._detect_geographic_anomalies()
    
    def _create_ddos_alert(
        self,
        flow: TrafficFlow,
        *,
        kind: str,
        rate: float,
        detail: str,
    ) -> None:
        """Create DDoS / volumetric flood alert and mirror to main feed."""
        description = (
            f"DDoS/volumetric flood ({kind}): {detail}; "
            f"{flow.source_ip}:{flow.source_port} -> "
            f"{flow.destination_ip}:{flow.destination_port}"
        )
        alert = self.alert_manager.create_alert(
            source_ip=flow.source_ip,
            destination_ip=flow.destination_ip,
            source_port=flow.source_port,
            destination_port=flow.destination_port,
            alert_type=AlertType.DDOS,
            confidence=0.92,
            description=description,
            details={
                "flood_kind": kind,
                "rate_per_second": rate,
                "packets_total": flow.packets_sent,
                "bytes_transferred": flow.bytes_sent,
                "duration": flow.duration,
            },
        )
        self._notify_alert(alert)
    
    def _check_port_scanning(self, source_ip: str, destination_port: int, current_time: datetime) -> None:
        """Check for port scanning activity"""
        if source_ip not in self.port_scan_tracker:
            self.port_scan_tracker[source_ip] = set()
        
        self.port_scan_tracker[source_ip].add(destination_port)
        
        # Check if multiple ports scanned within time window
        if len(self.port_scan_tracker[source_ip]) >= self.scan_threshold:
            alert = self.alert_manager.create_alert(
                source_ip=source_ip,
                destination_ip=self.network_manager.get_monitoring_interface().ip_address,
                source_port=0,
                destination_port=destination_port,
                alert_type=AlertType.SCAN,
                confidence=0.8,
                description=f"Port scanning detected: {len(self.port_scan_tracker[source_ip])} ports scanned by {source_ip}",
                details={
                    'scanned_ports': list(self.port_scan_tracker[source_ip]),
                    'scan_count': len(self.port_scan_tracker[source_ip])
                }
            )
            
            # Notify alert callbacks
            self._notify_alert(alert)
            
            # Reset tracker
            self.port_scan_tracker[source_ip] = set()
    
    def _check_brute_force(self, source_ip: str, destination_port: int, current_time: datetime) -> None:
        """Check for brute force attacks"""
        if source_ip not in self.failed_login_tracker:
            self.failed_login_tracker[source_ip] = []
        
        # Add current attempt
        self.failed_login_tracker[source_ip].append(current_time)
        
        # Remove old attempts (older than 1 minute)
        self.failed_login_tracker[source_ip] = [
            attempt for attempt in self.failed_login_tracker[source_ip]
            if (current_time - attempt).total_seconds() < 60
        ]
        
        # Check threshold
        if len(self.failed_login_tracker[source_ip]) >= self.brute_force_threshold:
            alert = self.alert_manager.create_alert(
                source_ip=source_ip,
                destination_ip=self.network_manager.get_monitoring_interface().ip_address,
                source_port=0,
                destination_port=destination_port,
                alert_type=AlertType.BRUTE_FORCE,
                confidence=0.85,
                description=f"Brute force attack detected on port {destination_port} from {source_ip}",
                details={
                    'failed_attempts': len(self.failed_login_tracker[source_ip]),
                    'target_port': destination_port,
                    'time_window': '1 minute'
                }
            )
            
            # Notify alert callbacks
            self._notify_alert(alert)
            
            # Reset tracker
            self.failed_login_tracker[source_ip] = []
    
    def _detect_traffic_anomalies(self) -> None:
        """Detect aggregate volumetric anomalies (distributed floods)."""
        now = datetime.now()

        for dst_ip, times in list(self.dst_packet_counter.items()):
            recent = [t for t in times if (now - t).total_seconds() <= 1.0]
            self.dst_packet_counter[dst_ip] = recent
            dst_pps = float(len(recent))
            unique_src = len(self.dst_src_counter.get(dst_ip, set()))

            if dst_pps >= self.ddos_dst_pps_threshold:
                self._emit_volume_alert(
                    source_ip="0.0.0.0",
                    destination_ip=dst_ip,
                    reason=(
                        f"Volumetric flood to {dst_ip}: {dst_pps:.0f} inbound packets/s "
                        f"from {unique_src} unique sources (threshold {self.ddos_dst_pps_threshold}/s)"
                    ),
                    confidence=0.94,
                    dedup_key=f"dst_pps:{dst_ip}",
                )
            elif unique_src >= self.ddos_dst_unique_src_threshold and dst_pps >= 250:
                self._emit_volume_alert(
                    source_ip="0.0.0.0",
                    destination_ip=dst_ip,
                    reason=(
                        f"Distributed flood toward {dst_ip}: {unique_src} sources, "
                        f"{dst_pps:.0f} packets/s (threshold {self.ddos_dst_unique_src_threshold} sources)"
                    ),
                    confidence=0.90,
                    dedup_key=f"dst_dist:{dst_ip}",
                )

        for src_ip, rate in list(self.connection_rates.items()):
            if rate >= self.ddos_src_pps_threshold:
                monitor = self.network_manager.get_monitoring_interface()
                dst = monitor.ip_address if monitor else "0.0.0.0"
                self._emit_volume_alert(
                    source_ip=src_ip,
                    destination_ip=dst or "0.0.0.0",
                    reason=(
                        f"High-volume source {src_ip}: {rate:.0f} connections/s "
                        f"(threshold {self.ddos_src_pps_threshold}/s)"
                    ),
                    confidence=0.88,
                    dedup_key=f"src_pps:{src_ip}",
                )
    
    def _detect_protocol_anomalies(self) -> None:
        """Detect protocol anomalies"""
        # Implement protocol anomaly detection logic
        pass
    
    def _detect_geographic_anomalies(self) -> None:
        """Detect geographic anomalies"""
        # Implement geographic anomaly detection logic
        pass
    
    def _cleanup_old_data(self) -> None:
        """Clean up old data to prevent memory leaks"""
        current_time = datetime.now()
        
        # Clean up old flows (older than 5 minutes)
        old_flows = [
            key for key, flow in self.active_flows.items()
            if (current_time - flow.last_seen).total_seconds() > 300
        ]
        
        for flow_key in old_flows:
            del self.active_flows[flow_key]
            self.flow_last_detected_at.pop(flow_key, None)

        stale_dst = [
            ip for ip, times in self.dst_packet_counter.items()
            if not times or (current_time - times[-1]).total_seconds() > 120
        ]
        for ip in stale_dst:
            self.dst_packet_counter.pop(ip, None)
            self.dst_src_counter.pop(ip, None)
            self.dst_src_reset_at.pop(ip, None)

        stale_flood_keys = [
            k for k, t in self._flood_alert_last_at.items()
            if (current_time - t).total_seconds() > 600
        ]
        for k in stale_flood_keys:
            del self._flood_alert_last_at[k]

        # Clean up old failed login attempts
        for source_ip in list(self.failed_login_tracker.keys()):
            self.failed_login_tracker[source_ip] = [
                attempt for attempt in self.failed_login_tracker[source_ip]
                if (current_time - attempt).total_seconds() < 300
            ]
            
            if not self.failed_login_tracker[source_ip]:
                del self.failed_login_tracker[source_ip]
    
    def _notify_alert(self, alert) -> None:
        """Notify all alert callbacks"""
        try:
            # Mirror realtime heuristic/anomaly alerts into the main alert feed.
            # This keeps dashboard Alert Feed and Metrics consistent across all detectors.
            classification = "attack"
            severity = str(getattr(alert.severity, "value", "high")).lower()
            if severity not in {"low", "medium", "high", "critical"}:
                severity = "high"
            confidence = float(getattr(alert, "confidence", 0.8))
            reason = str(getattr(alert, "description", "Realtime analyzer alert"))
            self.core_service.ingest_external_alert(
                source_ip=str(getattr(alert, "source_ip", "0.0.0.0")),
                destination_ip=str(getattr(alert, "destination_ip", "0.0.0.0")),
                classification=classification,
                severity=severity,
                confidence=confidence,
                reason=reason,
            )
        except Exception as e:
            logger.debug(f"Failed to mirror realtime alert into main feed: {e}")

        for callback in self.alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error(f"Error in alert callback: {e}")
    
    def add_alert_callback(self, callback: Callable) -> None:
        """Add callback for alert notifications"""
        self.alert_callbacks.append(callback)
    
    def add_flow_callback(self, callback: Callable) -> None:
        """Add callback for flow notifications"""
        self.flow_callbacks.append(callback)
    
    def get_active_flows(self) -> List[TrafficFlow]:
        """Get list of active flows"""
        with self.flow_lock:
            return list(self.active_flows.values())
    
    def get_analysis_status(self) -> Dict:
        """Get current analysis status"""
        interface = self.network_manager.get_monitoring_interface()
        with self.counter_lock:
            counters = dict(self.packet_counters)
            last_packet_seen = self.last_packet_seen.isoformat() if self.last_packet_seen else None

        return {
            'is_running': self.is_running,
            'monitoring_interface': interface.name if interface else None,
            'capture_mode': 'live_packet_capture',
            'active_flows': len(self.active_flows),
            'total_alerts': len(self.core_service.alerts),
            'unresolved_alerts': len([a for a in self.core_service.alerts if a.status != "resolved"]),
            'connection_rate': sum(self.connection_rates.values()),
            'last_analysis': datetime.now().isoformat(),
            'total_packets': counters["total"],
            'total_bytes': counters["bytes"],
            'ip_packets': counters["ip"],
            'non_ip_packets': counters["non_ip"],
            'transport_packets': {
                'tcp': counters["tcp"],
                'udp': counters["udp"],
                'icmp': counters["icmp"],
            },
            'control_frames': {
                'arp': counters["arp"],
                'lldp': counters["lldp"],
                'stp': counters["stp"],
                'cdp': counters["cdp"],
                'other': counters["other_control"],
            },
            'last_packet_seen': last_packet_seen,
            'dpi': self.dpi_monitor.summary(),
            'pcap': self.get_capture_artifact_info(),
            'dropped_packets': self._get_drop_stats(interface.name if interface else None),
            'prevention': get_prevention_service().status(),
        }

    def _get_drop_stats(self, iface_name: str | None) -> Dict[str, int]:
        """Read kernel NIC drop counters for sensor health visibility."""
        if not iface_name:
            return {"drop_in": 0, "drop_out": 0, "err_in": 0, "err_out": 0}
        try:
            pernic = psutil.net_io_counters(pernic=True)
            stats = pernic.get(iface_name)
            if not stats:
                return {"drop_in": 0, "drop_out": 0, "err_in": 0, "err_out": 0}
            return {
                "drop_in": int(getattr(stats, "dropin", 0) or 0),
                "drop_out": int(getattr(stats, "dropout", 0) or 0),
                "err_in": int(getattr(stats, "errin", 0) or 0),
                "err_out": int(getattr(stats, "errout", 0) or 0),
            }
        except Exception:
            return {"drop_in": 0, "drop_out": 0, "err_in": 0, "err_out": 0}

# Global instance
real_time_analyzer = RealTimeAnalyzer()

def get_real_time_analyzer() -> RealTimeAnalyzer:
    """Get the global real-time analyzer instance"""
    return real_time_analyzer
