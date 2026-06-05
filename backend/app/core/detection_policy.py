"""
Shared hybrid detection policy: signatures + ML scoring + classification.

Balanced to limit false positives on busy SPAN/mirror links while still
catching floods, scans, and brute-force patterns.
"""

from __future__ import annotations

from typing import Literal, Tuple

from .schemas import TrafficSample

Classification = Literal["benign", "suspicious", "attack"]

_WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888}
_AMPLIFICATION_PORTS = {53, 123, 19, 1900, 11211}
_RISKY_PORTS = {21, 23, 445, 3389, 135, 139, 1433, 3306, 5900}


def hybrid_score(ml_score: float, sig_score: float) -> float:
    return min(1.0, 0.70 * ml_score + 0.30 * sig_score)


def _count_signature_hits(sig_reason: str) -> int:
    if not sig_reason or sig_reason == "no_signature_hit":
        return 0
    return len([s for s in sig_reason.split(",") if s.strip()])


def signature_score(sample: TrafficSample) -> tuple[float, str]:
    """Rule-based score; strong indicators only (avoid stacking weak rules)."""
    score = 0.0
    reasons: list[str] = []

    port = sample.dst_port
    rate = sample.connection_rate
    syn = sample.syn_flag == 1
    small_pkt = sample.packet_size <= 100

    if port in _RISKY_PORTS and syn:
        score += 0.35
        reasons.append(f"risky_port_{port}")

    if sample.failed_logins >= 5:
        score += 0.35
        reasons.append("bruteforce_pattern")
    elif sample.failed_logins >= 3:
        score += 0.18
        reasons.append("bruteforce_suspected")

    if rate >= 500:
        score += 0.28
        reasons.append("very_high_connection_rate")
    elif rate >= 250:
        score += 0.18
        reasons.append("high_connection_rate")

    # SYN flood: need high rate AND small packets (typical flood fingerprint)
    if syn and rate >= 120 and small_pkt:
        score += 0.25
        reasons.append("syn_flood_pattern")
    elif syn and rate >= 200 and port in _WEB_PORTS:
        score += 0.20
        reasons.append("web_syn_flood")

    if port in _AMPLIFICATION_PORTS and rate >= 200:
        score += 0.22
        reasons.append("amplification_pattern")

    if port in _WEB_PORTS and rate >= 300 and not syn:
        score += 0.12
        reasons.append("web_target_high_rate")

    return min(score, 0.95), ",".join(reasons) if reasons else "no_signature_hit"


def classify_traffic(ml_score: float, sig_score: float, sig_reason: str) -> Tuple[Classification, float]:
    """
    Map ML + signature scores to classification.

    Requires stronger combined evidence than the previous aggressive policy.
    """
    h = hybrid_score(ml_score, sig_score)
    hits = _count_signature_hits(sig_reason)

    # Strong signature + ML agreement
    if sig_score >= 0.45 and (ml_score >= 0.35 or hits >= 2):
        return "attack", h
    if h >= 0.72:
        return "attack", h
    if ml_score >= 0.65 and sig_score >= 0.20:
        return "attack", h

    # Suspicious tier — not attack
    if h >= 0.48:
        return "suspicious", h
    if sig_score >= 0.30 and ml_score >= 0.20:
        return "suspicious", h
    if sig_score >= 0.22 and hits >= 2:
        return "suspicious", h

    return "benign", h


def severity_from_score(hybrid: float, classification: Classification) -> str:
    if classification == "benign":
        return "low"
    if hybrid >= 0.88:
        return "critical"
    if hybrid >= 0.70 or classification == "attack":
        return "high"
    if hybrid >= 0.45:
        return "medium"
    return "low"


def human_reason(
    sample: TrafficSample,
    sig_reason: str,
    ml_score: float,
    use_nsl_kdd_model: bool,
) -> str:
    parts: list[str] = []
    signatures = [s.strip() for s in sig_reason.split(",") if s.strip() and s.strip() != "no_signature_hit"]

    reason_map = {
        "bruteforce_pattern": "Multiple failed authentication attempts suggest brute-force behavior.",
        "bruteforce_suspected": "Some failed authentication activity detected on a sensitive service.",
        "high_connection_rate": "Connection rate is unusually high for normal user traffic.",
        "very_high_connection_rate": "Very high connection rate consistent with flooding or DDoS.",
        "syn_flood_pattern": "High-rate small SYN packets suggest a SYN flood or connection exhaustion attempt.",
        "web_syn_flood": "SYN traffic targeting web ports at high rate may indicate HTTP/HTTPS flooding.",
        "web_target_high_rate": "High request rate to a web service may indicate application-layer abuse.",
        "amplification_pattern": "Traffic pattern may indicate UDP/DNS amplification abuse.",
    }

    for item in signatures:
        if item in reason_map:
            parts.append(reason_map[item])
        elif item.startswith("risky_port_"):
            port = item.replace("risky_port_", "")
            parts.append(f"Detected SYN traffic targeting high-risk port {port}.")

    if not parts:
        parts.append("Traffic pattern appears atypical based on model analysis.")

    model_name = "NSL-KDD model" if use_nsl_kdd_model else "seed model"
    parts.append(f"{model_name} confidence score: {ml_score:.2f}.")
    return " ".join(parts)
