"""Quality score 0..100. Five mandatory validation gates fail closed."""
from . import links


def score(m, proto="", link=""):
    if not m:
        return 0.0
    mandatory = ("gate1_ok", "protocol_ok", "dest_ok", "egress_ok", "stability_ok", "throughput_ok")
    if not all(bool(m.get(gate)) for gate in mandatory):
        return 0.0
    if m.get("ok_ratio", 0.0) < 1.0:
        return 0.0
    setup = m.get("setup_ms") or m.get("median_ms") or 1000.0
    latency = max(0.0, min(1.0, 1.0 - max(0.0, setup - 120.0) / 1380.0)) * 20.0
    jitter = max(0.0, min(1.0, 1.0 - (m.get("jitter_ms") or 0.0) / 250.0)) * 10.0
    stability = max(0.0, min(1.0, m.get("stability_ratio") or 0.0)) * 15.0
    speed = m.get("speed_mbps") or 0.0
    download = min(max(speed, 0.0) / 10.0, 1.0) * 25.0
    upload_rate = m.get("upload_mbps") or 0.0
    upload = min(max(upload_rate, 0.0) / 2.0, 1.0) * 5.0
    availability = min(max(m.get("ok_ratio", 0.0), 0.0), 1.0) * 20.0
    return round(min(100.0, availability + latency + jitter + stability + download + upload + links.quality(proto, link)), 1)
