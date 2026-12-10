"""Quality score 0..100 from REAL measurements made through each proxy (not TCP pings)."""
from . import links


def score(m, proto="", link=""):
    if not m or m.get("ok_ratio", 0) < 0.6 or not m.get("dest_ok"):
        return 0.0
    avail = m["ok_ratio"] * 35.0                                    # reachability / packet loss
    med = m.get("median_ms") or 1000.0
    lat = max(0.0, min(1.0, 1 - (med - 150.0) / 1350.0)) * 25.0      # 150 ms = full, 1.5 s = 0
    jit = max(0.0, min(1.0, 1 - (m.get("jitter_ms") or 0.0) / 400.0)) * 10.0
    sp = m.get("speed_mbps")
    spd = (min(sp / 10.0, 1.0) * 25.0) if sp is not None else 8.0   # 10 Mbps = full
    up = m.get("upload_mbps")
    upl = (min(up / 3.0, 1.0) * 5.0) if up is not None else 2.0
    return round(min(100.0, avail + lat + jit + spd + upl + links.quality(proto, link)), 1)
