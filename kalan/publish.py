import json
import os
import time

from . import signing


def build_doc(cfg, db, pool):
    now = int(time.time())
    return {
        "version": 1, "seq": max(db.next_seq(), now), "generated": now,
        "valid_until": now + int(cfg["pool_valid_hours"] * 3600),
        "servers": [{
            "id": s["id"], "link": s["link"], "name": s["name"], "proto": s["proto"],
            "exit_ip": s.get("exit_ip"), "exit_country": s.get("exit_country"),
            "ping": s["ping"], "jitter": s["jitter"], "loss": s["loss"],
            "speed": s["speed"], "upload": s["upload"], "score": s["score"], "checked": int(s["last_check"]),
        } for s in pool],
    }


def write(cfg, doc, priv):
    """Canonical bytes + detached signature, written atomically so servers/CDNs never see a half file."""
    body = json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    sig = signing.sign(priv, body)
    d = cfg["public_dir"]
    os.makedirs(d, exist_ok=True)
    for name, data in (("pool.json", body), ("pool.sig", sig.encode())):
        tmp = os.path.join(d, name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, os.path.join(d, name))
    return body, sig
