import json
import fcntl
import os
import time

from . import signing


def build_doc(cfg, db, pool):
    now = int(time.time())
    seq = db.next_pool_seq() if hasattr(db, "next_pool_seq") else max(db.next_seq(), now)
    return {
        "version": 1,
        "seq": seq,
        "generated": now,
        "valid_until": now + int(cfg["pool_valid_hours"] * 3600),
        "servers": [{
            "id": s["id"], "link": s["link"], "name": s["name"], "proto": s["proto"],
            "exit_ip": s.get("exit_ip"), "exit_country": s.get("exit_country"),
            "ping": s["ping"], "jitter": s["jitter"], "loss": s["loss"],
            "speed": s["speed"], "upload": s["upload"], "score": s["score"],
            "checked": int(s.get("last_ok") or 0),
        } for s in pool],
    }

def write(cfg, doc, priv):
    """Write a signed pool atomically under a process-shared publication lock."""
    body = json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    sig = signing.sign(priv, body)
    directory = cfg["public_dir"]
    os.makedirs(directory, exist_ok=True)
    os.makedirs(cfg["data_dir"], exist_ok=True)
    lock_path = os.path.join(cfg["data_dir"], "pool-publish.lock")

    # The live Git mirror uses the same lock so it can never stage a mixed body/signature pair.
    with open(lock_path, "a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            for name, data in (("pool.json", body), ("pool.sig", sig.encode("ascii"))):
                target = os.path.join(directory, name)
                temporary = target + ".tmp"
                with open(temporary, "wb") as output:
                    output.write(data)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, target)
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    return body, sig
