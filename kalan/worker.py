import random
import threading
import time

from . import collector, publish, signing
from .checker import Checker
from .db import DB


def run_cycle(cfg, db, checker, priv, status, log=print):
    parsed = collector.fetch_all(cfg, log)
    log("collected %d unique links" % len(parsed))
    if not parsed and db.stats()["total"] == 0:
        log("nothing collected and nothing known; keeping the last published pool")
        return

    db.upsert_seen(parsed)
    candidates = db.pick_candidates(cfg["max_candidates"])
    random.shuffle(candidates)
    candidates.sort(key=lambda candidate: (candidate["checks"] != 0, candidate["score"] <= 0))
    batch_size = cfg["batch_size"]

    publish_lock = threading.RLock()
    last_fingerprint = {"value": None}

    def pool_fingerprint(pool):
        return tuple(
            (row["id"], row["score"], row["ping"], row["jitter"], row["loss"],
             row["speed"], row["upload"], row.get("exit_ip"), row.get("exit_country"),
             row["last_check"])
            for row in pool
        )

    def publish_if_changed():
        pool = db.top_pool(cfg)
        if not pool:
            # Never replace the last valid pool with an empty/failed scan.
            return None
        fingerprint = pool_fingerprint(pool)
        if fingerprint == last_fingerprint["value"]:
            return None
        document = publish.build_doc(cfg, db, pool)
        publish.write(cfg, document, priv)
        last_fingerprint["value"] = fingerprint
        status["seq"] = document["seq"]
        status["last_cycle"] = time.strftime("%Y-%m-%d %H:%M:%S")
        status["pool_size"] = len(pool)
        return document

    def on_progress(item, metrics, score):
        # Called from each checker thread as soon as this server is genuinely usable.
        if score <= 0:
            return
        with publish_lock:
            db.record_progress(item["id"], metrics, score)
            document = publish_if_changed()
        if document is not None:
            log("LIVE: verified %s (%s ms), pool=%d, seq=%s" % (
                item.get("name") or item["id"],
                int(metrics.get("median_ms") or 0),
                len(document["servers"]), document["seq"]))

    for start in range(0, len(candidates), batch_size):
        batch = candidates[start:start + batch_size]
        try:
            results = checker.run_batch(batch, on_progress=on_progress)
        except Exception as exc:
            log("batch failed: %s" % exc)
            continue

        # Final speed/upload/identity measurements replace the provisional metrics once.
        with publish_lock:
            for item in batch:
                metrics, score = results.get(item["id"], (None, 0.0))
                db.record(item["id"], metrics, score)
            publish_if_changed()
        log("checked %d/%d" % (min(start + batch_size, len(candidates)), len(candidates)))

    removed = db.expire(cfg)
    with publish_lock:
        publish_if_changed()
    pool = db.top_pool(cfg)
    status["pool_size"] = len(pool)
    log("cycle done: pool=%d removed=%d stats=%s" % (len(pool), removed, db.stats()))

def loop(cfg, db, priv, status, stop, log=print):
    checker = Checker(cfg, log)
    while not stop.is_set():
        try:
            run_cycle(cfg, db, checker, priv, status, log)
        except Exception as e:
            log("cycle error: %s" % e)
        stop.wait(cfg["interval_minutes"] * 60)
