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
    cands = db.pick_candidates(cfg["max_candidates"])
    random.shuffle(cands)
    cands.sort(key=lambda c: (c["checks"] != 0, c["score"] <= 0))   # unchecked first, then currently-good ones
    size = cfg["batch_size"]
    for i in range(0, len(cands), size):
        batch = cands[i:i + size]
        try:
            res = checker.run_batch(batch)
        except Exception as e:
            log("batch failed: %s" % e)
            continue
        for it in batch:
            m, sc = res.get(it["id"], (None, 0.0))
            db.record(it["id"], m, sc)
        log("checked %d/%d" % (min(i + size, len(cands)), len(cands)))
    removed = db.expire(cfg)
    pool = db.top_pool(cfg)
    if pool:  # never replace a healthy published pool with an empty one
        doc = publish.build_doc(cfg, db, pool)
        publish.write(cfg, doc, priv)
        status["seq"] = doc["seq"]
    status["last_cycle"] = time.strftime("%Y-%m-%d %H:%M:%S")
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
