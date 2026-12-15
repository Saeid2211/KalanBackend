import copy
import hashlib
import os
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import collector, publish
from .checker import Checker


def source_fingerprint(urls):
    # Stable identity for the exact set of upstream feeds.
    canonical = "\n".join(sorted(set(urls)))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _reset_for_source_change(db, urls, log):
    # Do not keep testing candidates imported from removed repositories.
    fingerprint = source_fingerprint(urls)
    previous = db.get_meta("source_fingerprint")
    if previous == fingerprint:
        return False

    old_count = db.stats().get("total", 0)
    db.q("DELETE FROM server_sources")
    db.q("DELETE FROM source_health")
    if old_count:
        db.q("DELETE FROM validation_history")
        db.q("DELETE FROM history")
        db.q("DELETE FROM servers")

    db.set_meta("source_fingerprint", fingerprint)
    db.set_meta("last_full_refresh_at", 0)
    log("SOURCE_SET_CHANGED sources=%d removed_old_candidates=%d; full rescan forced" % (
        len(urls), old_count))
    return True


def _build_checker_lanes(checker, cfg, batch_size):
    """Clone the checker into bounded lanes with non-overlapping local ports.

    Each lane runs at most one sing-box process at a time. Different lanes use
    disjoint inbound port ranges, so source batches can be checked concurrently.
    """
    lane_count = max(1, min(int(cfg.get("parallel_batches", 7)), 7))
    base_port = int(cfg.get("base_port", 21000))
    # Each batch contains at most batch_size candidates, so this stride prevents
    # any inbound range from overlapping the next lane's range.
    stride = max(int(cfg.get("batch_port_stride", batch_size + 8)), batch_size)
    highest_port = base_port + (lane_count - 1) * stride + batch_size - 1
    if base_port < 1 or highest_port > 65535:
        raise ValueError(
            "checker port ranges are invalid: base=%d lanes=%d stride=%d batch=%d"
            % (base_port, lane_count, stride, batch_size)
        )

    lanes = []
    for index in range(lane_count):
        lane_checker = copy.copy(checker)
        lane_checker.cfg = dict(cfg)
        lane_checker.cfg["base_port"] = base_port + index * stride
        lanes.append(lane_checker)
    return lanes


def _reserve_source_candidates(rows, changed, tested_ids, state, state_lock,
                               candidate_limit, source_quota):
    """Atomically filter and reserve IDs from a completed source."""
    with state_lock:
        eligible = [
            row for row in rows
            if row["id"] not in tested_ids and (row["checks"] == 0 or changed)
        ]
        eligible.sort(key=lambda row: (
            row["checks"] != 0,
            row.get("fail_streak", 0) >= 3,
            row.get("last_ok", 0) or row["last_check"] or 0,
            -(row.get("source_quality", 0.5) or 0.5),
        ))
        available = max(0, candidate_limit - state["tested_count"])
        take = min(source_quota, available, len(eligible))
        selected = eligible[:take]
        for row in selected:
            tested_ids.add(row["id"])
        state["tested_count"] += take
        return selected



def _effective_worker_config(cfg, db, log):
    """Choose a safe worker shape from CPU/RAM limits and persisted run feedback."""
    effective = dict(cfg)
    max_lanes = max(1, min(7, int(cfg.get("parallel_batches", 7))))
    max_per_lane = max(1, min(8, int(cfg.get("parallel", 5))))
    hard_max = min(max_lanes * max_per_lane,
                   max(1, int(cfg.get("max_concurrent_candidates", max_lanes * max_per_lane))))
    min_total = min(hard_max, max(1, int(cfg.get("min_concurrent_candidates", 12))))
    cpu_count = max(1, int(os.cpu_count() or 2))
    memory_cap = hard_max
    try:
        with open("/proc/meminfo", "r", encoding="ascii") as source:
            for line in source:
                if line.startswith("MemAvailable:"):
                    available_mb = int(line.split()[1]) // 1024
                    memory_cap = max(min_total, min(hard_max, available_mb // 220))
                    break
    except (OSError, ValueError, IndexError):
        pass

    state = db.get_meta("adaptive_worker_state", {}) or {}
    initial_target = hard_max if not bool(cfg.get("adaptive_workers", True)) else max(min_total, cpu_count * 12)
    target = int(state.get("total", min(hard_max, initial_target)))
    if not bool(cfg.get("adaptive_workers", True)):
        target = hard_max
    target = max(min_total, min(hard_max, memory_cap, target))
    # Find the largest exact worker factorization under the current resource budget.
    best = (1, 1)
    for lanes in range(1, max_lanes + 1):
        for per_lane in range(1, max_per_lane + 1):
            if lanes * per_lane <= target and lanes * per_lane > best[0] * best[1]:
                best = (lanes, per_lane)
    lanes, per_lane = best
    effective["parallel_batches"] = lanes
    effective["parallel"] = per_lane
    state.update({"total": lanes * per_lane, "lanes": lanes, "per_lane": per_lane,
                  "max_total": hard_max, "min_total": min_total,
                  "cpu_count": cpu_count, "memory_cap": memory_cap})
    log("ADAPTIVE_WORKERS total=%d lanes=%d candidates_per_lane=%d cpu=%d memory_cap=%d" % (
        lanes * per_lane, lanes, per_lane, cpu_count, memory_cap))
    return effective, state


def _update_adaptive_worker_state(db, state, summary, cfg, log):
    """Increase concurrency slowly after healthy cycles; back off immediately on runner errors."""
    state = dict(state or {})
    total = max(1, int(state.get("total", 1)))
    maximum = max(total, int(state.get("max_total", total)))
    minimum = min(maximum, max(1, int(state.get("min_total", 1))))
    clean = int(state.get("healthy_cycles", 0))
    reason = "steady"
    max_cycle_seconds = max(300, int(cfg.get("max_cycle_seconds", 4500)))
    duration = float(summary.get("duration_seconds", 0))
    failed_batches = int(summary.get("failed_batches", 0))
    tested = int(summary.get("tested", 0))

    if failed_batches > 0:
        total = max(minimum, int(total * 0.80))
        clean = 0
        reason = "batch_errors_backoff"
    elif duration > max_cycle_seconds:
        total = max(minimum, int(total * 0.85))
        clean = 0
        reason = "cycle_time_backoff"
    elif tested >= 20:
        clean += 1
        recovery_cycles = max(2, int(cfg.get("adaptive_recovery_cycles", 2)))
        if clean >= recovery_cycles and total < maximum:
            total = min(maximum, total + max(1, int(total * 0.10)))
            clean = 0
            reason = "healthy_cycle_scale_up"
    state.update({"total": total, "healthy_cycles": clean,
                  "last_reason": reason, "last_duration_seconds": round(duration, 2),
                  "last_tested": tested, "last_failed_batches": failed_batches,
                  "updated_at": int(time.time())})
    db.set_meta("adaptive_worker_state", state)
    log("ADAPTIVE_NEXT total=%d reason=%s healthy_streak=%d" % (total, reason, clean))
    return state


def run_cycle(cfg, db, checker, priv, status, log=print):
    # KALAN_MANUAL_FULL_RESCAN_V3
    cycle_started = time.monotonic()
    worker_cfg, adaptive_state = _effective_worker_config(cfg, db, log)
    urls = list(dict.fromkeys(list(cfg["repos"]) + list(cfg.get("extra_sources", []))))
    _reset_for_source_change(db, urls, log)
    source_count = len(urls)

    now = time.time()
    full_refresh_seconds = max(1, int(cfg.get("full_refresh_hours", 6))) * 3600
    last_full_refresh = float(db.get_meta("last_full_refresh_at", 0) or 0)
    # A manual GitHub Actions Run workflow is an explicit operator request to
    # rescan source repositories and retest a full candidate batch immediately.
    # Scheduled five-minute runs remain incremental unless the six-hour timer is due.
    force_full_refresh = (
        bool(cfg.get("force_full_refresh", False))
        or os.environ.get("GITHUB_EVENT_NAME", "").lower() == "workflow_dispatch"
        or os.environ.get("KALAN_FORCE_FULL_REFRESH", "").lower() in {"1", "true", "yes"}
    )
    full_refresh_due = force_full_refresh or now - last_full_refresh >= full_refresh_seconds
    if force_full_refresh:
        log("manual refresh requested; forcing full source scan and candidate validation")
    if full_refresh_due:
        candidate_limit = int(cfg.get("full_refresh_candidates", cfg.get("max_candidates", 400)))
        log("full refresh is due; candidates=%d" % candidate_limit)
    else:
        candidate_limit = int(cfg.get("incremental_candidates", 60))

    batch_size = max(1, int(cfg["batch_size"]))
    source_quota = max(1, min(int(cfg.get("source_candidate_quota", 4)), batch_size))
    publish_lock = threading.RLock()
    state_lock = threading.RLock()
    state = {"failed_batches": 0, "tested_count": 0, "screened_count": 0,
             "deep_count": 0, "qualified_count": 0, "failure_stages": {}}
    tested_ids = set()
    # Bounded checker lanes run independent sing-box processes concurrently.
    # Each lane owns a disjoint local inbound port range.
    lane_checkers = _build_checker_lanes(checker, worker_cfg, batch_size)
    available_lanes = queue.Queue()
    for lane_checker in lane_checkers:
        available_lanes.put(lane_checker)
    test_executor = ThreadPoolExecutor(max_workers=len(lane_checkers))
    pending_futures = []
    last_fingerprint = {"value": None}

    def pool_fingerprint(pool):
        return tuple(
            (row["id"], row["score"], row["ping"], row["jitter"], row["loss"],
             row["speed"], row["upload"], row.get("exit_ip"), row.get("exit_country"),
             row.get("last_ok", row.get("last_check")), row.get("provisional", 0))
            for row in pool
        )

    def publish_if_changed(force=False):
        pool = db.top_pool(cfg)
        if not pool:
            # Never replace the last valid signed snapshot with an empty pool.
            return None
        fingerprint = pool_fingerprint(pool)
        if not force and fingerprint == last_fingerprint["value"]:
            return None
        document = publish.build_doc(cfg, db, pool)
        publish.write(cfg, document, priv)
        last_fingerprint["value"] = fingerprint
        status["seq"] = document["seq"]
        status["last_cycle"] = time.strftime("%Y-%m-%d %H:%M:%S")
        status["pool_size"] = len(pool)
        status["valid_until"] = document["valid_until"]
        return document

    def on_progress(item, metrics, score):
        # Invoked only after every hard gate, including egress, stability and throughput, passes.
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

    def run_batch(batch, label, lane_checker):
        if not batch:
            return
        try:
            results = lane_checker.run_batch(batch, on_progress=on_progress)
        except Exception as error:
            # A batch may have published early provisional rows before sing-box
            # exits. Remove only those unverified rows; established servers are
            # protected by discard_provisional's provisional=1 predicate.
            with publish_lock:
                for item in batch:
                    db.discard_provisional(item["id"])
                publish_if_changed()
            with state_lock:
                state["failed_batches"] += 1
            log("batch failed (%s): %s" % (label, error))
            return

        # Replace provisional measurements with final speed/upload/identity metrics.
        with publish_lock:
            for item in batch:
                metrics, score = results.get(item["id"], (None, 0.0))
                db.record(item["id"], metrics, score)
            publish_if_changed()
        with state_lock:
            for item in batch:
                metrics, score = results.get(item["id"], (None, 0.0))
                if metrics and metrics.get("screen_passed"):
                    state["screened_count"] += 1
                    state["deep_count"] += 1
                stage = (metrics or {}).get("failure_stage", "batch_missing_result")
                state["failure_stages"][stage] = state["failure_stages"].get(stage, 0) + 1
                if score > 0:
                    state["qualified_count"] += 1
        log("checked %d candidates (%s)" % (len(batch), label))

    def execute_batch(batch, label):
        lane_checker = available_lanes.get()
        try:
            run_batch(batch, label, lane_checker)
        finally:
            available_lanes.put(lane_checker)

    def schedule_batch(batch, label):
        if batch:
            pending_futures.append(test_executor.submit(execute_batch, batch, label))

    def on_source(url, source_items, changed, source_meta=None):
        # Track feed reliability even when an endpoint is empty or fell back to cache.
        source_meta = source_meta or {}
        source_health = db.record_source_health(
            url, source_meta, int(source_meta.get("parsed_count", len(source_items))),
            int(source_meta.get("unique_count", len(source_items))))
        log("SOURCE_HEALTH status=%s quality=%.3f links=%d parsed=%d unique=%d failures=%d" % (
            source_health["status"], source_health["quality"], source_health["raw_links"],
            source_health["parsed"], source_health["unique"], source_health["failure_count"]))
        if not source_items:
            return
        db.upsert_seen(source_items, source_url=url)
        rows = db.candidates_for_ids([item["id"] for item in source_items])
        # The collector currently invokes callbacks on its coordinating thread.
        # Keep reservation atomic as a defensive guarantee if that ever changes.
        selected = _reserve_source_candidates(
            rows, changed, tested_ids, state, state_lock,
            candidate_limit, source_quota,
        )
        if selected:
            log("SOURCE_READY %s changed=%s candidates=%d" % (url, changed, len(selected)))
            # One Checker batch at a time avoids collisions on its local inbound ports.
            schedule_batch(selected, "source " + url)

    parsed = collector.fetch_all(cfg, log, on_source=on_source)
    log("collected %d unique links from %d sources" % (len(parsed), source_count))
    if not parsed and db.stats()["total"] == 0:
        log("nothing collected and nothing known; no pool exists yet")
        return

    # Use the remaining cycle budget for the existing pool and older candidates.
    with state_lock:
        remaining = max(0, candidate_limit - state["tested_count"])
        already_tested = set(tested_ids)
    if remaining:
        rows = db.pick_candidates(candidate_limit + len(already_tested))
        candidates = [row for row in rows if row["id"] not in already_tested][:remaining]
        # DB ordering is deterministic and incorporates pool freshness, retry cooldown,
        # consecutive failures and historical source quality.
        for start in range(0, len(candidates), batch_size):
            batch = candidates[start:start + batch_size]
            with state_lock:
                for item in batch:
                    tested_ids.add(item["id"])
                state["tested_count"] += len(batch)
            schedule_batch(batch, "incremental scan")

    # Finish all queued checks before expiry/lease renewal. Source fetches and
    # source callbacks were not blocked by these queued checks.
    for future in pending_futures:
        try:
            future.result()
        except Exception as error:
            with state_lock:
                state["failed_batches"] += 1
            log("queued checker task failed: %s" % error)
    test_executor.shutdown(wait=True)

    failed_batches = state["failed_batches"]
    if full_refresh_due and failed_batches == 0:
        db.set_meta("last_full_refresh_at", int(time.time()))
        log("six-hour full refresh completed")
    elif full_refresh_due:
        log("six-hour full refresh not marked complete because %d batch(es) failed" % failed_batches)

    removed = db.expire(cfg)
    # Renew the signed lease even if membership did not change.
    with publish_lock:
        published = publish_if_changed(force=True)
    if published is not None:
        log("POOL_RENEWED seq=%s valid_until=%s" % (
            published["seq"], published["valid_until"]))

    pool = db.top_pool(cfg)
    status["pool_size"] = len(pool)
    duration = time.monotonic() - cycle_started
    with state_lock:
        summary = {
            "generated_at": int(time.time()),
            "duration_seconds": round(duration, 2),
            "sources": source_count,
            "discovered_unique": len(parsed),
            "tested": state["tested_count"],
            "screen_passed": state["screened_count"],
            "deep_tested": state["deep_count"],
            "qualified": state["qualified_count"],
            "failed_batches": state["failed_batches"],
            "failure_stages": dict(state["failure_stages"]),
            "pool_size": len(pool),
            "removed": removed,
            "stats": db.stats(),
        }
    db.set_meta("last_cycle_metrics", summary)
    _update_adaptive_worker_state(db, adaptive_state, summary, cfg, log)
    log("cycle done: tested=%d screen_passed=%d deep=%d qualified=%d pool=%d removed=%d duration=%.1fs stats=%s" % (
        state["tested_count"], state["screened_count"], state["deep_count"],
        state["qualified_count"], len(pool), removed, duration, db.stats()))


def loop(cfg, db, priv, status, stop, log=print):
    checker = Checker(cfg, log)
    while not stop.is_set():
        started = time.monotonic()
        try:
            run_cycle(cfg, db, checker, priv, status, log)
        except Exception as error:
            log("cycle error: %s" % error)
        interval = max(1, int(cfg.get("interval_minutes", 1))) * 60
        elapsed = time.monotonic() - started
        stop.wait(max(0.0, interval - elapsed))
