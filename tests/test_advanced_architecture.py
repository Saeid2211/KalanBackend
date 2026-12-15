import os
import tempfile
import unittest
from unittest.mock import patch

from kalan import config, links
from kalan.db import DB
from kalan.checker import Checker
from kalan.worker import _effective_worker_config, _update_adaptive_worker_state


class AdaptivePoolArchitectureTests(unittest.TestCase):
    def test_source_quality_and_source_membership_are_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(os.path.join(directory, "source.db"))
            candidate = links.parse(
                "vless://11111111-2222-3333-4444-555555555555@source.example:443?security=tls#source"
            )
            url = "https://feed.example/sub.txt"
            db.upsert_seen([candidate], source_url=url)
            health = db.record_source_health(
                url, {"last_status": 200, "link_count": 1, "changed_at": 10}, 1, 1
            )
            row = db.candidates_for_ids([candidate["id"]])[0]
            self.assertEqual(row["source_quality"], health["quality"])
            self.assertGreater(row["source_quality"], 0.5)
            self.assertEqual(health["unique"], 1)

    def test_source_failure_reduces_quality_without_erasing_last_success(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(os.path.join(directory, "source.db"))
            url = "https://feed.example/sub.txt"
            good = db.record_source_health(
                url, {"last_status": 200, "link_count": 10}, 10, 10
            )
            failed = db.record_source_health(
                url, {"last_status": "error", "link_count": 10}, 0, 0
            )
            row = db.q("SELECT last_success_at,success_count,failure_count FROM source_health WHERE url=?", (url,))[0]
            self.assertGreater(row["last_success_at"], 0)
            self.assertEqual(row["success_count"], 1)
            self.assertEqual(row["failure_count"], 1)
            self.assertLess(failed["quality"], good["quality"])

    def test_adaptive_parallelism_respects_hard_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg.update(parallel_batches=7, parallel=5, min_concurrent_candidates=12,
                       max_concurrent_candidates=35)
            db = DB(os.path.join(directory, "adaptive.db"))
            with patch("kalan.worker.os.cpu_count", return_value=2):
                effective, state = _effective_worker_config(cfg, db, lambda *_: None)
            self.assertLessEqual(effective["parallel_batches"] * effective["parallel"], 35)
            self.assertGreaterEqual(effective["parallel_batches"] * effective["parallel"], 12)
            self.assertLessEqual(effective["parallel_batches"], 7)
            self.assertLessEqual(effective["parallel"], 5)
            self.assertEqual(state["total"], effective["parallel_batches"] * effective["parallel"])

    def test_batch_finishes_all_fast_screens_before_starting_deep_checks(self):
        class FakeProcess:
            def terminate(self): pass
            def wait(self, timeout=None): pass
            def kill(self): pass

        class OrderedChecker(Checker):
            def __init__(self, cfg, expected_ids):
                super().__init__(cfg, lambda *_: None)
                self.expected_ids = set(expected_ids)
                self.screened = set()
                self.deep = set()

            def _build(self, items):
                return {"mock": True}, [(item, self.cfg["base_port"] + index)
                                        for index, item in enumerate(items)]

            def _check_config(self, path): return True, ""
            def _start(self, path): return FakeProcess()
            def _wait_ports(self, proc, ports, timeout=15): pass
            def _direct_egress_identity(self, url, timeout): return "9.9.9.9", "US"

            def _measure(self, port, upload_file, on_ready=None, item=None,
                         direct_identity=None, screen_only=False):
                self.screened.add(item["id"])
                return {
                    "screen_passed": True, "failure_stage": "screen_passed",
                    "gate1_ok": True, "protocol_ok": True, "dest_ok": True,
                    "egress_ok": True, "stability_ok": False, "throughput_ok": False,
                    "qualified": False, "ok_ratio": 1.0, "loss": 0.0,
                    "median_ms": 100, "setup_ms": 100, "jitter_ms": 1,
                    "stability_ratio": 1.0, "speed_mbps": 0.0, "upload_mbps": 0.0,
                }

            def _finish_measure(self, port, upload_file, screen_metrics, on_ready=None):
                self.assert_all_screens_complete()
                metrics = dict(screen_metrics)
                metrics.update({
                    "stability_ok": True, "throughput_ok": True, "qualified": True,
                    "failure_stage": "qualified", "stability_ratio": 1.0,
                    "speed_mbps": 10.0, "upload_mbps": 2.0,
                })
                self.deep.add(next(item_id for item_id, p in self.id_ports.items() if p == port))
                if on_ready:
                    on_ready(metrics)
                return metrics

            def assert_all_screens_complete(self):
                if self.screened != self.expected_ids:
                    raise AssertionError("Stage 2 started before every Stage 1 screen completed")

        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg.update(base_port=23000, parallel=3, stability_seconds=0,
                       stability_samples=1, stability_interval_seconds=0)
            items = [links.parse(
                "trojan://pw@node%d.example:443?sni=example.com#node%d" % (i, i)
            ) for i in range(3)]
            checker = OrderedChecker(cfg, [item["id"] for item in items])
            checker.id_ports = {item["id"]: cfg["base_port"] + index
                                for index, item in enumerate(items)}
            result = checker.run_batch(items)
            self.assertEqual(len(result), 3)
            self.assertTrue(all(score > 0 for _metrics, score in result.values()))
            self.assertEqual(checker.deep, checker.expected_ids)

    def test_worker_backoff_on_batch_failure_and_gradual_scale_up(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            db = DB(os.path.join(directory, "adaptive.db"))
            state = {"total": 20, "min_total": 12, "max_total": 35, "healthy_cycles": 1}
            backed_off = _update_adaptive_worker_state(
                db, state, {"duration_seconds": 300, "tested": 50, "failed_batches": 1}, cfg,
                lambda *_: None,
            )
            self.assertLess(backed_off["total"], 20)
            self.assertEqual(backed_off["healthy_cycles"], 0)


    def test_transient_failed_recheck_preserves_last_qualified_pool_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            db = DB(os.path.join(directory, "retention.db"))
            candidate = links.parse(
                "vless://11111111-2222-3333-4444-555555555555@source.example:443?security=tls#retention"
            )
            db.upsert_seen([candidate])

            good = {
                "validation_version": 3,
                "gate1_ok": True, "protocol_ok": True, "dest_ok": True,
                "egress_ok": True, "stability_ok": True, "throughput_ok": True,
                "qualified": True, "failure_stage": "qualified",
                "median_ms": 120, "jitter_ms": 5, "loss": 0.0,
                "speed_mbps": 10.0, "upload_mbps": 2.0,
                "setup_ms": 120, "stability_ratio": 1.0,
                "direct_ip": "8.8.8.8", "exit_ip": "1.1.1.1", "exit_country": "US",
            }
            db.record(candidate["id"], good, 80.0)

            failed = {
                "validation_version": 3,
                "gate1_ok": False, "protocol_ok": False, "dest_ok": False,
                "egress_ok": False, "stability_ok": False, "throughput_ok": False,
                "qualified": False, "failure_stage": "gate1_transport",
            }
            db.record(candidate["id"], failed, 0.0)

            row = db.candidates_for_ids([candidate["id"]])[0]
            self.assertEqual(row["qualified"], 1)
            for gate in ("gate1_ok", "protocol_ok", "egress_ok", "stability_ok", "throughput_ok"):
                self.assertEqual(row[gate], 1, gate)
            self.assertEqual(row["fail_streak"], 1)
            self.assertEqual(row["speed"], 10.0)
            self.assertEqual(row["upload"], 2.0)

            pool = db.top_pool(cfg)
            self.assertTrue(any(server["id"] == candidate["id"] for server in pool))
            latest = db.q(
                "SELECT failure_stage FROM validation_history WHERE server_id=? ORDER BY ts DESC LIMIT 1",
                (candidate["id"],),
            )[0]
            self.assertEqual(latest["failure_stage"], "gate1_transport")



if __name__ == "__main__":
    unittest.main()
