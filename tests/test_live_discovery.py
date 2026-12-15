import email.message
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest.mock import patch

from kalan import collector, config, links, publish, signing, worker
from kalan.checker import Checker
from kalan.db import DB


REALITY = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=tls&sni=example.com#live"
TROJAN = "trojan://pass123@edge.example.com:443?sni=edge.example.com#new"


class FakeResponse:
    def __init__(self, body, headers=None):
        self.body = body
        self.headers = headers or email.message.Message()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit=-1):
        return self.body if limit < 0 else self.body[:limit]


class IncrementalCheckerTests(unittest.TestCase):
    def test_ready_callback_waits_until_all_five_gates_finish(self):
        cfg = config.load(None)
        cfg.update({
            "probe_count": 3,
            "targets": ["probe", "destination", "destination-two"],
            "required_target_successes": 2,
            "speed_url": "speed",
            "upload_url": "upload",
            "probe_timeout": 1,
            "stability_seconds": 0,
            "stability_samples": 1,
            "stability_interval_seconds": 0,
            "download_bytes": 5_000_000,
            "min_download_mbps": 0.0,
            "min_upload_mbps": 0.0,
        })
        checker = Checker(cfg)
        events = []

        def fake_curl(_port, url, _timeout, upload_file=None):
            events.append("upload-old" if upload_file else url)
            return True, 0.1, 1_000_000.0

        def fake_detailed(_port, url, _timeout, upload_file=None):
            events.append("upload" if upload_file else "download")
            size = os.path.getsize(upload_file) if upload_file else 5_000_000
            return True, 0.1, 1_000_000.0, size

        checker._curl = fake_curl
        checker._curl_detailed = fake_detailed
        checker._transport_preflight = lambda _item: (True, {"kind": "tcp", "successes": 3, "attempts": 3})
        checker._egress_identity = lambda *_args: ("1.1.1.1", "US")
        with tempfile.NamedTemporaryFile() as upload:
            upload.write(b"x" * 262_144)
            upload.flush()
            metrics = checker._measure(
                25000,
                upload.name,
                on_ready=lambda value: events.append("READY"),
                item={"proto": "VLESS", "host": "example.com", "port": 443},
                direct_identity=("8.8.8.8", "US"),
            )

        self.assertTrue(metrics["qualified"])
        self.assertTrue(all(metrics[key] for key in (
            "gate1_ok", "protocol_ok", "dest_ok", "egress_ok", "stability_ok", "throughput_ok"
        )))
        self.assertGreater(events.index("READY"), events.index("download"))
        self.assertGreater(events.index("READY"), events.index("upload"))

    def test_progress_callback_does_not_count_test_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            server = links.parse(REALITY)
            self.assertIsNotNone(server)
            db.upsert_seen([server])
            metrics = {
                "ok_ratio": 1.0, "median_ms": 100, "jitter_ms": 5,
                "loss": 0.0, "speed_mbps": 10.0, "upload_mbps": 2.0,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": None, "exit_country": None,
            }
            db.record_progress(server["id"], metrics, 80.0)
            row = db.q("SELECT checks,oks,score,dest_ok FROM servers WHERE id=?", (server["id"],))[0]
            self.assertEqual(row["checks"], 0)
            self.assertEqual(row["oks"], 0)
            self.assertEqual(row["dest_ok"], 1)
            self.assertEqual(len(db.top_pool(cfg)), 1)

            db.record(server["id"], metrics, 81.0)
            row = db.q("SELECT checks,oks FROM servers WHERE id=?", (server["id"],))[0]
            self.assertEqual(row["checks"], 1)
            self.assertEqual(row["oks"], 1)

    def test_pool_publication_sequence_is_strictly_increasing(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            first = publish.build_doc(cfg, db, [])
            second = publish.build_doc(cfg, db, [])
            self.assertGreater(second["seq"], first["seq"])

    def test_publish_write_keeps_signature_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            _path, public_key = signing.generate(os.path.join(cfg["data_dir"], "keys"))
            private_key = signing.load_private(os.path.join(cfg["data_dir"], "keys", "private.pem"))
            document = {"version": 1, "seq": 1, "generated": 1, "valid_until": 9999999999, "servers": []}
            body, signature = publish.write(cfg, document, private_key)
            self.assertTrue(signing.verify(public_key, body, signature))

    def test_source_etag_and_304_keep_each_sources_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = os.path.join(directory, "cache")
            url = "https://raw.githubusercontent.com/example/repo/main/sub.txt"
            first_headers = email.message.Message()
            first_headers["ETag"] = '"revision-1"'
            first_headers["Last-Modified"] = "Fri, 11 Dec 2026 10:00:00 GMT"
            not_modified_headers = email.message.Message()
            not_modified_headers["ETag"] = '"revision-1"'

            with patch(
                "kalan.collector.urllib.request.urlopen",
                side_effect=[
                    FakeResponse(REALITY.encode(), first_headers),
                    urllib.error.HTTPError(url, 304, "Not Modified", not_modified_headers, None),
                ],
            ) as mocked:
                first = collector.fetch_source(url, cache, log=lambda *_: None)
                second = collector.fetch_source(url, cache, log=lambda *_: None)

            self.assertEqual(first, [REALITY])
            self.assertEqual(second, [REALITY])
            self.assertEqual(mocked.call_count, 2)
            second_request = mocked.call_args_list[1].args[0]
            self.assertEqual(second_request.get_header("If-none-match"), '"revision-1"')
            self.assertEqual(second_request.get_header("If-modified-since"), "Fri, 11 Dec 2026 10:00:00 GMT")

            state_path = os.path.join(cache, "source_state.json")
            with open(state_path, encoding="utf-8") as source:
                state = json.load(source)
            source_meta = next(iter(state["sources"].values()))
            self.assertEqual(source_meta["etag"], '"revision-1"')
            self.assertEqual(source_meta["last_status"], 304)
            self.assertTrue(source_meta["changed_at"] <= source_meta["checked_at"])

    def test_source_change_replaces_only_that_source_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = os.path.join(directory, "cache")
            first_url = "https://raw.githubusercontent.com/example/one/main/sub.txt"
            second_url = "https://raw.githubusercontent.com/example/two/main/sub.txt"

            def response_for(text, etag):
                headers = email.message.Message()
                headers["ETag"] = etag
                return FakeResponse(text.encode(), headers)

            with patch(
                "kalan.collector.urllib.request.urlopen",
                side_effect=[
                    response_for(REALITY, '"one-1"'),
                    response_for(TROJAN, '"two-1"'),
                    response_for(REALITY + "\n" + TROJAN, '"one-2"'),
                ],
            ):
                old_first = collector.fetch_source(first_url, cache, log=lambda *_: None)
                second = collector.fetch_source(second_url, cache, log=lambda *_: None)
                new_first = collector.fetch_source(first_url, cache, log=lambda *_: None)

            self.assertEqual(old_first, [REALITY])
            self.assertEqual(second, [TROJAN])
            self.assertEqual(new_first, [REALITY, TROJAN])

            with open(os.path.join(cache, "source_state.json"), encoding="utf-8") as source:
                state = json.load(source)
            self.assertEqual(len(state["sources"]), 2)

    def test_successful_cycle_renews_existing_signed_pool_even_if_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            cfg["incremental_candidates"] = 0
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            server = links.parse(REALITY)
            db.upsert_seen([server])
            metrics = {
                "ok_ratio": 1.0, "median_ms": 100, "jitter_ms": 5,
                "loss": 0.0, "speed_mbps": 10.0, "upload_mbps": 2.0,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": None, "exit_country": None,
            }
            db.record(server["id"], metrics, 85.0)
            db.set_meta(
                "source_fingerprint",
                worker.source_fingerprint(cfg["repos"] + cfg.get("extra_sources", [])),
            )
            db.set_meta("last_full_refresh_at", int(time.time()))
            _path, public_key = signing.generate(os.path.join(cfg["data_dir"], "keys"))
            private_key = signing.load_private(os.path.join(cfg["data_dir"], "keys", "private.pem"))

            with patch("kalan.worker.collector.fetch_all", return_value=[]):
                worker.run_cycle(
                    cfg, db, Checker(cfg), private_key, {}, log=lambda *_: None
                )

            body = open(os.path.join(cfg["public_dir"], "pool.json"), "rb").read()
            signature = open(os.path.join(cfg["public_dir"], "pool.sig"), encoding="utf-8").read()
            document = json.loads(body)
            self.assertTrue(signing.verify(public_key, body, signature))
            self.assertGreater(document["valid_until"], int(time.time()) + 5 * 3600)
            self.assertEqual(len(document["servers"]), 1)

    def test_full_refresh_defaults_are_six_hours_and_incremental(self):
        cfg = config.load(None)
        self.assertEqual(cfg["full_refresh_hours"], 6)
        self.assertEqual(cfg["incremental_candidates"], 105)
        self.assertEqual(cfg["full_refresh_candidates"], 1000)
        self.assertEqual(cfg["source_parallel"], 3)
        self.assertEqual(cfg["parallel_batches"], 7)
        self.assertEqual(cfg["parallel"], 5)
        self.assertEqual(cfg["pool_valid_hours"], 6)
        self.assertEqual(cfg["repos"], [
            "https://radarhub.top/v2ray.txt",
            "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
        ])
        self.assertEqual(cfg["extra_sources"], [])

    def test_legacy_config_sources_are_replaced_unless_custom_sources_are_enabled(self):
        expected = config.load(None)["repos"]
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            with open(path, "w", encoding="utf-8") as target:
                json.dump({
                    "data_dir": os.path.join(directory, "data"),
                    "public_dir": os.path.join(directory, "public"),
                    "repos": ["https://old.example/old.txt"],
                    "extra_sources": ["https://old.example/extra.txt"],
                }, target)
            loaded = config.load(path)
        self.assertEqual(loaded["repos"], expected)
        self.assertEqual(loaded["extra_sources"], [])

    def test_extract_decodes_base64_subscription_even_when_header_contains_https(self):
        import base64
        body = base64.b64encode((REALITY + "\n" + TROJAN).encode("utf-8")).decode("ascii")
        subscription = "#profile-web-page-url: https://example.org/profile\n" + body
        self.assertEqual(collector.extract(subscription), [REALITY, TROJAN])

    def test_source_set_change_discards_old_database_candidates_and_forces_full_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            old_server = links.parse(REALITY)
            db.upsert_seen([old_server])
            db.set_meta("source_fingerprint", "legacy-source-set")
            db.set_meta("last_full_refresh_at", int(time.time()))

            with patch("kalan.worker.collector.fetch_all", return_value=[]):
                worker.run_cycle(cfg, db, Checker(cfg), None, {}, log=lambda *_: None)

            self.assertEqual(db.stats()["total"], 0)
            self.assertEqual(db.get_meta("last_full_refresh_at"), 0)
            self.assertEqual(
                db.get_meta("source_fingerprint"),
                worker.source_fingerprint(cfg["repos"] + cfg.get("extra_sources", [])),
            )

    def test_low_score_provisional_is_pool_eligible_until_final_result(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            server = links.parse(REALITY)
            db.upsert_seen([server])
            metrics = {
                "ok_ratio": 1.0, "median_ms": 1400, "jitter_ms": 300,
                "loss": 0.0, "speed_mbps": 1.0, "upload_mbps": 0.1,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": None, "exit_country": None,
            }
            db.record_progress(server["id"], metrics, 36.0)
            row = db.q("SELECT provisional,checks,speed,upload FROM servers WHERE id=?", (server["id"],))[0]
            self.assertEqual(row["provisional"], 1)
            self.assertEqual(row["checks"], 0)
            self.assertEqual(row["speed"], 1.0)
            self.assertEqual(row["upload"], 0.1)
            self.assertEqual(len(db.top_pool(cfg)), 0)

            db.record(server["id"], metrics, 49.0)
            row = db.q("SELECT provisional,checks FROM servers WHERE id=?", (server["id"],))[0]
            self.assertEqual(row["provisional"], 0)
            self.assertEqual(row["checks"], 1)
            self.assertEqual(db.top_pool(cfg), [])

    def test_fetch_all_notifies_for_each_source_as_it_finishes(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["repos"] = [
                "https://source-one.example/sub.txt",
                "https://source-two.example/sub.txt",
            ]
            cfg["extra_sources"] = []
            cfg["source_parallel"] = 2
            slow_finished = __import__("threading").Event()
            callbacks = []

            def fake_fetch(url, _cache_dir, _log, _timeout):
                if "source-one" in url:
                    time.sleep(0.02)
                    return [REALITY]
                time.sleep(0.20)
                slow_finished.set()
                return [TROJAN]

            def on_source(url, items, changed):
                callbacks.append((url, [item["id"] for item in items], changed))
                if "source-one" in url:
                    self.assertFalse(slow_finished.is_set())

            with patch("kalan.collector.fetch_source", side_effect=fake_fetch):
                merged = collector.fetch_all(cfg, log=lambda *_: None, on_source=on_source)

            self.assertEqual(len(callbacks), 2)
            self.assertEqual(len(merged), 2)
            self.assertTrue(any("source-one" in item[0] for item in callbacks))
            self.assertTrue(any("source-two" in item[0] for item in callbacks))

    def test_last_known_good_survives_transient_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            cfg["public_dir"] = os.path.join(directory, "public")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            established = links.parse(REALITY)
            candidate = links.parse(TROJAN)
            db.upsert_seen([established, candidate])

            good = {
                "ok_ratio": 1.0, "median_ms": 110, "jitter_ms": 5,
                "loss": 0.0, "speed_mbps": 12.0, "upload_mbps": 3.0,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": "1.1.1.1", "exit_country": "US",
            }
            db.record(established["id"], good, 88.0)

            # A transient failed recheck must not evict an established pool member.
            db.record(established["id"], None, 0.0)
            old_row = db.q(
                "SELECT score,dest_ok,provisional,fail_streak FROM servers WHERE id=?",
                (established["id"],),
            )[0]
            self.assertEqual(old_row["score"], 88.0)
            self.assertEqual(old_row["dest_ok"], 1)
            self.assertEqual(old_row["provisional"], 0)
            self.assertEqual(old_row["fail_streak"], 1)

            # A low-scoring provisional candidate is accepted, but ranks after
            # an established final server until its own full probe finishes.
            early = {
                "ok_ratio": 1.0, "median_ms": 1400, "jitter_ms": 300,
                "loss": 0.0, "speed_mbps": 1.0, "upload_mbps": 0.1,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": None, "exit_country": None,
            }
            db.record_progress(candidate["id"], early, 36.0)
            pool = db.top_pool(cfg)
            self.assertEqual([row["id"] for row in pool], [established["id"]])

            # Rechecking an established server must not turn it provisional or
            # erase its last complete throughput and egress measurements.
            db.record_progress(established["id"], early, 36.0)
            updated = db.q(
                "SELECT provisional,score,ping,jitter,loss,speed,upload,exit_ip FROM servers WHERE id=?",
                (established["id"],),
            )[0]
            self.assertEqual(updated["provisional"], 0)
            self.assertEqual(updated["score"], 88.0)
            self.assertEqual(updated["ping"], 110)
            self.assertEqual(updated["jitter"], 5)
            self.assertAlmostEqual(updated["loss"], 0.0)
            self.assertEqual(updated["speed"], 12.0)
            self.assertEqual(updated["upload"], 3.0)
            self.assertEqual(updated["exit_ip"], "1.1.1.1")


    def test_source_candidate_reservation_is_atomic_across_callbacks(self):
        row = {
            "id": "same-server", "checks": 0, "score": 0.0, "last_check": 0,
        }
        tested_ids = set()
        state = {"tested_count": 0}
        state_lock = threading.Lock()
        start = threading.Barrier(8)
        selected_ids = []
        selected_lock = threading.Lock()
        errors = []

        def reserve_once():
            try:
                start.wait(timeout=5)
                selected = worker._reserve_source_candidates(
                    [row], True, tested_ids, state, state_lock, 8, 1
                )
                with selected_lock:
                    selected_ids.extend(item["id"] for item in selected)
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=reserve_once) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=8)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(selected_ids, ["same-server"])
        self.assertEqual(state["tested_count"], 1)



    def test_checker_lanes_use_disjoint_local_port_ranges(self):
        cfg = config.load(None)
        cfg.update({
            "base_port": 21000,
            "batch_size": 20,
            "parallel_batches": 7,
            "batch_port_stride": 32,
        })
        original = Checker(cfg)
        lanes = worker._build_checker_lanes(original, cfg, 20)
        starts = [lane.cfg["base_port"] for lane in lanes]
        self.assertEqual(starts, [21000 + index * 32 for index in range(7)])

        ranges = [set(range(start, start + 20)) for start in starts]
        for index, first in enumerate(ranges):
            for second in ranges[index + 1:]:
                self.assertTrue(first.isdisjoint(second))
        self.assertEqual(original.cfg["base_port"], 21000)

    def test_checker_lane_port_allocation_rejects_overflow(self):
        cfg = config.load(None)
        cfg.update({
            "base_port": 65520,
            "batch_size": 20,
            "parallel_batches": 2,
            "batch_port_stride": 32,
        })
        with self.assertRaises(ValueError):
            worker._build_checker_lanes(Checker(cfg), cfg, 20)


    def test_failed_batch_discards_only_unverified_provisional_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = os.path.join(directory, "data")
            os.makedirs(cfg["data_dir"], exist_ok=True)
            db = DB(os.path.join(cfg["data_dir"], "test.db"))
            established = links.parse(REALITY)
            fresh = links.parse(TROJAN)
            db.upsert_seen([established, fresh])

            good = {
                "ok_ratio": 1.0, "median_ms": 105, "jitter_ms": 4,
                "loss": 0.0, "speed_mbps": 11.0, "upload_mbps": 2.5,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": "1.1.1.1", "exit_country": "US",
            }
            early = {
                "ok_ratio": 1.0, "median_ms": 250, "jitter_ms": 20,
                "loss": 0.0, "speed_mbps": 1.0, "upload_mbps": 0.1,
                "dest_ok": True, "gate1_ok": True, "protocol_ok": True, "egress_ok": True, "stability_ok": True, "throughput_ok": True, "qualified": True, "stability_ratio": 1.0, "exit_ip": None, "exit_country": None,
            }
            db.record(established["id"], good, 85.0)
            db.record_progress(established["id"], early, 45.0)
            db.record_progress(fresh["id"], early, 45.0)
            db.q("UPDATE servers SET gate1_ok=0, qualified=0 WHERE id=?", (fresh["id"],))

            db.discard_provisional(fresh["id"])

            fresh_row = db.q(
                "SELECT provisional,dest_ok,score FROM servers WHERE id=?",
                (fresh["id"],),
            )[0]
            self.assertEqual(fresh_row["provisional"], 0)
            self.assertEqual(fresh_row["dest_ok"], 0)
            self.assertEqual(fresh_row["score"], 0)

            established_row = db.q(
                "SELECT provisional,dest_ok,score,ping,jitter,loss,speed,upload,exit_ip "
                "FROM servers WHERE id=?",
                (established["id"],),
            )[0]
            self.assertEqual(established_row["provisional"], 0)
            self.assertEqual(established_row["dest_ok"], 1)
            self.assertEqual(established_row["score"], 85.0)
            self.assertEqual(established_row["ping"], 105)
            self.assertEqual(established_row["jitter"], 4)
            self.assertAlmostEqual(established_row["loss"], 0.0)
            self.assertEqual(established_row["speed"], 11.0)
            self.assertEqual(established_row["upload"], 2.5)
            self.assertEqual(established_row["exit_ip"], "1.1.1.1")


if __name__ == "__main__":
    unittest.main()
