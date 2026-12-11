import os
import tempfile
import unittest
from unittest.mock import patch
from kalan import config, links, publish, scoring
from kalan.checker import Checker
from kalan.db import DB


class ValidatorV2GateTests(unittest.TestCase):
    def test_scoring_fails_closed_when_any_hard_gate_fails(self):
        metrics = {
            "gate1_ok": True, "protocol_ok": True, "dest_ok": True,
            "egress_ok": True, "stability_ok": True, "throughput_ok": True,
            "ok_ratio": 1.0, "median_ms": 100, "jitter_ms": 5,
            "stability_ratio": 1.0, "speed_mbps": 10.0, "upload_mbps": 1.0,
        }
        self.assertGreater(scoring.score(metrics, "VLESS", "vless://example"), 0)
        for gate in ("gate1_ok", "protocol_ok", "dest_ok", "egress_ok", "stability_ok", "throughput_ok"):
            failed = dict(metrics)
            failed[gate] = False
            self.assertEqual(scoring.score(failed, "VLESS", "vless://example"), 0.0, gate)

    def test_database_refuses_progress_without_every_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = directory
            db = DB(os.path.join(directory, "validator.db"))
            server = links.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#test")
            db.upsert_seen([server])
            with self.assertRaises(ValueError):
                db.record_progress(server["id"], {"dest_ok": True}, 90.0)
            self.assertEqual(db.top_pool(cfg), [])

    def test_completed_attempt_persists_gate_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = directory
            db = DB(os.path.join(directory, "history.db"))
            server = links.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#history")
            db.upsert_seen([server])
            metrics = {
                "gate1_ok": True, "protocol_ok": True, "dest_ok": True,
                "egress_ok": True, "stability_ok": True, "throughput_ok": True,
                "qualified": True, "ok_ratio": 1.0, "median_ms": 100,
                "jitter_ms": 5, "stability_ratio": 1.0,
                "speed_mbps": 8.0, "upload_mbps": 1.0,
                "failure_stage": "qualified", "validation_version": 2,
            }
            db.record(server["id"], metrics, 85.0)
            row = db.q("SELECT passed,details_json FROM validation_history WHERE server_id=?", (server["id"],))[0]
            self.assertEqual(row["passed"], 1)
            self.assertIn('"gate1_ok":true', row["details_json"])

    def test_udp_preflight_is_not_mistaken_for_a_tcp_probe(self):
        checker = Checker(config.load(None))
        ok, detail = checker._transport_preflight({"proto": "Hysteria2", "host": "example.com", "port": 443})
        self.assertTrue(ok)
        self.assertEqual(detail["kind"], "udp-awaiting-protocol-handshake")
        self.assertEqual(detail["successes"], 0)


    def test_last_known_good_identity_survives_progress_and_failed_recheck(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = directory
            db = DB(os.path.join(directory, "identity.db"))
            server = links.parse(
                "vless://11111111-2222-3333-4444-555555555555@identity.example:443?security=tls#identity"
            )
            db.upsert_seen([server])
            good = {
                "gate1_ok": True, "protocol_ok": True, "dest_ok": True,
                "egress_ok": True, "stability_ok": True, "throughput_ok": True,
                "qualified": True, "ok_ratio": 1.0, "median_ms": 100,
                "jitter_ms": 5, "stability_ratio": 1.0,
                "speed_mbps": 8.0, "upload_mbps": 1.0,
                "direct_ip": "9.9.9.9", "exit_ip": "1.1.1.1", "exit_country": "US",
                "failure_stage": "qualified", "validation_version": 2,
            }
            db.record(server["id"], good, 85.0)

            # A qualified refresh with temporarily absent identity fields must not
            # erase the last-known-good pair stored for the established server.
            refresh = dict(good, direct_ip=None, exit_ip=None, exit_country=None)
            db.record_progress(server["id"], refresh, 85.0)
            row = db.q(
                "SELECT direct_ip,exit_ip,exit_country FROM servers WHERE id=?",
                (server["id"],),
            )[0]
            self.assertEqual(row["direct_ip"], "9.9.9.9")
            self.assertEqual(row["exit_ip"], "1.1.1.1")
            self.assertEqual(row["exit_country"], "US")

            # A later failed sample must also keep the last successful identity.
            db.record(server["id"], None, 0.0)
            row = db.q(
                "SELECT direct_ip,exit_ip,exit_country FROM servers WHERE id=?",
                (server["id"],),
            )[0]
            self.assertEqual(row["direct_ip"], "9.9.9.9")
            self.assertEqual(row["exit_ip"], "1.1.1.1")
            self.assertEqual(row["exit_country"], "US")


    def test_published_checked_time_is_last_success_not_last_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = config.load(None)
            cfg["data_dir"] = directory
            db = DB(os.path.join(directory, "checked-time.db"))
            server = links.parse(
                "vless://11111111-2222-3333-4444-555555555555@checked.example:443?security=tls#checked"
            )
            db.upsert_seen([server])
            good = {
                "gate1_ok": True, "protocol_ok": True, "dest_ok": True,
                "egress_ok": True, "stability_ok": True, "throughput_ok": True,
                "qualified": True, "ok_ratio": 1.0, "median_ms": 100,
                "jitter_ms": 5, "stability_ratio": 1.0,
                "speed_mbps": 8.0, "upload_mbps": 1.0,
                "failure_stage": "qualified", "validation_version": 2,
            }
            db.record(server["id"], good, 85.0)
            successful = db.q(
                "SELECT last_ok FROM servers WHERE id=?", (server["id"],)
            )[0]["last_ok"]

            # A failed recheck updates last_check but must not make an old
            # last-known-good result look newly validated in the signed pool.
            import time
            time.sleep(1.05)
            db.record(server["id"], None, 0.0)
            row = db.top_pool(cfg)[0]
            document = publish.build_doc(cfg, db, [row])
            self.assertEqual(document["servers"][0]["checked"], int(successful))
            self.assertGreater(int(row["last_check"]), document["servers"][0]["checked"])

    def test_tcp_preflight_requires_three_successful_connections(self):
        checker = Checker(config.load(None))
        with patch("kalan.checker.socket.create_connection") as connect:
            connect.return_value.__enter__.return_value = object()
            ok, detail = checker._transport_preflight({"proto": "VLESS", "host": "127.0.0.1", "port": 443})
        self.assertTrue(ok)
        self.assertEqual(detail["successes"], 3)
        self.assertEqual(connect.call_count, 3)
