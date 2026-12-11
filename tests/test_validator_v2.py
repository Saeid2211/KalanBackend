import os
import tempfile
import unittest
from unittest.mock import patch
from kalan import config, links, scoring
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

    def test_tcp_preflight_requires_three_successful_connections(self):
        checker = Checker(config.load(None))
        with patch("kalan.checker.socket.create_connection") as connect:
            connect.return_value.__enter__.return_value = object()
            ok, detail = checker._transport_preflight({"proto": "VLESS", "host": "127.0.0.1", "port": 443})
        self.assertTrue(ok)
        self.assertEqual(detail["successes"], 3)
        self.assertEqual(connect.call_count, 3)
