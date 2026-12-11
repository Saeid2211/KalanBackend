import os
import tempfile
import unittest

from kalan import config, links, publish, signing
from kalan.checker import Checker
from kalan.db import DB


REALITY = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=tls&sni=example.com#live"


class IncrementalCheckerTests(unittest.TestCase):
    def test_ready_callback_happens_before_speed_probe(self):
        cfg = config.load(None)
        cfg["probe_count"] = 3
        cfg["targets"] = ["probe", "destination"]
        cfg["speed_url"] = "speed"
        cfg["probe_timeout"] = 1
        checker = Checker(cfg)
        events = []

        def fake_curl(_port, url, _timeout, upload_file=None):
            events.append("upload" if upload_file else url)
            return True, 0.1, 1_000_000.0

        checker._curl = fake_curl
        checker._egress_identity = lambda *_args: ("1.1.1.1", "US")
        metrics = checker._measure(25000, None, on_ready=lambda value: events.append("READY"))

        self.assertTrue(metrics["dest_ok"])
        self.assertLess(events.index("READY"), events.index("speed"))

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
                "loss": 0.0, "speed_mbps": None, "upload_mbps": None,
                "dest_ok": True, "exit_ip": None, "exit_country": None,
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


if __name__ == "__main__":
    unittest.main()
