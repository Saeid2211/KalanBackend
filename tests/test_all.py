import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kalan import collector, config, links, publish, scoring, server, signing  # noqa: E402
from kalan.checker import Checker  # noqa: E402
from kalan.db import DB  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"
PBK = "A" * 43
REALITY = "vless://%s@example.com:443?type=tcp&security=reality&pbk=%s&sid=ab12&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#r1" % (UUID, PBK)
VMESS = "vmess://" + base64.b64encode(json.dumps({"v": "2", "ps": "vm", "add": "vm.example.com", "port": "443", "id": UUID,
        "aid": "0", "net": "ws", "host": "cdn.example.com", "path": "/ws", "tls": "tls", "sni": "cdn.example.com"}).encode()).decode()
SS = "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode().rstrip("=") + "@1.2.3.4:8388#ss1"
SS_LEGACY = "ss://" + base64.b64encode(b"chacha20-ietf-poly1305:pw@5.6.7.8:9000").decode() + "#legacy"
TROJAN = "trojan://pass123@t.example.com:443?type=ws&path=%2Ftr&host=h.example.com&sni=t.example.com#tj"


class Links(unittest.TestCase):
    def test_parse_all(self):
        for l, proto in ((REALITY, "VLESS"), (VMESS, "VMess"), (SS, "Shadowsocks"), (SS_LEGACY, "Shadowsocks"), (TROJAN, "Trojan")):
            p = links.parse(l)
            self.assertIsNotNone(p, l)
            self.assertEqual(p["proto"], proto)
            self.assertIsNotNone(links.outbound(l, "o0"), l)

    def test_details(self):
        ob = links.outbound(REALITY, "o0")
        self.assertEqual(ob["flow"], "xtls-rprx-vision")
        self.assertEqual(ob["tls"]["reality"]["public_key"], PBK)
        self.assertEqual(links.outbound(VMESS, "o1")["transport"]["type"], "ws")
        self.assertEqual(links.parse(SS_LEGACY)["host"], "5.6.7.8")
        self.assertEqual(links.outbound(TROJAN, "o2")["transport"]["headers"]["Host"], "h.example.com")

    def test_rejects_junk(self):
        bad = ["vless://not-a-uuid@a.com:443?security=tls#x",
               "vless://%s@a.com:443?security=reality&pbk=short&sid=zz#x" % UUID,
               "vless://%s@a.com:443?type=xhttp&security=tls#x" % UUID,
               "vless://%s@a.com:0?security=tls#x" % UUID,
               "ss://" + base64.b64encode(b"rc4-md5:pw").decode() + "@1.1.1.1:1#x",
               "vless://%s@a.com:443?security=tls&flow=xtls-rprx-vision&type=ws#x" % UUID,
               "garbage", ""]
        for l in bad:
            self.assertIsNone(links.outbound(l, "o"), l)

    def test_b64_variants(self):
        raw = "hello world??>>"
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            s = enc(raw.encode()).decode()
            self.assertEqual(links.b64(s), raw)
            self.assertEqual(links.b64(s.rstrip("=")), raw)


class Scoring(unittest.TestCase):
    def test_order(self):
        good = dict(ok_ratio=1.0, median_ms=200, jitter_ms=20, speed_mbps=12, upload_mbps=4, gate1_ok=True, protocol_ok=True, dest_ok=True, egress_ok=True, stability_ok=True, throughput_ok=True, qualified=True, stability_ratio=1.0)
        slow = dict(ok_ratio=1.0, median_ms=1200, jitter_ms=300, speed_mbps=0.5, upload_mbps=0.2, gate1_ok=True, protocol_ok=True, dest_ok=True, egress_ok=True, stability_ok=True, throughput_ok=True, qualified=True, stability_ratio=1.0)
        lossy = dict(ok_ratio=0.4, median_ms=200, jitter_ms=20, speed_mbps=12, gate1_ok=True, protocol_ok=True, dest_ok=True, egress_ok=True, stability_ok=True, throughput_ok=True, qualified=True, stability_ratio=1.0)
        nodest = dict(good, dest_ok=False)
        self.assertGreater(scoring.score(good), scoring.score(slow))
        self.assertEqual(scoring.score(lossy), 0.0)
        self.assertEqual(scoring.score(nodest), 0.0)
        self.assertEqual(scoring.score(None), 0.0)
        self.assertGreater(scoring.score(good, "VLESS", REALITY), scoring.score(good, "VMess", VMESS))


class Signing(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path, pub = signing.generate(d)
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            priv = signing.load_private(path)
            sig = signing.sign(priv, b"data")
            self.assertTrue(signing.verify(pub, b"data", sig))
            self.assertFalse(signing.verify(pub, b"datb", sig))
            self.assertFalse(signing.verify(pub, b"data", "AAAA"))


def mkcfg(d):
    c = config.load(None)
    c.update(data_dir=os.path.join(d, "data"), public_dir=os.path.join(d, "public"), port=0)
    os.makedirs(c["data_dir"], exist_ok=True)
    return c


class Database(unittest.TestCase):
    def test_lifecycle(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = mkcfg(d)
            db = DB(os.path.join(d, "t.db"))
            ps = [links.parse(l) for l in (REALITY, VMESS, SS, TROJAN)]
            db.upsert_seen(ps)
            self.assertEqual(db.stats()["pending"], 4)
            good = dict(ok_ratio=1, median_ms=200, jitter_ms=10, loss=0, speed_mbps=8, upload_mbps=2, gate1_ok=True, protocol_ok=True, dest_ok=True, egress_ok=True, stability_ok=True, throughput_ok=True, qualified=True, stability_ratio=1.0)
            db.record(ps[0]["id"], good, 90.0)
            for _ in range(cfg["expire_fail_streak"]):
                db.record(ps[1]["id"], None, 0.0)
            self.assertEqual(db.expire(cfg), 1)
            pool = db.top_pool(cfg)
            self.assertEqual([p["id"] for p in pool], [ps[0]["id"]])
            self.assertEqual(db.next_seq(), 1)
            self.assertEqual(db.next_seq(), 2)

    def test_per_host_limit(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = mkcfg(d)
            db = DB(os.path.join(d, "t.db"))
            ps = [links.parse("trojan://p%d@same.example.com:%d?sni=a#n%d" % (i, 1000 + i, i)) for i in range(5)]
            db.upsert_seen(ps)
            good = dict(ok_ratio=1, median_ms=100, jitter_ms=1, loss=0, speed_mbps=9, upload_mbps=1, gate1_ok=True, protocol_ok=True, dest_ok=True, egress_ok=True, stability_ok=True, throughput_ok=True, qualified=True, stability_ratio=1.0)
            for p in ps:
                db.record(p["id"], good, 80.0)
            self.assertEqual(len(db.top_pool(cfg)), cfg["per_host_limit"])


class FakeChecker(Checker):
    """No sing-box/curl needed: only the orchestration and pruning logic is exercised."""
    def _check_config(self, path):
        with open(path) as f:
            cfg = json.load(f)
        for i, ob in enumerate(cfg["outbounds"]):
            if ob.get("server") == "poison.example.com":
                return False, "decode config: outbounds[%d]: invalid" % i
        return True, ""

    def _start(self, path):
        class P:
            stderr = None
            def poll(self): return None
            def terminate(self): pass
            def wait(self, t=None): pass
            def kill(self): pass
        return P()

    def _wait_ports(self, proc, ports, timeout=15):
        pass

    def _transport_preflight(self, item):
        return True, {"kind": "tcp-test-double", "successes": 3, "attempts": 3}

    def _direct_egress_identity(self, url, timeout):
        return "9.9.9.9", "US"

    def _egress_identity(self, port, url, timeout):
        return "1.1.1.1", "US"

    def _curl_detailed(self, port, url, timeout, upload_file=None):
        ok = (port % 2 == 0)
        size = os.path.getsize(upload_file) if upload_file and ok else (5_000_000 if ok else 0)
        return ok, 0.3, 1_000_000.0 if ok else 0.0, size

    def _curl(self, port, url, timeout, upload_file=None):
        return (port % 2 == 0), 0.3, 1_000_000.0


class CheckerTest(unittest.TestCase):
    def test_curl_requires_successful_2xx_response(self):
        checker = Checker({"curl": "curl"})
        cases = [
            ("200", 0, True),
            ("204", 0, True),
            ("302", 0, False),
            ("404", 22, False),
            ("500", 22, False),
            ("200", 7, False),
        ]

        for code, exit_code, expected in cases:
            fake = type("CurlResult", (), {
                "returncode": exit_code,
                "stdout": f"{code} 0.1 100000 20000",
                "stderr": "",
            })()

            with self.subTest(http=code, exit_code=exit_code):
                with patch("kalan.checker.subprocess.run", return_value=fake) as mocked:
                    ok, _, rate = checker._curl(1234, "https://probe.example", 3)
                    self.assertIn("-f", mocked.call_args.args[0])

                self.assertEqual(ok, expected)
                self.assertEqual(rate > 0, expected)

    def test_cloudflare_trace_extracts_valid_exit_identity(self):
        checker = Checker({"curl": "curl"})
        checker._curl_body = lambda port, url, timeout: "ip=1.1.1.1\nloc=US\n"
        self.assertEqual(
            checker._egress_identity(1234, "https://www.cloudflare.com/cdn-cgi/trace", 3),
            ("1.1.1.1", "US"),
        )

        checker._curl_body = lambda port, url, timeout: "ip=not-an-ip\nloc=USA\n"
        self.assertEqual(
            checker._egress_identity(1234, "https://www.cloudflare.com/cdn-cgi/trace", 3),
            (None, None),
        )

    def test_batch_prunes_and_scores(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = mkcfg(d)
            cfg["base_port"] = 22000
            cfg["stability_seconds"] = 0
            cfg["stability_samples"] = 1
            cfg["stability_interval_seconds"] = 0
            poison = links.parse("trojan://pw@poison.example.com:443?sni=x#poison")
            items = [links.parse(l) for l in (REALITY, VMESS, SS, TROJAN)] + [poison]
            res = FakeChecker(cfg).run_batch(items)
            self.assertNotIn(poison["id"], res)
            self.assertEqual(len(res), 4)
            for sid, (m, sc) in res.items():
                self.assertIn("ok_ratio", m)
            self.assertTrue(any(sc > 0 for _, sc in res.values()))


class Api(unittest.TestCase):
    def test_pool_signed_and_protected(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = mkcfg(d)
            cfg.update(api_keys=["appkey"], admin_token="adm")
            db = DB(os.path.join(d, "t.db"))
            p = links.parse(REALITY)
            db.upsert_seen([p])
            db.record(p["id"], dict(ok_ratio=1, median_ms=150, jitter_ms=5, loss=0,
                                      speed_mbps=9, upload_mbps=2, gate1_ok=True, protocol_ok=True, dest_ok=True, egress_ok=True, stability_ok=True, throughput_ok=True, qualified=True, stability_ratio=1.0,
                                      exit_ip="1.1.1.1", exit_country="US"), 91.0)
            _, pub = signing.generate(os.path.join(d, "k"))
            priv = signing.load_private(os.path.join(d, "k", "private.pem"))
            doc = publish.build_doc(cfg, db, db.top_pool(cfg))
            publish.write(cfg, doc, priv)
            srv = server.serve(cfg, db, {"seq": doc["seq"]})
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = "http://127.0.0.1:%d" % srv.server_address[1]
            try:
                def get(path, headers=None):
                    return urllib.request.urlopen(urllib.request.Request(base + path, headers=headers or {}))
                with get("/v1/pool", {"X-Kalan-Key": "appkey"}) as r:
                    body, sig = r.read(), r.headers["X-Kalan-Signature"]
                    etag = r.headers["ETag"]
                self.assertTrue(signing.verify(pub, body, sig))
                self.assertFalse(signing.verify(pub, body + b" ", sig))
                j = json.loads(body)
                self.assertEqual(j["servers"][0]["link"], REALITY)
                self.assertEqual(j["servers"][0]["exit_ip"], "1.1.1.1")
                self.assertEqual(j["servers"][0]["exit_country"], "US")
                self.assertGreater(j["valid_until"], j["generated"])
                with self.assertRaises(urllib.error.HTTPError) as c:
                    get("/v1/pool")
                self.assertEqual(c.exception.code, 401)
                with self.assertRaises(urllib.error.HTTPError) as c:
                    get("/v1/pool", {"X-Kalan-Key": "appkey", "If-None-Match": etag})
                self.assertEqual(c.exception.code, 304)
                self.assertEqual(json.load(get("/v1/health"))["total"], 1)
                with self.assertRaises(urllib.error.HTTPError) as c:
                    get("/admin")
                self.assertEqual(c.exception.code, 401)
                self.assertIn(b"KALAN backend", get("/admin", {"Authorization": "Bearer adm"}).read())
            finally:
                srv.shutdown()


class Collector(unittest.TestCase):
    def test_extract_and_mirrors(self):
        plain = "\n".join([REALITY, "junk", TROJAN])
        self.assertEqual(collector.extract(plain), [REALITY, TROJAN])
        self.assertEqual(collector.extract(base64.b64encode(plain.encode()).decode()), [REALITY, TROJAN])
        m = collector.mirrors("https://raw.githubusercontent.com/u/r/refs/heads/main/a/b.txt")
        self.assertEqual(m[1], "https://cdn.jsdelivr.net/gh/u/r@main/a/b.txt")
        m = collector.mirrors("https://github.com/u/r/raw/main/x.txt")
        self.assertEqual(m[1], "https://cdn.jsdelivr.net/gh/u/r@main/x.txt")


if __name__ == "__main__":
    unittest.main()
