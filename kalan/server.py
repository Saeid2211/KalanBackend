"""Small dependency-free HTTP API. Put it behind a TLS reverse proxy (Caddy/nginx/Cloudflare) in production."""
import hmac
import html
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class RateLimiter:
    def __init__(self, per_min):
        self.per_min, self.hits, self.lock = per_min, {}, threading.Lock()

    def allow(self, ip):
        now = time.time()
        with self.lock:
            start, n = self.hits.get(ip, (now, 0))
            if now - start > 60:
                start, n = now, 0
            self.hits[ip] = (start, n + 1)
            if len(self.hits) > 10000:
                self.hits.clear()
            return n + 1 <= self.per_min


def make_handler(cfg, db, status):
    limiter = RateLimiter(cfg["rate_limit_per_min"])

    def read(name):
        try:
            with open(os.path.join(cfg["public_dir"], name), "rb") as f:
                return f.read()
        except OSError:
            return None

    class H(BaseHTTPRequestHandler):
        server_version = "Kalan"

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="application/json", headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _ip(self):
            return self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()

        def _admin_ok(self):
            tok = cfg["admin_token"]
            if not tok:
                return False
            given = self.headers.get("Authorization", "").removeprefix("Bearer ").strip() or \
                parse_qs(urlsplit(self.path).query).get("token", [""])[0]
            return hmac.compare_digest(given.encode(), tok.encode())

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/v1/health":
                s = db.stats()
                s.update(status)
                return self._send(200, json.dumps(s).encode())
            if path in ("/v1/pool", "/v1/pool.sig", "/pool.json", "/pool.sig"):
                if not limiter.allow(self._ip()):
                    return self._send(429, b'{"error":"rate limit"}')
                keys = cfg["api_keys"]
                if keys and not any(hmac.compare_digest(self.headers.get("X-Kalan-Key", "").encode(), k.encode()) for k in keys):
                    return self._send(401, b'{"error":"unauthorized"}')
                body, sig = read("pool.json"), read("pool.sig")
                if body is None or sig is None:
                    return self._send(503, b'{"error":"pool not ready"}')
                if path.endswith(".sig"):
                    return self._send(200, sig, "text/plain")
                etag = '"%s"' % sig.decode()[:24]
                if self.headers.get("If-None-Match") == etag:
                    return self._send(304, b"", headers={"ETag": etag})
                return self._send(200, body, headers={"X-Kalan-Signature": sig.decode(), "ETag": etag})
            if path.startswith("/admin"):
                if not self._admin_ok():
                    return self._send(401, b"unauthorized", "text/plain")
                if path == "/admin/api/servers":
                    rows = [dict(r) for r in db.q("SELECT id,name,proto,host,port,score,ping,jitter,loss,speed,upload,fail_streak,checks,oks,last_check FROM servers ORDER BY score DESC LIMIT 500")]
                    return self._send(200, json.dumps(rows).encode())
                if path == "/admin/api/metrics":
                    metrics = {
                        "cycle": db.get_meta("last_cycle_metrics", {}),
                        "adaptive_workers": db.get_meta("adaptive_worker_state", {}),
                        "sources": [dict(r) for r in db.q(
                            "SELECT url,last_status,quality,success_count,failure_count,raw_link_count,parsed_count,unique_count,checked_at,last_success_at "
                            "FROM source_health ORDER BY quality DESC")],
                        "failure_stages_24h": [dict(r) for r in db.q(
                            "SELECT failure_stage,COUNT(*) AS attempts,SUM(passed) AS passed "
                            "FROM validation_history WHERE ts>=? GROUP BY failure_stage ORDER BY attempts DESC",
                            (time.time() - 86400,))],
                    }
                    return self._send(200, json.dumps(metrics).encode())
                return self._send(200, self._dashboard().encode(), "text/html; charset=utf-8")
            return self._send(404, b'{"error":"not found"}')

        def _dashboard(self):
            s = db.stats()
            cycle = db.get_meta("last_cycle_metrics", {}) or {}
            workers = db.get_meta("adaptive_worker_state", {}) or {}
            rows = db.q("SELECT name,proto,host,port,score,ping,speed,upload,loss,fail_streak,checks,oks,last_check FROM servers ORDER BY score DESC LIMIT 100")
            sources = db.q("SELECT url,last_status,quality,success_count,failure_count,raw_link_count,parsed_count,unique_count FROM source_health ORDER BY quality DESC")
            tr = "".join(
                "<tr><td>%s</td><td>%s</td><td>%s:%s</td><td>%.1f</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s/%s</td></tr>" % (
                    html.escape(str(r["name"])), r["proto"], html.escape(r["host"]), r["port"], r["score"] or 0,
                    r["ping"] or "-", "%.1f" % r["speed"] if r["speed"] else "-", "%.1f" % r["upload"] if r["upload"] else "-",
                    "%.0f%%" % ((r["loss"] or 0) * 100), r["fail_streak"], r["oks"], r["checks"])
                for r in rows)
            source_tr = "".join(
                "<tr><td>%s</td><td>%s</td><td>%.1f%%</td><td>%s</td><td>%s/%s</td><td>%s</td></tr>" % (
                    html.escape(str(r["url"])), html.escape(str(r["last_status"])),
                    100.0 * float(r["quality"] or 0), r["unique_count"],
                    r["success_count"], r["failure_count"], r["raw_link_count"])
                for r in sources)
            return ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                    "<title>KALAN backend</title>"
                    "<style>body{font:14px system-ui;background:#0b1030;color:#eef;margin:20px}td,th{padding:6px 10px;border-bottom:1px solid #334;text-align:left}table{border-collapse:collapse;width:100%%;margin-bottom:24px}section{margin:18px 0;padding:12px;border:1px solid #334;border-radius:10px}code{color:#8de}</style>"
                    "<h2>KALAN backend · live validation</h2>"
                    "<section><p>servers: %d &middot; alive: %d &middot; pending: %d &middot; last cycle: %s &middot; seq: %s</p>"
                    "<p>Cycle: %.1fs &middot; discovered: %d &middot; tested: %d &middot; stage-1 passed: %d &middot; stage-2: %d &middot; qualified: %d</p>"
                    "<p>Workers: %s lanes × %s per lane (next target: %s) &middot; batch errors: %s</p></section>"
                    "<h3>Source health</h3><table><tr><th>source</th><th>last status</th><th>quality</th><th>unique</th><th>success/fail</th><th>raw links</th></tr>%s</table>"
                    "<h3>Server pool</h3><table><tr><th>name</th><th>proto</th><th>endpoint</th><th>score</th><th>ping ms</th><th>down Mbps</th><th>up Mbps</th><th>loss</th><th>fail streak</th><th>ok/checks</th></tr>%s</table>" % (
                        s["total"], s["alive"], s["pending"], status.get("last_cycle", "-"), status.get("seq", "-"),
                        float(cycle.get("duration_seconds", 0) or 0), int(cycle.get("discovered_unique", 0) or 0),
                        int(cycle.get("tested", 0) or 0), int(cycle.get("screen_passed", 0) or 0),
                        int(cycle.get("deep_tested", 0) or 0), int(cycle.get("qualified", 0) or 0),
                        workers.get("lanes", status.get("worker_lanes", "-")),
                        workers.get("per_lane", "-"), workers.get("total", "-"),
                        int(cycle.get("failed_batches", 0) or 0), source_tr, tr))

    return H


def serve(cfg, db, status):
    srv = ThreadingHTTPServer((cfg["listen"], cfg["port"]), make_handler(cfg, db, status))
    srv.daemon_threads = True
    return srv
