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
                return self._send(200, self._dashboard().encode(), "text/html; charset=utf-8")
            return self._send(404, b'{"error":"not found"}')

        def _dashboard(self):
            s = db.stats()
            rows = db.q("SELECT name,proto,host,port,score,ping,speed,upload,loss,fail_streak,checks,oks,last_check FROM servers ORDER BY score DESC LIMIT 100")
            tr = "".join(
                "<tr><td>%s</td><td>%s</td><td>%s:%s</td><td>%.1f</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s/%s</td></tr>" % (
                    html.escape(str(r["name"])), r["proto"], html.escape(r["host"]), r["port"], r["score"] or 0,
                    r["ping"] or "-", "%.1f" % r["speed"] if r["speed"] else "-", "%.1f" % r["upload"] if r["upload"] else "-",
                    "%.0f%%" % ((r["loss"] or 0) * 100), r["fail_streak"], r["oks"], r["checks"])
                for r in rows)
            return ("<!doctype html><meta charset=utf-8><title>KALAN backend</title>"
                    "<style>body{font:14px system-ui;background:#0b1030;color:#eef;margin:20px}td,th{padding:4px 10px;border-bottom:1px solid #334}</style>"
                    "<h2>KALAN backend</h2><p>servers: %d &middot; alive: %d &middot; pending: %d &middot; last cycle: %s &middot; seq: %s</p>"
                    "<table><tr><th>name<th>proto<th>endpoint<th>score<th>ping ms<th>down Mbps<th>up Mbps<th>loss<th>fail streak<th>ok/checks</tr>%s</table>" % (
                        s["total"], s["alive"], s["pending"], status.get("last_cycle", "-"), status.get("seq", "-"), tr))

    return H


def serve(cfg, db, status):
    srv = ThreadingHTTPServer((cfg["listen"], cfg["port"]), make_handler(cfg, db, status))
    srv.daemon_threads = True
    return srv
