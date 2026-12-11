"""REAL reachability checks: every candidate gets its own local mixed inbound inside ONE sing-box process,
and curl goes through it. This is what a TCP ping cannot tell you (the proxy may accept connections but pass nothing)."""
import json
import ipaddress
import os
import re
import socket
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from . import links, scoring


class Checker:
    def __init__(self, cfg, log=print):
        self.cfg = cfg
        self.log = log

    # ---- hooks (replaced in tests) -------------------------------------------------------------
    def _curl(self, port, url, timeout, upload_file=None):
        """-> (ok, seconds, bytes_per_second). Goes through the proxy listening on 127.0.0.1:port."""
        args = [self.cfg["curl"], "-sS", "-f", "-o", "/dev/null", "-x", "socks5h://127.0.0.1:%d" % port,
                "--max-time", str(timeout), "-w", "%{http_code} %{time_total} %{speed_download} %{speed_upload}"]
        if upload_file:
            args += ["--data-binary", "@" + upload_file]
        try:
            r = subprocess.run(args + [url], capture_output=True, text=True, timeout=timeout + 5)
            code, t, down, up = r.stdout.strip().split()[:4]
            rate = float(up) if upload_file else float(down)
            ok = r.returncode == 0 and 200 <= int(code) < 300
            return ok, float(t), rate if ok else 0.0
        except Exception:
            return False, 0.0, 0.0

    def _curl_body(self, port, url, timeout):
        """Return the HTTP response body through this exact proxy."""
        args = [self.cfg["curl"], "-sS", "-f",
                "-x", "socks5h://127.0.0.1:%d" % port,
                "--max-time", str(timeout)]
        try:
            r = subprocess.run(args + [url], capture_output=True, text=True,
                               timeout=timeout + 5)
            if r.returncode != 0:
                return None
            body = r.stdout.strip()
            return body[:8192] if body else None
        except Exception:
            return None

    def _egress_identity(self, port, url, timeout):
        """Read and validate the exit IP and country from Cloudflare Trace."""
        body = self._curl_body(port, url, timeout)
        if not body:
            return None, None

        fields = {}
        for line in body.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip()] = value.strip()

        exit_ip = None
        raw_ip = fields.get("ip", "")
        try:
            if raw_ip:
                exit_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            pass

        country = fields.get("loc", "").upper()
        if not re.fullmatch(r"[A-Z]{2}", country):
            country = None

        return exit_ip, country

    def _start(self, path):
        return subprocess.Popen([self.cfg["singbox"], "run", "-c", path], stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, start_new_session=True)

    def _check_config(self, path):
        r = subprocess.run([self.cfg["singbox"], "check", "-c", path], capture_output=True, text=True)
        return r.returncode == 0, (r.stderr or "") + (r.stdout or "")

    # ---- config -----------------------------------------------------------------------------
    def _build(self, items):
        base = self.cfg["base_port"]
        obs, ins, rules, kept = [], [], [], []
        for it in items:
            i = len(kept)
            ob = links.outbound(it["link"], "o%d" % i)
            if ob is None:
                continue
            kept.append((it, base + i))
            obs.append(ob)
            ins.append({"type": "mixed", "tag": "in%d" % i, "listen": "127.0.0.1", "listen_port": base + i})
            rules.append({"inbound": ["in%d" % i], "action": "route", "outbound": "o%d" % i})
        cfg = {"log": {"level": "error"}, "dns": {"servers": [{"type": "local", "tag": "local"}]},
               "inbounds": ins, "outbounds": obs + [{"type": "direct", "tag": "direct"}],
               "route": {"rules": rules, "final": "direct", "default_domain_resolver": "local"}}
        return cfg, kept

    def _measure(self, port, upload_file, on_ready=None):
        """Measure a proxy and emit it as soon as reachability + destination tests pass.

        Speed and upload probes intentionally happen AFTER on_ready: they enrich the
        metrics but do not delay the first publication of an already-working proxy.
        """
        c = self.cfg
        times, ok_n = [], 0
        for _ in range(c["probe_count"]):
            ok, t, _ = self._curl(port, c["targets"][0], c["probe_timeout"])
            if ok:
                ok_n += 1
                times.append(t * 1000.0)

        ratio = ok_n / float(c["probe_count"])
        m = {
            "ok_ratio": ratio,
            "loss": round(1 - ratio, 3),
            "median_ms": statistics.median(times) if times else None,
            "jitter_ms": statistics.pstdev(times) if len(times) > 1 else 0.0,
            "speed_mbps": None,
            "upload_mbps": None,
            "dest_ok": False,
            "exit_ip": None,
            "exit_country": None,
        }

        if ratio >= 0.6:
            m["dest_ok"] = all(
                self._curl(port, url, c["probe_timeout"])[0]
                for url in c["targets"][1:]
            )
            if m["dest_ok"] and on_ready is not None:
                # This callback is deliberately before identity/speed/upload probes.
                try:
                    on_ready(dict(m))
                except Exception as exc:
                    self.log("early-result callback failed: %s" % exc)

            if m["dest_ok"]:
                identity_url = c.get("identity_url")
                if not identity_url and len(c.get("targets", [])) > 1:
                    identity_url = c["targets"][1]
                if identity_url:
                    m["exit_ip"], m["exit_country"] = self._egress_identity(
                        port, identity_url, c["probe_timeout"])

                ok, _, rate = self._curl(port, c["speed_url"], 12)
                if ok and rate > 0:
                    m["speed_mbps"] = rate * 8 / 1e6
                if upload_file:
                    ok, _, rate = self._curl(port, c["upload_url"], 10, upload_file)
                    if ok and rate > 0:
                        m["upload_mbps"] = rate * 8 / 1e6
        return m

    def _wait_ports(self, proc, ports, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if proc.poll() is not None:
                raise RuntimeError("sing-box exited: " + (proc.stderr.read().decode("utf-8", "replace")[:500] if proc.stderr else ""))
            try:
                socket.create_connection(("127.0.0.1", ports[-1]), 0.5).close()
                return
            except OSError:
                time.sleep(0.3)
        raise RuntimeError("sing-box did not open its ports")

    # ---- public ------------------------------------------------------------------------------
    def run_batch(self, items, on_progress=None):
        """Test a batch concurrently.

        on_progress(item, metrics, score) fires independently for each proxy as soon
        as its real-proxy reachability and destination checks have passed. The batch
        continues running all remaining probes and returns final metrics as before.
        """
        bad = set()
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "c.json")
            for _ in range(25):
                cfg, kept = self._build([i for i in items if i["id"] not in bad])
                if not kept:
                    return {}
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                ok, msg = self._check_config(path)
                if ok:
                    break
                match = re.search(r"outbounds?\[(?:o)?(\d+)\]", msg)
                if not match or int(match.group(1)) >= len(kept):
                    raise RuntimeError("sing-box rejected config: " + msg[:300])
                bad.add(kept[int(match.group(1))][0]["id"])
            else:
                raise RuntimeError("too many invalid servers in batch")

            upload_file = os.path.join(td, "up.bin")
            with open(upload_file, "wb") as f:
                f.write(b"\0" * 1_500_000)

            proc = self._start(path)
            try:
                self._wait_ports(proc, [port for _, port in kept])

                def test_one(item, port):
                    def ready(metrics):
                        score = scoring.score(metrics, item["proto"], item["link"])
                        if on_progress is not None and score > 0:
                            try:
                                on_progress(item, dict(metrics), score)
                            except Exception as exc:
                                self.log("progress callback failed for %s: %s" % (item["id"], exc))

                    metrics = self._measure(port, upload_file, on_ready=ready)
                    return metrics, scoring.score(metrics, item["proto"], item["link"])

                with ThreadPoolExecutor(max_workers=self.cfg["parallel"]) as executor:
                    futures = {
                        item["id"]: (item, executor.submit(test_one, item, port))
                        for item, port in kept
                    }
                    out = {}
                    for server_id, (_item, future) in futures.items():
                        out[server_id] = future.result()
                return out
            finally:
                proc.terminate()
                try:
                    proc.wait(5)
                except Exception:
                    proc.kill()
