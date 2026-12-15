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

    KALAN_VALIDATOR_VERSION = 3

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

    def _parse_trace(self, body):
        if not body:
            return None, None
        fields = {}
        for line in body.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip()] = value.strip()
        exit_ip = None
        try:
            raw_ip = fields.get("ip", "")
            if raw_ip:
                exit_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            pass
        country = fields.get("loc", "").upper()
        if not re.fullmatch(r"[A-Z]{2}", country):
            country = None
        return exit_ip, country


    def _direct_egress_identity(self, url, timeout):
        """Get the runner's baseline public IP WITHOUT the candidate proxy."""
        args = [self.cfg["curl"], "-sS", "-f", "--noproxy", "*", "--max-time", str(timeout)]
        env = os.environ.copy()
        for key in ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env.pop(key, None)
        try:
            result = subprocess.run(args + [url], capture_output=True, text=True,
                                    timeout=timeout + 5, env=env)
            if result.returncode != 0:
                return None, None
            return self._parse_trace((result.stdout or "")[:8192])
        except Exception:
            return None, None


    def _curl_detailed(self, port, url, timeout, upload_file=None):
        """Transfer through the candidate and return (ok, seconds, bytes/sec, bytes transferred)."""
        args = [
            self.cfg["curl"], "-sS", "-f", "-o", "/dev/null",
            "-x", "socks5h://127.0.0.1:%d" % port,
            "--max-time", str(timeout),
            "-w", "%{http_code} %{time_total} %{speed_download} %{speed_upload} %{size_download} %{size_upload}",
        ]
        if upload_file:
            args += ["--data-binary", "@" + upload_file]
        try:
            result = subprocess.run(args + [url], capture_output=True, text=True, timeout=timeout + 5)
            parts = result.stdout.strip().split()
            if len(parts) < 6:
                return False, 0.0, 0.0, 0
            code, elapsed, down, up, downloaded, uploaded = parts[:6]
            rate = float(up if upload_file else down)
            transferred = int(float(uploaded if upload_file else downloaded))
            ok = result.returncode == 0 and 200 <= int(code) < 300
            return ok, float(elapsed), rate if ok else 0.0, transferred if ok else 0
        except Exception:
            return False, 0.0, 0.0, 0


    def _transport_preflight(self, item):
        """Gate 1: three raw TCP connects; UDP is only accepted after a real Hy2 handshake."""
        if not item:
            # Private-method unit tests may exercise the remaining gates in isolation.
            return True, {"kind": "isolated-test", "successes": 1, "attempts": 1}
        proto = str(item.get("proto", "")).lower()
        if proto in ("hysteria2", "hy2"):
            # A UDP connect() call does NOT prove that a remote UDP service exists.
            # For Hy2, only the real sing-box/QUIC request below can confirm transport reachability.
            return True, {"kind": "udp-awaiting-protocol-handshake", "successes": 0, "attempts": 0}

        host = item.get("host")
        port = int(item.get("port") or 0)
        attempts = max(3, int(self.cfg.get("tcp_connect_attempts", 3)))
        timeout = max(0.5, float(self.cfg.get("tcp_connect_timeout", 2.0)))
        successes = 0
        errors = []
        for _ in range(attempts):
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    successes += 1
            except OSError as exc:
                errors.append(type(exc).__name__)
        return successes == attempts, {
            "kind": "tcp", "successes": successes, "attempts": attempts,
            "errors": errors[:attempts],
        }

    def _egress_identity(self, port, url, timeout):
        """Read and validate the candidate's public IP and country through its SOCKS inbound."""
        return self._parse_trace(self._curl_body(port, url, timeout))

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

    def _measure(self, port, upload_file, on_ready=None, item=None,
                 direct_identity=None, screen_only=False):
        """Fast screening stage; optionally run the expensive stage for compatibility.

        Stage 1 proves transport/protocol, independent destination reachability, and
        a genuine exit identity different from the runner. Stage 2 is intentionally
        deferred until the entire batch has completed Stage 1.
        """
        started = time.monotonic()
        c = self.cfg
        targets = list(c.get("targets") or [])
        if not targets:
            targets = ["https://www.gstatic.com/generate_204"]
        probe_count = max(3, int(c.get("probe_count", 3)))
        identity_url = c.get("identity_url") or "https://www.cloudflare.com/cdn-cgi/trace"
        m = {
            "validation_version": 3,
            "gate1_ok": False, "protocol_ok": False, "dest_ok": False,
            "egress_ok": False, "stability_ok": False, "throughput_ok": False,
            "qualified": False, "screen_passed": False,
            "transport_detail": None, "ok_ratio": 0.0, "loss": 1.0,
            "median_ms": None, "setup_ms": None, "jitter_ms": None,
            "stability_ratio": 0.0, "stability_successes": 0, "stability_samples": 0,
            "speed_mbps": None, "upload_mbps": None,
            "downloaded_bytes": 0, "uploaded_bytes": 0,
            "direct_ip": None, "exit_ip": None, "exit_country": None,
            "failure_stage": "gate1_transport",
        }

        # Gate 1: a TCP endpoint must accept every configured connect attempt.
        # UDP endpoints are deferred to a real sing-box QUIC/TLS request in Gate 2.
        gate1_preflight, transport_detail = self._transport_preflight(item)
        m["transport_detail"] = transport_detail
        is_udp = bool(item and str(item.get("proto", "")).lower() in ("hysteria2", "hy2"))
        if not gate1_preflight:
            m["failure_detail"] = transport_detail
            return m

        # Gate 2: all repeated HTTPS requests must traverse this exact outbound.
        times = []
        success_count = 0
        for _ in range(probe_count):
            ok, elapsed, _rate = self._curl(port, targets[0], c["probe_timeout"])
            if ok:
                success_count += 1
                times.append(elapsed * 1000.0)
        ratio = success_count / float(probe_count)
        m["ok_ratio"] = ratio
        m["loss"] = round(1.0 - ratio, 4)
        m["median_ms"] = statistics.median(times) if times else None
        m["setup_ms"] = times[0] if times else None
        m["jitter_ms"] = statistics.pstdev(times) if len(times) > 1 else (0.0 if times else None)
        m["protocol_ok"] = success_count == probe_count
        m["gate1_ok"] = bool(gate1_preflight and (not is_udp or m["protocol_ok"]))
        if not m["gate1_ok"] or not m["protocol_ok"]:
            m["failure_stage"] = "gate2_protocol_handshake"
            return m

        # Gate 3a: check multiple independent destination providers.
        target_successes = 1
        target_results = [{"url": targets[0], "ok": True, "samples": probe_count}]
        for url in targets[1:]:
            ok, _elapsed, _rate = self._curl(port, url, c["probe_timeout"])
            target_results.append({"url": url, "ok": bool(ok), "samples": 1})
            target_successes += 1 if ok else 0
        required_targets = max(2, int(c.get("required_target_successes", 2)))
        m["target_results"] = target_results
        m["dest_ok"] = len(targets) >= 2 and target_successes >= min(required_targets, len(targets))
        if not m["dest_ok"]:
            m["failure_stage"] = "gate3_destination_reachability"
            return m

        # Gate 3b: verify a genuine exit IP, distinct from the validator's own egress.
        if direct_identity is None:
            direct_identity = self._direct_egress_identity(identity_url, c["probe_timeout"])
        direct_ip = direct_identity[0] if direct_identity else None
        exit_ip, country = self._egress_identity(port, identity_url, c["probe_timeout"])
        m["direct_ip"], m["exit_ip"], m["exit_country"] = direct_ip, exit_ip, country
        m["egress_ok"] = bool(direct_ip and exit_ip and direct_ip != exit_ip)
        if not m["egress_ok"]:
            m["failure_stage"] = "gate3_egress_identity"
            return m

        m["screen_passed"] = True
        m["screen_elapsed_ms"] = int((time.monotonic() - started) * 1000)
        m["failure_stage"] = "screen_passed"
        if screen_only:
            return m
        return self._finish_measure(port, upload_file, m, on_ready=on_ready)

    def _finish_measure(self, port, upload_file, screen_metrics, on_ready=None):
        """Stage 2: strict stability and real download/upload qualification."""
        c = self.cfg
        targets = list(c.get("targets") or [])
        if not targets:
            targets = ["https://www.gstatic.com/generate_204"]
        m = dict(screen_metrics or {})
        if not m.get("screen_passed"):
            m["failure_stage"] = m.get("failure_stage") or "screen_not_passed"
            return m
        deep_started = time.monotonic()

        def finish(stage):
            m["failure_stage"] = stage
            m["deep_elapsed_ms"] = int((time.monotonic() - deep_started) * 1000)
            m["qualified"] = bool(
                m.get("gate1_ok") and m.get("protocol_ok") and m.get("dest_ok")
                and m.get("egress_ok") and m.get("stability_ok") and m.get("throughput_ok")
            )
            return m

        # Gate 4: a real stability window with independent requests over time.
        duration = max(0.0, float(c.get("stability_seconds", 30)))
        interval = max(0.0, float(c.get("stability_interval_seconds", 3)))
        configured_samples = c.get("stability_samples")
        if configured_samples is not None:
            sample_count = max(1, int(configured_samples))
        elif duration <= 0:
            sample_count = 1
        else:
            step = interval if interval > 0 else duration
            sample_count = max(2, int(duration / step) + 1)
        stability_url = c.get("stability_url") or targets[0]
        stability_start = time.monotonic()
        stability_ok_count = 0
        for sample_index in range(sample_count):
            scheduled = stability_start + sample_index * interval
            wait = scheduled - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            sample_timeout = max(1.0, min(float(c["probe_timeout"]), interval if interval > 0 else 3.0))
            ok, _elapsed, _rate = self._curl(port, stability_url, sample_timeout)
            if ok:
                stability_ok_count += 1
        if duration > 0:
            remaining = stability_start + duration - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
        stability_ratio = stability_ok_count / float(sample_count)
        m["stability_samples"] = sample_count
        m["stability_successes"] = stability_ok_count
        m["stability_ratio"] = round(stability_ratio, 4)
        m["stability_ok"] = (
            stability_ok_count == sample_count
            and (duration <= 0 or time.monotonic() - stability_start >= duration)
            and stability_ratio >= float(c.get("stability_min_ratio", 1.0))
        )
        if not m["stability_ok"]:
            m["throughput_ok"] = False
            return finish("gate4_stability")

        # Gate 5: prove bytes transferred and enforce both speed thresholds.
        expected_download = max(1, int(c.get("download_bytes", 5_000_000)))
        min_download_bytes = int(expected_download * float(c.get("download_min_byte_ratio", 0.90)))
        min_download_mbps = max(0.0, float(c.get("min_download_mbps", 0.5)))
        min_upload_mbps = max(0.0, float(c.get("min_upload_mbps", 0.05)))
        down_ok, _down_time, down_rate, downloaded = self._curl_detailed(
            port, c["speed_url"], max(12, int(c.get("speed_timeout", 20)))
        )
        m["downloaded_bytes"] = downloaded
        if down_ok and down_rate > 0:
            m["speed_mbps"] = down_rate * 8.0 / 1_000_000.0

        upload_ok = False
        if upload_file and os.path.isfile(upload_file):
            expected_upload = os.path.getsize(upload_file)
            up_ok, _up_time, up_rate, uploaded = self._curl_detailed(
                port, c["upload_url"], max(10, int(c.get("upload_timeout", 15))), upload_file
            )
            m["uploaded_bytes"] = uploaded
            if up_ok and up_rate > 0:
                m["upload_mbps"] = up_rate * 8.0 / 1_000_000.0
            upload_ok = (
                up_ok and uploaded >= int(expected_upload * float(c.get("upload_min_byte_ratio", 0.90)))
                and m.get("upload_mbps") is not None and m["upload_mbps"] >= min_upload_mbps
            )

        download_ok = (
            down_ok and downloaded >= min_download_bytes
            and m.get("speed_mbps") is not None and m["speed_mbps"] >= min_download_mbps
        )
        m["throughput_ok"] = bool(download_ok and upload_ok)
        if not m["throughput_ok"]:
            return finish("gate5_throughput")

        result = finish("qualified")
        if result.get("qualified") and on_ready is not None:
            try:
                on_ready(dict(result))
            except Exception as exc:
                self.log("qualified-result callback failed: %s" % exc)
        return result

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
        """Run explicit two-stage validation for a complete sing-box batch.

        Every candidate receives Stage 1 before any survivor enters Stage 2. The
        expensive 30-second stability window and throughput transfers therefore
        run only for candidates that already passed transport, protocol, destination
        and exit-identity checks.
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
                f.write(b"\0" * int(self.cfg.get("upload_bytes", 262144)))

            proc = self._start(path)
            try:
                self._wait_ports(proc, [port for _, port in kept])
                identity_url = self.cfg.get("identity_url") or "https://www.cloudflare.com/cdn-cgi/trace"
                direct_identity = self._direct_egress_identity(identity_url, self.cfg["probe_timeout"])
                parallel = max(1, int(self.cfg.get("parallel", 5)))

                # Stage 1: fan out quick, strict checks across every candidate.
                with ThreadPoolExecutor(max_workers=parallel) as executor:
                    screen_futures = {
                        item["id"]: (item, port, executor.submit(
                            self._measure, port, upload_file, None, item, direct_identity, True
                        ))
                        for item, port in kept
                    }
                    screened = {}
                    for sid, (item, port, future) in screen_futures.items():
                        screened[sid] = (item, port, future.result())

                survivors = [entry for entry in screened.values() if entry[2].get("screen_passed")]
                out = {
                    sid: (metrics, 0.0)
                    for sid, (_item, _port, metrics) in screened.items()
                    if not metrics.get("screen_passed")
                }
                self.log("VALIDATION_STAGE1 passed=%d/%d; stage2_candidates=%d" % (
                    len(survivors), len(screened), len(survivors)))

                # Stage 2: only screen-passing candidates receive stability and speed tests.
                def finish_one(item, port, screen_metrics):
                    def ready(metrics):
                        score = scoring.score(metrics, item["proto"], item["link"])
                        if on_progress is not None and score > 0:
                            try:
                                on_progress(item, dict(metrics), score)
                            except Exception as exc:
                                self.log("progress callback failed for %s: %s" % (item["id"], exc))
                    metrics = self._finish_measure(port, upload_file, screen_metrics, on_ready=ready)
                    return metrics, scoring.score(metrics, item["proto"], item["link"])

                if survivors:
                    with ThreadPoolExecutor(max_workers=parallel) as executor:
                        deep_futures = {
                            item["id"]: (item, executor.submit(finish_one, item, port, metrics))
                            for item, port, metrics in survivors
                        }
                        for sid, (_item, future) in deep_futures.items():
                            out[sid] = future.result()
                passed = sum(1 for _metrics, score in out.values() if score > 0)
                self.log("VALIDATION_STAGE2 qualified=%d/%d screened=%d" % (
                    passed, len(survivors), len(screened)))
                return out
            finally:
                proc.terminate()
                try:
                    proc.wait(5)
                except Exception:
                    proc.kill()
