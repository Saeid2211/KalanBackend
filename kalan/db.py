import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers(
  id TEXT PRIMARY KEY, link TEXT, proto TEXT, host TEXT, port INTEGER, name TEXT,
  first_seen REAL, last_seen REAL, last_check REAL DEFAULT 0, last_ok REAL DEFAULT 0,
  fail_streak INTEGER DEFAULT 0, checks INTEGER DEFAULT 0, oks INTEGER DEFAULT 0,
  score REAL DEFAULT 0, ping INTEGER, jitter INTEGER, loss REAL, speed REAL, upload REAL,
  dest_ok INTEGER DEFAULT 0, exit_ip TEXT, exit_country TEXT, provisional INTEGER DEFAULT 0,
  qualified INTEGER DEFAULT 0, gate1_ok INTEGER DEFAULT 0, protocol_ok INTEGER DEFAULT 0,
  egress_ok INTEGER DEFAULT 0, stability_ok INTEGER DEFAULT 0, throughput_ok INTEGER DEFAULT 0,
  setup_ms INTEGER, stability_ratio REAL, direct_ip TEXT, validation_version INTEGER DEFAULT 0,
  validation_json TEXT);
CREATE TABLE IF NOT EXISTS validation_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL, ts REAL NOT NULL,
  passed INTEGER NOT NULL, failure_stage TEXT, validation_version INTEGER NOT NULL DEFAULT 2,
  details_json TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS vh_server_ts ON validation_history(server_id,ts);
CREATE INDEX IF NOT EXISTS vh_ts ON validation_history(ts);
CREATE TABLE IF NOT EXISTS history(server_id TEXT, ts REAL, ok INTEGER, ping INTEGER, speed REAL, score REAL);
CREATE INDEX IF NOT EXISTS h_ts ON history(ts);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


class DB:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)

        # Migrate databases created by earlier backend versions.
        columns = {r["name"] for r in self.c.execute("PRAGMA table_info(servers)").fetchall()}
        if "exit_ip" not in columns:
            self.c.execute("ALTER TABLE servers ADD COLUMN exit_ip TEXT")
        if "exit_country" not in columns:
            self.c.execute("ALTER TABLE servers ADD COLUMN exit_country TEXT")
        if "provisional" not in columns:
            self.c.execute("ALTER TABLE servers ADD COLUMN provisional INTEGER DEFAULT 0")
        migrations = {
            "qualified": "INTEGER DEFAULT 0",
            "gate1_ok": "INTEGER DEFAULT 0",
            "protocol_ok": "INTEGER DEFAULT 0",
            "egress_ok": "INTEGER DEFAULT 0",
            "stability_ok": "INTEGER DEFAULT 0",
            "throughput_ok": "INTEGER DEFAULT 0",
            "setup_ms": "INTEGER",
            "stability_ratio": "REAL",
            "direct_ip": "TEXT",
            "validation_version": "INTEGER DEFAULT 0",
            "validation_json": "TEXT",
        }
        for name, declaration in migrations.items():
            if name not in columns:
                self.c.execute("ALTER TABLE servers ADD COLUMN %s %s" % (name, declaration))
        self.c.commit()

    def q(self, sql, args=()):
        with self.lock:
            cur = self.c.execute(sql, args)
            self.c.commit()
            return cur.fetchall()

    def upsert_seen(self, parsed):
        now = time.time()
        with self.lock:
            for p in parsed:
                self.c.execute(
                    "INSERT INTO servers(id,link,proto,host,port,name,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen",
                    (p["id"], p["link"], p["proto"], p["host"], p["port"], p["name"], now, now))
            self.c.commit()

    def pick_candidates(self, limit):
        """Never-checked first, then servers currently in the pool (keep them fresh), then oldest-checked."""
        rows = self.q("SELECT * FROM servers ORDER BY "
                      "CASE WHEN checks=0 THEN 0 WHEN score>0 THEN 1 ELSE 2 END, last_check ASC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def candidates_for_ids(self, ids, limit=None):
        """Return source-specific rows, prioritizing never-checked and stale entries."""
        unique = list(dict.fromkeys(str(value) for value in ids if value))
        if not unique:
            return []
        rows = []
        with self.lock:
            # Stay below SQLite's parameter limit on older Android/Linux SQLite builds.
            for start in range(0, len(unique), 400):
                chunk = unique[start:start + 400]
                marks = ",".join("?" for _ in chunk)
                found = self.c.execute(
                    "SELECT * FROM servers WHERE id IN (%s)" % marks, chunk
                ).fetchall()
                rows.extend(dict(row) for row in found)
        rows.sort(key=lambda row: (
            row["checks"] != 0,
            row["score"] <= 0,
            row["last_check"] or 0,
        ))
        return rows[:limit] if limit is not None else rows

    def record_progress(self, sid, m, score):
        """Persist a fully qualified early result; provisional means batch finalization only."""
        now = time.time()
        validation = json.dumps(m or {}, separators=(",", ":"), sort_keys=True)
        required_gates = ("gate1_ok", "protocol_ok", "dest_ok", "egress_ok", "stability_ok", "throughput_ok")
        gate_pass = bool(m) and all(bool(m.get(key)) for key in required_gates) and m.get("qualified") is True
        if not gate_pass or score <= 0:
            raise ValueError("record_progress accepts only fully qualified five-gate results")
        qualified = 1
        with self.lock:
            self.c.execute(
                "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, "
                "score=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN score ELSE ? END, "
                "ping=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN ping ELSE ? END, "
                "jitter=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN jitter ELSE ? END, "
                "loss=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN loss ELSE ? END, "
                "speed=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN speed ELSE ? END, "
                "upload=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN upload ELSE ? END, "
                "dest_ok=1, qualified=CASE WHEN qualified=1 AND provisional=0 THEN 1 ELSE ? END, "
                "gate1_ok=?, protocol_ok=?, egress_ok=?, stability_ok=?, throughput_ok=?, "
                "setup_ms=?, stability_ratio=?, direct_ip=COALESCE(?,direct_ip), "
                "exit_ip=COALESCE(?,exit_ip), exit_country=COALESCE(?,exit_country), "
                "validation_version=2, validation_json=?, provisional=CASE WHEN checks>0 AND qualified=1 AND provisional=0 THEN 0 ELSE 1 END "
                "WHERE id=?",
                (now, now, score, int(m.get("median_ms") or 0), int(m.get("jitter_ms") or 0),
                 m.get("loss"), m.get("speed_mbps"), m.get("upload_mbps"), qualified,
                 1 if m.get("gate1_ok") else 0, 1 if m.get("protocol_ok") else 0,
                 1 if m.get("egress_ok") else 0, 1 if m.get("stability_ok") else 0,
                 1 if m.get("throughput_ok") else 0, int(m.get("setup_ms") or 0),
                 m.get("stability_ratio"), m.get("direct_ip"), m.get("exit_ip"),
                 m.get("exit_country"), validation, sid),
            )
            self.c.commit()

    def record(self, sid, m, score):
        now = time.time()
        required_gates = ("gate1_ok", "protocol_ok", "dest_ok", "egress_ok", "stability_ok", "throughput_ok")
        gate_pass = bool(m) and all(bool(m.get(key)) for key in required_gates) and m.get("qualified") is True
        ok = 1 if (m and score > 0 and gate_pass) else 0
        validation = json.dumps(m or {}, separators=(",", ":"), sort_keys=True)
        with self.lock:
            if ok:
                self.c.execute(
                    "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, checks=checks+1, oks=oks+1, "
                    "score=?, ping=?, jitter=?, loss=?, speed=?, upload=?, dest_ok=1, qualified=1, "
                    "gate1_ok=?, protocol_ok=?, egress_ok=?, stability_ok=?, throughput_ok=?, "
                    "setup_ms=?, stability_ratio=?, direct_ip=?, exit_ip=?, exit_country=?, "
                    "validation_version=2, validation_json=?, provisional=0 WHERE id=?",
                    (now, now, score, int(m.get("median_ms") or 0), int(m.get("jitter_ms") or 0),
                     m.get("loss"), m.get("speed_mbps"), m.get("upload_mbps"),
                     1 if m.get("gate1_ok") else 0, 1 if m.get("protocol_ok") else 0,
                     1 if m.get("egress_ok") else 0, 1 if m.get("stability_ok") else 0,
                     1 if m.get("throughput_ok") else 0, int(m.get("setup_ms") or 0),
                     m.get("stability_ratio"), m.get("direct_ip"), m.get("exit_ip"),
                     m.get("exit_country"), validation, sid),
                )
            else:
                # Keep a previously qualified server available through transient failures.
                # A never-qualified row remains unqualified and cannot enter the signed pool.
                self.c.execute(
                    "UPDATE servers SET last_check=?, fail_streak=fail_streak+1, checks=checks+1, "
                    "score=CASE WHEN qualified=1 THEN score ELSE 0 END, "
                    "dest_ok=CASE WHEN qualified=1 THEN 1 ELSE 0 END, "
                    "gate1_ok=?, protocol_ok=?, egress_ok=?, stability_ok=?, throughput_ok=?, "
                    "setup_ms=?, stability_ratio=?, validation_version=2, validation_json=?, "
                    "provisional=0 WHERE id=?",
                    (now, 1 if m and m.get("gate1_ok") else 0, 1 if m and m.get("protocol_ok") else 0,
                     1 if m and m.get("egress_ok") else 0, 1 if m and m.get("stability_ok") else 0,
                     1 if m and m.get("throughput_ok") else 0, int((m or {}).get("setup_ms") or 0),
                     (m or {}).get("stability_ratio"), validation, sid),
                )
            self.c.execute(
                "INSERT INTO history VALUES(?,?,?,?,?,?)",
                (sid, now, ok, int((m or {}).get("median_ms") or 0), (m or {}).get("speed_mbps"), score),
            )
            self.c.execute(
                "INSERT INTO validation_history(server_id,ts,passed,failure_stage,validation_version,details_json) "
                "VALUES(?,?,?,?,?,?)",
                (sid, now, ok, (m or {}).get("failure_stage"), int((m or {}).get("validation_version") or 2), validation),
            )
            self.c.commit()

    def discard_provisional(self, sid):
        """Discard only a new candidate whose complete test batch failed to finalize."""
        with self.lock:
            self.c.execute(
                "UPDATE servers SET score=0, ping=NULL, jitter=NULL, loss=NULL, speed=NULL, upload=NULL, "
                "dest_ok=0, qualified=0, gate1_ok=0, protocol_ok=0, egress_ok=0, stability_ok=0, "
                "throughput_ok=0, setup_ms=NULL, stability_ratio=NULL, direct_ip=NULL, exit_ip=NULL, "
                "exit_country=NULL, validation_version=0, validation_json=NULL, last_ok=0, provisional=0 "
                "WHERE id=? AND provisional=1 AND NOT (gate1_ok=1 AND protocol_ok=1 AND egress_ok=1 "
                "AND stability_ok=1 AND throughput_ok=1)",
                (sid,),
            )
            self.c.commit()

    def expire(self, cfg):
        """Remove dead/vanished candidates and retain detailed validation evidence for seven days."""
        now = time.time()
        cutoff = now - 7 * 86400
        with self.lock:
            cur = self.c.execute(
                "DELETE FROM servers WHERE fail_streak>=? OR last_seen<?",
                (cfg["expire_fail_streak"], now - cfg["expire_unseen_days"] * 86400),
            )
            removed = cur.rowcount
            self.c.execute("DELETE FROM history WHERE ts<?", (cutoff,))
            self.c.execute("DELETE FROM validation_history WHERE ts<?", (cutoff,))
            self.c.commit()
        return removed

    def top_pool(self, cfg):

        # A freshly generated snapshot must not make old server measurements look live.
        max_age_hours = max(0.25, float(cfg.get("pool_max_age_hours", 2.0)))
        fresh_cutoff = time.time() - max_age_hours * 3600
        min_download = max(0.0, float(cfg.get("min_download_mbps", 5.0)))
        min_upload = max(0.0, float(cfg.get("min_upload_mbps", 0.5)))
        cutoff = time.time() - 7 * 86400
        rows = self.q(
            "SELECT ranked.* FROM ("
            " SELECT s.*, "
            " (SELECT COUNT(*) FROM validation_history h WHERE h.server_id=s.id AND h.ts>=?) AS recent_attempts, "
            " (SELECT AVG(h.passed) FROM validation_history h WHERE h.server_id=s.id AND h.ts>=?) AS recent_reliability, "
            " (SELECT COUNT(DISTINCT CAST(h.ts/21600 AS INTEGER)) FROM validation_history h "
            "  WHERE h.server_id=s.id AND h.ts>=?) AS recent_time_windows "
            " FROM servers s WHERE s.qualified=1 AND s.dest_ok=1 AND s.score>=? "
            " AND s.last_ok>=? AND s.speed>=? AND s.upload>=?"
            ") AS ranked "
            "ORDER BY CASE WHEN recent_attempts>=3 AND recent_time_windows>=2 "
            " THEN score*(0.50+0.50*COALESCE(recent_reliability,1.0)) ELSE score END DESC, "
            "last_ok DESC, ping ASC",
            (cutoff, cutoff, cutoff, cfg["min_score"], fresh_cutoff, min_download, min_upload),
        )
        out, per_host = [], {}
        for row in rows:
            count = per_host.get(row["host"], 0)
            if count >= cfg["per_host_limit"]:
                continue
            per_host[row["host"]] = count + 1
            out.append(dict(row))
            if len(out) >= cfg["pool_size"]:
                break
        return out
    def next_seq(self):
        with self.lock:
            r = self.c.execute("SELECT v FROM meta WHERE k='seq'").fetchone()
            n = (int(r["v"]) if r else 0) + 1
            self.c.execute("INSERT INTO meta(k,v) VALUES('seq',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
            self.c.commit()
            return n

    def next_pool_seq(self):
        """Return a strictly increasing publication sequence, even within one second."""
        with self.lock:
            row = self.c.execute("SELECT v FROM meta WHERE k='pool_seq'").fetchone()
            previous = int(row["v"]) if row else 0
            value = max(previous + 1, time.time_ns() // 1_000_000)
            self.c.execute(
                "INSERT INTO meta(k,v) VALUES('pool_seq',?) "
                "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (str(value),),
            )
            self.c.commit()
            return value

    def set_meta(self, k, v):
        self.q("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))

    def get_meta(self, k, default=None):
        r = self.q("SELECT v FROM meta WHERE k=?", (k,))
        return json.loads(r[0]["v"]) if r else default

    def stats(self):
        r = self.q("SELECT COUNT(*) n, SUM(qualified=1 AND score>0) alive, SUM(checks=0) pending FROM servers")[0]
        return {"total": r["n"] or 0, "alive": r["alive"] or 0, "pending": r["pending"] or 0}
