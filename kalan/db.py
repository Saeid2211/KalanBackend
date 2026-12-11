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
  dest_ok INTEGER DEFAULT 0, exit_ip TEXT, exit_country TEXT);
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

    def record_progress(self, sid, m, score):
        """Persist a verified early result without counting the test twice.

        The final record() call after the batch completes increments checks/history.
        Until then this row is already eligible for top_pool when it meets policy.
        """
        now = time.time()
        with self.lock:
            self.c.execute(
                "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, score=?, ping=?, "
                "jitter=?, loss=?, speed=COALESCE(?,speed), upload=COALESCE(?,upload), "
                "dest_ok=1, exit_ip=COALESCE(?,exit_ip), exit_country=COALESCE(?,exit_country) "
                "WHERE id=?",
                (now, now, score, int(m.get("median_ms") or 0),
                 int(m.get("jitter_ms") or 0), m.get("loss"), m.get("speed_mbps"),
                 m.get("upload_mbps"), m.get("exit_ip"), m.get("exit_country"), sid),
            )
            self.c.commit()

    def record(self, sid, m, score):
        now = time.time()
        ok = 1 if (m and score > 0) else 0
        with self.lock:
            if ok:
                self.c.execute(
                    "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, checks=checks+1, oks=oks+1, score=?, ping=?, "
                    "jitter=?, loss=?, speed=?, upload=?, dest_ok=?, exit_ip=?, exit_country=? WHERE id=?",
                    (now, now, score, int(m.get("median_ms") or 0), int(m.get("jitter_ms") or 0), m.get("loss"),
                     m.get("speed_mbps"), m.get("upload_mbps"), 1 if m.get("dest_ok") else 0,
                     m.get("exit_ip"), m.get("exit_country"), sid))
            else:
                self.c.execute("UPDATE servers SET last_check=?, fail_streak=fail_streak+1, checks=checks+1, score=0, dest_ok=0 WHERE id=?",
                               (now, sid))
            self.c.execute("INSERT INTO history VALUES(?,?,?,?,?,?)",
                           (sid, now, ok, int((m or {}).get("median_ms") or 0), (m or {}).get("speed_mbps"), score))
            self.c.commit()

    def expire(self, cfg):
        """Removes dead and vanished servers. Returns how many were deleted."""
        now = time.time()
        with self.lock:
            cur = self.c.execute(
                "DELETE FROM servers WHERE fail_streak>=? OR last_seen<?",
                (cfg["expire_fail_streak"], now - cfg["expire_unseen_days"] * 86400))
            n = cur.rowcount
            self.c.execute("DELETE FROM history WHERE ts<?", (now - 7 * 86400,))
            self.c.commit()
        return n

    def top_pool(self, cfg):
        rows = self.q("SELECT * FROM servers WHERE score>=? AND dest_ok=1 ORDER BY score DESC",
                      (cfg["min_score"],))
        out, per_host = [], {}
        for r in rows:
            n = per_host.get(r["host"], 0)
            if n >= cfg["per_host_limit"]:
                continue
            per_host[r["host"]] = n + 1
            out.append(dict(r))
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
        r = self.q("SELECT COUNT(*) n, SUM(score>0) alive, SUM(checks=0) pending FROM servers")[0]
        return {"total": r["n"] or 0, "alive": r["alive"] or 0, "pending": r["pending"] or 0}
