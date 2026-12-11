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
  dest_ok INTEGER DEFAULT 0, exit_ip TEXT, exit_country TEXT, provisional INTEGER DEFAULT 0);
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
        """Persist early connectivity results without demoting an established good server.

        A never-verified entry is provisional until speed/upload/identity probes finish.
        An established verified entry retains its final status and last complete metrics
        while a fresh measurement is in progress; the final record() replaces them later.
        """
        now = time.time()
        with self.lock:
            self.c.execute(
                "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, "
                "score=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN score ELSE ? END, "
                "ping=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN ping ELSE ? END, "
                "jitter=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN jitter ELSE ? END, "
                "loss=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN loss ELSE ? END, "
                "speed=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN speed ELSE NULL END, "
                "upload=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN upload ELSE NULL END, "
                "dest_ok=1, "
                "exit_ip=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN exit_ip ELSE NULL END, "
                "exit_country=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN exit_country ELSE NULL END, "
                "provisional=CASE WHEN checks>0 AND dest_ok=1 AND provisional=0 THEN 0 ELSE 1 END "
                "WHERE id=?",
                (now, now, score, int(m.get("median_ms") or 0),
                 int(m.get("jitter_ms") or 0), m.get("loss"), sid),
            )
            self.c.commit()

    def record(self, sid, m, score):
        now = time.time()
        ok = 1 if (m and score > 0) else 0
        with self.lock:
            if ok:
                self.c.execute(
                    "UPDATE servers SET last_check=?, last_ok=?, fail_streak=0, checks=checks+1, oks=oks+1, score=?, ping=?, "
                    "jitter=?, loss=?, speed=?, upload=?, dest_ok=?, exit_ip=?, exit_country=?, provisional=0 WHERE id=?",
                    (now, now, score, int(m.get("median_ms") or 0), int(m.get("jitter_ms") or 0), m.get("loss"),
                     m.get("speed_mbps"), m.get("upload_mbps"), 1 if m.get("dest_ok") else 0,
                     m.get("exit_ip"), m.get("exit_country"), sid))
            else:
                # Keep a previously verified server eligible through transient failures.
                # The existing expire_fail_streak policy removes it after repeated failures.
                # A never-verified/provisional server is rejected immediately on final failure.
                self.c.execute(
                    "UPDATE servers SET last_check=?, fail_streak=fail_streak+1, checks=checks+1, "
                    "score=CASE WHEN dest_ok=1 AND provisional=0 THEN score ELSE 0 END, "
                    "dest_ok=CASE WHEN dest_ok=1 AND provisional=0 THEN 1 ELSE 0 END, "
                    "provisional=0 WHERE id=?",
                    (now, sid))
            self.c.execute("INSERT INTO history VALUES(?,?,?,?,?,?)",
                           (sid, now, ok, int((m or {}).get("median_ms") or 0), (m or {}).get("speed_mbps"), score))
            self.c.commit()

    def discard_provisional(self, sid):
        """Reject an unverified early result when its checker batch aborts.

        Only rows still marked provisional are cleared. Previously verified rows
        have provisional=0 and retain all last-known-good measurements.
        """
        with self.lock:
            self.c.execute(
                "UPDATE servers SET score=0, ping=NULL, jitter=NULL, loss=NULL, "
                "speed=NULL, upload=NULL, dest_ok=0, exit_ip=NULL, exit_country=NULL, "
                "last_ok=0, provisional=0 WHERE id=? AND provisional=1",
                (sid,),
            )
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
        # A provisional server has already passed real proxy + destination checks.
        # It may enter the six-slot pool before speed/upload probes finish; the
        # completed score replaces it later. The threshold still applies to finals.
        rows = self.q(
            "SELECT * FROM servers WHERE dest_ok=1 AND (provisional=1 OR score>=?) "
            "ORDER BY provisional ASC, score DESC, last_ok DESC, ping ASC",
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
