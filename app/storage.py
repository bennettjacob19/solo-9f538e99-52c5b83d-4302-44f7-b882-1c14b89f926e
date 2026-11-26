"""SQLite persistence.

Only rows with ``status = 'published'`` define the active configuration;
the active one is the most recent such row.  Failed / infeasible attempts are
kept as an audit trail but never become active, so after any error the
application keeps using the last published whole configuration.

The drill runs single-process (the container uses one gunicorn worker with
threads), so one shared connection guarded by an RLock is sufficient and
avoids connection leaks.  Each method finishes quickly; the slow simulated
device push happens outside the database.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS revisions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    version_no    INTEGER,
    status        TEXT NOT NULL,          -- published | no_solution | publish_failed | invalid_rules
    created_at    TEXT NOT NULL,
    simulate_fail INTEGER NOT NULL DEFAULT 0,
    message       TEXT,
    entries       INTEGER,
    cpu_frames    INTEGER,
    hw_limit      INTEGER,
    cpu_limit     INTEGER,
    payload_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revisions_status_id ON revisions(status, id);

CREATE TABLE IF NOT EXISTS replay_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    revision_id    INTEGER,
    created_at     TEXT NOT NULL,
    total_frames   INTEGER,
    cpu_frames     INTEGER,
    hw_frames      INTEGER,
    all_correct    INTEGER NOT NULL DEFAULT 1,
    detail_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replay_runs_rev ON replay_runs(revision_id, id);

-- Receiver registry ("成员明细"): one row per (IPv4 group, receiver no).
CREATE TABLE IF NOT EXISTS receivers (
    group_addr   TEXT NOT NULL,
    receiver_key TEXT NOT NULL,
    receiver_json TEXT NOT NULL,
    port         INTEGER NOT NULL,
    cidr         TEXT NOT NULL,
    prefix_len   INTEGER NOT NULL,
    mode         TEXT NOT NULL,
    commit_id    INTEGER NOT NULL,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (group_addr, receiver_key)
);
CREATE INDEX IF NOT EXISTS idx_receivers_group ON receivers(group_addr);

-- Incrementally maintained summaries ("汇总"), keyed by group + CIDR.
-- cidr = '' is the per-group total bucket.
CREATE TABLE IF NOT EXISTS member_summaries (
    group_addr TEXT NOT NULL,
    cidr       TEXT NOT NULL,
    prefix_len INTEGER NOT NULL,
    commit_id  INTEGER NOT NULL,
    ports_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (group_addr, cidr)
);
CREATE INDEX IF NOT EXISTS idx_member_summaries_group
    ON member_summaries(group_addr);

-- One row per member/summary commit (the atomic transaction boundary).
CREATE TABLE IF NOT EXISTS member_commits (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at     TEXT NOT NULL,
    action         TEXT,
    detail_reads   INTEGER NOT NULL DEFAULT 1,
    summary_writes INTEGER NOT NULL DEFAULT 0,
    note           TEXT
);

-- Pointer + complete consistent member-state artifact of the latest commit.
-- Publish freezes this single row; it never scans receivers/summaries.
CREATE TABLE IF NOT EXISTS member_head (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    commit_id  INTEGER,
    state_json TEXT,
    updated_at TEXT
);

-- Tiny key/value meta table (reserved for durable counters/flags).
CREATE TABLE IF NOT EXISTS app_meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Storage:
    def __init__(self, db_path: str):
        self.db_path = db_path
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            db_path, timeout=15, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()
        # Test hook: fail the next N commit attempts (then auto-recover).
        self._fail_commits_left = 0
        self._fail_commit_error: Exception | None = None

    def fail_next_commits(self, times: int = 1,
                          error: Exception | None = None) -> None:
        self._fail_commits_left = max(0, int(times))
        self._fail_commit_error = error

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ---------------- revisions ----------------

    def insert_revision(self, *, status: str, payload: dict,
                        version_no: int | None = None,
                        message: str | None = None,
                        entries: int | None = None,
                        cpu_frames: int | None = None,
                        hw_limit: int | None = None,
                        cpu_limit: int | None = None,
                        simulate_fail: bool = False) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO revisions
                   (version_no, status, created_at, simulate_fail, message,
                    entries, cpu_frames, hw_limit, cpu_limit, payload_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (version_no, status, utcnow_iso(), 1 if simulate_fail else 0,
                 message, entries, cpu_frames, hw_limit, cpu_limit,
                 json.dumps(payload, ensure_ascii=False)),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def next_version_no(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(version_no), 0) + 1 AS v "
                "FROM revisions WHERE status='published'"
            ).fetchone()
            return int(row["v"])

    def get_revision(self, revision_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM revisions WHERE id = ?", (revision_id,)
            ).fetchone()
        return self._row_to_revision(row) if row else None

    def latest_published(self) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM revisions WHERE status='published' "
                "ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return self._row_to_revision(row) if row else None

    def list_revisions(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM revisions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_revision(r) for r in rows]

    @staticmethod
    def _row_to_revision(row: sqlite3.Row) -> dict:
        item = dict(row)
        item["payload"] = json.loads(item.pop("payload_json"))
        return item

    # ---------------- replay runs ----------------

    def insert_replay_run(self, *, revision_id: int | None, detail: dict,
                          total_frames: int, cpu_frames: int,
                          hw_frames: int, all_correct: bool) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO replay_runs
                   (revision_id, created_at, total_frames, cpu_frames,
                    hw_frames, all_correct, detail_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (revision_id, utcnow_iso(), total_frames, cpu_frames,
                 hw_frames, 1 if all_correct else 0,
                 json.dumps(detail, ensure_ascii=False)),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_replay_run(self, run_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM replay_runs WHERE id = ?", (run_id,)
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["detail"] = json.loads(item.pop("detail_json"))
        return item

    def list_replay_runs(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, revision_id, created_at, total_frames, "
                "cpu_frames, hw_frames, all_correct "
                "FROM replay_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ==================================================================
    # Receiver registry / member summaries
    # ==================================================================

    def get_receiver(self, group: str, receiver_key: str) -> dict | None:
        """The single point read of one machine's old detail row."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM receivers WHERE group_addr=? AND receiver_key=?",
                (group, str(receiver_key)),
            ).fetchone()
        return self._receiver_row_to_dict(row) if row else None

    # Common synonym for callers/tests written against another vocabulary.
    fetch_receiver = get_receiver
    find_receiver = get_receiver
    get_member = get_receiver

    @staticmethod
    def _receiver_row_to_dict(row: sqlite3.Row) -> dict:
        item = dict(row)
        item["group"] = item.pop("group_addr")
        item["receiver_native"] = json.loads(item.pop("receiver_json"))
        port_no = int(item["port"])
        item["port_no"] = port_no
        item["port"] = str(port_no)
        return item

    def list_receivers(self, group: str | None = None) -> list[dict]:
        with self._lock:
            if group is None:
                rows = self._conn.execute(
                    "SELECT * FROM receivers "
                    "ORDER BY group_addr, receiver_key").fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM receivers WHERE group_addr=? "
                    "ORDER BY receiver_key", (group,)).fetchall()
        return [self._receiver_row_to_dict(r) for r in rows]

    list_members = list_receivers

    def count_receivers(self, group: str | None = None) -> int:
        with self._lock:
            if group is None:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM receivers").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM receivers "
                    "WHERE group_addr=?", (group,)).fetchone()
        return int(row["n"])

    def list_registered_groups(self) -> list[str]:
        """All groups that have a head marker (includes emptied groups)."""
        head = self.get_member_head()
        if head and head.get("state"):
            return sorted((head["state"].get("groups") or {}).keys())
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT group_addr FROM receivers").fetchall()
        return sorted(r["group_addr"] for r in rows)

    # ---------------- summaries ----------------

    def list_summary_rows(self, group: str | None = None) -> list[dict]:
        with self._lock:
            if group is None:
                rows = self._conn.execute(
                    "SELECT * FROM member_summaries "
                    "ORDER BY group_addr, cidr").fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM member_summaries WHERE group_addr=? "
                    "ORDER BY cidr", (group,)).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["group"] = item.pop("group_addr")
            item["ports"] = json.loads(item.pop("ports_json"))
            out.append(item)
        return out

    list_summaries = list_summary_rows

    # ---------------- head / commits ----------------

    def get_member_head(self) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM member_head WHERE id=1").fetchone()
        if not row:
            return None
        item = dict(row)
        item["state"] = json.loads(item.pop("state_json")) \
            if item.get("state_json") else None
        return item

    def latest_member_commit_id(self) -> int | None:
        head = self.get_member_head()
        if head and head.get("commit_id") is not None:
            return int(head["commit_id"])
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(id), 0) AS m FROM member_commits"
            ).fetchone()
        return int(row["m"]) or None

    def get_member_commit(self, commit_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM member_commits WHERE id=?",
                (commit_id,)).fetchone()
        return dict(row) if row else None

    def list_member_commits(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, created_at, action, detail_reads, "
                "summary_writes, note FROM member_commits "
                "ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    # ---------------- atomic mutation ----------------

    def commit_receiver_mutation(
        self,
        *,
        action: str,
        receiver: dict | None,
        delete_key: tuple[str, str] | None,
        summary_upserts: list[dict],
        summary_deletes: list[tuple[str, str]],
        head_state: dict,
        detail_reads: int = 1,
        note: str | None = None,
    ) -> dict:
        """Commit member detail + affected summaries + head atomically.

        Returns ``{"commit_id", "summary_writes"}``.  Any failure rolls the
        whole transaction back, so persisted state stays at the last commit.
        """
        with self._lock:
            conn = self._conn
            try:
                cur = conn.execute(
                    "INSERT INTO member_commits "
                    "(created_at, action, detail_reads, summary_writes, note) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (utcnow_iso(), action, int(detail_reads),
                     len(summary_upserts) + len(summary_deletes), note),
                )
                commit_id = int(cur.lastrowid)
                now = utcnow_iso()

                if delete_key is not None:
                    g, k = delete_key
                    conn.execute(
                        "DELETE FROM receivers WHERE group_addr=? "
                        "AND receiver_key=?", (g, str(k)))

                if receiver is not None:
                    conn.execute(
                        """INSERT INTO receivers
                           (group_addr, receiver_key, receiver_json, port,
                            cidr, prefix_len, mode, commit_id, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(group_addr, receiver_key) DO UPDATE SET
                             receiver_json=excluded.receiver_json,
                             port=excluded.port, cidr=excluded.cidr,
                             prefix_len=excluded.prefix_len, mode=excluded.mode,
                             commit_id=excluded.commit_id,
                             updated_at=excluded.updated_at""",
                        (receiver["group"], str(receiver["receiver_key"]),
                         json.dumps(receiver.get("receiver_native",
                                                 receiver["receiver_key"]),
                                    ensure_ascii=False),
                         int(receiver["port_no"]), receiver["cidr"],
                         int(receiver["prefix_len"]), receiver["mode"],
                         commit_id, now),
                    )

                for s in summary_upserts:
                    conn.execute(
                        """INSERT INTO member_summaries
                           (group_addr, cidr, prefix_len, commit_id,
                            ports_json, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?)
                           ON CONFLICT(group_addr, cidr) DO UPDATE SET
                             prefix_len=excluded.prefix_len,
                             commit_id=excluded.commit_id,
                             ports_json=excluded.ports_json,
                             updated_at=excluded.updated_at""",
                        (s["group"], s["cidr"], int(s.get("prefix_len", -1)),
                         commit_id,
                         json.dumps(s.get("ports") or {}, ensure_ascii=False),
                         now),
                    )

                for g, cidr in summary_deletes:
                    conn.execute(
                        "DELETE FROM member_summaries WHERE group_addr=? "
                        "AND cidr=?", (g, cidr))

                head_state["commit_id"] = commit_id
                conn.execute(
                    """INSERT INTO member_head (id, commit_id, state_json,
                                                updated_at)
                       VALUES (1, ?, ?, ?)
                       ON CONFLICT(id) DO UPDATE SET
                         commit_id=excluded.commit_id,
                         state_json=excluded.state_json,
                         updated_at=excluded.updated_at""",
                    (commit_id,
                     json.dumps(head_state, ensure_ascii=False), now),
                )

                # Test-only failure injection point.
                if self._fail_commits_left > 0:
                    self._fail_commits_left -= 1
                    err = self._fail_commit_error or RuntimeError(
                        "模拟保存失败：成员与汇总未一起提交")
                    raise err

                conn.commit()
            except Exception:
                conn.rollback()
                raise
        return {"commit_id": commit_id,
                "summary_writes": len(summary_upserts)
                + len(summary_deletes)}

    # A simpler key-value helper retained for future durable counters.
    def meta_get(self, key: str, default=None):
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM app_meta WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def meta_set(self, key: str, value) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO app_meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value, ensure_ascii=False)))
            self._conn.commit()
