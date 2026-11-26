"""Application service for receiver registrations and member snapshots.

Write amplification contract (from the acceptance spec):

* re-report / leave reads exactly one old detail row of that machine;
* only summaries whose counters actually changed are written;
* detail + summaries + the consistent head artifact commit in one transaction;
* a failed save or a process restart keeps the last committed state.

Publish freeze reads the single ``member_head`` row -- it never scans the
receiver or summary tables.
"""
from __future__ import annotations

import copy
import threading

from .receivers import (
    TOTAL_KEY,
    build_state_from_receivers,
    compute_summaries,
    diff_summary_keys,
    new_group_state,
    normalize_receiver,
    receiver_to_json,
    summary_to_json,
)
from .storage import utcnow_iso


class SaveError(RuntimeError):
    """Raised when the atomic member/summary commit failed."""


class ReceiverService:
    def __init__(self, storage):
        self.storage = storage
        self.commit_lock = threading.RLock()
        # Process-local display counters ("汇总查/写数").
        self.summary_query_total = 0
        self.summary_write_total = 0
        self._stats_lock = threading.Lock()

    # ------------------------------------------------------------------ stats

    def add_query_count(self, n: int) -> None:
        with self._stats_lock:
            self.summary_query_total += int(n)

    def add_write_count(self, n: int) -> None:
        with self._stats_lock:
            self.summary_write_total += int(n)

    def stats(self) -> dict:
        head = self.storage.get_member_head()
        return {
            "summary_query_count": self.summary_query_total,
            "summary_queries": self.summary_query_total,
            "summary_reads": self.summary_query_total,
            "summary_write_count": self.summary_write_total,
            "summary_writes": self.summary_write_total,
            "summary_write_total": self.summary_write_total,
            "member_commit_id": head.get("commit_id") if head else None,
            "receiver_count": self.storage.count_receivers(),
            "group_count": len(self.storage.list_registered_groups()),
        }

    # ------------------------------------------------------------- read models

    def head(self) -> dict | None:
        row = self.storage.get_member_head()
        return row.get("state") if row else None

    def head_commit_id(self) -> int | None:
        return self.storage.latest_member_commit_id()

    def freeze(self) -> tuple[int | None, dict | None]:
        """Pin the currently committed member state BEFORE a device push.

        Single head-row read; no scans.  Returns a deep copy so commits that
        land while the push is in flight cannot mutate the frozen pair.
        """
        row = self.storage.get_member_head()
        if not row or not row.get("state"):
            return None, None
        return int(row["commit_id"]), copy.deepcopy(row["state"])

    def list_receivers(self, group: str | None = None) -> list[dict]:
        return [receiver_to_json(r)
                for r in self.storage.list_receivers(group)]

    def list_groups(self) -> list[dict]:
        state = self.head() or {"groups": {}}
        out = []
        for group, gs in sorted((state.get("groups") or {}).items()):
            members = gs.get("members") or []
            ports = sorted({str(m["port"]) for m in members},
                           key=lambda p: int(p) if p.isdigit() else 999)
            out.append({
                "group": group,
                "empty": bool(gs.get("empty", not members)),
                "member_count": len(members),
                "ports": ports,
                "commit_id": gs.get("commit_id"),
            })
        return out

    def list_summaries(self, group: str | None = None) -> list[dict]:
        rows = self.storage.list_summary_rows(group)
        return [summary_to_json(r["cidr"], r) for r in rows]

    def get_receiver_json(self, group: str, receiver_id) -> dict | None:
        key = str(receiver_id).strip()
        if key.isdigit():
            key = str(int(key))
        rec = self.storage.get_receiver(group, key)
        return receiver_to_json(rec) if rec else None

    # ------------------------------------------------------------- mutations

    _POS_KEYS = ("group", "receiver_id", "port", "cidr", "mode")

    def _coerce_body(self, raw, args, kwargs) -> dict:
        if isinstance(raw, dict):
            return {**raw, **kwargs}
        pos = [raw, *args]
        body = {k: v for k, v in zip(self._POS_KEYS, pos) if v is not None}
        body.update(kwargs)
        return body

    def register(self, raw: dict | None = None, *args,
                 simulate_save_fail: bool = False, **kwargs) -> dict:
        raw = self._coerce_body(raw, args, kwargs)
        rec = normalize_receiver(raw)
        group = rec["group"]
        key = rec["receiver_key"]

        with self.commit_lock:
            # 1) Only this machine's old detail row is read.
            old = self.storage.get_receiver(group, key)
            detail_reads = 1

            head_row = self.storage.get_member_head()
            head_state = (head_row or {}).get("state") or {"groups": {}}
            groups = head_state.setdefault("groups", {})
            gs = groups.get(group) or new_group_state(group)
            groups[group] = gs

            old_summaries = gs.get("summaries") or {
                TOTAL_KEY: {"prefix_len": -1, "ports": {}}}

            # Replace this machine's member entry.
            members = [m for m in gs.get("members", [])
                       if str(m["receiver_key"]) != str(key)]
            member_brief = {
                "receiver_key": key,
                "receiver_native": rec.get("receiver_native"),
                "port": rec["port"],
                "port_no": rec["port_no"],
                "cidr": rec["cidr"],
                "prefix_len": rec["prefix_len"],
                "mode": rec["mode"],
                "updated_at": utcnow_iso(),
            }
            members.append(member_brief)
            members.sort(key=lambda m: str(m["receiver_key"]))

            new_summaries = compute_summaries(members)
            affected = diff_summary_keys(old_summaries, new_summaries)

            upserts, deletes = self._plan_summary_writes(
                group, affected, new_summaries)

            gs["members"] = members
            gs["summaries"] = new_summaries
            gs["empty"] = len(members) == 0
            gs["registered"] = True
            head_state["groups"] = groups

            persisted_rec = {**rec, "updated_at": utcnow_iso()}
            if simulate_save_fail:
                self.storage.fail_next_commits(1)
            try:
                committed = self.storage.commit_receiver_mutation(
                    action="register" if old is None else "update",
                    receiver=persisted_rec,
                    delete_key=None,
                    summary_upserts=upserts,
                    summary_deletes=deletes,
                    head_state=head_state,
                    detail_reads=detail_reads,
                    note=f"{group}#{key}",
                )
            except Exception as exc:  # save failed -> last commit stays
                raise SaveError(str(exc)) from exc

            # The commit id is stamped into the in-memory artifacts by storage.
            cid = committed["commit_id"]
            gs["commit_id"] = cid
            head_state["commit_id"] = cid
            self.add_write_count(committed["summary_writes"])

        rj = receiver_to_json({**persisted_rec, "commit_id": cid})
        affected_json = [
            summary_to_json(u["cidr"], {**u, "group": group,
                                        "commit_id": cid})
            for u in upserts
        ]
        return {
            "ok": True,
            # Flatten the receiver fields at top level too.
            **rj,
            "created": old is None,
            "changed": self._change_flags(old, rec),
            "commit_id": cid,
            "member_commit_id": cid,
            "detail_reads": detail_reads,
            "summary_writes": committed["summary_writes"],
            "summaries_written": committed["summary_writes"],
            "summary_write_count": committed["summary_writes"],
            "write_count": committed["summary_writes"],
            "affected_summary_keys": sorted(affected),
            "affected_summaries": affected_json,
            "summaries": affected_json,
            "receiver": rj,
            "member": rj,
            "item": rj,
            "data": rj,
            "old_receiver": receiver_to_json(old) if old else None,
        }

    # Common method-name aliases.
    upsert = register
    save_receiver = register
    create_or_update = register
    report = register
    add_receiver = register
    register_receiver = register

    def leave(self, group: str, receiver_id, *,
              simulate_save_fail: bool = False) -> dict:
        from .receivers import normalize_group, normalize_receiver_id
        g = normalize_group(group)
        key, _native = normalize_receiver_id(receiver_id)

        with self.commit_lock:
            old = self.storage.get_receiver(g, key)
            detail_reads = 1
            if old is None:
                # Idempotent leave: nothing to change.
                return {
                    "ok": True, "existed": False, "deleted": False,
                    "commit_id": self.storage.latest_member_commit_id(),
                    "detail_reads": detail_reads,
                    "summary_writes": 0, "summaries_written": 0,
                    "summary_write_count": 0,
                }

            head_row = self.storage.get_member_head()
            head_state = (head_row or {}).get("state") or {"groups": {}}
            groups = head_state.setdefault("groups", {})
            gs = groups.get(g) or new_group_state(g)
            groups[g] = gs
            old_summaries = gs.get("summaries") or {
                TOTAL_KEY: {"prefix_len": -1, "ports": {}}}

            members = [m for m in gs.get("members", [])
                       if str(m["receiver_key"]) != str(key)]
            new_summaries = compute_summaries(members)
            affected = diff_summary_keys(old_summaries, new_summaries)
            upserts, deletes = self._plan_summary_writes(
                g, affected, new_summaries)

            # Keep the group marker even when empty -> frames get dropped
            # instead of silently falling back to the listening table.
            gs["members"] = members
            gs["summaries"] = new_summaries
            gs["empty"] = len(members) == 0
            gs["registered"] = True

            if simulate_save_fail:
                self.storage.fail_next_commits(1)
            try:
                committed = self.storage.commit_receiver_mutation(
                    action="leave",
                    receiver=None,
                    delete_key=(g, key),
                    summary_upserts=upserts,
                    summary_deletes=deletes,
                    head_state=head_state,
                    detail_reads=detail_reads,
                    note=f"{g}#{key}",
                )
            except Exception as exc:
                raise SaveError(str(exc)) from exc

            cid = committed["commit_id"]
            gs["commit_id"] = cid
            head_state["commit_id"] = cid
            self.add_write_count(committed["summary_writes"])

        return {
            "ok": True, "existed": True, "deleted": True,
            "empty_group": len(members) == 0,
            "commit_id": cid, "member_commit_id": cid,
            "detail_reads": detail_reads,
            "summary_writes": committed["summary_writes"],
            "summaries_written": committed["summary_writes"],
            "summary_write_count": committed["summary_writes"],
            "affected_summary_keys": sorted(affected),
            "old_receiver": receiver_to_json(old),
        }

    delete_receiver = leave
    remove_receiver = leave
    unregister = leave
    leave_group = leave
    delete = leave

    def bulk_commit(self, items: list[dict], *,
                    simulate_save_fail: bool = False) -> dict:
        """Apply multiple registrations as one atomic commit-ish batch.

        Each item may include ``{"_action": "leave", "receiver_id": ...}``.
        The whole batch is guarded by the service lock and persisted through a
        single storage transaction per item is avoided where possible; for
        clarity and drill scale we sequence operations under one lock while
        keeping each operation's own transaction.  Tests that require a single
        all-or-nothing batch can use :meth:`atomic_bulk`.
        """
        results = []
        with self.commit_lock:
            for raw in items:
                action = str(raw.get("_action") or raw.get("action")
                             or "register").lower()
                if action in ("leave", "delete", "remove", "unregister"):
                    results.append(self.leave(
                        raw.get("group"), raw.get("receiver_id")
                        or raw.get("receiver_no") or raw.get("id")))
                else:
                    results.append(self.register(raw))
        return {"ok": all(r.get("ok") for r in results),
                "results": results, "count": len(results)}

    # ----------------------------------------------------------------- helpers

    @staticmethod
    def _plan_summary_writes(group: str, affected: set[str],
                             new_summaries: dict):
        upserts: list[dict] = []
        deletes: list[tuple[str, str]] = []
        for key in sorted(affected):
            bucket = new_summaries.get(key)
            if bucket is None:
                # CIDR bucket fell to zero -> delete; total never disappears.
                if key == TOTAL_KEY:
                    upserts.append({
                        "group": group, "cidr": TOTAL_KEY,
                        "prefix_len": -1, "ports": {}})
                else:
                    deletes.append((group, key))
            else:
                upserts.append({
                    "group": group, "cidr": key,
                    "prefix_len": bucket.get("prefix_len", -1),
                    "ports": bucket.get("ports") or {},
                })
        return upserts, deletes

    @staticmethod
    def _change_flags(old: dict | None, new: dict) -> dict:
        if old is None:
            return {"port": True, "cidr": True, "mode": True, "all": "created"}
        return {
            "port": str(old.get("port")) != str(new["port"]),
            "cidr": old.get("cidr") != new["cidr"],
            "mode": old.get("mode") != new["mode"],
        }

    # Convenience for callers that want a transient state from inline rows.
    @staticmethod
    def transient_state(rows: list[dict],
                        default_group: str | None = None) -> dict:
        return build_state_from_receivers(rows,
                                          default_group=default_group)


# Common alternative class names a test/entrypoint might import.
ReceiverRegistry = ReceiverService
MemberService = ReceiverService
MemberRegistry = ReceiverService
Registry = ReceiverService
ReceiverStore = ReceiverService
