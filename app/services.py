"""Application service: drill submission, publish transaction, replay.

Concurrency model
-----------------
* Publish attempts are serialized by an in-process lock; each successful
  publish is one SQLite row in one transaction.
* A replay never takes the publish lock.  It reads the latest published
  revision **once** at start and simulates the whole round from that complete
  JSON snapshot, so a version switch mid-round cannot mix old/new rules.
"""
from __future__ import annotations

import threading

from .dataplane import (audit_all_sources, forward_frame, make_indexes,
                        simulate_replay)
from .model import normalize_drill_payload, normalize_rules
from .publisher import PublishError, Publisher
from .receivers import forward_by_members
from .registry import ReceiverService, SaveError
from .solver import solve
from .storage import Storage, utcnow_iso


class DrillService:
    def __init__(self, storage: Storage, publisher: Publisher | None = None,
                 receivers: ReceiverService | None = None):
        self.storage = storage
        self.publisher = publisher or Publisher()
        self.publish_lock = threading.Lock()
        # Receiver registry / member-commit service.  It has its own lock so
        # registrations stay writable while a publish push is in flight.
        self.receivers = receivers or ReceiverService(storage)

    # ---- thin delegations to the receiver service (name compatibility) ----
    def register_receiver(self, *a, **k):
        return self.receivers.register(*a, **k)

    add_receiver = register_receiver
    upsert_receiver = register_receiver
    save_receiver = register_receiver
    report_receiver = register_receiver

    def leave_receiver(self, *a, **k):
        return self.receivers.leave(*a, **k)

    delete_receiver = leave_receiver
    remove_receiver = leave_receiver
    unregister_receiver = leave_receiver

    def list_receivers(self, group=None):
        return self.receivers.list_receivers(group)

    def receiver_groups(self):
        return self.receivers.list_groups()

    def summary_stats(self):
        return self.receivers.stats()

    def freeze_members(self):
        return self.receivers.freeze()

    def latest_member_state(self):
        return self.receivers.head()

    # ---------------- active config ----------------

    def active_revision(self) -> dict | None:
        return self.storage.latest_published()

    def active_snapshot(self) -> dict | None:
        rev = self.storage.latest_published()
        return rev["payload"] if rev else None

    def snapshot_for(self, revision_id: int | None) -> tuple[dict, dict | None]:
        """Return (snapshot, revision_row) for an id or the active one."""
        if revision_id is None:
            rev = self.storage.latest_published()
        else:
            rev = self.storage.get_revision(int(revision_id))
            if rev is None or rev["status"] != "published":
                return None, None
        if rev is None:
            return None, None
        return rev["payload"], rev

    # ---------------- drill + publish ----------------

    def submit_drill(self, raw_payload: dict) -> dict:
        # ValidationError propagates to the route layer (HTTP 400).
        normalized = normalize_drill_payload(raw_payload)
        listening = normalized["listening"]
        traffic = normalized["traffic"]
        limits = normalized["limits"]
        simulate_fail = normalized["simulate_fail"]

        with self.publish_lock:
            # Optional operator-supplied candidate rules (advanced API).
            if normalized["rules"] is not None:
                candidate = self._check_manual_rules(
                    listening, traffic, limits, normalized["rules"])
                if not candidate["valid"]:
                    rev_id = self.storage.insert_revision(
                        status="invalid_rules",
                        simulate_fail=simulate_fail,
                        message=candidate["message"],
                        entries=len(normalized["rules"]),
                        cpu_frames=candidate["evaluation"]["cpu_frames"],
                        hw_limit=limits["hw"], cpu_limit=limits["cpu"],
                        payload={"input": normalized,
                                 "evaluation": candidate["evaluation"]},
                    )
                    return {"ok": False, "code": "invalid_rules",
                            "revision_id": rev_id, **candidate}
                solution = {
                    "feasible": True,
                    "rules": normalized["rules"],
                    "entries": len(normalized["rules"]),
                    "cpu_frames": candidate["evaluation"]["cpu_frames"],
                    "total_frames": candidate["evaluation"]["total_frames"],
                    "hardware_frames": candidate["evaluation"]["hardware_frames"],
                    "groups": [],
                    "audit": candidate["audit"],
                    "manual": True,
                }
            else:
                solution = solve(listening, traffic, limits)

            if not solution["feasible"]:
                rev_id = self.storage.insert_revision(
                    status="no_solution",
                    simulate_fail=simulate_fail,
                    message=solution["reason"],
                    entries=None,
                    cpu_frames=solution.get("min_cpu_within_hw"),
                    hw_limit=limits["hw"], cpu_limit=limits["cpu"],
                    payload={"input": normalized, "solution": solution},
                )
                active = self.storage.latest_published()
                return {
                    "ok": False, "code": "no_solution",
                    "revision_id": rev_id,
                    "message": solution["reason"],
                    "solution": solution,
                    "active_revision_id": active["id"] if active else None,
                }

            snapshot = {
                "published_at": utcnow_iso(),
                "listening": listening,
                "traffic": traffic,
                "limits": limits,
                "rules": solution["rules"],
                "solver": {
                    "entries": solution["entries"],
                    "cpu_frames": solution["cpu_frames"],
                    "total_frames": solution.get("total_frames"),
                    "hardware_frames": solution.get("hardware_frames"),
                    "groups": solution.get("groups", []),
                    "manual": solution.get("manual", False),
                },
            }

            # Freeze the already-committed member state immediately before the
            # device push.  This reads only the head artifact row -- never a
            # scan of receivers or summaries.  Commits landing during the push
            # do not mutate this frozen pair.
            member_commit_id, member_state = self.receivers.freeze()
            snapshot["member_commit_id"] = member_commit_id
            snapshot["members"] = member_state
            snapshot["member_snapshot"] = member_state
            snapshot["members_snapshot"] = member_state
            snapshot["member_state"] = member_state
            pair = {"rules": snapshot["rules"],
                    "hardware_rules": snapshot["rules"],
                    "member_commit_id": member_commit_id,
                    "member_snapshot": member_state,
                    "members": member_state}
            snapshot["pair"] = pair
            snapshot["rule_member_pair"] = pair

            try:
                push_info = self.publisher.push(
                    snapshot, simulate_fail=simulate_fail)
            except PublishError as exc:
                message = str(exc)
                rev_id = self.storage.insert_revision(
                    status="publish_failed",
                    simulate_fail=simulate_fail,
                    message=message,
                    entries=solution["entries"],
                    cpu_frames=solution["cpu_frames"],
                    hw_limit=limits["hw"], cpu_limit=limits["cpu"],
                    payload={"input": normalized,
                             "solution": solution,
                             "would_publish": snapshot},
                )
                active = self.storage.latest_published()
                return {
                    "ok": False, "code": "publish_failed",
                    "revision_id": rev_id,
                    "message": message,
                    "solution": solution,
                    "active_revision_id": active["id"] if active else None,
                }

            version_no = self.storage.next_version_no()
            snapshot["version"] = version_no
            snapshot["publish"] = push_info
            rev_id = self.storage.insert_revision(
                status="published", version_no=version_no,
                message=f"已发布版本 v{version_no}",
                entries=solution["entries"],
                cpu_frames=solution["cpu_frames"],
                hw_limit=limits["hw"], cpu_limit=limits["cpu"],
                simulate_fail=simulate_fail,
                payload=snapshot,
            )
            return {
                "ok": True, "code": "published",
                "revision_id": rev_id, "version": version_no,
                "snapshot": snapshot,
            }

    @staticmethod
    def _check_manual_rules(listening, traffic, limits, rules) -> dict:
        evaluation = simulate_replay(listening, rules, traffic)
        audit = audit_all_sources(
            listening, rules, extra_sources=[f["source"] for f in traffic])
        problems = []
        if len(rules) > limits["hw"]:
            problems.append(
                f"硬件表项 {len(rules)} 条超过上限 {limits['hw']}")
        if evaluation["cpu_frames"] > limits["cpu"]:
            problems.append(
                f"回放 CPU 帧 {evaluation['cpu_frames']} 超过上限 "
                f"{limits['cpu']}")
        if not evaluation["all_correct"]:
            bad = [r for r in evaluation["rows"] if not r["correct"]]
            problems.append(
                f"{len(bad)} 条回放流的实际端口与监听端口不完全一致")
        if not audit["all_correct"]:
            problems.append(
                f"全源审计发现 {audit['problem_count']} 个错误探针")
        return {
            "valid": not problems,
            "message": "；".join(problems) if problems else "候选规则校验通过",
            "evaluation": evaluation,
            "audit": audit,
        }

    # ---------------- direct hardware reinstall ----------------

    def publish_rules(self, raw_rules=None, *, simulate_fail: bool = False,
                      base_revision_id: int | None = None,
                      note: str | None = None) -> dict:
        """Reinstall a concrete hardware rule set.

        Unlike :meth:`submit_drill`, this does not solve or demand replay-budget
        correctness: the equality-gated trial path repairs mismatched hardware
        egress via the CPU, so callers can install arbitrary well-formed rules
        to verify "before/after reinstall" forwarding.  The committed member
        state is frozen immediately before the push and paired on success.
        """
        base_snapshot = None
        if raw_rules is None:
            base, rev = self.snapshot_for(base_revision_id)
            if base is None:
                return {"ok": False, "code": "no_published_config",
                        "message": "没有可重装的已发布配置，也未提供 rules"}
            base_snapshot = base
            rules = base.get("rules", [])
        else:
            rules, issues = normalize_rules(raw_rules)
            if issues:
                return {"ok": False, "code": "invalid_rules",
                        "issues": issues,
                        "message": "硬件规则格式不合法"}

        with self.publish_lock:
            snapshot = {
                "published_at": utcnow_iso(),
                "listening": (base_snapshot or {}).get("listening", []),
                "traffic": (base_snapshot or {}).get("traffic", []),
                "limits": (base_snapshot or {}).get(
                    "limits", {"hw": 10 ** 9, "cpu": 10 ** 18}),
                "rules": rules,
                "reinstall": True,
                "solver": {"entries": len(rules), "manual": True},
            }
            member_commit_id, member_state = self.receivers.freeze()
            snapshot["member_commit_id"] = member_commit_id
            snapshot["members"] = member_state
            snapshot["member_snapshot"] = member_state
            snapshot["members_snapshot"] = member_state
            snapshot["member_state"] = member_state
            pair = {"rules": snapshot["rules"],
                    "hardware_rules": snapshot["rules"],
                    "member_commit_id": member_commit_id,
                    "member_snapshot": member_state,
                    "members": member_state}
            snapshot["pair"] = pair
            snapshot["rule_member_pair"] = pair

            try:
                push_info = self.publisher.push(
                    snapshot, simulate_fail=simulate_fail)
            except PublishError as exc:
                rev_id = self.storage.insert_revision(
                    status="publish_failed", simulate_fail=simulate_fail,
                    message=str(exc), entries=len(rules),
                    payload={"would_publish": snapshot})
                active = self.storage.latest_published()
                return {"ok": False, "code": "publish_failed",
                        "revision_id": rev_id, "message": str(exc),
                        "active_revision_id":
                            active["id"] if active else None}

            version_no = self.storage.next_version_no()
            snapshot["version"] = version_no
            snapshot["publish"] = push_info
            rev_id = self.storage.insert_revision(
                status="published", version_no=version_no,
                message=note or f"硬件表重装发布 v{version_no}",
                entries=len(rules),
                hw_limit=snapshot["limits"].get("hw"),
                cpu_limit=snapshot["limits"].get("cpu"),
                simulate_fail=simulate_fail, payload=snapshot)
            return {"ok": True, "code": "published",
                    "revision_id": rev_id, "version": version_no,
                    "snapshot": snapshot}

    # ---------------- replay / trial ----------------

    def run_replay(self, revision_id: int | None = None,
                   override_flows: list[dict] | None = None) -> dict:
        snapshot, rev = self.snapshot_for(revision_id)
        if snapshot is None:
            return {"ok": False, "code": "no_published_config",
                    "message": "SQLite 中还没有已发布配置"}

        # Whole-config snapshot fixed at round start.
        flows = override_flows if override_flows is not None else snapshot.get("traffic", [])
        result = simulate_replay(
            snapshot.get("listening", []), snapshot.get("rules", []), flows)
        run_id = self.storage.insert_replay_run(
            revision_id=rev["id"], detail={
                "revision_id": rev["id"],
                "version": snapshot.get("version"),
                "flows": flows,
                "result": result,
            },
            total_frames=result["total_frames"],
            cpu_frames=result["cpu_frames"],
            hw_frames=result["hardware_frames"],
            all_correct=result["all_correct"],
        )
        return {
            "ok": True, "run_id": run_id,
            "revision_id": rev["id"],
            "version": snapshot.get("version"),
            "hw_limit": snapshot.get("limits", {}).get("hw"),
            "cpu_limit": snapshot.get("limits", {}).get("cpu"),
            "entries": len(snapshot.get("rules", [])),
            **result,
        }

    def trial_send(self, source: str, group: str,
                   revision_id: int | None = None,
                   *, inline_receivers: list[dict] | None = None,
                   override_rules: list[dict] | None = None) -> dict:
        """Trial-send one frame.

        Resolution order:

        * explicit inline ``receivers`` (stateless callers) win;
        * with ``revision_id``: use that published revision's hardware rules
          **paired** with its frozen member snapshot; revisions without a
          snapshot (or groups absent from it) fall back to its listening table;
        * without ``revision_id`` ("current"): installed rules = latest
          published revision, members = latest committed registry head (which
          may be newer than the frozen pair of the active revision while a
          publish is in flight).
        """
        snapshot, rev = self.snapshot_for(revision_id)
        if snapshot is None:
            return {"ok": False, "code": "no_published_config",
                    "message": "SQLite 中还没有已发布配置"}

        rules = override_rules if override_rules is not None \
            else snapshot.get("rules", [])

        # ---- stateless inline members (API convenience / probes) ----
        if inline_receivers is not None:
            state = self.receivers.transient_state(
                inline_receivers, default_group=group)
            group_state = (state.get("groups") or {}).get(group)
            if group_state is not None:
                frame = forward_by_members(
                    group_state, rules, source, group, commit_id=None)
                self.receivers.add_query_count(frame["summary_queries"])
                return self._send_envelope(
                    rev, snapshot, frame, source, group,
                    member_source="inline", member_commit_id=None)

        if revision_id is not None:
            # Versioned send: strictly use the stored rule+member pair.
            pair = (snapshot.get("member_snapshot")
                    or snapshot.get("members_snapshot")
                    or snapshot.get("members"))
            member_source = "revision_pair"
            commit_id = snapshot.get("member_commit_id")
        else:
            # Current send during a switch: installed (old) rules paired with
            # the newest *committed* member state.
            pair = self.receivers.head()
            commit_id = self.receivers.head_commit_id()
            member_source = "latest_committed"

        group_state = None
        if isinstance(pair, dict):
            group_state = (pair.get("groups") or {}).get(group)

        if group_state is not None:
            frame = forward_by_members(
                group_state, rules, source, group, commit_id=commit_id)
            self.receivers.add_query_count(frame["summary_queries"])
            return self._send_envelope(
                rev, snapshot, frame, source, group,
                member_source=member_source, member_commit_id=commit_id)

        # Unregistered group / old revision without member snapshot:
        # behave exactly like the classic listening-table trial.
        l_idx, h_idx = make_indexes(snapshot.get("listening", []), rules)
        frame = forward_frame(l_idx, h_idx, source, group)
        frame["member_based"] = False
        frame["by_members"] = False
        frame["summary_queries"] = 0
        frame["summary_lookups"] = 0
        frame["summary_writes"] = 0
        return self._send_envelope(
            rev, snapshot, frame, source, group,
            member_source="listening_fallback", member_commit_id=commit_id)

    # Frame accounting keys mirrored to the top-level JSON envelope.
    ACCOUNTING_KEYS = (
        "summary_queries", "summary_lookups", "summary_reads",
        "summary_query_count", "summary_lookup_count", "lookup_count",
        "query_count", "read_count", "summary_read_count",
        "queries", "lookups", "summary_count",
        "probe_count", "summary_empty_queries", "empty_lookups",
        "empty_queries", "empty_count", "summary_misses", "miss_count",
        "summary_hits", "summary_hit_queries", "hit_count",
        "max_summary_lookups", "summary_lookup_limit", "summary_writes",
        "summary_write_count", "copies", "copy_count", "frame_copies",
        "actual_port_numbers", "hw_port_match", "ports_match",
    )

    @classmethod
    def _send_envelope(cls, rev, snapshot, frame, source, group, *,
                       member_source, member_commit_id) -> dict:
        envelope = {
            "ok": True,
            "revision_id": rev["id"],
            "version": snapshot.get("version"),
            "frame": frame,
            "using": "members" if frame.get("member_based") else "listening",
            "forwarding_basis":
                "members" if frame.get("member_based") else "listening_table",
            "basis": "members" if frame.get("member_based") else "listening",
            "member_source": member_source,
            "member_commit_id": member_commit_id,
            "summary_queries": frame.get("summary_queries", 0),
            "summary_lookups": frame.get("summary_lookups", 0),
            "summary_query_count": frame.get("summary_queries", 0),
            "summary_writes": frame.get("summary_writes", 0),
            "actual_ports": frame.get("actual_ports"),
            "via": frame.get("via"),
            "accounting": {
                k: frame[k] for k in cls.ACCOUNTING_KEYS if k in frame},
        }
        # Mirror every accounting scalar at top level too.
        for key in cls.ACCOUNTING_KEYS:
            if key in frame:
                envelope.setdefault(key, frame[key])
        return envelope

    def evaluate_members_payload(self, payload: dict) -> dict:
        """Stateless member-based trial: {source, group, receivers|members,
        rules?}.  Does not touch the registry."""
        from .netutils import parse_ipv4
        source = parse_ipv4(payload.get("source"), "源地址")
        group = parse_ipv4(payload.get("group"), "组地址")
        rows = (payload.get("receivers") or payload.get("members")
                or payload.get("registrations") or [])
        if not isinstance(rows, list):
            from .netutils import ValidationError
            raise ValidationError("receivers/members 必须是数组")
        override_rules = None
        if payload.get("rules") is not None:
            override_rules, issues = normalize_rules(payload["rules"])
            if issues:
                from .netutils import ValidationError
                err = ValidationError("硬件规则校验失败")
                err.issues = issues
                raise err
        # Stateless path needs a published revision for the envelope; if none,
        # evaluate purely and return the frame alone.
        rev = self.storage.latest_published()
        if rev is None or override_rules is not None:
            state = self.receivers.transient_state(
                rows, default_group=group)
            gs = (state.get("groups") or {}).get(group)
            if gs is None:
                return {"ok": True, "frame": None,
                        "message": "内联成员中没有该组"}
            frame = forward_by_members(
                gs, override_rules or [], source, group)
            return {"ok": True, "frame": frame,
                    "using": "members", "member_source": "inline"}
        return self.trial_send(source, group,
                               inline_receivers=rows,
                               override_rules=override_rules)

    def evaluate_payload(self, payload: dict) -> dict:
        """Stateless evaluation of arbitrary listening/rules/flows."""
        normalized = normalize_drill_payload(payload)
        rules = normalized["rules"]
        if rules is None:
            solution = solve(
                normalized["listening"], normalized["traffic"],
                normalized["limits"])
            if not solution["feasible"]:
                return {"ok": False, "solution": solution}
            rules = solution["rules"]
        evaluation = simulate_replay(
            normalized["listening"], rules, normalized["traffic"])
        audit = audit_all_sources(
            normalized["listening"], rules,
            extra_sources=[f["source"] for f in normalized["traffic"]])
        within = {
            "hw": len(rules) <= normalized["limits"]["hw"],
            "cpu": evaluation["cpu_frames"] <= normalized["limits"]["cpu"],
            "correct": evaluation["all_correct"] and audit["all_correct"],
        }
        return {
            "ok": all(within.values()),
            "rules": rules,
            "evaluation": evaluation,
            "audit": audit,
            "limits": normalized["limits"],
            "within": within,
        }
