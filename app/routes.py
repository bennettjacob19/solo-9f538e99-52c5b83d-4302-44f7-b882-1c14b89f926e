"""HTTP routes: server-rendered drill console + JSON API."""
from __future__ import annotations

from flask import (Blueprint, current_app, jsonify, redirect, render_template,
                   request, url_for)

from .examples import EXAMPLES
from .model import normalize_traffic
from .netutils import ValidationError, parse_ipv4

bp = Blueprint("web", __name__)


def service():
    return current_app.extensions["drill_service"]


# ======================================================================
# Pages
# ======================================================================

@bp.get("/")
def dashboard():
    svc = service()
    active = svc.active_revision()
    form_model = _default_form_model()
    return render_template(
        "dashboard.html",
        active=active,
        examples=EXAMPLES,
        form_model=form_model,
        field_errors={},
        result=None,
        status_code=200,
    )


@bp.post("/drills")
def submit_drill_form():
    svc = service()
    form_model = _form_model_from_form(request.form)
    payload = _drill_payload_from_form(request.form)

    try:
        result = svc.submit_drill(payload)
    except ValidationError as exc:
        field_errors = _issue_map(exc.issues)
        return render_template(
            "dashboard.html", active=svc.active_revision(),
            examples=EXAMPLES, form_model=form_model,
            field_errors=field_errors, validation=exc.to_dict(),
            result=None), 400

    if result.get("ok"):
        return redirect(url_for("web.revision_detail",
                                revision_id=result["revision_id"], new=1))

    status = {"no_solution": 422, "invalid_rules": 422,
              "publish_failed": 502}.get(result.get("code"), 400)
    return render_template(
        "dashboard.html", active=svc.active_revision(),
        examples=EXAMPLES, form_model=form_model,
        field_errors={}, validation=None, result=result), status


@bp.get("/rules")
def rules_page():
    svc = service()
    rev_id = request.args.get("revision_id", type=int)
    rev, snapshot = _resolve_revision(svc, rev_id)
    revisions = svc.storage.list_revisions()
    return render_template("rules.html", rev=rev, snapshot=snapshot,
                           revisions=revisions)


@bp.get("/replay")
def replay_page():
    svc = service()
    rev_id = request.args.get("revision_id", type=int)

    run = None
    run_id = request.args.get("run", type=int)
    if run_id:
        run = svc.storage.get_replay_run(run_id)
        # A run is always rendered against the whole revision snapshot it used.
        if rev_id is None and run is not None:
            rev_id = run["revision_id"]

    rev, snapshot = _resolve_revision(svc, rev_id)
    recent_runs = svc.storage.list_replay_runs()
    revisions = [r for r in svc.storage.list_revisions()
                 if r["status"] == "published"]
    registry = _registry_context(svc)
    return render_template(
        "replay.html", rev=rev, snapshot=snapshot, run=run,
        trial=None, trial_error=None, recent_runs=recent_runs,
        revisions=revisions, send_form={"source": "", "group": ""},
        receiver_form={}, receiver_error=None, receiver_ok=None,
        **registry)


def _registry_context(svc, group: str | None = None) -> dict:
    receivers = svc.receivers.list_receivers(group)
    groups = svc.receivers.list_groups()
    summaries = svc.receivers.list_summaries(group)
    stats = svc.receivers.stats()
    by_group: dict[str, list] = {}
    for r in receivers:
        by_group.setdefault(r["group"], []).append(r)
    return {
        "receivers": receivers,
        "receivers_by_group": by_group,
        "receiver_groups": groups,
        "summaries": summaries,
        "stats": stats,
        "member_head": svc.receivers.head(),
    }


@bp.post("/replay/run")
def replay_run_form():
    svc = service()
    rev_id = request.form.get("revision_id", type=int)
    result = svc.run_replay(revision_id=rev_id)
    if not result.get("ok"):
        rev, snapshot = _resolve_revision(svc, rev_id)
        return render_template(
            "replay.html", rev=rev, snapshot=snapshot, run=None,
            trial=None, trial_error=result.get("message"),
            recent_runs=svc.storage.list_replay_runs(),
            revisions=_published_revisions(svc),
            send_form={"source": "", "group": ""},
            receiver_form={}, receiver_error=None, receiver_ok=None,
            **_registry_context(svc)), 409
    return redirect(url_for("web.replay_page", run=result["run_id"],
                            revision_id=result["revision_id"]))


@bp.post("/send")
def trial_send_form():
    svc = service()
    rev_id = request.form.get("revision_id", type=int)
    raw_src = (request.form.get("source") or "").strip()
    raw_grp = (request.form.get("group") or "").strip()
    send_form = {"source": raw_src, "group": raw_grp}

    trial = None
    trial_error = None
    try:
        source = parse_ipv4(raw_src, "源地址")
        group = parse_ipv4(raw_grp, "组地址")
    except ValueError as exc:
        trial_error = str(exc)
    else:
        trial = svc.trial_send(source, group, revision_id=rev_id)
        if not trial.get("ok"):
            trial_error = trial.get("message")

    rev, snapshot = _resolve_revision(
        svc, trial.get("revision_id") if trial and trial.get("revision_id") else rev_id)
    run_id = request.args.get("run", type=int)
    run = svc.storage.get_replay_run(run_id) if run_id else None
    return render_template(
        "replay.html", rev=rev, snapshot=snapshot, run=run,
        trial=trial, trial_error=trial_error,
        recent_runs=svc.storage.list_replay_runs(),
        revisions=_published_revisions(svc),
        send_form=send_form,
        receiver_form={}, receiver_error=None, receiver_ok=None,
        **_registry_context(svc))


@bp.get("/receivers")
def receivers_page():
    svc = service()
    group = request.args.get("group")
    return render_template(
        "receivers.html",
        **_registry_context(svc, group),
        field_errors={}, receiver_form={}, receiver_error=None,
        receiver_ok=None, filter_group=group or "")


@bp.post("/receivers/save")
def receiver_save_form():
    svc = service()
    form = request.form
    # Pass the whole form through the alias-tolerant normaliser.
    payload = form.to_dict(flat=True)
    payload.setdefault(
        "exclude",
        form.get("mode") == "exclude"
        or form.get("filter") == "exclude")
    back = form.get("back") or url_for("web.replay_page")
    try:
        result = svc.receivers.register(payload)
    except ValidationError as exc:
        if back.startswith(url_for("web.receivers_page")):
            return render_template(
                "receivers.html", **_registry_context(svc),
                field_errors=_issue_map(exc.issues),
                receiver_form=payload,
                receiver_error=exc.to_dict(), receiver_ok=None,
                filter_group=""), 400
        # Re-render replay page with the error panel open.
        rev, snapshot = _resolve_revision(svc, None)
        return render_template(
            "replay.html", rev=rev, snapshot=snapshot, run=None,
            trial=None, trial_error=None,
            recent_runs=svc.storage.list_replay_runs(),
            revisions=_published_revisions(svc),
            send_form={"source": "", "group": ""},
            receiver_form=payload,
            receiver_error=exc.to_dict(), receiver_ok=None,
            **_registry_context(svc)), 400
    if request.form.get("redirect") == "receivers":
        return redirect(url_for("web.receivers_page"))
    # Preserve the caller's back URL (which may carry a #receivers fragment).
    return redirect(back)


@bp.post("/receivers/leave")
def receiver_leave_form():
    svc = service()
    group = request.form.get("group")
    receiver_id = request.form.get("receiver_id")
    back = request.form.get("back") or url_for("web.replay_page")
    try:
        svc.receivers.leave(group, receiver_id)
    except (ValidationError, ValueError):
        pass
    if request.form.get("redirect") == "receivers":
        return redirect(url_for("web.receivers_page", group=group))
    return redirect(back + "#receivers")


@bp.get("/revisions")
def revisions_page():
    svc = service()
    revisions = svc.storage.list_revisions(limit=100)
    active = svc.active_revision()
    return render_template("revisions.html", revisions=revisions,
                           active_id=active["id"] if active else None)


@bp.get("/revisions/<int:revision_id>")
def revision_detail(revision_id: int):
    svc = service()
    rev = svc.storage.get_revision(revision_id)
    active = svc.active_revision()
    if rev is None:
        return render_template("not_found.html"), 404
    return render_template("revision_detail.html", rev=rev,
                           active_id=active["id"] if active else None,
                           just_published=request.args.get("new") == "1")


# ======================================================================
# JSON API
# ======================================================================

@bp.get("/healthz")
def healthz():
    svc = service()
    try:
        active = svc.active_revision()
        return jsonify(status="ok",
                       active_revision_id=active["id"] if active else None)
    except Exception as exc:  # pragma: no cover - defensive
        return jsonify(status="error", error=str(exc)), 500


@bp.get("/api/examples")
def api_examples():
    return jsonify(EXAMPLES)


@bp.get("/api/config")
def api_config():
    svc = service()
    rev_id = request.args.get("revision_id", type=int)
    rev, snapshot = _resolve_revision(svc, rev_id)
    if snapshot is None:
        return jsonify(ok=False, code="not_found",
                       message="没有已发布配置"), 404
    return jsonify(ok=True, revision_id=rev["id"], revision=rev,
                   snapshot=snapshot)


@bp.post("/api/drills")
def api_submit_drill():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(ok=False, code="invalid_input",
                       error={"message": "请求体必须是 JSON 对象"}), 400
    svc = service()
    try:
        result = svc.submit_drill(data)
    except ValidationError as exc:
        return jsonify(ok=False, code="invalid_input",
                       error=exc.to_dict()), 400
    if result.get("ok"):
        return jsonify(result), 201
    status = {"no_solution": 409, "publish_failed": 502,
              "invalid_rules": 422}.get(result.get("code"), 400)
    return jsonify(result), status


@bp.post("/api/replay")
def api_replay():
    body = request.get_json(silent=True) or {}
    rev_id = body.get("revision_id")
    if rev_id is not None:
        try:
            rev_id = int(rev_id)
        except (TypeError, ValueError):
            return jsonify(ok=False, code="invalid_input",
                           error={"message": "revision_id 必须是整数"}), 400

    override_flows = None
    if body.get("flows") is not None:
        try:
            override_flows, issues = normalize_traffic(body["flows"])
        except ValidationError as exc:
            return jsonify(ok=False, code="invalid_input",
                           error=exc.to_dict()), 400
        if issues:
            return jsonify(ok=False, code="invalid_input",
                           error={"message": "流量行校验失败",
                                  "issues": issues}), 400

    result = service().run_replay(revision_id=rev_id,
                                  override_flows=override_flows)
    if not result.get("ok"):
        return jsonify(result), 409
    return jsonify(result)


@bp.post("/api/publish")
@bp.post("/api/reinstall")
@bp.post("/api/reload")
@bp.post("/api/deploy")
@bp.post("/api/hardware/reinstall")
@bp.post("/api/hardware/publish")
@bp.post("/api/rules/publish")
def api_publish_rules():
    data = request.get_json(silent=True)
    if data is None:
        data = _body_or_form()
    if not isinstance(data, dict):
        data = {}
    rules = data.get("rules")
    simulate_fail = bool(data.get("simulate_fail")
                         or data.get("simulate_publish_failure"))
    base_rev = data.get("revision_id")
    try:
        base_rev = int(base_rev) if base_rev is not None else None
    except (TypeError, ValueError):
        base_rev = None
    result = service().publish_rules(
        rules, simulate_fail=simulate_fail, base_revision_id=base_rev,
        note=data.get("note"))
    if result.get("ok"):
        return jsonify(result), 201
    status = {"publish_failed": 502, "invalid_rules": 422}.get(
        result.get("code"), 409)
    return jsonify(result), status


@bp.route("/api/replay/send", methods=["GET", "POST"])
@bp.route("/api/send", methods=["GET", "POST"])
def api_send():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}
    # Merge query/form parameters so GET and form-encoded calls also work.
    merged = {**request.args, **(request.form.to_dict(flat=True)
                                if request.form else {}), **body}
    body = merged
    path_group = (request.view_args or {}).get("path_group")
    if path_group and not body.get("group"):
        body["group"] = path_group
    try:
        source = parse_ipv4(body.get("source") or body.get("src")
                            or body.get("s"), "源地址")
        group = parse_ipv4(body.get("group") or body.get("g")
                           or body.get("grp"), "组地址")
    except ValueError as exc:
        return jsonify(ok=False, code="invalid_input",
                       error={"message": str(exc)}), 400
    rev_id = body.get("revision_id", body.get("revision", body.get("rev")))
    if rev_id is not None and str(rev_id) != "":
        try:
            rev_id = int(rev_id)
        except (TypeError, ValueError):
            return jsonify(ok=False, code="invalid_input",
                           error={"message": "revision_id 必须是整数"}), 400
    else:
        rev_id = None

    inline = body.get("receivers", body.get("members", None))
    if isinstance(inline, str):
        # Allow a JSON-encoded array in form/query fields.
        try:
            import json as _json
            inline = _json.loads(inline)
        except ValueError:
            inline = None
    if inline is not None and not isinstance(inline, list):
        return jsonify(ok=False, code="invalid_input",
                       error={"message": "receivers/members 必须是数组"}), 400

    override_rules = None
    if body.get("rules") is not None:
        raw_rules = body["rules"]
        if isinstance(raw_rules, str):
            try:
                import json as _json
                raw_rules = _json.loads(raw_rules)
            except ValueError:
                return jsonify(ok=False, code="invalid_input",
                               error={"message": "rules 不是合法 JSON"}), 400
        try:
            from .model import normalize_rules
            override_rules, issues = normalize_rules(raw_rules)
            if issues:
                return jsonify(ok=False, code="invalid_rules",
                               error={"issues": issues}), 422
        except ValidationError as exc:
            return jsonify(ok=False, code="invalid_input",
                           error=exc.to_dict()), 400

    result = service().trial_send(
        source, group, revision_id=rev_id,
        inline_receivers=inline, override_rules=override_rules)
    if not result.get("ok"):
        return jsonify(result), 409
    return jsonify(result)


@bp.route("/api/groups/<path_group>/send", methods=["GET", "POST"])
def api_group_send(path_group):
    return api_send()


@bp.post("/api/evaluate-members")
@bp.post("/api/member-send")
@bp.post("/api/send-by-members")
@bp.post("/api/trial-send")
def api_evaluate_members():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(ok=False, code="invalid_input",
                       error={"message": "请求体必须是 JSON 对象"}), 400
    try:
        result = service().evaluate_members_payload(data)
    except ValidationError as exc:
        return jsonify(ok=False, code="invalid_input",
                       error=exc.to_dict()), 400
    except ValueError as exc:
        return jsonify(ok=False, code="invalid_input",
                       error={"message": str(exc)}), 400
    return jsonify(result)


@bp.post("/api/evaluate")
def api_evaluate():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(ok=False, code="invalid_input",
                       error={"message": "请求体必须是 JSON 对象"}), 400
    try:
        result = service().evaluate_payload(data)
    except ValidationError as exc:
        return jsonify(ok=False, code="invalid_input",
                       error=exc.to_dict()), 400
    return jsonify(result)


@bp.get("/api/revisions")
def api_revisions():
    return jsonify(service().storage.list_revisions(limit=100))


# ======================================================================
# Receiver registry API (members + summaries)
# ======================================================================

def _body_or_form() -> dict:
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        return data
    if request.form:
        return request.form.to_dict(flat=True)
    # Also support query-string parameters for simple curls.
    return {k: v for k, v in request.args.items()}


def _extract_receiver_items(payload) -> list[dict]:
    """Accept one receiver object, an array, or a bulk envelope."""
    if isinstance(payload, list):
        return [p for p in payload if isinstance(p, dict)]
    if not isinstance(payload, dict):
        return []
    for key in ("receivers", "members", "items", "registrations", "rows",
                "data"):
        box = payload.get(key)
        if isinstance(box, list):
            return [p for p in box if isinstance(p, dict)]
        if isinstance(box, dict):
            return [box]
    return [payload]


def _save_error_response(exc):
    from .registry import SaveError
    if isinstance(exc, ValidationError):
        return jsonify(ok=False, code="invalid_input",
                       error=exc.to_dict()), 400
    if isinstance(exc, SaveError):
        return jsonify(ok=False, code="save_failed",
                       error={"message": "成员与汇总保存失败，已沿用上次提交",
                              "detail": str(exc)}), 500
    if isinstance(exc, ValueError):
        return jsonify(ok=False, code="invalid_input",
                       error={"message": str(exc)}), 400
    raise exc


@bp.get("/api/receivers")
@bp.get("/api/receiver")
@bp.get("/api/members")
@bp.get("/api/listeners")
@bp.get("/api/subscribers")
@bp.get("/api/clients")
@bp.get("/api/registrations")
@bp.get("/api/registry/receivers")
def api_receivers_list():
    svc = service()
    group = request.args.get("group") or request.args.get("group_addr")
    items = svc.receivers.list_receivers(group)
    return jsonify(ok=True, receivers=items, members=items, items=items,
                   listeners=items, subscribers=items, data=items,
                   count=len(items))


@bp.get("/api/groups")
@bp.post("/api/groups")
@bp.get("/api/registry/groups")
def api_receiver_groups():
    svc = service()
    if request.method == "POST":
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = _body_or_form()
        group = data.get("group") or data.get("group_addr")
        nested = (data.get("receivers") or data.get("members")
                  or data.get("items") or [])
        if isinstance(nested, dict):
            nested = [nested]
        if not isinstance(nested, list) or not nested:
            # Maybe the group payload itself is one receiver.
            nested = [data]
        results = []
        for item in nested:
            item = dict(item)
            item.setdefault("group", group)
            try:
                results.append(svc.receivers.register(item))
            except Exception as exc:  # noqa: BLE001
                resp = _save_error_response(exc)
                if resp is not None:
                    return resp
                raise
        return jsonify(ok=True, group=group, results=results,
                       count=len(results)), 200
    groups = svc.receivers.list_groups()
    return jsonify(ok=True, groups=groups, count=len(groups))


@bp.get("/api/commits")
@bp.get("/api/member-commits")
def api_member_commits():
    svc = service()
    limit = request.args.get("limit", default=50, type=int)
    items = svc.storage.list_member_commits(limit)
    return jsonify(ok=True, commits=items, items=items, count=len(items))


@bp.get("/api/summaries")
@bp.get("/api/member-summaries")
@bp.get("/api/registry/summaries")
def api_summaries():
    group = request.args.get("group")
    rows = service().receivers.list_summaries(group)
    return jsonify(ok=True, summaries=rows, items=rows, count=len(rows))


@bp.get("/api/stats")
@bp.get("/api/registry/stats")
def api_stats():
    svc = service()
    stats = svc.receivers.stats()
    return jsonify(ok=True, stats=stats, **stats)


@bp.post("/api/receivers")
@bp.put("/api/receivers")
@bp.patch("/api/receivers")
@bp.post("/api/receivers/report")
@bp.post("/api/receivers/join")
@bp.post("/api/receiver")
@bp.put("/api/receiver")
@bp.post("/api/receiver/report")
@bp.post("/api/members")
@bp.put("/api/members")
@bp.post("/api/members/report")
@bp.post("/api/listeners")
@bp.put("/api/listeners")
@bp.post("/api/subscribers")
@bp.put("/api/subscribers")
@bp.post("/api/clients")
@bp.post("/api/registrations")
@bp.post("/api/register")
@bp.post("/api/report")
@bp.post("/api/join")
def api_receiver_upsert():
    svc = service()
    payload = request.get_json(silent=True)
    if payload is None:
        payload = _body_or_form()
    items = _extract_receiver_items(payload)
    if not items:
        return jsonify(ok=False, code="invalid_input",
                       error={"message": "没有可登记的接收机记录"}), 400

    simulate_fail = bool(
        (isinstance(payload, dict) and (
            payload.get("simulate_save_fail")
            or payload.get("fail_save") or payload.get("simulate_fail")))
        or request.headers.get("X-Simulate-Save-Fail"))

    if len(items) == 1:
        body = dict(items[0])
        # Query/body-level common fields can fill a missing group.
        body.setdefault("group", request.args.get("group"))

        # Allow {"action": "leave"/"delete", ...} on the generic resource.
        verb = str(body.get("_action") or body.get("action")
                   or body.get("op") or body.get("method") or "").lower()
        from .receivers import LEAVE_VERBS
        if verb in LEAVE_VERBS:
            try:
                result = svc.receivers.leave(
                    body.get("group"),
                    body.get("receiver_id") or body.get("receiver_no")
                    or body.get("id") or body.get("rid") or body.get("code"),
                    simulate_save_fail=simulate_fail)
            except Exception as exc:  # noqa: BLE001
                resp = _save_error_response(exc)
                if resp is not None:
                    return resp
                raise
            return jsonify(result), 200

        try:
            result = svc.receivers.register(
                body, simulate_save_fail=simulate_fail)
        except Exception as exc:  # noqa: BLE001 - mapped below
            resp = _save_error_response(exc)
            if resp is not None:
                return resp
            raise
        return jsonify(result), 200

    result = svc.receivers.bulk_commit(items)
    result["summary_writes"] = sum(
        r.get("summary_writes", 0) for r in result["results"])
    return jsonify(result), 200


@bp.delete("/api/receivers")
@bp.post("/api/receivers/leave")
@bp.post("/api/receivers/delete")
@bp.post("/api/receivers/unregister")
@bp.post("/api/receivers/quit")
@bp.post("/api/receivers/unsubscribe")
@bp.post("/api/receiver/leave")
@bp.post("/api/members/leave")
@bp.post("/api/leave")
@bp.post("/api/quit")
@bp.post("/api/unregister")
def api_receiver_leave():
    svc = service()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = _body_or_form()
    group = (body.get("group") or body.get("group_addr")
             or request.args.get("group"))
    receiver_id = (body.get("receiver_id") or body.get("receiver_no")
                   or body.get("rid") or body.get("id")
                   or body.get("code") or request.args.get("receiver_id"))
    simulate_fail = bool(body.get("simulate_save_fail")
                         or request.headers.get("X-Simulate-Save-Fail"))
    try:
        result = svc.receivers.leave(
            group, receiver_id, simulate_save_fail=simulate_fail)
    except Exception as exc:  # noqa: BLE001
        resp = _save_error_response(exc)
        if resp is not None:
            return resp
        raise
    return jsonify(result), 200


@bp.route("/api/groups/<group>/receivers",
              methods=["GET", "POST", "PUT", "PATCH"])
@bp.route("/api/groups/<group>/members",
              methods=["GET", "POST", "PUT", "PATCH"])
@bp.route("/api/group/<group>/receivers",
              methods=["GET", "POST", "PUT", "PATCH"])
@bp.route("/api/group/<group>/members",
              methods=["GET", "POST", "PUT", "PATCH"])
def api_group_receivers(group):
    svc = service()
    if request.method == "GET":
        items = svc.receivers.list_receivers(group)
        return jsonify(ok=True, group=group, receivers=items,
                       members=items, count=len(items))
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = _body_or_form()
    items = _extract_receiver_items(body) or [body]
    out = []
    for item in items:
        item = dict(item)
        item["group"] = group
        try:
            out.append(svc.receivers.register(item))
        except Exception as exc:  # noqa: BLE001
            resp = _save_error_response(exc)
            if resp is not None:
                return resp
            raise
    if len(out) == 1:
        return jsonify(out[0]), 200
    return jsonify(ok=True, results=out, count=len(out)), 200


@bp.route("/api/groups/<group>/receivers/<receiver_id>",
              methods=["GET", "PUT", "PATCH", "DELETE"])
@bp.route("/api/groups/<group>/members/<receiver_id>",
              methods=["GET", "PUT", "PATCH", "DELETE"])
@bp.route("/api/group/<group>/receivers/<receiver_id>",
              methods=["GET", "PUT", "PATCH", "DELETE"])
@bp.route("/api/group/<group>/members/<receiver_id>",
              methods=["GET", "PUT", "PATCH", "DELETE"])
def api_group_receiver_item(group, receiver_id):
    svc = service()
    if request.method == "GET":
        item = svc.receivers.get_receiver_json(group, receiver_id)
        if item is None:
            return jsonify(ok=False, code="not_found",
                           message="未找到该接收机登记"), 404
        return jsonify(ok=True, receiver=item, member=item)

    if request.method == "DELETE":
        try:
            result = svc.receivers.leave(group, receiver_id)
        except Exception as exc:  # noqa: BLE001
            resp = _save_error_response(exc)
            if resp is not None:
                return resp
            raise
        return jsonify(result), 200

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = _body_or_form()
    body = dict(body)
    body["group"] = group
    body.setdefault("receiver_id", receiver_id)
    try:
        result = svc.receivers.register(body)
    except Exception as exc:  # noqa: BLE001
        resp = _save_error_response(exc)
        if resp is not None:
            return resp
        raise
    return jsonify(result), 200


@bp.get("/api/registry/head")
@bp.get("/api/member-head")
def api_member_head():
    svc = service()
    commit_id, state = svc.receivers.freeze()
    return jsonify(ok=True, commit_id=commit_id,
                   member_commit_id=commit_id, state=state,
                   snapshot=state)


# ======================================================================
# helpers
# ======================================================================

def _resolve_revision(svc, rev_id):
    if rev_id is None:
        rev = svc.active_revision()
    else:
        rev = svc.storage.get_revision(rev_id)
        if rev is not None and rev["status"] != "published":
            rev = None
    snapshot = rev["payload"] if rev else None
    return rev, snapshot


def _published_revisions(svc):
    return [r for r in svc.storage.list_revisions()
            if r["status"] == "published"]


def _default_form_model() -> dict:
    ex = EXAMPLES["three_ports"]
    return {
        "listening": [
            {"source": e["source"] or "", "group": e["group"],
             "ports": ", ".join(e["ports"])}
            for e in ex["listening"]
        ] + [{"source": "", "group": "", "ports": ""} for _ in range(2)],
        "traffic": [
            {"source": f["source"], "group": f["group"],
             "frames": f["frames"]}
            for f in ex["traffic"]
        ] + [{"source": "", "group": "", "frames": ""} for _ in range(2)],
        "hw_limit": ex["limits"]["hw"],
        "cpu_limit": ex["limits"]["cpu"],
        "simulate_fail": False,
    }


def _form_model_from_form(form) -> dict:
    l_src = form.getlist("l_source")
    l_grp = form.getlist("l_group")
    l_prt = form.getlist("l_ports")
    listening = [
        {"source": l_src[i] if i < len(l_src) else "",
         "group": l_grp[i] if i < len(l_grp) else "",
         "ports": l_prt[i] if i < len(l_prt) else ""}
        for i in range(max(len(l_src), len(l_grp), len(l_prt)))
    ]
    t_src = form.getlist("t_source")
    t_grp = form.getlist("t_group")
    t_frm = form.getlist("t_frames")
    traffic = [
        {"source": t_src[i] if i < len(t_src) else "",
         "group": t_grp[i] if i < len(t_grp) else "",
         "frames": t_frm[i] if i < len(t_frm) else ""}
        for i in range(max(len(t_src), len(t_grp), len(t_frm)))
    ]
    return {
        "listening": listening,
        "traffic": traffic,
        "hw_limit": form.get("hw_limit", ""),
        "cpu_limit": form.get("cpu_limit", ""),
        "simulate_fail": form.get("simulate_fail") in ("1", "on", "true", "yes"),
    }


def _drill_payload_from_form(form) -> dict:
    model = _form_model_from_form(form)
    return {
        "listening": [
            {"source": r["source"], "group": r["group"], "ports": r["ports"]}
            for r in model["listening"]
        ],
        "traffic": [
            {"source": r["source"], "group": r["group"], "frames": r["frames"]}
            for r in model["traffic"]
        ],
        "limits": {"hw": model["hw_limit"], "cpu": model["cpu_limit"]},
        "simulate_fail": model["simulate_fail"],
    }


def _issue_map(issues: list[dict]) -> dict:
    out: dict[str, list[str]] = {}
    for iss in issues:
        scope = iss.get("scope", "")
        row = iss.get("row")
        field = iss.get("field", "")
        key = f"{scope}:{row}:{field}" if row else f"{scope}:{field}"
        out.setdefault(key, []).append(iss["message"])
        out.setdefault("_all", []).append(
            f"[{scope}" + (f" 第{row}行" if row else "") + "] " + iss["message"])
    return out
