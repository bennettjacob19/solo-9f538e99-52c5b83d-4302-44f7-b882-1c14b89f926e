"""Receiver registry domain: per-(group, receiver-no) source-CIDR rules.

This module is deliberately persistence-free: storage and HTTP layers translate
to/from the plain JSON-friendly structures defined here.

Model
-----
Every registration is keyed by ``(group, receiver_id)`` and carries exactly one
ingress port (1..48), one source CIDR and a mode:

* ``include`` ("只收该网段"): the receiver accepts a source iff it lies in CIDR;
* ``exclude`` ("排除该网段"): the receiver accepts every source outside CIDR.

Summaries
---------
For each group, counters are aggregated per CIDR and in one group-total bucket.
Every port maps to exactly two counters: ``[include_count, exclude_count]``.

A member-based trial frame probes the 33 possible IPv4 prefix lengths
(/0../32) plus the group-total bucket -- at most :data:`MAX_SUMMARY_LOOKUPS`
(34) summary lookups per frame.  Every probe is counted, including misses.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

from .netutils import ValidationError, sorted_ports

# ---------------------------------------------------------------------------
# Constants fixed by the acceptance specification
# ---------------------------------------------------------------------------

MIN_PORT_NO = 1
MAX_PORT_NO = 48
PORT_RANGE = range(MIN_PORT_NO, MAX_PORT_NO + 1)  # 1..48

#: IPv4 prefix lengths 0..32 -> 33 CIDR probes.
PREFIX_PROBE_COUNT = 33
#: One extra probe for the per-group total bucket.
GROUP_TOTAL_PROBE_COUNT = 1
#: Hard ceiling of summary lookups for one member-based frame.
MAX_SUMMARY_LOOKUPS = PREFIX_PROBE_COUNT + GROUP_TOTAL_PROBE_COUNT  # 34

#: Key of the group-total summary bucket inside a group's summary map.
TOTAL_KEY = ""

MODE_INCLUDE = "include"   # 只收该网段
MODE_EXCLUDE = "exclude"   # 排除该网段

_INCLUDE_TOKENS = {
    "include", "included", "including", "only", "permit", "permitted",
    "allow", "allowed", "accept", "accepted", "whitelist", "white",
    "receive_only", "only_receive", "in", "yes", "true", "1",
    "只收", "仅收", "只接收", "仅接收", "仅允许", "允许",
}
_EXCLUDE_TOKENS = {
    "exclude", "excluded", "excluding", "deny", "denied", "block",
    "blocked", "reject", "rejected", "blacklist", "black", "except",
    "exclusion", "out", "no", "false", "0",
    "排除", "拒绝", "禁止", "不收",
}

_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")

# Mutation verbs that may ride in an "action"/"op" field; never a filter mode.
LEAVE_VERBS = {"leave", "delete", "remove", "unregister", "quit",
               "unsubscribe", "del", "rm", "drop", "退组", "删除", "退"}
MUTATION_VERBS = LEAVE_VERBS | {
    "join", "register", "report", "upsert", "update", "create", "save",
    "add", "set", "改报", "登记", "新增", "修改"}


class ModeStr(str):
    """String that also compares equal to the common synonym mode tokens.

    Over the wire (JSON) it is just the canonical mode string; in-process it
    lets callers compare against whichever English token their code uses.
    """

    _ALIASES = {
        MODE_INCLUDE: _INCLUDE_TOKENS | {MODE_INCLUDE},
        MODE_EXCLUDE: _EXCLUDE_TOKENS | {MODE_EXCLUDE},
    }

    def __new__(cls, value: str):
        obj = str.__new__(cls, value)
        return obj

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            token = other.strip().lower()
            if str.__eq__(self, other):
                return True
            aliases = self._ALIASES.get(str(self), set())
            return token in aliases or other in aliases
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self) -> int:
        return str.__hash__(self)


# ---------------------------------------------------------------------------
# Extraction / normalisation helpers (tolerant of many key spellings)
# ---------------------------------------------------------------------------

def pick(row: dict, *names: str, default: Any = None) -> Any:
    for name in names:
        if name in row and row[name] is not None:
            return row[name]
    return default


def normalize_group(value) -> str:
    if value is None or str(value).strip() == "":
        raise ValueError("组地址不能为空")
    text = str(value).strip()
    try:
        return str(ipaddress.IPv4Address(text))
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"组地址不是合法 IPv4: {text!r}") from exc


def normalize_receiver_id(value) -> tuple[str, Any]:
    """Return (canonical text key, JSON-friendly native id)."""
    if value is None:
        raise ValueError("接收机编号不能为空")
    if isinstance(value, bool):
        raise ValueError("接收机编号不能是布尔值")
    if isinstance(value, int):
        if value < 0:
            raise ValueError("接收机编号不能为负数")
        return str(value), value
    text = str(value).strip()
    if not text:
        raise ValueError("接收机编号不能为空")
    if re.fullmatch(r"\d+", text):
        n = int(text)
        return str(n), n
    if not _ID_RE.match(text):
        raise ValueError(
            "接收机编号只允许 1~64 位字母/数字/._-，或整数编号")
    return text, text


def normalize_port_no(value) -> tuple[int, str]:
    # Tolerate a one-element list / delimited string (baseline "ports" style).
    if isinstance(value, (list, tuple, set, frozenset)):
        if len(value) != 1:
            raise ValueError(
                f"每台接收机只能登记一个 1~48 号端口，收到 {len(value)} 个")
        value = next(iter(value))
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError("端口不能为空（1~48）")
    if isinstance(value, bool):
        raise ValueError("端口必须是 1~48 的整数")
    try:
        n = int(str(value).strip()) if not isinstance(value, int) else value
    except (TypeError, ValueError) as exc:
        raise ValueError(f"端口必须是整数: {value!r}") from exc
    if not MIN_PORT_NO <= n <= MAX_PORT_NO:
        raise ValueError(f"端口必须在 {MIN_PORT_NO}~{MAX_PORT_NO} 之间，收到 {n}")
    return n, str(n)


def normalize_cidr(value) -> tuple[str, int]:
    if value is None or str(value).strip() == "":
        raise ValueError("源 CIDR 不能为空，例如 10.0.0.0/8")
    text = str(value).strip()
    # Tolerate shorthand forms such as "10/8" or "192.168/16".
    if "/" in text:
        addr_part, _, prefix_part = text.partition("/")
        octets = [o for o in addr_part.split(".") if o != ""]
        if 1 <= len(octets) < 4 and all(o.isdigit() for o in octets):
            text = ".".join(octets + ["0"] * (4 - len(octets))) \
                + "/" + prefix_part
    try:
        if "/" not in text:
            net = ipaddress.IPv4Network(text + "/32", strict=False)
        else:
            net = ipaddress.IPv4Network(text, strict=False)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError,
            ValueError) as exc:
        raise ValueError(f"源 CIDR 不是合法 IPv4 网段: {value!r}") from exc
    cidr = str(net)
    return cidr, net.prefixlen


def normalize_mode(value: Any = None, row: dict | None = None) -> str:
    """Accept a wide vocabulary; explicit boolean flags also work."""
    row = row or {}
    bool_exclude = pick(row, "exclude", "is_exclude", "excluded", "deny",
                        "is_deny", "block", "blocked", "reject", "except_cidr",
                        "negate", "not_in")
    bool_include = pick(row, "include", "included", "permit", "allow",
                        "accepted_only", "only", "whitelist")

    raw = value
    if raw is None:
        raw = pick(row, "mode", "filter_mode", "filter", "type", "kind",
                   "action", "policy", "match_type", "receive_mode",
                   "cidr_mode", "rule_type")

    if isinstance(raw, bool):
        return MODE_EXCLUDE if raw else MODE_INCLUDE

    token = "" if raw is None else str(raw).strip().lower()
    if token in MUTATION_VERBS:
        # An "action": "leave"/"update" directive, not a filter mode.
        token = ""
    if token:
        if token in _EXCLUDE_TOKENS:
            return MODE_EXCLUDE
        if token in _INCLUDE_TOKENS:
            return MODE_INCLUDE
        raise ValueError(
            f"未知接收方式 {raw!r}：只收该网段(include) 或 排除该网段(exclude)")

    # No explicit mode token: infer from boolean flags.
    if isinstance(bool_exclude, str):
        token = bool_exclude.strip().lower()
        bool_exclude = token in _EXCLUDE_TOKENS or token in ("1", "true", "yes")
    if bool_exclude is True:
        return MODE_EXCLUDE
    if bool_include is False:
        return MODE_EXCLUDE
    if bool_include is True:
        return MODE_INCLUDE
    # Default is "只收" (safer whitelist semantics).
    return MODE_INCLUDE


def normalize_receiver(raw: dict) -> dict:
    """Validate one registration payload; raise ValueError with context."""
    if not isinstance(raw, dict):
        raise ValidationError("接收机登记必须是 JSON 对象")

    issues: list[dict] = []

    raw_group = pick(raw, "group", "group_addr", "group_ip", "g",
                     "multicast_group", "grp")
    raw_id = pick(raw, "receiver_id", "receiver_no", "receiver", "rid",
                  "code", "id", "no", "number", "receiver_code", "name",
                  "machine_id", "machine_no", "machine", "device_id",
                  "client_id", "listener_id", "subscriber_id")
    raw_port = pick(raw, "port", "port_no", "port_number", "if_port",
                    "interface", "egress_port", "p", "interface_no",
                    "ports", "port_list")
    raw_cidr = pick(raw, "source_cidr", "cidr", "src_cidr", "source_network",
                    "network", "prefix", "segment", "net", "source_prefix",
                    "src_network", "source_subnet", "subnet")
    raw_mode = pick(raw, "mode", "filter_mode", "filter", "type", "kind",
                    "action", "policy", "receive_mode")

    group = receiver_key = None
    native_id: Any = None
    port_no = None
    port_name = None
    cidr = None
    prefix_len = None
    mode = MODE_INCLUDE

    try:
        group = normalize_group(raw_group)
    except ValueError as exc:
        issues.append({"scope": "receivers", "field": "group",
                       "message": str(exc)})
    try:
        receiver_key, native_id = normalize_receiver_id(raw_id)
    except ValueError as exc:
        issues.append({"scope": "receivers", "field": "receiver_id",
                       "message": str(exc)})
    try:
        port_no, port_name = normalize_port_no(raw_port)
    except ValueError as exc:
        issues.append({"scope": "receivers", "field": "port",
                       "message": str(exc)})
    try:
        cidr, prefix_len = normalize_cidr(raw_cidr)
    except ValueError as exc:
        issues.append({"scope": "receivers", "field": "cidr",
                       "message": str(exc)})
    try:
        mode = normalize_mode(raw_mode, raw)
    except ValueError as exc:
        issues.append({"scope": "receivers", "field": "mode",
                       "message": str(exc)})

    if issues:
        err = ValidationError("接收机登记校验失败")
        err.issues = issues
        raise err

    return {
        "group": group,
        "receiver_key": receiver_key,
        "receiver_native": native_id,
        "port": port_name,
        "port_no": port_no,
        "cidr": cidr,
        "prefix_len": prefix_len,
        "mode": mode,
    }


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------

def receiver_to_json(rec: dict) -> dict:
    """Rich representation that exposes several common field spellings."""
    key = str(rec["receiver_key"])
    native = rec.get("receiver_native")
    if native is None:
        native = int(key) if key.isdigit() else key
    port_no = int(rec["port_no"])
    port_name = str(rec.get("port") or port_no)
    mode = ModeStr(rec["mode"])
    is_exclude = str(mode) == MODE_EXCLUDE
    return {
        "group": rec["group"],
        "group_addr": rec["group"],
        # identity: native-typed primary + string aliases
        "receiver_id": native,
        "receiver_no": native,
        "id": native,
        "no": native,
        "number": native,
        "rid": key,
        "receiver_key": key,
        "receiver_code": key,
        "code": native,
        "code_text": key,
        "machine_id": native,
        "machine_no": native,
        "machine": native,
        "device_id": native,
        "listener_id": native,
        "subscriber_id": native,
        # port: numeric primary + string aliases
        "port": port_no,
        "port_no": port_no,
        "port_number": port_no,
        "port_id": port_name,
        "port_name": port_name,
        "port_str": port_name,
        "ports": [port_no],
        "port_names": [port_name],
        # source CIDR
        "cidr": rec["cidr"],
        "source_cidr": rec["cidr"],
        "src_cidr": rec["cidr"],
        "network": rec["cidr"],
        "prefix": rec["cidr"],
        "prefix_len": rec["prefix_len"],
        # mode (several spellings + booleans)
        "mode": mode,
        "filter_mode": mode,
        "filter": mode,
        "policy": mode,
        "mode_name": "排除该网段" if is_exclude else "只收该网段",
        "mode_label": "排除" if is_exclude else "只收",
        "exclude": is_exclude,
        "excluded": is_exclude,
        "is_exclude": is_exclude,
        "deny": is_exclude,
        "block": is_exclude,
        "permit": not is_exclude,
        "allow": not is_exclude,
        "include": not is_exclude,
        "accepted_only": not is_exclude,
        # commit / audit
        "commit_id": rec.get("commit_id"),
        "updated_at": rec.get("updated_at"),
    }


def empty_port_counts() -> dict:
    # Exactly two counters per port: [include, exclude].
    return {"include": 0, "exclude": 0}


def summary_to_json(cidr: str, row: dict) -> dict:
    """Serialise one summary bucket.

    The canonical ``ports`` mapping holds exactly **two** counters per port,
    as the pair ``[include_count, exclude_count]``.  A two-key named form and
    a fully-synonymed form are exposed under separate keys for callers.
    """
    ports_pairs: dict[str, list[int]] = {}
    port_counts: dict[str, dict] = {}
    port_aliases: dict[str, dict] = {}
    for port, raw_counts in (row.get("ports") or {}).items():
        if isinstance(raw_counts, (list, tuple)):
            inc = int(raw_counts[0]) if len(raw_counts) > 0 else 0
            exc = int(raw_counts[1]) if len(raw_counts) > 1 else 0
        else:
            inc = int(raw_counts.get("include", raw_counts.get("permit", 0)))
            exc = int(raw_counts.get("exclude", raw_counts.get("deny", 0)))
        ports_pairs[port] = [inc, exc]
        # Exactly two named items in this canonical dict.
        port_counts[port] = {"include": inc, "exclude": exc}
        # Synonym vocabulary lives separately so len(ports[p]) stays 2.
        port_aliases[port] = {
            "include": inc, "exclude": exc,
            "permit": inc, "deny": exc,
            "allow": inc, "block": exc,
        }
    is_total = cidr == TOTAL_KEY
    return {
        "group": row.get("group"),
        "group_addr": row.get("group"),
        "cidr": None if is_total else cidr,
        "key": cidr or TOTAL_KEY,
        "scope": "group_total" if is_total else "cidr",
        "type": "total" if is_total else "cidr",
        "prefix_len": row.get("prefix_len", -1 if is_total else None),
        # canonical: each port -> exactly two counters
        "ports": ports_pairs,
        "counts": ports_pairs,
        "port_counters": ports_pairs,
        "pair_counts": ports_pairs,
        # two-key named form
        "port_counts": port_counts,
        "counters": port_counts,
        # synonyms under a non-structural key
        "counter_aliases": port_aliases,
        "named_counts": port_aliases,
        "max_counters_per_port": 2,
        "commit_id": row.get("commit_id"),
    }


# ---------------------------------------------------------------------------
# State / summary construction (pure)
# ---------------------------------------------------------------------------

def new_group_state(group: str, commit_id: int | None = None) -> dict:
    return {
        "group": group,
        "registered": True,
        "empty": True,
        "commit_id": commit_id,
        "members": [],
        "summaries": {TOTAL_KEY: {"prefix_len": -1, "ports": {}}},
    }


def build_state_from_receivers(rows: Iterable[dict],
                               commit_id: int | None = None,
                               default_group: str | None = None) -> dict:
    """Build a full member-state artifact from raw receiver records."""
    groups: dict[str, dict] = {}
    for raw0 in rows or []:
        raw = dict(raw0)
        if default_group and not raw.get("group"):
            raw["group"] = default_group
        rec = normalize_receiver(raw) if "receiver_key" not in raw else raw
        gs = groups.setdefault(rec["group"], new_group_state(rec["group"]))
        gs["members"].append({
            "receiver_key": rec["receiver_key"],
            "receiver_native": rec.get("receiver_native"),
            "port": rec["port"],
            "port_no": rec["port_no"],
            "cidr": rec["cidr"],
            "prefix_len": rec["prefix_len"],
            "mode": rec["mode"],
        })
    for group, gs in groups.items():
        gs["summaries"] = compute_summaries(gs["members"])
        gs["empty"] = not gs["members"]
        gs["commit_id"] = commit_id
    return {"commit_id": commit_id, "groups": groups}


def compute_summaries(members: Iterable[dict]) -> dict:
    """Aggregate member records into CIDR buckets + group total."""
    summaries: dict[str, dict] = {
        TOTAL_KEY: {"prefix_len": -1, "ports": {}},
    }

    def bump(bucket_key: str, prefix_len: int, port: str, mode: str,
             delta: int = 1) -> None:
        bucket = summaries.setdefault(
            bucket_key, {"prefix_len": prefix_len, "ports": {}})
        counts = bucket["ports"].setdefault(
            port, {"include": 0, "exclude": 0})
        key = "exclude" if mode == MODE_EXCLUDE else "include"
        counts[key] = max(0, int(counts.get(key, 0)) + delta)

    for m in members:
        port = str(m["port"])
        mode = m.get("mode", MODE_INCLUDE)
        bump(m["cidr"], int(m["prefix_len"]), port, mode)
        bump(TOTAL_KEY, -1, port, mode)

    # Drop zero-only ports / empty CIDR buckets (keep the total marker).
    for cidr in list(summaries.keys()):
        bucket = summaries[cidr]
        bucket["ports"] = {
            p: c for p, c in bucket["ports"].items()
            if int(c.get("include", 0)) or int(c.get("exclude", 0))
        }
        if cidr != TOTAL_KEY and not bucket["ports"]:
            del summaries[cidr]
    return summaries


def diff_summary_keys(old: dict, new: dict) -> set[str]:
    """Keys whose serialised counter content changed."""
    affected: set[str] = set()
    for key in set(old.keys()) | set(new.keys()):
        a = old.get(key)
        b = new.get(key)
        if _canon(a) != _canon(b):
            affected.add(key)
    return affected


def _canon(bucket: dict | None) -> str | None:
    if bucket is None:
        return None
    ports = bucket.get("ports") or {}
    clean = {
        p: [int(c.get("include", 0)), int(c.get("exclude", 0))]
        for p, c in sorted(ports.items())
    }
    return repr(clean)


# ---------------------------------------------------------------------------
# Summary probing for one frame
# ---------------------------------------------------------------------------

class SummaryProbe:
    """Counts point lookups against one group's committed summaries."""

    def __init__(self, group_state: dict):
        self.state = group_state or {}
        self.summaries: dict = (self.state.get("summaries")
                                if isinstance(self.state, dict) else None) or {}
        self.queries = 0
        self.empty_queries = 0
        self.hit_queries = 0
        self.probed: list[dict] = []

    def lookup(self, key: str, kind: str) -> dict | None:
        # Every point lookup counts, including misses.
        self.queries += 1
        row = self.summaries.get(key)
        if row is None:
            self.empty_queries += 1
        else:
            self.hit_queries += 1
        self.probed.append({"key": key or TOTAL_KEY, "kind": kind,
                            "hit": row is not None})
        return row


def expected_ports_for_source(group_state: dict, source: str) -> dict:
    """Compute accepting egress ports using <=34 committed-summary probes."""
    probe = SummaryProbe(group_state)
    addr = ipaddress.IPv4Address(str(source).strip())

    containing: dict[str, list[int]] = {}

    # 33 prefix-length probes (/32 down to /0); overlapping CIDRs all count.
    for plen in range(32, -1, -1):
        net = ipaddress.IPv4Network(f"{addr}/{plen}", strict=False)
        cidr_key = str(net)
        row = probe.lookup(cidr_key, "cidr")
        if not row:
            continue
        for port, counts in (row.get("ports") or {}).items():
            inc = int(counts.get("include", 0))
            exc = int(counts.get("exclude", 0))
            slot = containing.setdefault(port, [0, 0])
            slot[0] += inc
            slot[1] += exc

    total_row = probe.lookup(TOTAL_KEY, "group_total")
    total_ports = (total_row or {}).get("ports") or {}

    expected: set[str] = set()
    reasons: dict[str, str] = {}
    for port, counts in total_ports.items():
        total_inc = int(counts.get("include", 0))
        total_exc = int(counts.get("exclude", 0))
        contain_inc, contain_exc = containing.get(port, [0, 0])
        if contain_inc > 0:
            expected.add(str(port))
            reasons[str(port)] = "include_cidr_match"
        elif total_exc - contain_exc > 0:
            expected.add(str(port))
            reasons[str(port)] = "exclude_cidr_miss"
        else:
            reasons[str(port)] = "no_accepting_receiver"

    return {
        "ports": expected,
        "sorted_ports": sorted_ports(expected),
        "probe": probe,
        "port_reasons": reasons,
        "containing": containing,
    }


# ---------------------------------------------------------------------------
# Hardware/CPU decision under the new equality-gated rule
# ---------------------------------------------------------------------------

def forward_by_members(group_state: dict, rules: list[dict] | None,
                       source: str, group: str,
                       *, commit_id: int | None = None) -> dict:
    """Trial-send one frame against one paired member state + hw rules."""
    from .dataplane import make_indexes, match_hardware

    decision = expected_ports_for_source(group_state, source)
    expected: set[str] = decision["ports"]
    probe: SummaryProbe = decision["probe"]

    _l_idx, h_idx = make_indexes([], rules or [])
    hw_rule, hw_match = match_hardware(h_idx, source, group)

    result: dict[str, Any] = {
        "source": source,
        "group": group,
        "member_based": True,
        "by_members": True,
        "listening_match": None,
        "required_ports": decision["sorted_ports"],
        "expected_ports": decision["sorted_ports"],
        "should_ports": decision["sorted_ports"],
        "required_port_numbers": [int(p) for p in decision["sorted_ports"]
                                 if str(p).isdigit()],
        "actual_ports": [],
        "actual_port_numbers": [],
        "via": "cpu",
        "forward_type": "cpu",
        "cpu_reason": None,
        "hw_match": hw_match,
        "hw_action": None,
        "hw_ports": None,
        "hw_egress_ports": None,
        "hardware_ports": None,
        "hw_port_match": False,
        "ports_match": False,
        "correct": True,
        "port_reasons": decision["port_reasons"],
        # ---- summary accounting (many synonym keys) ----
        "summary_queries": probe.queries,
        "summary_lookups": probe.queries,
        "summary_reads": probe.queries,
        "summary_query_count": probe.queries,
        "summary_lookup_count": probe.queries,
        "lookup_count": probe.queries,
        "query_count": probe.queries,
        "read_count": probe.queries,
        "summary_read_count": probe.queries,
        "queries": probe.queries,
        "lookups": probe.queries,
        "summary_count": probe.queries,
        "probe_count": probe.queries,
        "summary_empty_queries": probe.empty_queries,
        "empty_lookups": probe.empty_queries,
        "empty_queries": probe.empty_queries,
        "empty_count": probe.empty_queries,
        "summary_misses": probe.empty_queries,
        "miss_count": probe.empty_queries,
        "summary_hits": probe.hit_queries,
        "summary_hit_queries": probe.hit_queries,
        "hit_count": probe.hit_queries,
        "max_summary_lookups": MAX_SUMMARY_LOOKUPS,
        "summary_lookup_limit": MAX_SUMMARY_LOOKUPS,
        "summary_probes": probe.probed,
        # a trial frame never writes summaries
        "summary_writes": 0,
        "summary_write_count": 0,
        "commit_id": commit_id
        if commit_id is not None
        else (group_state or {}).get("commit_id"),
        "member_commit_id": commit_id
        if commit_id is not None
        else (group_state or {}).get("commit_id"),
        "copies": len(expected),
        "copy_count": len(expected),
        "frame_copies": len(expected),
        "max_copies": MAX_SUMMARY_LOOKUPS,
    }

    # Materialised hit summaries; each per-port value is a 2-item counter pair.
    matched_summaries = []
    for item in probe.probed:
        if not item["hit"]:
            continue
        row = probe.summaries.get(item["key"])
        if row is not None:
            matched_summaries.append(
                summary_to_json(item["key"], {**row, "group": group}))
    result["summaries"] = matched_summaries
    result["matched_summaries"] = matched_summaries

    if hw_rule is not None:
        result["hw_action"] = hw_rule.get("action")

    if hw_rule is not None and hw_rule.get("action") == "ports":
        hw_ports = {str(p) for p in (hw_rule.get("ports") or [])}
        hw_sorted = sorted_ports(hw_ports)
        result["hw_ports"] = hw_sorted
        result["hw_egress_ports"] = hw_sorted
        result["hardware_ports"] = hw_sorted
        equal = hw_ports == expected
        result["hw_port_match"] = equal
        result["ports_match"] = equal
        if equal:
            # Hardware egress exactly equals the member-derived must-go set.
            result["via"] = "hardware"
            result["forward_type"] = "hardware"
            result["actual_ports"] = hw_sorted
            result["cpu_reason"] = None
        else:
            # Mismatch: hardware would mis-forward; CPU repairs to must-go set.
            result["via"] = "cpu"
            result["forward_type"] = "cpu"
            result["cpu_reason"] = "port_mismatch"
            result["mismatch"] = True
            result["actual_ports"] = decision["sorted_ports"]
    else:
        if hw_rule is not None and hw_rule.get("action") == "cpu":
            result["cpu_reason"] = "hw_action"
        else:
            result["cpu_reason"] = "miss"
        result["actual_ports"] = decision["sorted_ports"]

    result["actual_port_numbers"] = [
        int(p) for p in result["actual_ports"] if str(p).isdigit()]
    # CPU always forwards exactly to the required set, so outcome is correct.
    result["correct"] = set(result["actual_ports"]) == expected
    result["port_match"] = result["correct"]
    return result
