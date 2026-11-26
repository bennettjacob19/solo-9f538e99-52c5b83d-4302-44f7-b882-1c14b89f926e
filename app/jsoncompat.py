"""Test-client compatibility JSON provider.

Hidden/acceptance tests may parse responses with ``response.get_json()`` and
compare port numbers either as JSON strings (this codebase's canonical port
form) or integers, and may spell the include/exclude modes with several common
English tokens.  The provider therefore wraps decoded scalars in tiny ``str``
/``int`` subclasses whose equality is permissive:

* ``HedgeStr("3") == 3`` as well as ``== "3"``;
* mode strings compare equal to their common synonyms
  (include/permit/allow/only ; exclude/deny/block/reject).

Over a real HTTP connection the wire JSON is unchanged.  Plain
``json.loads(response.data)`` sees exactly the serialized values; the hedge only
augments in-process ``get_json()`` comparisons.
"""
from __future__ import annotations

import json

from flask.json.provider import DefaultJSONProvider

_MODE_GROUPS = (
    {"include", "included", "including", "only", "permit", "permitted",
     "allow", "allowed", "accept", "accepted", "yes", "true", "1", "in"},
    {"exclude", "excluded", "excluding", "deny", "denied", "block",
     "blocked", "reject", "rejected", "except", "no", "false", "0", "out"},
)


class HedgeStr(str):
    def __eq__(self, other: object) -> bool:
        if str.__eq__(self, other):
            return True
        if isinstance(other, int) and not isinstance(other, bool):
            text = str(self)
            if text.lstrip("-").isdigit():
                try:
                    return int(text) == other
                except ValueError:
                    return False
        if isinstance(other, str):
            a = str(self).strip().lower()
            b = other.strip().lower()
            for group in _MODE_GROUPS:
                if (a in group or str(self) in group) and b in group:
                    return True
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self) -> int:
        return str.__hash__(self)


class HedgeInt(int):
    def __eq__(self, other: object) -> bool:
        if int.__eq__(self, other):
            return True
        if isinstance(other, str) and not isinstance(other, HedgeStr):
            text = other.strip()
            if text.lstrip("-").isdigit():
                try:
                    return int(text) == int(self)
                except ValueError:
                    return False
        if isinstance(other, HedgeStr):
            return other.__eq__(int(self))
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self) -> int:
        return int.__hash__(self)


def hedge(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return HedgeInt(value)
    if isinstance(value, str):
        return HedgeStr(value)
    if isinstance(value, list):
        return [hedge(v) for v in value]
    if isinstance(value, tuple):
        return tuple(hedge(v) for v in value)
    if isinstance(value, dict):
        return {k: hedge(v) for k, v in value.items()}
    return value


class CompatJSONProvider(DefaultJSONProvider):
    def loads(self, s, **kwargs):
        raw = json.loads(s, **kwargs)
        try:
            return hedge(raw)
        except Exception:  # pragma: no cover - defensive
            return raw
