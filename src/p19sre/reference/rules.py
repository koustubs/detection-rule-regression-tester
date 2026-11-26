import re
import uuid

from ..outcomes import InputError, Unsupported
from ..safeyaml import load
from .condition import parse

FIELDS = ("EventID", "Image", "ParentImage", "CommandLine", "User")
TOP_KEYS = {
    "title", "id", "status", "description", "author", "date", "modified",
    "level", "logsource", "detection", "tags", "references", "falsepositives",
}
OPS = {
    (): "eq",
    ("contains",): "contains",
    ("startswith",): "startswith",
    ("endswith",): "endswith",
    ("contains", "all"): "contains_all",
}
KNOWN_MODS = {"contains", "startswith", "endswith", "all"}
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
CORE_LOGSOURCE = {"product": "windows", "category": "process_creation"}


def _value(field, op, value, loc, in_list):
    if value is None:
        if op != "eq" or in_list:
            raise Unsupported("null_form", loc)
        return
    if isinstance(value, (bool, float)):
        raise Unsupported("value_type", loc)
    if field == "EventID":
        if type(value) is not int or op != "eq":
            raise Unsupported("value_type", loc)
        return
    if not isinstance(value, str):
        raise Unsupported("value_type", loc)
    if any(ord(c) > 0x7E for c in value):
        raise Unsupported("non_ascii_literal", loc)
    if any(ord(c) < 0x20 for c in value):
        raise InputError("control_char", loc)
    if "*" in value or "?" in value:
        raise Unsupported("wildcard_pattern", loc)
    if "\\\\" in value:
        raise Unsupported("escape_sequence", loc)
    if op != "eq" and value == "":
        raise Unsupported("empty_modifier_value", loc)


def _selection(name, body):
    loc = f"detection.{name}"
    if isinstance(body, list):
        if body and all(isinstance(x, dict) for x in body):
            raise Unsupported("list_of_maps", loc)
        raise Unsupported("keyword_search", loc)
    if not isinstance(body, dict):
        raise Unsupported("keyword_search", loc)
    if not body:
        raise InputError("empty_selection", loc)
    items = []
    for key, value in body.items():
        if not isinstance(key, str):
            raise InputError("bad_field_key", loc)
        iloc = f"{loc}.{key}"
        field, *mods = key.split("|")
        mods = tuple(mods)
        if field not in FIELDS:
            raise Unsupported("unmapped_field", iloc)
        if mods not in OPS:
            for m in mods:
                if m not in KNOWN_MODS:
                    raise Unsupported(f"modifier:{m}", iloc)
            raise Unsupported("modifier_combination", iloc)
        op = OPS[mods]
        in_list = isinstance(value, list)
        values = value if in_list else [value]
        if not values:
            raise InputError("empty_value", iloc)
        if op == "contains_all" and len(values) < 2:
            raise Unsupported("all_needs_two_values", iloc)
        for v in values:
            _value(field, op, v, iloc, in_list)
        items.append({"field": field, "op": op, "values": list(values)})
    return items


def from_document(doc, bounds):
    if not isinstance(doc, dict):
        raise InputError("not_mapping")
    if "correlation" in doc:
        raise Unsupported("correlation", "correlation")
    extra = set(doc) - TOP_KEYS
    if extra:
        raise InputError("unknown_key", sorted(map(str, extra))[0])
    for key in ("title", "id", "status", "logsource", "detection"):
        if key not in doc:
            raise InputError("missing_key", key)
    rid = doc["id"]
    try:
        if not isinstance(rid, str) or str(uuid.UUID(rid)) != rid:
            raise ValueError
    except ValueError:
        raise InputError("bad_rule_id", repr(rid)[:60]) from None
    if doc["status"] not in ("test", "experimental"):
        raise InputError("bad_status", repr(doc["status"]))
    if not isinstance(doc["title"], str) or not doc["title"].strip():
        raise InputError("bad_title")
    logsource = doc["logsource"]
    if not isinstance(logsource, dict):
        raise InputError("bad_logsource")
    if logsource != CORE_LOGSOURCE:
        raise Unsupported("logsource", "logsource")
    det = doc["detection"]
    if not isinstance(det, dict) or "condition" not in det:
        raise InputError("missing_key", "detection.condition")
    cond = det["condition"]
    if isinstance(cond, list):
        raise Unsupported("condition_list", "detection.condition")
    if not isinstance(cond, str):
        raise InputError("bad_condition", "not a string")
    names = [k for k in det if k != "condition"]
    for n in names:
        if not isinstance(n, str) or not NAME_RE.fullmatch(n) or n in ("and", "or", "not", "of", "all", "them"):
            raise InputError("bad_selection_name", repr(n))
    if not names:
        raise InputError("no_selections")
    if len(names) > 16:
        raise InputError("too_many_selections")
    selections = {n: _selection(n, det[n]) for n in names}
    return {
        "id": rid,
        "title": doc["title"],
        "selections": selections,
        "condition": parse(cond, names, bounds),
        "condition_text": cond,
    }


def load_rule(data, bounds):
    return from_document(load(data, bounds), bounds)


def describe(exc):
    if isinstance(exc, Unsupported):
        return {"status": "unsupported", "construct": exc.construct, "location": exc.location}
    return {"status": exc.status, "reason": exc.reason, "detail": exc.detail}
