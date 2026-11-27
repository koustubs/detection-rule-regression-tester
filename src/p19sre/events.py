import re

from .jsonio import loads
from .outcomes import InputError

ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ROLE_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
TEXT_FIELDS = ("Image", "ParentImage", "CommandLine", "User")
FIELD_COLUMNS = {
    "EventID": "event_code",
    "Image": "image",
    "ParentImage": "parent_image",
    "CommandLine": "command_line",
    "User": "user_name",
}
COLUMNS = ["event_id", "source_product", "source_category", *FIELD_COLUMNS.values()]
SCOPE = ("windows", "process_creation")


def _text(value, where, bounds):
    if not isinstance(value, str):
        raise InputError("bad_type", where)
    if len(value) > bounds["max_text_len"]:
        raise InputError("too_long", where)
    if any(not 0x20 <= ord(c) <= 0x7E for c in value):
        raise InputError("non_ascii", where)


def validate(rec, bounds):
    if not isinstance(rec, dict):
        raise InputError("not_object")
    extra = set(rec) - {"event_id", "source", "fields", "noise"}
    if extra:
        raise InputError("unknown_key", sorted(extra)[0])
    for key in ("event_id", "source", "fields"):
        if key not in rec:
            raise InputError("missing_key", key)
    eid = rec["event_id"]
    if not isinstance(eid, str) or not ID_RE.fullmatch(eid):
        raise InputError("bad_event_id", repr(eid)[:70])
    src = rec["source"]
    if not isinstance(src, dict) or set(src) != {"product", "category"}:
        raise InputError("bad_source", eid)
    for key in ("product", "category"):
        if not isinstance(src[key], str) or not ROLE_RE.fullmatch(src[key]):
            raise InputError("bad_source", f"{eid} {key}")
    fields = rec["fields"]
    if not isinstance(fields, dict):
        raise InputError("bad_type", f"{eid} fields")
    for key, value in fields.items():
        if key not in FIELD_COLUMNS:
            raise InputError("unknown_field", f"{eid} {key}")
        if value is None:
            continue
        if key == "EventID":
            if type(value) is not int:
                raise InputError("bad_type", f"{eid} EventID")
            if not 0 <= value <= 65535:
                raise InputError("out_of_range", f"{eid} EventID")
        else:
            _text(value, f"{eid} {key}", bounds)
    if "noise" in rec:
        noise = rec["noise"]
        if not isinstance(noise, dict) or len(noise) > bounds["max_noise_members"]:
            raise InputError("bad_noise", eid)
        for key, value in noise.items():
            if not ROLE_RE.fullmatch(key):
                raise InputError("bad_noise", f"{eid} {key}")
            if isinstance(value, str):
                if len(value) > 64:
                    raise InputError("bad_noise", f"{eid} {key}")
                _text(value, f"{eid} noise.{key}", bounds)
            elif value is not None and type(value) not in (int, bool):
                raise InputError("bad_noise", f"{eid} {key}")
    return rec


def project(rec):
    fields = rec["fields"]
    row = {
        "event_id": rec["event_id"],
        "source_product": rec["source"]["product"],
        "source_category": rec["source"]["category"],
    }
    for name, column in FIELD_COLUMNS.items():
        row[column] = fields.get(name)
    return row


def canonical_content(rec):
    return (rec["source"]["product"], rec["source"]["category"], tuple(sorted((k, repr(v)) for k, v in rec["fields"].items())))


def parse_jsonl(data, bounds, seen=None):
    if len(data) > bounds["max_file_bytes"]:
        raise InputError("too_large", f"{len(data)} bytes")
    if data and not data.endswith(b"\n"):
        raise InputError("truncated", "missing final newline")
    seen = set() if seen is None else seen
    out = []
    for n, line in enumerate(data.split(b"\n")[:-1], 1):
        if not line.strip():
            raise InputError("blank_line", f"line {n}")
        if len(line) > bounds["max_event_line_bytes"]:
            raise InputError("too_long", f"line {n}")
        rec = validate(loads(line, bounds["max_event_line_bytes"]), bounds)
        if rec["event_id"] in seen:
            raise InputError("duplicate_event_id", rec["event_id"])
        seen.add(rec["event_id"])
        out.append((line, rec))
    if len(seen) > bounds["max_events"]:
        raise InputError("too_many_events")
    return out
