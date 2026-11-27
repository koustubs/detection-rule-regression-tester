import json
import string

from .events import TEXT_FIELDS, validate

_SWAP = str.maketrans(string.ascii_lowercase + string.ascii_uppercase, string.ascii_uppercase + string.ascii_lowercase)


def dump(rec):
    return json.dumps(rec, ensure_ascii=True).encode("ascii")


def _reverse(obj):
    if isinstance(obj, dict):
        return {k: _reverse(obj[k]) for k in reversed(list(obj))}
    return obj


def _with_id(rec, new_id):
    return {k: (new_id if k == "event_id" else v) for k, v in rec.items()}


def t01(rec, cfg):
    return _reverse(rec)


def t02(rec, cfg):
    noise = dict(rec.get("noise") or {})
    for key, value in cfg["noise"].items():
        if key in noise:
            raise ValueError(f"noise key {key} already present")
        noise[key] = value
    out = dict(rec)
    out["noise"] = noise
    return out


def t03_applies(rec):
    fields = rec["fields"]
    return any(isinstance(fields.get(f), str) and any(c in string.ascii_letters for c in fields[f]) for f in TEXT_FIELDS)


def t03(rec, cfg):
    out = dict(rec)
    out["fields"] = {k: v.translate(_SWAP) if k in cfg["fields"] and isinstance(v, str) else v for k, v in rec["fields"].items()}
    return out


TRANSFORMS = {"T01": (t01, None), "T02": (t02, None), "T03": (t03, t03_applies)}


def generate(base, cfg, bounds):
    made, skipped = [], []
    for _, rec in base:
        eid = rec["event_id"]
        for tid, (fn, applies) in TRANSFORMS.items():
            if applies is not None and not applies(rec):
                skipped.append({"base": eid, "transform": tid, "reason": "not applicable"})
                continue
            vid = f"{eid}.{tid}"
            var = _with_id(fn(rec, cfg[tid]), vid)
            validate(var, bounds)
            raw = dump(var)
            if tid == "T01" and raw == dump(_with_id(rec, vid)):
                raise ValueError(f"T01 left the bytes of {eid} unchanged")
            made.append({"event_id": vid, "base": eid, "transform": tid, "version": cfg["version"], "rec": var, "raw": raw})
    return made, skipped
