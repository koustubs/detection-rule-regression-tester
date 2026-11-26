TOP = {"name", "priority", "transformations"}
RULE_COND = {"rule_conditions", "rule_cond_not"}
KEYS = {
    "add_condition": {"id", "type", "conditions"} | RULE_COND,
    "rule_failure": {"id", "type", "message"} | RULE_COND,
    "detection_item_failure": {"id", "type", "message", "field_name_conditions", "field_name_cond_not"} | RULE_COND,
    "field_name_mapping": {"id", "type", "mapping"} | RULE_COND,
}
LOGSOURCE = {"type", "product", "category", "service"}
FIELD_COND = {"include_fields", "exclude_fields"}
MAX_TRANSFORMS = 32


def _str_map(v):
    return isinstance(v, dict) and v and all(isinstance(k, str) and isinstance(x, str) for k, x in v.items())


def _str_list(v):
    return isinstance(v, list) and v and all(isinstance(x, str) for x in v)


def _logsource(conds):
    if not isinstance(conds, list) or not conds:
        return False
    for c in conds:
        if not isinstance(c, dict) or c.get("type") != "logsource" or set(c) - LOGSOURCE or len(c) < 2:
            return False
        if not all(isinstance(c[k], str) for k in c):
            return False
    return True


def _field_conds(conds):
    if not isinstance(conds, list) or not conds:
        return False
    return all(isinstance(c, dict) and set(c) == {"type", "fields"} and c["type"] in FIELD_COND and _str_list(c["fields"])
               for c in conds)


def problems(doc):
    if not isinstance(doc, dict):
        return ["pipeline is not a mapping"]
    out = [f"top level key {k}" for k in sorted(set(doc) - TOP, key=str)]
    if not isinstance(doc.get("name", ""), str):
        out.append("name is not text")
    pr = doc.get("priority", 0)
    if not isinstance(pr, int) or isinstance(pr, bool):
        out.append("priority is not an integer")
    ts = doc.get("transformations")
    if not isinstance(ts, list) or not ts or len(ts) > MAX_TRANSFORMS:
        return out + ["transformations missing, empty or too many"]
    for n, t in enumerate(ts):
        where = f"transformation {n}"
        if not isinstance(t, dict):
            out.append(f"{where} is not a mapping")
            continue
        kind = t.get("type")
        if kind not in KEYS:
            out.append(f"{where} type {kind} is not allowed")
            continue
        out += [f"{where} key {k}" for k in sorted(set(t) - KEYS[kind], key=str)]
        if "id" in t and not isinstance(t["id"], str):
            out.append(f"{where} id is not text")
        if "message" in t and not isinstance(t["message"], str):
            out.append(f"{where} message is not text")
        for k in ("rule_cond_not", "field_name_cond_not"):
            if k in t and not isinstance(t[k], bool):
                out.append(f"{where} {k} is not a boolean")
        if "rule_conditions" in t and not _logsource(t["rule_conditions"]):
            out.append(f"{where} rule_conditions must be logsource conditions")
        if kind == "add_condition" and not _str_map(t.get("conditions")):
            out.append(f"{where} conditions must map text to text")
        if kind == "field_name_mapping" and not _str_map(t.get("mapping")):
            out.append(f"{where} mapping must map text to text")
        if kind == "detection_item_failure" and not _field_conds(t.get("field_name_conditions")):
            out.append(f"{where} field_name_conditions must be include or exclude field lists")
        if kind in ("rule_failure", "detection_item_failure") and "message" not in t:
            out.append(f"{where} has no message")
    return out
