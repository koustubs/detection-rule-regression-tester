import string

from ..events import SCOPE

_FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def fold(text):
    return text.translate(_FOLD)


def _item(item, fields):
    value = fields.get(item["field"])
    wanted = item["values"]
    if wanted == [None]:
        return value is None
    if value is None:
        return False
    if item["field"] == "EventID":
        return any(value == w for w in wanted)
    have = fold(value)
    tests = [fold(w) for w in wanted]
    op = item["op"]
    if op == "eq":
        return any(have == t for t in tests)
    if op == "contains":
        return any(t in have for t in tests)
    if op == "startswith":
        return any(have.startswith(t) for t in tests)
    if op == "endswith":
        return any(have.endswith(t) for t in tests)
    if op == "contains_all":
        return all(t in have for t in tests)
    raise ValueError(op)


def _eval(node, sel):
    kind = node[0]
    if kind == "sel":
        return sel[node[1]]
    if kind == "not":
        return not _eval(node[1], sel)
    if kind == "and":
        return all(_eval(a, sel) for a in node[1])
    return any(_eval(a, sel) for a in node[1])


def substitute(fields, mapping):
    out = dict(fields)
    for target, source in mapping.items():
        if source in fields:
            out[target] = fields[source]
        else:
            out.pop(target, None)
    return out


def decide(rule, event, mapping=None):
    src = event["source"]
    if (src["product"], src["category"]) != SCOPE:
        return False
    fields = event["fields"] if not mapping else substitute(event["fields"], mapping)
    sel = {n: all(_item(i, fields) for i in items) for n, items in rule["selections"].items()}
    return _eval(rule["condition"], sel)
