from pathlib import Path

from . import grammar, variants
from .events import canonical_content, parse_jsonl
from .jsonio import dumps, loads, read, sha256
from .outcomes import InputError, P19Error, Unsupported
from .reference.model import decide
from .reference.rules import describe, load_rule
from .safeyaml import load as yaml_load

SINGLE_FILES = ("base_events", "boundary_events", "labels", "seeded_delta", "controls", "transforms",
                "bounds", "comparison_policy", "capability_manifest")
GROUPS = ("rules", "unsupported_rules", "invalid_rules", "invalid_events", "profiles")
REQUIRED = {"project", "contract_version", "seeded_profile", "profile_order", "converter", "files", *SINGLE_FILES, *GROUPS}
CONTRACT_LIMIT = 262144


def referenced_files(c):
    files = {c[k] for k in SINGLE_FILES}
    for g in GROUPS:
        files |= set(c[g].values())
    return sorted(files)


def file_hashes(root, c):
    out = {}
    for rel in referenced_files(c):
        p = root / rel
        if not p.is_file():
            raise InputError("missing_file", rel)
        out[rel] = sha256(p.read_bytes())
    return out


def load_contract(path, check_hashes=True):
    path = Path(path)
    if not path.is_file():
        raise InputError("missing_file", str(path))
    root = path.parent.parent
    raw = path.read_bytes()
    c = loads(raw, CONTRACT_LIMIT)
    if not isinstance(c, dict) or REQUIRED - set(c):
        raise InputError("bad_contract", ", ".join(sorted(REQUIRED - set(c))) if isinstance(c, dict) else "")
    order = c["profile_order"]
    if not isinstance(order, list) or not all(isinstance(p, str) for p in order):
        raise InputError("bad_contract", "profile_order")
    if len(set(order)) != len(order):
        raise InputError("duplicate_profile", "profile_order")
    if check_hashes:
        want = file_hashes(root, c)
        if c["files"] != want:
            diff = sorted(k for k in set(want) | set(c["files"]) if want.get(k) != c["files"].get(k))
            raise InputError("contract_hash_mismatch", ", ".join(diff[:6]))
    bounds = read(root / c["bounds"], 65536)
    ctx = {"root": root, "path": path, "rel_path": path.relative_to(root).as_posix(), "contract": c,
           "contract_raw": raw, "contract_sha256": sha256(raw), "bounds": bounds}
    if len(c["rules"]) > bounds["max_rules"]:
        raise InputError("too_many_rules")
    rules = {}
    for rid, rel in c["rules"].items():
        data = (root / rel).read_bytes()
        try:
            ir = load_rule(data, bounds)
        except Unsupported as e:
            raise Unsupported(e.construct, f"{rid} {e.location}") from None
        except InputError as e:
            raise InputError(e.reason, f"{rid} {e.detail}") from None
        rules[rid] = {"path": rel, "bytes": data, "text": data.decode("utf-8"), "ir": ir, "sha256": sha256(data)}
    ctx["rules"] = rules
    seen = set()
    ctx["base"] = parse_jsonl((root / c["base_events"]).read_bytes(), bounds, seen)
    ctx["boundary"] = parse_jsonl((root / c["boundary_events"]).read_bytes(), bounds, seen)
    contents = {}
    for _, rec in ctx["base"] + ctx["boundary"]:
        key = canonical_content(rec)
        if key in contents:
            raise InputError("duplicate_content", f"{rec['event_id']} repeats {contents[key]}")
        contents[key] = rec["event_id"]
    for key in ("labels", "seeded_delta", "controls", "transforms", "comparison_policy", "capability_manifest"):
        ctx[key] = read(root / c[key], 65536)
    ctx["profiles"] = {}
    for name, rel in c["profiles"].items():
        data = (root / rel).read_bytes()
        ctx["profiles"][name] = {"path": rel, "text": data.decode("utf-8"), "sha256": sha256(data)}
    if c["seeded_profile"] not in ctx["profiles"]:
        raise InputError("unknown_profile", c["seeded_profile"])
    try:
        ctx["variants"], ctx["skipped_variants"] = variants.generate(ctx["base"], ctx["transforms"], bounds)
    except (ValueError, KeyError) as e:
        raise InputError("bad_transform", str(e)) from None
    return ctx


def inventory(ctx):
    links = {e["event_id"]: e for e in ctx["transforms"]["boundary_edits"]}
    events = []
    for line, rec in ctx["base"]:
        events.append({"event_id": rec["event_id"], "kind": "base", "base": rec["event_id"], "transform": None, "rec": rec, "raw": line})
    for line, rec in ctx["boundary"]:
        link = links.get(rec["event_id"], {})
        events.append({"event_id": rec["event_id"], "kind": "boundary", "base": link.get("base"), "transform": "edit", "rec": rec, "raw": line})
    for v in ctx["variants"]:
        events.append({"event_id": v["event_id"], "kind": "variant", "base": v["base"], "transform": v["transform"], "rec": v["rec"], "raw": v["raw"]})
    return events


def anchor(ev):
    return ev["base"] if ev["kind"] == "variant" else ev["event_id"]


def delta_map(seeded):
    out = {}
    for direction in ("false_negative", "false_positive"):
        for rid, ids in seeded[direction].items():
            for eid in ids:
                out[(rid, eid)] = direction
    return out


def expectations(ctx, events, profiles):
    match = {rid: set(ctx["labels"]["rules"][rid]["match"]) for rid in ctx["rules"]}
    delta = delta_map(ctx["seeded_delta"])
    seeded = ctx["contract"]["seeded_profile"]
    exp = {}
    for ev in events:
        a = anchor(ev)
        for rid in ctx["rules"]:
            intended = a in match[rid]
            for p in profiles:
                d = delta.get((rid, a)) if p == seeded else None
                exp[(rid, p, ev["event_id"])] = (intended, (not intended) if d else intended)
    return exp


def _profile_diff(ctx):
    problems = []
    bounds = ctx["bounds"]
    docs = {n: yaml_load(p["text"].encode(), bounds) for n, p in ctx["profiles"].items()}
    seeded = ctx["contract"]["seeded_profile"]
    reads_as = ctx["seeded_delta"]["reads_as"]

    def mapping(doc):
        items = [t for t in doc["transformations"] if t.get("type") == "field_name_mapping"]
        return items[0]["mapping"] if len(items) == 1 else None

    def strip(doc, drop_map):
        out = {k: v for k, v in doc.items() if k != "name"}
        out["transformations"] = [t for t in doc["transformations"] if not (drop_map and t.get("type") == "field_name_mapping")]
        return out

    correct = [n for n in docs if n != seeded]
    for n in correct[1:]:
        if strip(docs[n], False) != strip(docs[correct[0]], False):
            problems.append(f"profile {n} differs from {correct[0]}")
    base = docs[correct[0]]
    if strip(docs[seeded], True) != strip(base, True):
        problems.append("seeded profile changes more than the field mapping")
    m_base, m_seed = mapping(base), mapping(docs[seeded])
    if m_base is None or m_seed is None:
        problems.append("profiles need exactly one field_name_mapping")
        return problems
    changed = sorted(k for k in set(m_base) | set(m_seed) if m_base.get(k) != m_seed.get(k))
    want = sorted(reads_as)
    if changed != want:
        problems.append(f"seeded mapping changes {changed}, delta file says {want}")
    for target, source in reads_as.items():
        if m_seed.get(target) != m_base.get(source):
            problems.append(f"seeded {target} does not read the column of {source}")
    return problems


def check_contract(ctx):
    problems = []
    c = ctx["contract"]
    base_ids = [r["event_id"] for _, r in ctx["base"]]
    boundary_ids = [r["event_id"] for _, r in ctx["boundary"]]
    universe = set(base_ids) | set(boundary_ids)
    if len(base_ids) < 48:
        problems.append(f"only {len(base_ids)} base events")
    labels = ctx["labels"]["rules"]
    if set(labels) != set(ctx["rules"]):
        problems.append("labels do not cover exactly the contract rules")
    for rid in ctx["rules"]:
        lab = labels.get(rid)
        if not lab:
            continue
        match = lab["match"]
        if len(set(match)) != len(match) or not set(match) <= universe:
            problems.append(f"{rid} match list has duplicates or unknown ids")
        mset = set(match)
        pos_base = mset & set(base_ids)
        if len(pos_base) < 4 or len(set(base_ids) - mset) < 4:
            problems.append(f"{rid} needs 4 base matches and 4 base nonmatches")
        wit = lab.get("witnesses", {})
        for kind, want_in in (("positive", True), ("negative", False)):
            w = wit.get(kind, {})
            if len(w) < 4:
                problems.append(f"{rid} needs 4 {kind} witnesses")
            for eid, why in w.items():
                if eid not in base_ids or (eid in mset) != want_in or not isinstance(why, str) or not why.strip():
                    problems.append(f"{rid} bad {kind} witness {eid}")
    seeded = ctx["seeded_delta"]
    delta = delta_map(seeded)
    for (rid, eid), direction in delta.items():
        if rid not in ctx["rules"] or eid not in universe:
            problems.append(f"seeded delta names unknown {rid}/{eid}")
        elif (eid in set(labels[rid]["match"])) != (direction == "false_negative"):
            problems.append(f"seeded delta {direction} {rid}/{eid} contradicts the label")
    for rid in seeded["unaffected_rules"]:
        if any(r == rid for r, _ in delta):
            problems.append(f"{rid} is listed unaffected but has a delta")
    for direction in ("false_negative", "false_positive"):
        w = seeded["witnesses"][direction]
        if len(w) < 2 or any(delta.get((r, e)) != direction for r, e, _ in w):
            problems.append(f"seeded {direction} witnesses missing or not in the delta")
    edits = {e["event_id"]: e for e in ctx["transforms"]["boundary_edits"]}
    if set(edits) != set(boundary_ids):
        problems.append("boundary_edits do not match the boundary events")
    for e in edits.values():
        if e["base"] not in base_ids:
            problems.append(f"boundary {e['event_id']} links to unknown base")
    if set(ctx["controls"]["unsupported_rules"]) != set(c["unsupported_rules"]):
        problems.append("unsupported controls do not match the contract")
    if set(ctx["controls"]["invalid_rules"]) != set(c["invalid_rules"]):
        problems.append("invalid rule controls do not match the contract")
    if set(ctx["controls"]["invalid_events"]) != set(c["invalid_events"]):
        problems.append("invalid event controls do not match the contract")
    if sorted(c["profile_order"]) != sorted(c["profiles"]):
        problems.append("profile_order does not list the contract profiles")
    for name, prof in ctx["profiles"].items():
        problems += [f"profile {name}: {p}" for p in grammar.problems(yaml_load(prof["text"].encode(), ctx["bounds"]))]
    problems += _profile_diff(ctx)
    return problems


def oracle_check(ctx, events):
    conflicts = []
    reads_as = ctx["seeded_delta"]["reads_as"]
    labels = ctx["labels"]["rules"]
    delta = delta_map(ctx["seeded_delta"])
    by_id = {e["event_id"]: e for e in events}
    model = {}
    for ev in events:
        for rid, rule in ctx["rules"].items():
            model[(rid, ev["event_id"])] = (decide(rule["ir"], ev["rec"]), decide(rule["ir"], ev["rec"], reads_as))
    for ev in events:
        eid = ev["event_id"]
        for rid in ctx["rules"]:
            got, got_seeded = model[(rid, eid)]
            if ev["kind"] == "variant":
                if (got, got_seeded) != model[(rid, ev["base"])]:
                    conflicts.append({"kind": "transform", "rule": rid, "event": eid, "base": ev["base"]})
                continue
            manual = eid in set(labels[rid]["match"])
            if got != manual:
                conflicts.append({"kind": "label", "rule": rid, "event": eid, "manual": manual, "model": got})
            manual_seeded = (not manual) if (rid, eid) in delta else manual
            if got_seeded != manual_seeded:
                conflicts.append({"kind": "seeded", "rule": rid, "event": eid, "manual": manual_seeded, "model": got_seeded})
    for e in ctx["transforms"]["boundary_edits"]:
        if e["event_id"] not in by_id or e["base"] not in by_id:
            continue
        changed = sorted(rid for rid in ctx["rules"] if model[(rid, e["event_id"])][0] != model[(rid, e["base"])][0])
        if changed != sorted(e["changes"]):
            conflicts.append({"kind": "boundary", "event": e["event_id"], "declared": sorted(e["changes"]), "model": changed})
    return conflicts


def run_controls(ctx):
    root, c, bounds = ctx["root"], ctx["contract"], ctx["bounds"]
    exp = ctx["controls"]
    out = []
    for cid, rel in c["unsupported_rules"].items():
        try:
            load_rule((root / rel).read_bytes(), bounds)
            observed = {"status": "supported"}
        except P19Error as e:
            observed = describe(e)
        want = exp["unsupported_rules"][cid]
        ok = observed.get("status") == "unsupported" and observed.get("construct") == want["construct"] and observed.get("location") == want["location"]
        out.append({"control": cid, "suite": "unsupported_rules", "file": rel, "expected": want, "observed": observed, "ok": ok})
    for cid, rel in c["invalid_rules"].items():
        try:
            load_rule((root / rel).read_bytes(), bounds)
            observed = {"status": "supported"}
        except P19Error as e:
            observed = describe(e)
        want = exp["invalid_rules"][cid]
        ok = observed.get("status") == "input_error" and observed.get("reason") == want
        out.append({"control": cid, "suite": "invalid_rules", "file": rel, "expected": want, "observed": observed, "ok": ok})
    for cid, rel in c["invalid_events"].items():
        try:
            parse_jsonl((root / rel).read_bytes(), bounds)
            observed = {"status": "accepted"}
        except P19Error as e:
            observed = describe(e)
        want = exp["invalid_events"][cid]
        ok = observed.get("status") == "input_error" and observed.get("reason") == want
        out.append({"control": cid, "suite": "invalid_events", "file": rel, "expected": want, "observed": observed, "ok": ok})
    return out


def freeze(path):
    path = Path(path)
    c = loads(path.read_bytes(), CONTRACT_LIMIT)
    c["files"] = file_hashes(path.parent.parent, c)
    path.write_bytes(dumps(c).encode("utf-8"))
    return c["files"]
