import json
from pathlib import Path

import yaml

from .backend import build
from .contract import load_contract
from .events import TEXT_FIELDS, project, validate
from .evidence import Bundle
from .identity import git_state, run_id, runtime, source_tree, stamp
from .jsonio import loads
from .outcomes import InputError, P19Error
from .reference.condition import referenced, render
from .reference.model import decide
from .reference.rules import from_document
from .safeyaml import load as yaml_load
from .verify import verify
from .worker import Worker

SUFFIX = {"eq": "", "contains": "|contains", "startswith": "|startswith", "endswith": "|endswith", "contains_all": "|contains|all"}


def rule_text(head, sels, cond):
    det = {}
    for name in sels:
        if name in referenced(cond):
            det[name] = {i["field"] + SUFFIX[i["op"]]: (i["values"] if len(i["values"]) > 1 or i["op"] == "contains_all" else i["values"][0]) for i in sels[name]}
    det["condition"] = render(cond)
    return yaml.safe_dump({**head, "detection": det}, sort_keys=False, default_flow_style=False)


def size(state):
    sels, cond, ev = state
    n = len(ev["fields"]) + sum(len(v) for v in ev["fields"].values() if isinstance(v, str))
    for name in referenced(cond):
        for i in sels[name]:
            n += 1 + sum(len(v) for v in i["values"] if isinstance(v, str))
    return n


def _paths(node, path=()):
    yield path, node
    if node[0] == "not":
        yield from _paths(node[1], path + (0,))
    elif node[0] in ("and", "or"):
        for k, a in enumerate(node[1]):
            yield from _paths(a, path + (k,))


def _replace(node, path, new):
    if not path:
        return new
    if node[0] == "not":
        return ("not", _replace(node[1], path[1:], new))
    args = list(node[1])
    args[path[0]] = _replace(args[path[0]], path[1:], new)
    return (node[0], args)


def moves(state):
    sels, cond, ev = state
    for path, node in _paths(cond):
        if node[0] in ("and", "or"):
            for k, child in enumerate(node[1]):
                yield f"condition: keep only operand {k} of {node[0]} at {list(path)}", (sels, _replace(cond, path, child), ev)
    for name in sorted(referenced(cond)):
        items = sels[name]
        for k in range(len(items)):
            if len(items) > 1:
                yield f"drop item {k} of {name}", ({**sels, name: items[:k] + items[k + 1:]}, cond, ev)
            vals = items[k]["values"]
            if len(vals) > (2 if items[k]["op"] == "contains_all" else 1):
                for j in range(len(vals)):
                    item = dict(items[k], values=vals[:j] + vals[j + 1:])
                    yield f"drop value {j} of {name} item {k}", ({**sels, name: items[:k] + [item] + items[k + 1:]}, cond, ev)
    for key in list(ev["fields"]):
        fields = {k: v for k, v in ev["fields"].items() if k != key}
        yield f"drop event field {key}", (sels, cond, {**ev, "fields": fields})
    if "noise" in ev:
        yield "drop noise", (sels, cond, {k: v for k, v in ev.items() if k != "noise"})
    for key in TEXT_FIELDS:
        v = ev["fields"].get(key)
        if isinstance(v, str) and v:
            half = len(v) // 2
            for label, s in (("second half", v[half:]), ("first half", v[:half]), ("drop first char", v[1:]), ("drop last char", v[:-1])):
                if s != v:
                    yield f"shorten {key}: {label}", (sels, cond, {**ev, "fields": {**ev["fields"], key: s}})


class Reducer:
    def __init__(self, ctx, profiles, bundle, worker, direction, anchor_intended):
        self.ctx = ctx
        self.bounds = ctx["bounds"]
        self.options = ctx["contract"]["converter"]["options"]
        self.profiles = profiles
        self.b = bundle
        self.w = worker
        self.direction = direction
        self.anchor = anchor_intended
        self.head = None
        self.n = 0

    def want(self, eid):
        hit, miss = [eid], []
        if self.direction == "false_negative":
            return {"baseline": hit, "seeded": miss, "corrected": hit}
        return {"baseline": miss, "seeded": hit, "corrected": miss}

    def execute(self, text, ev, keep_db=None):
        self.n += 1
        db = self.b.path(keep_db or f"work/a{self.n:04d}.sqlite")
        build(db, [project(ev)])
        out = {}
        try:
            for role, prof in self.profiles.items():
                res = self.w.run({"rule_text": text, "pipeline_text": prof["text"], "options": self.options,
                                  "bounds": self.bounds, "db": str(db)}, self.bounds["query_timeout_s"])
                conv, ex = res.get("conversion"), res.get("execution")
                if conv is None or conv["status"] != "ok" or ex is None or ex["status"] != "ok":
                    out[role] = {"status": "error", "detail": (conv or {}).get("error") or (ex or {}).get("error") or str(res)}
                else:
                    out[role] = {"status": "ok", "sql": conv["sql"], "returned_ids": sorted(ex["returned_ids"])}
        finally:
            if keep_db is None:
                db.unlink()
        return out

    def check(self, state, text=None):
        sels, cond, ev = state
        text = text or rule_text(self.head, sels, cond)
        try:
            ir = from_document(yaml_load(text.encode(), self.bounds), self.bounds)
            validate(ev, self.bounds)
        except P19Error as e:
            return False, {"reason": f"not a valid supported case: {e}"}, text
        intended = decide(ir, ev)
        if intended != self.anchor:
            return False, {"reason": "model decision moved away from the anchored witness"}, text
        got = self.execute(text, ev)
        observed = {r: g.get("returned_ids") for r, g in got.items()}
        if any(g["status"] != "ok" for g in got.values()):
            return False, {"reason": "conversion or execution failed", "observed": observed,
                           "errors": {r: g["detail"] for r, g in got.items() if g["status"] != "ok"}}, text
        ok = observed == self.want(ev["event_id"])
        return ok, {"reason": "direction kept and correction restores" if ok else "direction not kept",
                    "observed": observed, "sql": {r: g["sql"] for r, g in got.items()}}, text


def reduce_run(run_dir, direction, out):
    run_dir = Path(run_dir)
    m = loads((run_dir / "manifest.json").read_bytes(), 1 << 20)
    if m.get("kind") != "principal" or m.get("verdict") != "pass" or m.get("adhoc") is not False:
        raise InputError("needs_passing_principal_run", str(run_dir))
    _, rep = verify(run_dir)
    if not rep["valid"] or rep["recomputed_verdict"] != "pass":
        raise InputError("principal_does_not_verify", f"{run_dir.name}: {rep['problems'][:3] or rep['recomputed_verdict']}")
    ctx = load_contract(run_dir / "inputs" / m["contract_path"])
    seeded = ctx["contract"]["seeded_profile"]
    witnesses = ctx["seeded_delta"]["witnesses"][direction]
    rid, eid, why = witnesses[0]
    sets = loads((run_dir / "comparison" / "sets.json").read_bytes(), 1 << 24)
    in_seeded = eid in sets[rid][seeded]["observed"]
    in_base = eid in sets[rid]["baseline"]["observed"]
    if (direction == "false_negative") != (in_base and not in_seeded) or (direction == "false_positive") != (in_seeded and not in_base):
        raise InputError("witness_not_observed_in_run", f"{rid} {eid}")
    rule = ctx["rules"][rid]
    doc = yaml_load(rule["bytes"], ctx["bounds"])
    head = {k: doc[k] for k in ("title", "id", "status", "logsource")}
    event = next(r for _, r in ctx["base"] if r["event_id"] == eid)
    profiles = {"baseline": ctx["profiles"]["baseline"], "seeded": ctx["profiles"][seeded], "corrected": ctx["profiles"]["corrected"]}
    anchor_intended = direction == "false_negative"
    budget = ctx["bounds"]["reducer_attempts"]
    with Bundle(out) as b, Worker(ctx["bounds"]["worker_start_s"]) as w:
        started = stamp()
        r = Reducer(ctx, profiles, b, w, direction, anchor_intended)
        r.head = head
        state = (rule["ir"]["selections"], rule["ir"]["condition"], event)
        b.write_bytes("original/rule.yml", rule["bytes"])
        b.write_text("original/event.json", json.dumps(event, indent=1) + "\n")
        ok, info, text = r.check(state, rule["text"])
        if not ok:
            raise InputError("original_witness_does_not_replay", info["reason"])
        for role, sql in info["sql"].items():
            b.write_text(f"original/queries/{role}.sql", sql)
        log = [{"attempt": 0, "move": "original", "size": size(state), "accepted": True, **info}]
        attempts, exhausted = 0, False
        while attempts < budget:
            progressed = False
            for move, cand in moves(state):
                if size(cand) >= size(state):
                    continue
                if attempts >= budget:
                    break
                attempts += 1
                ok, info, _ = r.check(cand)
                entry = {"attempt": attempts, "move": move, "size": size(cand), "accepted": ok, "reason": info["reason"],
                         "observed": info.get("observed")}
                if ok:
                    entry["sql"] = info["sql"]
                log.append(entry)
                if ok:
                    state = cand
                    progressed = True
                    break
            if not progressed:
                exhausted = attempts < budget or all(size(c) >= size(state) for _, c in moves(state))
                break
        final_text = rule_text(head, state[0], state[1])
        replay = r.execute(final_text, state[2], keep_db="reduced/events.sqlite")
        b.write_text("reduced/rule.yml", final_text)
        b.write_text("reduced/event.json", json.dumps(state[2], indent=1) + "\n")
        for role, g in replay.items():
            if g["status"] == "ok":
                b.write_text(f"reduced/queries/{role}.sql", g["sql"])
        replay_obs = {role: g.get("returned_ids") for role, g in replay.items()}
        replay_ok = all(g["status"] == "ok" for g in replay.values()) and replay_obs == r.want(state[2]["event_id"])
        b.write_jsonl("attempts.jsonl", log)
        b.write_json("replay.json", {"observed": replay_obs, "expected": r.want(state[2]["event_id"]), "agrees": replay_ok,
                                     "errors": {k: g["detail"] for k, g in replay.items() if g["status"] != "ok"}})
        guarantee = ("no single move from the declared set succeeded on the final case"
                     if exhausted else f"stopped at the attempt budget of {budget}, smaller cases may exist")
        manifest = {"project": "P19", "kind": "reduce", "run_id": run_id("reduce"), "started": started, "finished": stamp(),
                    "from_run": {"run_id": m["run_id"], "dir": run_dir.name}, "direction": direction,
                    "witness": {"rule": rid, "event_id": eid, "why": why, "manual_label": anchor_intended},
                    "profiles": {k: v["sha256"] for k, v in profiles.items()},
                    "size": {"original": size((rule["ir"]["selections"], rule["ir"]["condition"], event)), "reduced": size(state)},
                    "attempts": attempts, "budget": budget, "accepted_moves": sum(1 for x in log[1:] if x["accepted"]),
                    "guarantee": guarantee, "exhausted": exhausted, "replay_agrees": replay_ok,
                    "label_note": "the reduced case is labelled by the reference model, anchored to the original hand label, not by a new hand label",
                    "source": {"tree": source_tree(), "git": git_state()}, "runtime": runtime(),
                    "worker": {"started": w.started, "killed_on_timeout": w.killed}}
        work = b.dir / "work"
        if work.exists() and not any(work.iterdir()):
            work.rmdir()
        manifest["verdict"] = "pass" if replay_ok else "control_failed"
        b.write_json("manifest.json", manifest)
        b.finalize()
    return 0 if replay_ok else 7
