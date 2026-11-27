import json
import sqlite3
from contextlib import closing
from importlib.metadata import version
from pathlib import Path

from . import grammar
from .backend import DDL, READBACK, row_problems
from .campaign import _verdict, agreement, compare, correction_check, seeded_check
from .contract import check_contract, inventory, load_contract, oracle_check, run_controls
from .convert import convert
from .events import COLUMNS, project, validate
from .jsonio import canonical, loads, sha256
from .outcomes import EXIT, P19Error
from .reference.model import decide
from .reference.rules import load_rule
from .safeyaml import load as yaml_load
from .variants import dump

LIMIT = 1 << 24
STATUSES = {"ok", "conversion_error", "execution_error", "incomplete"}
CONVERTER = ("pysigma", "pysigma-backend-sqlite")


class _Check:
    def __init__(self):
        self.problems = []

    def bad(self, msg):
        self.problems.append(msg)


def _j(d, rel):
    return loads((d / rel).read_bytes(), LIMIT)


def _jsonl(d, rel):
    return [loads(line, LIMIT) for line in (d / rel).read_bytes().split(b"\n") if line]


def _checksums(d, chk):
    p = d / "checksums.json"
    if not p.is_file():
        chk.bad("checksums.json missing")
        return
    listed = _j(d, "checksums.json").get("files", {})
    actual = {f.relative_to(d).as_posix() for f in d.rglob("*") if f.is_file() and f.name != "checksums.json"}
    for rel in sorted(actual - set(listed)):
        chk.bad(f"file not in checksums: {rel}")
    for rel in sorted(set(listed) - actual):
        chk.bad(f"file in checksums is missing: {rel}")
    for rel in sorted(actual & set(listed)):
        if sha256((d / rel).read_bytes()) != listed[rel]:
            chk.bad(f"checksum mismatch: {rel}")


def _read_db(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("PRAGMA query_only=ON")
        schema = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='events'").fetchone()
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master")]
        n = len(COLUMNS)
        rows = [{"values": dict(zip(COLUMNS, r[:n])), "types": dict(zip(COLUMNS, r[n:]))} for r in conn.execute(READBACK)]
    return (schema[0] if schema else None), tables, rows


def _converter_ok(m, chk):
    run = (m.get("runtime") or {}).get("packages") or {}
    here = {n: version(n) for n in CONVERTER}
    if any(run.get(n) != here[n] for n in CONVERTER):
        chk.bad(f"converter here {here} differs from the run {dict((n, run.get(n)) for n in CONVERTER)}, "
                "queries cannot be re-derived")
        return False
    return True


def _pipeline_ok(name, text, bounds, chk):
    try:
        found = grammar.problems(yaml_load(text.encode(), bounds))
    except P19Error as e:
        found = [str(e)]
    if found:
        chk.bad(f"pipeline {name} is outside the verifier grammar, its queries are not re-derived: {'; '.join(found[:3])}")
    return not found


def _derive(rule_text, pipeline_text, ctx):
    return convert(rule_text, pipeline_text, ctx["contract"]["converter"]["options"], ctx["bounds"]["max_sql_bytes"])


def _parent(d, name, what, chk, depth):
    if not isinstance(name, str) or name in ("", ".", "..") or Path(name).name != name:
        chk.bad(f"{what} does not name a principal folder next to it")
        return None, None
    p = d.parent / name
    if p.resolve() == d.resolve():
        chk.bad(f"{what} points at itself, not at a principal run")
        return None, None
    if not (p / "manifest.json").is_file():
        chk.bad(f"{what} does not point at a principal run next to it")
        return None, None
    if depth > 0:
        chk.bad(f"{what} reference chain is deeper than one level")
        return None, None
    _, rep = verify(p, depth + 1)
    if rep["kind"] != "principal" or not rep["valid"] or rep["recomputed_verdict"] != "pass":
        why = rep["problems"][:3] or [f"kind {rep['kind']}, verdict {rep['recomputed_verdict']}"]
        chk.bad(f"referenced principal {name} is not a valid passing principal run: {why}")
        return None, None
    pm = _j(p, "manifest.json")
    if pm.get("adhoc") is not False or pm.get("completion") != "complete":
        chk.bad(f"referenced principal {name} is an ad hoc or unfinished run")
        return None, None
    return p, pm


def _record_problems(rec, rid, p, ctx, d, db_ids, chk, derivable):
    name = f"{rid}__{p}"
    if rec.get("rule") != rid or rec.get("profile") != p:
        chk.bad(f"{name}: record bound to {rec.get('rule')}/{rec.get('profile')}")
    if rec.get("rule_sha256") != ctx["rules"][rid]["sha256"] or rec.get("rule_path") != ctx["rules"][rid]["path"]:
        chk.bad(f"{name}: rule binding does not match the retained rule")
    prof = ctx["profiles"][p]
    if rec.get("pipeline_sha256") != prof["sha256"] or rec.get("pipeline_path") != prof["path"]:
        chk.bad(f"{name}: pipeline binding does not match the retained profile")
    if rec.get("converter_options") != ctx["contract"]["converter"]["options"]:
        chk.bad(f"{name}: converter options differ from the contract")
    status = rec.get("status")
    if status not in STATUSES:
        chk.bad(f"{name}: unknown status {status}")
        return
    conv, ex = rec.get("conversion"), rec.get("execution")
    sql_path = d / "queries" / f"{name}.sql"
    if conv and conv.get("sql_sha256"):
        if not sql_path.is_file() or sha256(sql_path.read_bytes()) != conv["sql_sha256"]:
            chk.bad(f"{name}: sql file missing or does not match its hash")
    elif sql_path.exists():
        chk.bad(f"{name}: sql file without a conversion record")
    if conv and derivable:
        got = _derive(ctx["rules"][rid]["text"], prof["text"], ctx)
        want = {"status": got["status"], "query_count": got["query_count"], "error": got["error"],
                "sql_sha256": sha256(got["sql"]) if got["sql"] is not None else None}
        if {k: conv.get(k) for k in want} != want:
            chk.bad(f"{name}: retained conversion is not what the rule, pipeline and converter produce")
    if status == "ok":
        if not conv or conv.get("status") != "ok" or conv.get("query_count") != 1 or not conv.get("sql_sha256"):
            chk.bad(f"{name}: ok status without a clean single query conversion")
        if not ex or ex.get("status") != "ok" or ex.get("error") is not None or not isinstance(ex.get("returned_ids"), list):
            chk.bad(f"{name}: ok status without a clean execution record")
            return
        if rec.get("error") is not None:
            chk.bad(f"{name}: ok status but an error is recorded")
        if ex.get("columns") != COLUMNS:
            chk.bad(f"{name}: unexpected result columns")
        if not all(isinstance(eid, str) for eid in ex["returned_ids"]):
            chk.bad(f"{name}: returned id is not text")
            return
        for eid in ex["returned_ids"]:
            if eid not in db_ids:
                chk.bad(f"{name}: returned id {eid} is not in the database")
    elif status == "conversion_error":
        if not conv or conv.get("status") != "conversion_error" or not rec.get("error") or ex is not None:
            chk.bad(f"{name}: conversion_error record is inconsistent")
    else:
        if not rec.get("error") or (ex and ex.get("returned_ids") is not None):
            chk.bad(f"{name}: {status} record must carry an error and no result")


def verify_campaign(d, m, chk, depth=0):
    try:
        ctx = load_contract(d / "inputs" / m["contract_path"])
    except P19Error as e:
        chk.bad(f"retained inputs do not load: {e}")
        return None
    if ctx["contract_sha256"] != m.get("contract_sha256"):
        chk.bad("manifest contract hash does not match the retained contract")
    events = inventory(ctx)
    if (d / "inputs" / "variants.jsonl").read_bytes() != b"".join(v["raw"] + b"\n" for v in ctx["variants"]):
        chk.bad("retained variants do not match what the transforms produce from the base events")
    for line in (d / "inputs" / "variants.jsonl").read_bytes().split(b"\n"):
        if line:
            try:
                validate(loads(line, 8192), ctx["bounds"])
            except P19Error as e:
                chk.bad(f"retained variant is invalid: {e}")
    inv = _j(d, "inputs/inventory.json")
    want_inv = [{"event_id": e["event_id"], "kind": e["kind"], "base": e["base"], "transform": e["transform"],
                 "raw_sha256": sha256(e["raw"])} for e in events]
    if inv.get("events") != want_inv:
        chk.bad("inventory does not match the retained events and variants")
    for e in events:
        if e["kind"] == "variant" and e["transform"] == "T01":
            base = next(x for x in events if x["event_id"] == e["base"])
            if e["raw"] == dump({k: (e["event_id"] if k == "event_id" else v) for k, v in base["rec"].items()}):
                chk.bad(f"{e['event_id']} has the same bytes as its base")
    problems = check_contract(ctx)
    conflicts = oracle_check(ctx, events)
    controls = run_controls(ctx)
    if canonical(problems) != canonical(_j(d, "checks/contract.json")):
        chk.bad("stored contract check differs from the recomputed one")
    if canonical(conflicts) != canonical(_j(d, "checks/oracle.json")):
        chk.bad("stored oracle check differs from the recomputed one")
    if canonical(controls) != canonical(_j(d, "checks/controls.json")):
        chk.bad("stored control diagnoses differ from the recomputed ones")
    selected = m.get("profiles") or []
    adhoc = m.get("adhoc", False)
    if adhoc:
        data = (d / "inputs" / "adhoc" / "pipeline.yml").read_bytes()
        ctx["profiles"] = {"adhoc": {"path": "adhoc/pipeline.yml", "text": data.decode(), "sha256": sha256(data)}}
    if not selected or any(p not in ctx["profiles"] for p in selected):
        chk.bad("manifest profiles are not contract profiles")
        return None
    if len(set(selected)) != len(selected):
        chk.bad("manifest lists a profile more than once")
        return None
    if _j(d, "config/environment.json").get("profiles") != selected:
        chk.bad("environment profiles differ from the manifest profiles")
    if m.get("completion") != "complete":
        stopped = "oracle_conflict" if conflicts else ("input_error" if problems else None)
        if stopped is None or m.get("verdict") != stopped:
            chk.bad("run stopped early without a recomputed reason")
        if (d / "queries").exists() or (d / "ingestion").exists():
            chk.bad("a stopped run carries query or ingestion evidence")
        return stopped
    projections = [project(e["rec"]) for e in events]
    if _jsonl(d, "ingestion/projection.jsonl") != projections:
        chk.bad("projection file does not match the raw events")
    db = d / "ingestion" / "events.sqlite"
    schema, tables, rows = _read_db(db)
    if schema != DDL:
        chk.bad("database schema differs from the declared DDL")
    if tables != ["events", "sqlite_autoindex_events_1"]:
        chk.bad(f"database has unexpected objects {tables}")
    for p in row_problems(rows, projections):
        chk.bad(f"database: {p}")
    if _jsonl(d, "ingestion/rows.jsonl") != rows:
        chk.bad("rows.jsonl does not match the database")
    summ = _j(d, "ingestion/summary.json")
    if summ.get("sqlite_sha256") != sha256(db.read_bytes()) or summ.get("row_count") != len(rows):
        chk.bad("ingestion summary does not match the database")
    db_ids = {r["values"]["event_id"] for r in rows}
    converter_ok = _converter_ok(m, chk)
    derivable = {p: converter_ok and _pipeline_ok(p, ctx["profiles"][p]["text"], ctx["bounds"], chk) for p in selected}
    want_files = {f"{rid}__{p}.json" for rid in ctx["rules"] for p in selected}
    have = {f.name for f in (d / "queries").glob("*.json")}
    for name in sorted(have - want_files):
        chk.bad(f"unexpected query record {name}")
    for name in sorted(want_files - have):
        chk.bad(f"missing query record {name}")
    for f in (d / "queries").glob("*"):
        if f.suffix not in (".json", ".sql"):
            chk.bad(f"unexpected file in queries: {f.name}")
    records = {}
    for rid in ctx["rules"]:
        for p in selected:
            path = d / "queries" / f"{rid}__{p}.json"
            if not path.is_file():
                continue
            rec = _j(d, f"queries/{rid}__{p}.json")
            _record_problems(rec, rid, p, ctx, d, db_ids, chk, derivable[p])
            records[(rid, p)] = rec
    if len(records) != len(want_files):
        return None
    rows_by_id = {r["values"]["event_id"]: r["values"] for r in rows}
    sets, discrepancies, summary = compare(ctx, events, records, selected, rows_by_id)
    seeded = seeded_check(ctx, events, sets, selected) if not adhoc else {"evaluated": False}
    correction = correction_check(sets, selected, ctx["contract"]["seeded_profile"]) if not adhoc else {}
    if canonical(sets) != canonical(_j(d, "comparison/sets.json")):
        chk.bad("stored result sets differ from the recomputed ones")
    if canonical(discrepancies) != canonical(_jsonl(d, "comparison/discrepancies.jsonl")):
        chk.bad("stored discrepancies differ from the recomputed ones")
    stored = _j(d, "comparison/summary.json")
    if canonical({"profiles": summary, "seeded_control": seeded, "correction": correction}) != canonical(stored):
        chk.bad("stored summary differs from the recomputed one")
    verdict = _verdict(problems, conflicts, all(x["ok"] for x in controls), summary, seeded, correction,
                       set(selected) == set(ctx["contract"]["profile_order"]), adhoc)
    counts = m.get("counts", {})
    want_counts = {"base_events": len(ctx["base"]), "boundary_events": len(ctx["boundary"]), "variants": len(ctx["variants"]),
                   "eligible_events": len(events), "rules": len(ctx["rules"]), "profiles": len(selected),
                   "rule_executions": len(ctx["rules"]) * len(selected), "decisions": len(ctx["rules"]) * len(selected) * len(events),
                   "unsupported_controls": len(ctx["contract"]["unsupported_rules"]),
                   "invalid_rule_controls": len(ctx["contract"]["invalid_rules"]),
                   "invalid_event_controls": len(ctx["contract"]["invalid_events"])}
    if counts != want_counts or not events:
        chk.bad("manifest counts do not match the inventory")
    exec_total = sum(s["executions_total"] for s in summary.values())
    decision_total = sum(s["decisions_total"] for s in summary.values())
    if not (counts.get("rule_executions") == exec_total == len(records) == len(have)) or counts.get("decisions") != decision_total:
        chk.bad("manifest counts, query records and profile totals do not reconcile")
    if m.get("kind") == "recheck":
        principal, _ = _parent(d, (m.get("rechecks") or {}).get("dir"), "recheck", chk, depth)
        if principal is not None:
            agree = agreement(principal, d)
            if canonical(agree) != canonical(_j(d, "recheck/agreement.json")):
                chk.bad("stored recheck agreement differs from the recomputed one")
            if m.get("recheck_agrees") != agree["agree"]:
                chk.bad("manifest recheck flag differs from the recomputed agreement")
            if not agree["agree"] and verdict == "pass":
                verdict = "control_failed"
    elif (d / "recheck").exists():
        chk.bad("non recheck run carries recheck evidence")
    if m.get("verdict") != verdict or m.get("exit_code") != EXIT[verdict]:
        chk.bad(f"manifest verdict {m.get('verdict')} does not follow from the evidence, recomputed {verdict}")
    return verdict


def verify_reduce(d, m, chk, depth=0):
    fr = m.get("from_run") or {}
    run, pm = _parent(d, fr.get("dir"), "reduction", chk, depth)
    if run is None:
        return None
    if pm.get("run_id") != fr.get("run_id"):
        chk.bad("reduction points at a different run id")
    if (m.get("source") or {}).get("tree") != pm["source"]["tree"]:
        chk.bad("reduction was made from a different measured source than its principal")
    ctx = load_contract(run / "inputs" / pm["contract_path"])
    bounds = ctx["bounds"]
    roles = {"baseline": "baseline", "seeded": ctx["contract"]["seeded_profile"], "corrected": "corrected"}
    if m.get("profiles") != {r: ctx["profiles"][p]["sha256"] for r, p in roles.items()}:
        chk.bad("reduction profiles differ from the principal's contract profiles")
    if m.get("budget") != bounds["reducer_attempts"]:
        chk.bad("reduction budget differs from the contract bounds")
    w = m["witness"]
    direction = m["direction"]
    if [w["rule"], w["event_id"], w["why"]] != ctx["seeded_delta"]["witnesses"][direction][0]:
        chk.bad("witness is not the first declared witness for this direction")
    label = w["event_id"] in set(ctx["labels"]["rules"][w["rule"]]["match"])
    if label != w["manual_label"] or label != (direction == "false_negative"):
        chk.bad("witness label does not match the hand labels")
    if (d / "original" / "rule.yml").read_bytes() != ctx["rules"][w["rule"]]["bytes"]:
        chk.bad("original rule differs from the contract rule")
    original_event = next(r for _, r in ctx["base"] if r["event_id"] == w["event_id"])
    if loads((d / "original" / "event.json").read_bytes(), LIMIT) != original_event:
        chk.bad("original event differs from the contract event")
    try:
        ir = load_rule((d / "reduced" / "rule.yml").read_bytes(), bounds)
        ev = validate(loads((d / "reduced" / "event.json").read_bytes(), LIMIT), bounds)
    except P19Error as e:
        chk.bad(f"reduced case is not valid and supported: {e}")
        return None
    if ev["event_id"] != w["event_id"] or ev["source"] != original_event["source"]:
        chk.bad("reduced event changed its id or source")
    if decide(ir, ev) != label:
        chk.bad("reference model decision on the reduced case moved away from the anchored label")
    if decide(ir, ev, ctx["seeded_delta"]["reads_as"]) == label:
        chk.bad("reference model does not predict the seeded flip on the reduced case")
    doc = yaml_load((d / "reduced" / "rule.yml").read_bytes(), bounds)
    orig = yaml_load(ctx["rules"][w["rule"]]["bytes"], bounds)
    if any(doc.get(k) != orig.get(k) for k in ("id", "title", "logsource", "status")):
        chk.bad("reduced rule changed its id, title, status or logsource")
    replay = _j(d, "replay.json")
    hit, miss = [ev["event_id"]], []
    want = {"baseline": hit, "seeded": miss, "corrected": hit} if direction == "false_negative" else {"baseline": miss, "seeded": hit, "corrected": miss}
    if replay.get("expected") != want or replay.get("observed") != want or replay.get("agrees") is not True:
        chk.bad("replay does not show the direction and the correction")
    for stage in ("original", "reduced"):
        for role in want:
            if not (d / stage / "queries" / f"{role}.sql").is_file():
                chk.bad(f"{stage} query for {role} missing")
    _, _, rows = _read_db(d / "reduced" / "events.sqlite")
    for p in row_problems(rows, [project(ev)]):
        chk.bad(f"reduced database: {p}")
    log = _jsonl(d, "attempts.jsonl")
    if not log or log[0].get("move") != "original" or not log[0].get("accepted"):
        chk.bad("attempt log does not start with the original replay")
    if len(log) - 1 != m.get("attempts") or sum(1 for x in log[1:] if x.get("accepted")) != m.get("accepted_moves"):
        chk.bad("attempt log does not match the manifest counts")
    accepted = [x for x in log if x.get("accepted")]
    if accepted and accepted[-1].get("size") != m.get("size", {}).get("reduced"):
        chk.bad("last accepted size differs from the reported reduced size")
    if any(x.get("accepted") and x.get("observed") not in (None, want) for x in log[1:]):
        chk.bad("an accepted attempt does not show the expected observations")
    if m.get("verdict") != "pass" or m.get("replay_agrees") is not True:
        chk.bad("reduction manifest does not claim a passing replay")
    if _converter_ok(m, chk) and all([_pipeline_ok(r, ctx["profiles"][p]["text"], bounds, chk) for r, p in roles.items()]):
        texts = {"original": ctx["rules"][w["rule"]]["text"], "reduced": (d / "reduced" / "rule.yml").read_text("utf-8")}
        derived = {}
        for stage, text in texts.items():
            derived[stage] = {}
            for role, p in roles.items():
                got = _derive(text, ctx["profiles"][p]["text"], ctx)
                derived[stage][role] = got["sql"]
                q = d / stage / "queries" / f"{role}.sql"
                if got["status"] != "ok" or not q.is_file() or q.read_text("utf-8") != got["sql"]:
                    chk.bad(f"{stage} {role} query is not what the rule, pipeline and converter produce")
        for role, p in roles.items():
            if derived["original"][role] != (run / "queries" / f"{w['rule']}__{p}.sql").read_text("utf-8"):
                chk.bad(f"original {role} query differs from the principal's query for {w['rule']}")
        if log and log[0].get("sql") != derived["original"]:
            chk.bad("attempt log original queries differ from the derived ones")
        if len(accepted) > 1 and accepted[-1].get("sql") != derived["reduced"]:
            chk.bad("last accepted attempt queries differ from the reduced queries")
    return "pass"


def verify(path, depth=0):
    d = Path(path)
    chk = _Check()
    verdict = None
    kind = None
    if not (d / "manifest.json").is_file():
        chk.bad("manifest.json missing")
    else:
        _checksums(d, chk)
        try:
            m = _j(d, "manifest.json")
            kind = m.get("kind")
            if not chk.problems:
                if kind in ("principal", "recheck", "adhoc"):
                    verdict = verify_campaign(d, m, chk, depth)
                elif kind == "reduce":
                    verdict = verify_reduce(d, m, chk, depth)
                else:
                    chk.bad(f"unknown bundle kind {kind}")
        except (P19Error, KeyError, TypeError, ValueError, StopIteration, OSError, sqlite3.Error) as e:
            chk.bad(f"evidence could not be read: {type(e).__name__}: {e}")
    if chk.problems or verdict is None:
        code = EXIT["invalid_evidence"]
    else:
        code = EXIT[verdict]
    return code, {"bundle": d.name, "kind": kind, "valid": not chk.problems, "recomputed_verdict": verdict,
                  "problems": chk.problems, "exit_code": code}


def main_verify(path):
    code, rep = verify(path)
    return code, json.dumps(rep, indent=1)
