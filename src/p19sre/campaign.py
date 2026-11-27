from collections import Counter
from pathlib import Path

from .backend import DDL, build, probes
from .contract import (anchor, check_contract, expectations, inventory, load_contract, oracle_check,
                       referenced_files, run_controls)
from .events import project
from .evidence import Bundle
from .identity import git_state, run_id, runtime, source_tree, stamp
from .jsonio import canonical, file_sha256, loads, sha256
from .outcomes import EXIT, InputError
from .reference.model import decide
from .worker import Worker

ATTR_COLUMNS = ("source_product", "source_category", "image", "parent_image", "command_line", "user_name", "event_code")


def _record(rule_id, profile, rule, prof, options, res):
    conv = res.get("conversion")
    ex = res.get("execution")
    rec = {
        "rule": rule_id, "profile": profile,
        "rule_path": rule["path"], "rule_sha256": rule["sha256"],
        "pipeline_path": prof["path"], "pipeline_sha256": prof["sha256"],
        "converter_options": options,
        "conversion": None, "execution": None, "status": None, "error": None,
    }
    if conv is None:
        rec["status"] = "incomplete"
        rec["error"] = "worker timeout" if res.get("timeout") else res.get("worker_error", "no result")
        return rec, None
    sql = conv["sql"]
    rec["conversion"] = {"status": conv["status"], "query_count": conv["query_count"], "warnings": conv["warnings"],
                         "error": conv["error"], "sql_sha256": sha256(sql) if sql is not None else None}
    if conv["status"] != "ok":
        rec["status"], rec["error"] = "conversion_error", conv["error"]
        return rec, sql
    rec["execution"] = ex
    rec["status"] = ex["status"]
    rec["error"] = ex["error"]
    return rec, sql


def _uses_field(ir, field):
    return any(i["field"] == field for items in ir["selections"].values() for i in items)


def compare(ctx, events, records, profiles, rows):
    exp = expectations(ctx, events, profiles)
    seeded = ctx["contract"]["seeded_profile"]
    reads_as = ctx["seeded_delta"]["reads_as"]
    ids = [e["event_id"] for e in events]
    sets, discrepancies = {}, []
    summary = {}
    for p in profiles:
        s = summary[p] = {"executions_total": 0, "executions_completed": 0, "decisions_total": 0,
                          "decisions_evaluated": 0, "pass": 0, "expected_seeded_fn": 0, "expected_seeded_fp": 0,
                          "unexpected_missing": 0, "unexpected_extra": 0, "not_evaluated": 0,
                          "duplicate_rows": 0, "status_counts": {}}
        for rid, rule in ctx["rules"].items():
            rec = records[(rid, p)]
            s["executions_total"] += 1
            s["decisions_total"] += len(ids)
            s["status_counts"][rec["status"]] = s["status_counts"].get(rec["status"], 0) + 1
            expected = sorted(e for e in ids if exp[(rid, p, e)][1])
            entry = sets.setdefault(rid, {})[p] = {"status": rec["status"], "expected": expected}
            if rec["status"] != "ok":
                s["not_evaluated"] += len(ids)
                continue
            s["executions_completed"] += 1
            returned = rec["execution"]["returned_ids"]
            dupes = sorted(e for e, n in Counter(returned).items() if n > 1)
            obs = set(returned)
            missing, extra, unknown = sorted(set(expected) - obs), sorted(obs - set(expected)), sorted(obs - set(ids))
            entry.update(observed=sorted(obs), missing=missing, extra=extra, duplicates=dupes, unknown=unknown)
            s["duplicate_rows"] += len(dupes)
            s["unexpected_missing"] += len(missing)
            s["unexpected_extra"] += len(extra)
            for ev in events:
                eid = ev["event_id"]
                intended, expect = exp[(rid, p, eid)]
                got = eid in obs
                s["decisions_evaluated"] += 1
                if got == expect:
                    if expect == intended:
                        s["pass"] += 1
                        continue
                    outcome = "expected_seeded_discrepancy"
                    s["expected_seeded_fn" if intended else "expected_seeded_fp"] += 1
                else:
                    outcome = "semantic_mismatch"
                row = rows[eid]
                with_sub = decide(rule["ir"], ev["rec"], reads_as) if p == seeded else None
                category = "mapping" if (p == seeded and _uses_field(rule["ir"], "Image") and got == with_sub) else "unresolved"
                discrepancies.append({
                    "rule": rid, "profile": p, "event_id": eid, "kind": ev["kind"], "base": ev["base"],
                    "transform": ev["transform"], "intended": intended, "expected": expect, "observed": got,
                    "outcome": outcome, "direction": "false_negative" if intended and not got else ("false_positive" if got and not intended else None),
                    "attribution": category,
                    "chain": {"rule_file": rule["path"], "condition": rule["ir"]["condition_text"],
                              "mapping": dict(reads_as) if p == seeded else "as baseline",
                              "sql_file": f"queries/{rid}__{p}.sql",
                              "stored": {c: row[c] for c in ATTR_COLUMNS},
                              "decision_if_image_read_parent": with_sub},
                })
            for uid in unknown:
                discrepancies.append({
                    "rule": rid, "profile": p, "event_id": uid, "kind": "unknown", "base": None, "transform": None,
                    "intended": False, "expected": False, "observed": True, "outcome": "semantic_mismatch",
                    "direction": "false_positive", "attribution": "unknown_id",
                    "chain": {"rule_file": rule["path"], "condition": rule["ir"]["condition_text"],
                              "mapping": dict(reads_as) if p == seeded else "as baseline",
                              "sql_file": f"queries/{rid}__{p}.sql", "stored": None,
                              "note": "returned id is not in the event inventory"},
                })
    return sets, discrepancies, summary


def seeded_check(ctx, events, sets, profiles):
    seeded = ctx["contract"]["seeded_profile"]
    out = {"profile": seeded, "evaluated": seeded in profiles}
    if not out["evaluated"]:
        return out
    exp = expectations(ctx, events, [seeded])
    predicted, observed = set(), set()
    incomplete = []
    for rid in ctx["rules"]:
        entry = sets[rid][seeded]
        if entry["status"] != "ok":
            incomplete.append(rid)
            continue
        obs = set(entry["observed"])
        for ev in events:
            intended, expect = exp[(rid, seeded, ev["event_id"])]
            if intended != expect:
                predicted.add((rid, ev["event_id"], "false_negative" if intended else "false_positive"))
            got = ev["event_id"] in obs
            if got != intended:
                observed.add((rid, ev["event_id"], "false_negative" if intended else "false_positive"))
    unaffected = {}
    for rid in ctx["seeded_delta"]["unaffected_rules"]:
        b = sets[rid].get("baseline", {})
        unaffected[rid] = b.get("status") == "ok" and sets[rid][seeded].get("observed") == b.get("observed")
    out.update(
        predicted_pairs=len(predicted), observed_pairs=len(observed),
        predicted_fn=sum(1 for x in predicted if x[2] == "false_negative"),
        predicted_fp=sum(1 for x in predicted if x[2] == "false_positive"),
        missing_from_observed=sorted(map(list, predicted - observed)),
        not_predicted=sorted(map(list, observed - predicted)),
        incomplete_rules=incomplete, unaffected_rules_unchanged=unaffected,
        exact=not incomplete and predicted == observed and len(predicted) > 0 and all(unaffected.values()),
    )
    return out


def correction_check(sets, profiles, seeded):
    correct = [p for p in profiles if p != seeded]
    out = {"profiles": correct, "agree_with_contract": True, "agree_with_each_other": True}
    for rid, per in sets.items():
        for p in correct:
            e = per[p]
            if e["status"] != "ok" or e["missing"] or e["extra"]:
                out["agree_with_contract"] = False
        obs = {tuple(per[p].get("observed") or ()) for p in correct}
        if len(obs) > 1:
            out["agree_with_each_other"] = False
    return out


def agreement(principal_dir, new_dir):
    a, b = Path(principal_dir), Path(new_dir)
    diffs = []

    def j(d, rel):
        return loads((d / rel).read_bytes(), 1 << 24)

    ma, mb = j(a, "manifest.json"), j(b, "manifest.json")
    if ma["run_id"] == mb["run_id"]:
        diffs.append("same run id")
    if (a / "ingestion" / "events.sqlite").resolve() == (b / "ingestion" / "events.sqlite").resolve():
        diffs.append("same database file")
    if ma["contract_sha256"] != mb["contract_sha256"]:
        diffs.append("contract_sha256 differs")
    if ma["source"]["tree"]["sha256"] != mb["source"]["tree"]["sha256"]:
        diffs.append("measured source tree differs")
    for rel in ("ingestion/rows.jsonl", "ingestion/projection.jsonl", "inputs/variants.jsonl"):
        if (a / rel).read_bytes() != (b / rel).read_bytes():
            diffs.append(f"{rel} differs")
    qa = {p.name for p in (a / "queries").glob("*")}
    qb = {p.name for p in (b / "queries").glob("*")}
    if qa != qb:
        diffs.append("query file sets differ")
    for name in sorted(qa & qb):
        if name.endswith(".sql"):
            if (a / "queries" / name).read_bytes() != (b / "queries" / name).read_bytes():
                diffs.append(f"sql differs {name}")
            continue
        ra, rb = j(a, f"queries/{name}"), j(b, f"queries/{name}")
        for rec in (ra, rb):
            if rec.get("execution"):
                rec["execution"] = {k: v for k, v in rec["execution"].items() if k not in ("elapsed_ms", "progress_calls")}
                if rec["execution"].get("returned_ids") is not None:
                    rec["execution"]["returned_ids"] = sorted(rec["execution"]["returned_ids"])
        if canonical(ra) != canonical(rb):
            diffs.append(f"query record differs {name}")
    if canonical(j(a, "checks/controls.json")) != canonical(j(b, "checks/controls.json")):
        diffs.append("control diagnoses differ")
    for rel in ("comparison/sets.json", "comparison/summary.json"):
        if canonical(j(a, rel)) != canonical(j(b, rel)):
            diffs.append(f"{rel} differs")
    return {"principal_run_id": ma["run_id"], "recheck_run_id": mb["run_id"], "agree": not diffs, "differences": diffs}


def _verdict(problems, conflicts, controls_ok, summary, seeded, correction, all_profiles, adhoc):
    if conflicts:
        return "oracle_conflict"
    if problems:
        return "input_error"
    if any(s["not_evaluated"] for s in summary.values()):
        return "incomplete"
    if any(s["unexpected_missing"] or s["unexpected_extra"] or s["duplicate_rows"] for s in summary.values()):
        return "semantic_mismatch"
    if adhoc:
        return "pass"
    if not controls_ok or not all_profiles or not seeded.get("exact") or not correction["agree_with_contract"] or not correction["agree_with_each_other"]:
        return "control_failed"
    return "pass"


def run_campaign(contract_path, out, kind="principal", profiles=None, recheck_of=None, adhoc_pipeline=None):
    ctx = load_contract(contract_path)
    c = ctx["contract"]
    bounds = ctx["bounds"]
    options = c["converter"]["options"]
    adhoc = adhoc_pipeline is not None
    if adhoc:
        data = Path(adhoc_pipeline).read_bytes()
        exec_profiles = {"adhoc": {"path": "adhoc/pipeline.yml", "text": data.decode("utf-8"), "sha256": sha256(data)}}
        selected = ["adhoc"]
    else:
        exec_profiles = ctx["profiles"]
        selected = list(profiles or c["profile_order"])
        unknown = [p for p in selected if p not in exec_profiles]
        if unknown:
            raise InputError("unknown_profile", ", ".join(unknown))
        repeated = sorted(p for p, n in Counter(selected).items() if n > 1)
        if repeated:
            raise InputError("duplicate_profile", ", ".join(repeated))
    with Bundle(out) as b:
        started = stamp()
        rid = run_id(kind)
        events = inventory(ctx)
        problems = check_contract(ctx)
        conflicts = oracle_check(ctx, events)
        controls = run_controls(ctx)
        b.write_bytes(f"inputs/{ctx['rel_path']}", ctx["contract_raw"])
        for rel in referenced_files(c):
            b.write_bytes(f"inputs/{rel}", (ctx["root"] / rel).read_bytes())
        if adhoc:
            b.write_text("inputs/adhoc/pipeline.yml", exec_profiles["adhoc"]["text"])
        b.write_bytes("inputs/variants.jsonl", b"".join(v["raw"] + b"\n" for v in ctx["variants"]))
        b.write_json("inputs/inventory.json", {
            "events": [{"event_id": e["event_id"], "kind": e["kind"], "base": e["base"], "transform": e["transform"],
                        "raw_sha256": sha256(e["raw"])} for e in events],
            "skipped_variants": ctx["skipped_variants"],
        })
        b.write_json("checks/contract.json", problems)
        b.write_json("checks/oracle.json", conflicts)
        b.write_json("checks/controls.json", controls)
        probe_results, compile_options = probes()
        b.write_json("config/environment.json", {"probes": probe_results, "sqlite_compile_options": compile_options,
                                                 "converter_options": options, "profiles": selected,
                                                 "connection": "file uri mode=ro, PRAGMA query_only=ON, authorizer allow list, progress handler"})
        b.write_text("config/ddl.sql", DDL + ";\n")
        counts = {"base_events": len(ctx["base"]), "boundary_events": len(ctx["boundary"]),
                  "variants": len(ctx["variants"]), "eligible_events": len(events), "rules": len(ctx["rules"]),
                  "profiles": len(selected), "rule_executions": len(ctx["rules"]) * len(selected),
                  "decisions": len(ctx["rules"]) * len(selected) * len(events),
                  "unsupported_controls": len(c["unsupported_rules"]), "invalid_rule_controls": len(c["invalid_rules"]),
                  "invalid_event_controls": len(c["invalid_events"])}
        manifest = {"project": "P19", "kind": kind, "run_id": rid, "started": started,
                    "contract_path": ctx["rel_path"], "contract_version": c["contract_version"],
                    "contract_sha256": ctx["contract_sha256"],
                    "source": {"tree": source_tree(), "git": git_state()}, "runtime": runtime(),
                    "profiles": selected, "adhoc": adhoc, "counts": counts,
                    "rechecks": None if recheck_of is None else {"dir": Path(recheck_of).name}}
        if problems or conflicts:
            verdict = "oracle_conflict" if conflicts else "input_error"
            manifest.update(finished=stamp(), completion="stopped_before_execution", verdict=verdict, exit_code=EXIT[verdict])
            b.write_json("manifest.json", manifest)
            b.finalize()
            return EXIT[verdict]
        projections = [project(e["rec"]) for e in events]
        b.write_jsonl("ingestion/projection.jsonl", projections)
        db = b.path("ingestion/events.sqlite")
        ing = build(db, projections)
        rows = {r["values"]["event_id"]: r["values"] for r in ing["rows"]}
        b.write_jsonl("ingestion/rows.jsonl", ing.pop("rows"))
        ing.update(sqlite_sha256=file_sha256(db), projection_sha256=sha256(b.path("ingestion/projection.jsonl").read_bytes()))
        b.write_json("ingestion/summary.json", ing)
        records = {}
        with Worker(bounds["worker_start_s"]) as w:
            for p in selected:
                prof = exec_profiles[p]
                for rule_id, rule in ctx["rules"].items():
                    res = w.run({"rule_text": rule["text"], "pipeline_text": prof["text"], "options": options,
                                 "bounds": bounds, "db": str(db)}, bounds["query_timeout_s"])
                    rec, sql = _record(rule_id, p, rule, prof, options, res)
                    if sql is not None:
                        b.write_text(f"queries/{rule_id}__{p}.sql", sql)
                    b.write_json(f"queries/{rule_id}__{p}.json", rec)
                    records[(rule_id, p)] = rec
            worker = {"started": w.started, "killed_on_timeout": w.killed}
        worker["reaped"] = w.proc is None
        sets, discrepancies, summary = compare(ctx, events, records, selected, rows)
        seeded = seeded_check(ctx, events, sets, selected) if not adhoc else {"evaluated": False}
        correction = correction_check(sets, selected, c["seeded_profile"]) if not adhoc else {}
        b.write_json("comparison/sets.json", sets)
        b.write_jsonl("comparison/discrepancies.jsonl", discrepancies)
        b.write_json("comparison/summary.json", {"profiles": summary, "seeded_control": seeded, "correction": correction})
        controls_ok = all(x["ok"] for x in controls)
        verdict = _verdict(problems, conflicts, controls_ok, summary, seeded, correction,
                           set(selected) == set(c["profile_order"]), adhoc)
        manifest.update(finished=stamp(), completion="complete", worker=worker, controls_ok=controls_ok, verdict=verdict)
        if recheck_of is not None:
            b.write_json("manifest.json", manifest)
            agree = agreement(recheck_of, b.dir)
            b.write_json("recheck/agreement.json", agree)
            if not agree["agree"] and verdict == "pass":
                verdict = "control_failed"
            manifest.update(verdict=verdict, recheck_agrees=agree["agree"])
        manifest["exit_code"] = EXIT[verdict]
        b.write_json("manifest.json", manifest)
        b.finalize()
    return EXIT[verdict]


def recheck(principal, out):
    from .verify import verify
    principal = Path(principal)
    m = loads((principal / "manifest.json").read_bytes(), 1 << 20)
    if m["kind"] != "principal" or m.get("completion") != "complete":
        raise InputError("not_a_complete_principal_run", str(principal))
    _, rep = verify(principal)
    if not rep["valid"] or rep["recomputed_verdict"] != "pass":
        raise InputError("principal_does_not_verify", f"{principal.name}: {rep['problems'][:3] or rep['recomputed_verdict']}")
    return run_campaign(principal / "inputs" / m["contract_path"], out, kind="recheck", recheck_of=principal)
