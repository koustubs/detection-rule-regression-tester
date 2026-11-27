import json
from pathlib import Path

from .contract import load_contract
from .evidence import Bundle
from .identity import stamp
from .jsonio import loads
from .outcomes import InputError
from .verify import verify

LIMIT = 1 << 24


def _j(d, rel):
    return loads((Path(d) / rel).read_bytes(), LIMIT)


def _rows(d):
    return {r["values"]["event_id"]: r["values"] for r in (loads(x, LIMIT) for x in (Path(d) / "ingestion/rows.jsonl").read_bytes().split(b"\n") if x)}


def _raw_events(d, m):
    c = _j(d, f"inputs/{m['contract_path']}")
    out = {}
    for key in ("base_events", "boundary_events"):
        for line in (Path(d) / "inputs" / c[key]).read_text("utf-8").splitlines():
            out[loads(line, LIMIT)["event_id"]] = line
    return c, out


def _member(sets, rid, p, eid):
    return "returned" if eid in sets[rid][p]["observed"] else "not returned"


def _code(text, lang=""):
    return f"```{lang}\n{text.rstrip()}\n```\n"


def _chain(lines, pd, red, sets, rows, raw, title):
    rm = _j(red, "manifest.json")
    w = rm["witness"]
    rid, eid = w["rule"], w["event_id"]
    row = rows[eid]
    lines.append(f"### {title}: {rid} on {eid}\n")
    lines.append(f"hand label: {'match' if w['manual_label'] else 'no match'} ({w['why']})\n")
    lines.append("original rule:\n")
    lines.append(_code((Path(red) / "original/rule.yml").read_text("utf-8"), "yaml"))
    lines.append("raw event as stored in the fixture:\n")
    lines.append(_code(raw[eid], "json"))
    lines.append(f"stored columns: image = `{row['image']}`, parent_image = `{row['parent_image']}`\n")
    lines.append("mapping: baseline and corrected send `Image` to `image`, the seeded profile sends `Image` to `parent_image`\n")
    for p in ("baseline", "seeded_mapping_fault", "corrected"):
        sql = (Path(pd) / f"queries/{rid}__{p}.sql").read_text("utf-8")
        lines.append(f"{p} query (exact bytes, {_member(sets, rid, p, eid)} {eid}):\n")
        lines.append(_code(sql, "sql"))
    lines.append(f"reduced after {rm['attempts']} attempts, size {rm['size']['original']} to {rm['size']['reduced']} ({rm['guarantee']}):\n")
    lines.append(_code((Path(red) / "reduced/rule.yml").read_text("utf-8"), "yaml"))
    lines.append(_code((Path(red) / "reduced/event.json").read_text("utf-8"), "json"))
    rep = _j(red, "replay.json")
    obs = rep["observed"]
    lines.append(f"fresh tiny database replay: baseline {obs['baseline']}, seeded {obs['seeded']}, corrected {obs['corrected']} "
                 f"({'matches' if rep['agrees'] else 'does not match'} the expected direction and correction)\n")
    lines.append(_code((Path(red) / "reduced/queries/seeded.sql").read_text("utf-8"), "sql"))


def build_report(principal, recheck, reduced, out):
    bundles = [Path(principal), Path(recheck), *map(Path, reduced)]
    checks = {}
    for b in bundles:
        code, rep = verify(b)
        checks[b.name] = rep
        if not rep["valid"] or rep["recomputed_verdict"] != "pass":
            raise InputError("bundle_did_not_verify", f"{b.name}: {rep['problems'][:3]}")
    pd, rd = bundles[0], bundles[1]
    pm, rm = _j(pd, "manifest.json"), _j(rd, "manifest.json")
    if pm["kind"] != "principal" or pm.get("adhoc") is not False or rm["kind"] != "recheck":
        raise InputError("wrong_bundle_kind", "need a contract principal and its recheck")
    agree = _j(rd, "recheck/agreement.json")
    if agree.get("principal_run_id") != pm["run_id"] or (rd.parent / rm["rechecks"]["dir"]).resolve() != pd.resolve():
        raise InputError("recheck_is_not_for_this_principal", rd.name)
    ctx = load_contract(pd / "inputs" / pm["contract_path"])
    seeded_name = ctx["contract"]["seeded_profile"]
    want_profiles = {r: ctx["profiles"][p]["sha256"] for r, p in (("baseline", "baseline"), ("seeded", seeded_name), ("corrected", "corrected"))}
    reds = {}
    for r in bundles[2:]:
        m = _j(r, "manifest.json")
        fr = m.get("from_run") or {}
        if m["kind"] != "reduce" or fr.get("run_id") != pm["run_id"] or (r.parent / fr.get("dir", "")).resolve() != pd.resolve():
            raise InputError("reduction_is_not_for_this_principal", f"{r.name} comes from {fr.get('run_id')}, report is for {pm['run_id']}")
        rule = ctx["rules"][m["witness"]["rule"]]
        if (m["source"]["tree"] != pm["source"]["tree"] or m["profiles"] != want_profiles
                or (r / "original/rule.yml").read_bytes() != rule["bytes"]):
            raise InputError("reduction_does_not_match_the_principal", r.name)
        if m["direction"] in reds:
            raise InputError("need_one_reduction_per_direction")
        reds[m["direction"]] = r
    if set(reds) != {"false_negative", "false_positive"}:
        raise InputError("need_one_reduction_per_direction")
    summ = _j(pd, "comparison/summary.json")
    rsumm = _j(rd, "comparison/summary.json")
    sets = _j(pd, "comparison/sets.json")
    rows = _rows(pd)
    contract, raw = _raw_events(pd, pm)
    controls = _j(pd, "checks/controls.json")
    seeded = summ["seeded_control"]
    prof = summ["profiles"]
    base_total = prof["baseline"]["decisions_total"]
    L = []
    L.append("# P19 results\n")
    L.append(f"principal run `{pm['run_id']}` measured {pm['started']['ist_date']} (IST), started {pm['started']['utc']}. "
             f"recheck `{rm['run_id']}` started {rm['started']['utc']}.\n")
    rt = pm["runtime"]
    L.append(f"measured source tree `{pm['source']['tree']['sha256'][:16]}` at git `{(pm['source']['git']['head'] or 'none')[:12]}`"
             f" (source clean: {pm['source']['git']['source_clean']}). python {rt['python']} on {rt['platform']}, "
             f"sqlite runtime {rt['sqlite_runtime']}, pysigma {rt['packages']['pysigma']}, "
             f"pysigma-backend-sqlite {rt['packages']['pysigma-backend-sqlite']}.\n")
    L.append("## answer\n")
    L.append(f"For the supported subset all 12 rules kept their intended match behaviour after the baseline mapping, "
             f"pySigma conversion and real SQLite execution: {prof['baseline']['pass']} of {base_total} decisions agreed for "
             f"baseline and {prof['corrected']['pass']} of {prof['corrected']['decisions_total']} for corrected. "
             f"The deliberate `Image` to `parent_image` mapping fault gave exactly the {seeded['predicted_pairs']} predicted "
             f"disagreements ({seeded['predicted_fn']} false negatives, {seeded['predicted_fp']} false positives) and no other change. "
             f"The four rules that do not use `Image` ({', '.join(seeded['unaffected_rules_unchanged'])}) returned the same sets as baseline. "
             f"Putting the mapping back restored every intended result, and the fresh database recheck agreed "
             f"({'no differences' if agree['agree'] else agree['differences']}).\n")
    L.append("This is agreement on this owned corpus and lab profile only. It says nothing about detection rates on real traffic, "
             "about Sigma features outside the subset, or about the upstream converter in general. No unexpected converter "
             "behaviour showed up in the supported subset.\n")
    L.append("## by profile (principal run)\n")
    L.append("| profile | queries done | decisions | pass | expected seeded FN | expected seeded FP | unexpected missing | unexpected extra | not evaluated |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for p in pm["profiles"]:
        s = prof[p]
        L.append(f"| {p} | {s['executions_completed']}/{s['executions_total']} | {s['decisions_evaluated']}/{s['decisions_total']} | "
                 f"{s['pass']} | {s['expected_seeded_fn']} | {s['expected_seeded_fp']} | {s['unexpected_missing']} | "
                 f"{s['unexpected_extra']} | {s['not_evaluated']} |")
    L.append("")
    L.append("## inventory, principal and recheck counted separately\n")
    L.append("| item | principal | recheck |")
    L.append("|---|---|---|")
    for k in ("base_events", "boundary_events", "variants", "eligible_events", "rules", "profiles", "rule_executions",
              "decisions", "unsupported_controls", "invalid_rule_controls", "invalid_event_controls"):
        L.append(f"| {k.replace('_', ' ')} | {pm['counts'][k]} | {rm['counts'][k]} |")
    L.append("")
    L.append(f"recheck decisions passing: baseline {rsumm['profiles']['baseline']['pass']}, corrected "
             f"{rsumm['profiles']['corrected']['pass']}, seeded expected discrepancies "
             f"{rsumm['profiles']['seeded_mapping_fault']['expected_seeded_fn'] + rsumm['profiles']['seeded_mapping_fault']['expected_seeded_fp']}. "
             "These are the same cases run again, not new ones.\n")
    L.append("## controls\n")
    for suite in ("unsupported_rules", "invalid_rules", "invalid_events"):
        xs = [c for c in controls if c["suite"] == suite]
        L.append(f"- {suite.replace('_', ' ')}: {sum(c['ok'] for c in xs)}/{len(xs)} got the expected diagnosis, none of them reached the converter or the database")
    u = next(c for c in controls if c["control"] == "U01")
    L.append(f"\nexample: U01 is reported `{u['observed']['status']}` with construct `{u['observed']['construct']}` at "
             f"`{u['observed']['location']}`. It has no query record and no match set.\n")
    L.append("## seeded fault, full chains\n")
    _chain(L, pd, reds["false_negative"], sets, rows, raw, "false negative")
    _chain(L, pd, reds["false_positive"], sets, rows, raw, "false positive")
    L.append("## boundary cases from the principal run (baseline profile)\n")
    L.append("| rule | event | what it shows | hand label | observed |")
    L.append("|---|---|---|---|---|")
    cases = [("R12", "E044", "User omitted"), ("R12", "E045", "User explicit null"), ("R12", "E046", "User empty text"),
             ("R08", "E046", "empty user branch"), ("R08", "E045", "null is not empty"),
             ("R09", "E045", "not filter keeps a null user"), ("R09", "E049", "case variant of the allowlisted user"),
             ("R04", "E025", "literal %stage_1"), ("R04", "E028", "X in place of %"), ("R04", "E029", "X in place of _"),
             ("R10", "E019", "probe with EventID 2, grouping check"),
             ("R02", "E054", "every field matches, linux source"), ("R12", "E059", "User omitted, linux source")]
    labels = _j(pd, f"inputs/{contract['labels']}")["rules"]
    lab = {r: set(labels[r]["match"]) for r in sets}
    for rid, eid, what in cases:
        L.append(f"| {rid} | {eid} | {what} | {'match' if eid in lab[rid] else 'no match'} | {_member(sets, rid, 'baseline', eid)} |")
    L.append("")
    decoys = [eid for eid, r in rows.items() if (r["source_product"], r["source_category"]) != ("windows", "process_creation")]
    leaked = sorted({(rid, p, e) for rid in sets for p in sets[rid] for e in sets[rid][p]["observed"] if e in decoys})
    L.append(f"out of scope rows in the database: {len(decoys)} (decoys and their variants). returned by any query in any profile: {len(leaked)}.\n")
    unknown = sum(len(sets[rid][p].get("unknown") or []) for rid in sets for p in sets[rid])
    L.append(f"returned ids that are not in the event inventory, any rule and profile: {unknown}.\n")
    L.append("R04 query, the % and _ are escaped by the converter:\n")
    L.append(_code((pd / "queries/R04__baseline.sql").read_text("utf-8"), "sql"))
    L.append("## variants (baseline profile)\n")
    L.append("| transform | rule | base | base observed | variant | variant observed |")
    L.append("|---|---|---|---|---|---|")
    for t in ("T01", "T02", "T03"):
        for eid in ("E001", "E003"):
            L.append(f"| {t} | R02 | {eid} | {_member(sets, 'R02', 'baseline', eid)} | {eid}.{t} | {_member(sets, 'R02', 'baseline', eid + '.' + t)} |")
    flipped = rows["E001.T03"]["image"]
    L.append(f"\nE001.T03 stores image `{flipped}`. {len([1 for r in rows if r.endswith('.T03')])} T03 variants, "
             f"{len([1 for r in rows if r.endswith('.T01')])} T01 and {len([1 for r in rows if r.endswith('.T02')])} T02. "
             "Every variant got the same decision as its base in all three profiles (seeded variants inherit the base delta).\n")
    L.append("## what came from other projects and what this adds\n")
    L.append("- pySigma parses the rules and runs the processing pipelines. pysigma-backend-sqlite writes the SQL. SQLite runs it.")
    L.append("- this project adds the frozen corpus and hand labels, the small reference model that checks them, the typed ingestion, "
             "the three mapping profiles with an exact predicted fault set, bounded read only execution, the comparison and "
             "attribution, the variants, the reducer, the offline verifier and the recheck.\n")
    L.append("## limits\n")
    L.append("- hand labels and the reference model were written by the same person, so they share one reading of Sigma. the boundary witnesses are small so they can be checked by eye.")
    L.append("- the projection stores omitted and explicit null the same way, so `exists` is out of scope.")
    L.append("- text comparison is ascii only. non ascii literals are reported unsupported.")
    L.append("- reduced cases are labelled by the model anchored to the original hand label, not by a new hand label, and they are only 1-minimal for the declared moves.")
    L.append("- hashes show the evidence is consistent, they do not prove who ran it. the fresh recheck is the practical check.")
    text = "\n".join(L) + "\n"
    with Bundle(out) as b:
        b.write_text("report.md", text)
        b.write_json("report.json", {"generated": stamp(), "principal": pm["run_id"], "recheck": rm["run_id"],
                                     "reductions": {k: _j(v, "manifest.json")["run_id"] for k, v in reds.items()},
                                     "verifier": checks, "seeded_control": seeded, "profiles": prof,
                                     "recheck_agreement": agree, "decoys_returned": len(leaked),
                                     "unknown_ids_returned": unknown})
        b.finalize()
    return 0
