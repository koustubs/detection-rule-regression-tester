import json
import sqlite3
from contextlib import closing
from pathlib import Path

from p19sre.backend import execute
from p19sre.campaign import _verdict, compare, correction_check, seeded_check
from p19sre.cli import main
from p19sre.contract import expectations, inventory
from p19sre.events import COLUMNS, project
from p19sre.outcomes import EXIT
from p19sre.verify import verify

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "experiments" / "contract.v1.json"
GHOST = """
postprocessing:
  - type: simple_template
    template: "{query} UNION ALL SELECT 'GHOST', 'windows', 'process_creation', 1, 'x', 'x', 'x', 'x'"
"""


def j(path):
    return json.loads(path.read_text("utf-8"))


def fake_records(ctx, events, profiles, change=None):
    exp = expectations(ctx, events, profiles)
    records = {}
    for p in profiles:
        for rid in ctx["rules"]:
            ids = [e["event_id"] for e in events if exp[(rid, p, e["event_id"])][1]]
            if change and (rid, p) == change[0]:
                ids = change[1](ids)
            records[(rid, p)] = {"status": "ok", "execution": {"returned_ids": ids}}
    return records


def judge(ctx, events, records, profiles):
    rows = {e["event_id"]: project(e["rec"]) for e in events}
    sets, disc, summary = compare(ctx, events, records, profiles, rows)
    seeded = seeded_check(ctx, events, sets, profiles)
    correction = correction_check(sets, profiles, ctx["contract"]["seeded_profile"])
    return sets, disc, summary, _verdict([], [], True, summary, seeded, correction, True, False)


def test_all_correct_sets_pass(ctx):
    events = inventory(ctx)
    profiles = ctx["contract"]["profile_order"]
    _, _, _, verdict = judge(ctx, events, fake_records(ctx, events, profiles), profiles)
    assert verdict == "pass"


def test_unknown_id_alone_is_a_mismatch(ctx):
    events = inventory(ctx)
    profiles = ctx["contract"]["profile_order"]
    records = fake_records(ctx, events, profiles, (("R01", "baseline"), lambda ids: ids + ["GHOST"]))
    sets, disc, summary, verdict = judge(ctx, events, records, profiles)
    assert sets["R01"]["baseline"]["unknown"] == ["GHOST"] and sets["R01"]["baseline"]["extra"] == ["GHOST"]
    assert summary["baseline"]["unexpected_extra"] == 1 and summary["baseline"]["unexpected_missing"] == 0
    assert [d["attribution"] for d in disc if d["event_id"] == "GHOST"] == ["unknown_id"]
    assert verdict == "semantic_mismatch"


def test_unknown_id_next_to_a_known_missing_result(ctx):
    events = inventory(ctx)
    profiles = ctx["contract"]["profile_order"]
    records = fake_records(ctx, events, profiles, (("R01", "baseline"), lambda ids: ids[1:] + ["GHOST"]))
    sets, disc, summary, verdict = judge(ctx, events, records, profiles)
    entry = sets["R01"]["baseline"]
    assert len(entry["missing"]) == 1 and entry["extra"] == ["GHOST"]
    assert summary["baseline"]["unexpected_missing"] == 1 and summary["baseline"]["unexpected_extra"] == 1
    assert summary["baseline"]["pass"] == summary["baseline"]["decisions_total"] - 1
    assert verdict == "semantic_mismatch"


def test_pipeline_that_adds_a_fake_row_fails_the_run(tmp_path):
    ghost = tmp_path / "ghost.yml"
    ghost.write_text((ROOT / "experiments" / "profiles" / "baseline.yml").read_text("utf-8") + GHOST, encoding="utf-8")
    out = tmp_path / "ghost-run"
    assert main(["run", "--contract", str(CONTRACT), "--pipeline", str(ghost), "--out", str(out)]) == EXIT["semantic_mismatch"]
    m = j(out / "manifest.json")
    assert m["verdict"] == "semantic_mismatch" and m["exit_code"] == EXIT["semantic_mismatch"]
    s = j(out / "comparison" / "summary.json")["profiles"]["adhoc"]
    assert s["unexpected_extra"] == 12 and s["pass"] == 2940
    assert all(j(out / "comparison" / "sets.json")[rid]["adhoc"]["unknown"] == ["GHOST"] for rid in [f"R{n:02d}" for n in range(1, 13)])
    code, rep = verify(out)
    assert code == EXIT["invalid_evidence"]
    assert any("outside the verifier grammar" in x for x in rep["problems"])
    assert any("returned id GHOST is not in the database" in x for x in rep["problems"])


def test_non_text_event_id_is_an_execution_error(campaign, bounds):
    db = campaign["dir"] / "principal" / "ingestion" / "events.sqlite"
    sql = "SELECT 1 AS event_id, " + ", ".join(COLUMNS[1:]) + " FROM events"
    res = execute(db, sql, bounds)
    assert res["status"] == "execution_error" and res["returned_ids"] is None
    with closing(sqlite3.connect(db)) as c:
        assert c.execute("SELECT count(*) FROM events").fetchone()[0] == 245


def test_repeated_profile_is_refused_before_any_folder(tmp_path):
    out = tmp_path / "dup"
    code = main(["run", "--contract", str(CONTRACT), "--out", str(out),
                 "--profiles", "baseline,seeded_mapping_fault,corrected,baseline"])
    assert code == EXIT["input_error"]
    assert not out.exists() and not Path(str(out) + ".partial").exists()


def test_repeated_profile_in_the_contract_is_refused(contract_copy, tmp_path):
    path, refreeze = contract_copy
    c = j(path)
    c["profile_order"].append("baseline")
    path.write_text(json.dumps(c, indent=1), encoding="utf-8")
    refreeze()
    out = tmp_path / "dup"
    assert main(["run", "--contract", str(path), "--out", str(out)]) == EXIT["input_error"]
    assert not out.exists() and not Path(str(out) + ".partial").exists()
