import json
import shutil
from pathlib import Path

import pytest

from p19sre import verify as verify_mod
from p19sre.cli import main
from p19sre.contract import freeze
from p19sre.evidence import write_checksums
from p19sre.jsonio import dumps, sha256
from p19sre.outcomes import EXIT, InputError
from p19sre.report import build_report
from p19sre.verify import verify

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "experiments" / "contract.v1.json"
EMPTY = "SELECT * FROM events WHERE 0"


def load(p):
    return json.loads(p.read_text("utf-8"))


def save(p, obj):
    p.write_bytes(dumps(obj).encode())


def copy(campaign, dest, *names):
    for name in names:
        shutil.copytree(campaign["dir"] / name, dest / name)
    return dest


def empty_query(d, name):
    q = d / "queries" / f"{name}.sql"
    q.write_text(EMPTY, encoding="utf-8")
    rec = load(d / "queries" / f"{name}.json")
    rec["conversion"]["sql_sha256"] = sha256(q.read_bytes())
    save(d / "queries" / f"{name}.json", rec)
    write_checksums(d)


def problems(d):
    code, rep = verify(d)
    assert code == EXIT["invalid_evidence"], rep
    return rep["problems"]


def test_empty_query_with_refreshed_hashes_is_caught(campaign, tmp_path):
    d = copy(campaign, tmp_path, "principal") / "principal"
    empty_query(d, "R01__baseline")
    assert any("R01__baseline: retained conversion is not what" in x for x in problems(d))


@pytest.mark.parametrize("stage", ["original", "reduced"])
@pytest.mark.parametrize("role", ["baseline", "seeded", "corrected"])
def test_reduction_query_replaced(campaign, tmp_path, stage, role):
    copy(campaign, tmp_path, "principal", "reduced-false-negative")
    d = tmp_path / "reduced-false-negative"
    (d / stage / "queries" / f"{role}.sql").write_text(EMPTY, encoding="utf-8")
    write_checksums(d)
    assert any(f"{stage} {role} query is not what" in x for x in problems(d))


def test_converter_version_must_match(campaign, tmp_path):
    d = copy(campaign, tmp_path, "principal") / "principal"
    m = load(d / "manifest.json")
    m["runtime"]["packages"]["pysigma"] = "0.0.0"
    save(d / "manifest.json", m)
    write_checksums(d)
    assert any("queries cannot be re-derived" in x for x in problems(d))


def test_pipeline_outside_the_grammar_never_reaches_the_converter(campaign, tmp_path, monkeypatch):
    d = copy(campaign, tmp_path, "principal") / "principal"
    prof = d / "inputs" / "experiments" / "profiles" / "baseline.yml"
    prof.write_text(prof.read_text("utf-8") + "postprocessing:\n  - type: simple_template\n    template: '{query}'\n", encoding="utf-8")
    contract = d / "inputs" / "experiments" / "contract.v1.json"
    freeze(contract)
    m = load(d / "manifest.json")
    m["contract_sha256"] = sha256(contract.read_bytes())
    save(d / "manifest.json", m)
    for f in (d / "queries").glob("*__baseline.json"):
        rec = load(f)
        rec["pipeline_sha256"] = sha256(prof.read_bytes())
        save(f, rec)
    write_checksums(d)
    seen = []
    real = verify_mod.convert
    monkeypatch.setattr(verify_mod, "convert", lambda rule, pipe, *a: seen.append(pipe) or real(rule, pipe, *a))
    found = problems(d)
    assert any("pipeline baseline is outside the verifier grammar" in x for x in found)
    assert any("profile baseline: top level key postprocessing" in x or "stored contract check differs" in x for x in found)
    assert seen and not any("postprocessing" in p for p in seen)


def test_saved_manifest_with_a_repeated_profile(campaign, tmp_path):
    d = copy(campaign, tmp_path, "principal") / "principal"
    m = load(d / "manifest.json")
    m["profiles"].append("baseline")
    m["counts"].update(profiles=4, rule_executions=48, decisions=11760)
    save(d / "manifest.json", m)
    write_checksums(d)
    assert any("manifest lists a profile more than once" in x for x in problems(d))


def stale_manifest(p):
    m = load(p / "manifest.json")
    m["started"]["utc"] = "2026-01-01T00:00:00Z"
    save(p / "manifest.json", m)


def bad_query(p):
    empty_query(p, "R01__baseline")


def bad_checksum(p):
    c = load(p / "checksums.json")
    c["files"]["inputs/variants.jsonl"] = "0" * 64
    save(p / "checksums.json", c)


def claims_failure(p):
    m = load(p / "manifest.json")
    m.update(completion="stopped_before_execution", verdict="semantic_mismatch", exit_code=6)
    save(p / "manifest.json", m)
    write_checksums(p)


@pytest.mark.parametrize("corrupt", [stale_manifest, bad_query, bad_checksum, claims_failure])
@pytest.mark.parametrize("child", ["recheck", "reduced-false-negative"])
def test_child_rejects_a_bad_principal(campaign, tmp_path, corrupt, child):
    copy(campaign, tmp_path, "principal", child)
    assert verify(tmp_path / child)[0] == 0
    before = {f: f.read_bytes() for f in (tmp_path / child).rglob("*") if f.is_file()}
    corrupt(tmp_path / "principal")
    assert verify(tmp_path / "principal")[0] == EXIT["invalid_evidence"]
    assert any("referenced principal principal is not a valid passing principal run" in x for x in problems(tmp_path / child))
    assert before == {f: f.read_bytes() for f in (tmp_path / child).rglob("*") if f.is_file()}


def test_child_pointing_at_a_recheck_is_rejected(campaign, tmp_path):
    copy(campaign, tmp_path, "principal", "recheck", "reduced-false-negative")
    d = tmp_path / "reduced-false-negative"
    m = load(d / "manifest.json")
    m["from_run"]["dir"] = "recheck"
    save(d / "manifest.json", m)
    write_checksums(d)
    assert any("is not a valid passing principal run" in x for x in problems(d))


@pytest.fixture(scope="module")
def others(campaign, tmp_path_factory):
    base = tmp_path_factory.mktemp("others")
    same = base / "same"
    same.mkdir()
    assert main(["run", "--contract", str(CONTRACT), "--out", str(same / "principal")]) == 0
    assert main(["recheck", "--from", str(same / "principal"), "--out", str(same / "recheck")]) == 0
    rev = base / "revision"
    for part in ("fixtures", "experiments"):
        shutil.copytree(ROOT / part, rev / part)
    contract = rev / "experiments" / "contract.v1.json"
    rule = rev / load(contract)["rules"]["R11"]
    rule.write_text(rule.read_text("utf-8").replace("test material only", "test material only, second revision"), encoding="utf-8")
    freeze(contract)
    runs = base / "runs"
    runs.mkdir()
    assert main(["run", "--contract", str(contract), "--out", str(runs / "principal")]) == 0
    assert main(["recheck", "--from", str(runs / "principal"), "--out", str(runs / "recheck")]) == 0
    return {"same": same, "revision": runs}


def reductions(campaign):
    return [campaign["dir"] / "reduced-false-negative", campaign["dir"] / "reduced-false-positive"]


@pytest.mark.parametrize("which", ["same", "revision"])
def test_report_refuses_reductions_from_another_principal(campaign, others, tmp_path, which):
    d = others[which]
    with pytest.raises(InputError) as e:
        build_report(d / "principal", d / "recheck", reductions(campaign), tmp_path / "mixed")
    assert e.value.reason == "reduction_is_not_for_this_principal"
    assert not (tmp_path / "mixed").exists()


def test_report_refuses_a_recheck_of_another_principal(campaign, others, tmp_path):
    with pytest.raises(InputError) as e:
        build_report(campaign["dir"] / "principal", others["same"] / "recheck", reductions(campaign), tmp_path / "mixed")
    assert e.value.reason in ("recheck_is_not_for_this_principal", "bundle_did_not_verify")


def test_reduction_relabelled_to_another_revision(campaign, others, tmp_path):
    runs = tmp_path / "runs"
    shutil.copytree(others["revision"] / "principal", runs / "principal")
    shutil.copytree(campaign["dir"] / "reduced-false-negative", runs / "red")
    pm = load(runs / "principal" / "manifest.json")
    m = load(runs / "red" / "manifest.json")
    m["from_run"] = {"run_id": pm["run_id"], "dir": "principal"}
    save(runs / "red" / "manifest.json", m)
    write_checksums(runs / "red")
    assert any("original rule differs from the contract rule" in x for x in problems(runs / "red"))


def test_report_with_its_own_reductions_still_builds(campaign, tmp_path):
    out = tmp_path / "report"
    assert build_report(campaign["dir"] / "principal", campaign["dir"] / "recheck", reductions(campaign), out) == 0
    assert load(out / "report.json")["unknown_ids_returned"] == 0
