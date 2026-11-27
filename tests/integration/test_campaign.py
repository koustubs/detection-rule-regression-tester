import json
from pathlib import Path

import pytest

from p19sre.cli import main
from p19sre.outcomes import EXIT

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "experiments" / "contract.v1.json"


def j(path):
    return json.loads(path.read_text("utf-8"))


def test_principal_campaign_passes(campaign):
    assert campaign["codes"]["principal"] == 0
    d = campaign["dir"] / "principal"
    m = j(d / "manifest.json")
    assert m["verdict"] == "pass" and m["completion"] == "complete"
    assert m["counts"]["rule_executions"] == 36 and m["counts"]["decisions"] == 36 * m["counts"]["eligible_events"]
    s = j(d / "comparison" / "summary.json")
    assert s["seeded_control"]["exact"] is True
    assert s["seeded_control"]["not_predicted"] == [] and s["seeded_control"]["missing_from_observed"] == []
    assert all(s["seeded_control"]["unaffected_rules_unchanged"].values())
    for p in ("baseline", "corrected"):
        assert s["profiles"][p]["pass"] == s["profiles"][p]["decisions_total"]
    assert len(list((d / "queries").glob("*.sql"))) == 36
    assert m["worker"]["reaped"] is True


def test_seeded_discrepancies_are_attributed_to_the_mapping(campaign):
    d = campaign["dir"] / "principal"
    rows = [json.loads(x) for x in (d / "comparison" / "discrepancies.jsonl").read_text().splitlines()]
    assert rows and all(r["outcome"] == "expected_seeded_discrepancy" and r["attribution"] == "mapping" for r in rows)
    assert {r["rule"] for r in rows}.isdisjoint({"R04", "R07", "R09", "R12"})
    fn = next(r for r in rows if r["rule"] == "R02" and r["event_id"] == "E012")
    assert fn["direction"] == "false_negative" and fn["chain"]["stored"]["parent_image"] is None


def test_recheck_is_a_new_run_that_agrees(campaign):
    assert campaign["codes"]["recheck"] == 0
    d = campaign["dir"] / "recheck"
    m = j(d / "manifest.json")
    p = j(campaign["dir"] / "principal" / "manifest.json")
    assert m["run_id"] != p["run_id"] and m["kind"] == "recheck"
    assert j(d / "recheck" / "agreement.json")["agree"] is True


def test_reductions_replay(campaign):
    for d in ("false-negative", "false-positive"):
        assert campaign["codes"][d] == 0
        m = j(campaign["dir"] / f"reduced-{d}" / "manifest.json")
        assert m["replay_agrees"] and m["size"]["reduced"] < m["size"]["original"]
        assert m["exhausted"] is True


def test_every_bundle_verifies(campaign, capsys):
    for name in ("principal", "recheck", "reduced-false-negative", "reduced-false-positive"):
        assert main(["verify", str(campaign["dir"] / name)]) == 0, capsys.readouterr().out


def test_report_from_verified_bundles(campaign, tmp_path):
    d = campaign["dir"]
    code = main(["report", "--principal", str(d / "principal"), "--recheck", str(d / "recheck"),
                 "--reduced", str(d / "reduced-false-negative"), str(d / "reduced-false-positive"), "--out", str(tmp_path / "rep")])
    assert code == 0
    text = (tmp_path / "rep" / "report.md").read_text("utf-8")
    assert "444 predicted" in text and chr(0x2014) not in text


def test_refuses_to_overwrite(campaign):
    d = campaign["dir"] / "principal"
    before = (d / "manifest.json").read_bytes()
    assert main(["run", "--contract", str(CONTRACT), "--out", str(d)]) == EXIT["input_error"]
    assert (d / "manifest.json").read_bytes() == before


def test_unknown_profile_is_an_input_error(tmp_path):
    assert main(["run", "--contract", str(CONTRACT), "--out", str(tmp_path / "x"), "--profiles", "nope"]) == EXIT["input_error"]
    assert not (tmp_path / "x").exists()


def test_partial_profile_run_is_not_clean(tmp_path):
    code = main(["run", "--contract", str(CONTRACT), "--out", str(tmp_path / "b"), "--profiles", "baseline"])
    assert code == EXIT["control_failed"]
    assert j(tmp_path / "b" / "manifest.json")["verdict"] == "control_failed"


def test_ad_hoc_wrong_mapping_is_reported_as_disagreement(tmp_path):
    code = main(["run", "--contract", str(CONTRACT), "--out", str(tmp_path / "adhoc"),
                 "--pipeline", str(ROOT / "experiments" / "profiles" / "seeded_mapping_fault.yml")])
    assert code == EXIT["semantic_mismatch"]
    s = j(tmp_path / "adhoc" / "comparison" / "summary.json")["profiles"]["adhoc"]
    assert s["unexpected_missing"] == 340 and s["unexpected_extra"] == 104
    assert main(["verify", str(tmp_path / "adhoc")]) == EXIT["semantic_mismatch"]


def test_ad_hoc_correct_mapping_is_clean(tmp_path):
    code = main(["run", "--contract", str(CONTRACT), "--out", str(tmp_path / "ok"),
                 "--pipeline", str(ROOT / "experiments" / "profiles" / "baseline.yml")])
    assert code == 0


def test_validate_contract_cli(capsys):
    assert main(["validate-contract", "--contract", str(CONTRACT)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["oracle_conflicts"] == [] and out["problems"] == []


def test_validate_contract_oracle_conflict_exit(contract_copy, capsys):
    path, refreeze = contract_copy
    lab = path.parent / "expected" / "labels.json"
    data = j(lab)
    data["rules"]["R12"]["match"].append("E046")
    lab.write_text(json.dumps(data), encoding="utf-8")
    refreeze()
    assert main(["validate-contract", "--contract", str(path)]) == EXIT["oracle_conflict"]


def test_oracle_conflict_stops_before_execution(contract_copy, tmp_path):
    path, refreeze = contract_copy
    lab = path.parent / "expected" / "labels.json"
    data = j(lab)
    data["rules"]["R12"]["match"].append("E046")
    lab.write_text(json.dumps(data), encoding="utf-8")
    refreeze()
    out = tmp_path / "stopped"
    assert main(["run", "--contract", str(path), "--out", str(out)]) == EXIT["oracle_conflict"]
    m = j(out / "manifest.json")
    assert m["completion"] == "stopped_before_execution" and not (out / "queries").exists()
    assert main(["verify", str(out)]) == EXIT["oracle_conflict"]


@pytest.mark.parametrize("args", [["validate-contract", "--contract", "missing.json"], ["verify", "no-such-dir"]])
def test_missing_inputs(args):
    assert main(args) in (EXIT["input_error"], EXIT["invalid_evidence"])
