import json

import pytest

from p19sre.contract import check_contract, inventory, load_contract, oracle_check
from p19sre.outcomes import InputError


def edit_json(path, fn):
    data = json.loads(path.read_text("utf-8"))
    fn(data)
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")


def test_frozen_contract_is_clean(ctx):
    events = inventory(ctx)
    assert len(ctx["base"]) >= 48
    assert check_contract(ctx) == []
    assert oracle_check(ctx, events) == []
    assert len(events) == len(ctx["base"]) + len(ctx["boundary"]) + len(ctx["variants"])


def test_hash_mismatch_is_refused(contract_copy):
    path, _ = contract_copy
    lab = path.parent / "expected" / "labels.json"
    edit_json(lab, lambda d: d["rules"]["R01"]["match"].remove("E002"))
    with pytest.raises(InputError) as e:
        load_contract(path)
    assert e.value.reason == "contract_hash_mismatch"


def test_flipped_label_is_an_oracle_conflict(contract_copy):
    path, refreeze = contract_copy
    edit_json(path.parent / "expected" / "labels.json", lambda d: d["rules"]["R04"]["match"].append("E028"))
    ctx = load_contract(refreeze())
    conflicts = oracle_check(ctx, inventory(ctx))
    assert {"kind": "label", "rule": "R04", "event": "E028", "manual": True, "model": False} in conflicts


def test_wrong_seeded_prediction_is_caught(contract_copy):
    path, refreeze = contract_copy

    def drop(d):
        d["false_positive"]["R03"].remove("E016")
    edit_json(path.parent / "expected" / "seeded_delta.json", drop)
    ctx = load_contract(refreeze())
    conflicts = oracle_check(ctx, inventory(ctx))
    assert any(c["kind"] == "seeded" and c["rule"] == "R03" and c["event"] == "E016" for c in conflicts)


def test_seeded_profile_may_only_change_the_declared_mapping(contract_copy):
    path, refreeze = contract_copy
    p = path.parent / "profiles" / "seeded_mapping_fault.yml"
    p.write_text(p.read_text("utf-8").replace("User: user_name", "User: command_line"), encoding="utf-8", newline="\n")
    ctx = load_contract(refreeze())
    assert any("seeded mapping changes" in x for x in check_contract(ctx))


def test_coverage_needs_four_witnesses(contract_copy):
    path, refreeze = contract_copy

    def drop(d):
        for eid in ("E038", "E039"):
            d["rules"]["R07"]["witnesses"]["negative"].pop(eid)
    edit_json(path.parent / "expected" / "labels.json", drop)
    ctx = load_contract(refreeze())
    assert "R07 needs 4 negative witnesses" in check_contract(ctx)


def test_duplicate_event_content_is_refused(contract_copy):
    path, refreeze = contract_copy
    base = path.parent.parent / "fixtures" / "events" / "base.jsonl"
    lines = base.read_bytes().split(b"\n")
    dup = json.loads(lines[0])
    dup["event_id"] = "E999"
    base.write_bytes(base.read_bytes() + json.dumps(dup).encode() + b"\n")
    with pytest.raises(InputError) as e:
        load_contract(refreeze())
    assert e.value.reason == "duplicate_content"
