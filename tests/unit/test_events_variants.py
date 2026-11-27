import json

import pytest

from p19sre.events import parse_jsonl, project, validate
from p19sre.outcomes import InputError
from p19sre.reference.model import decide
from p19sre.variants import generate, t03, t03_applies

OK = {"event_id": "E1", "source": {"product": "windows", "category": "process_creation"},
      "fields": {"EventID": 1, "Image": "C:\\Lab\\probe.exe"}}


def with_(**kw):
    rec = json.loads(json.dumps(OK))
    for k, v in kw.items():
        rec["fields"][k] = v
    return rec


@pytest.mark.parametrize("value", [True, False, "1", 1.0, [1], {"a": 1}])
def test_event_code_types_are_strict(bounds, value):
    with pytest.raises(InputError) as e:
        validate(with_(EventID=value), bounds)
    assert e.value.reason == "bad_type"


def test_event_validation_reasons(bounds):
    cases = [
        (with_(Image=["x"]), "bad_type"),
        (with_(CommandLine="caf\u00e9"), "non_ascii"),
        (with_(CommandLine="a\tb"), "non_ascii"),
        (with_(Hashes="x"), "unknown_field"),
        (with_(EventID=70000), "out_of_range"),
        (with_(Image="x" * 600), "too_long"),
        (dict(OK, event_id="E 1"), "bad_event_id"),
        (dict(OK, source={"product": "Windows", "category": "process_creation"}), "bad_source"),
        (dict(OK, source={"product": "windows"}), "bad_source"),
        (dict(OK, extra=1), "unknown_key"),
        (dict(OK, noise={"meta": {"a": 1}}), "bad_noise"),
        (dict(OK, noise={f"k{i}": i for i in range(9)}), "bad_noise"),
        ({k: v for k, v in OK.items() if k != "fields"}, "missing_key"),
    ]
    for rec, reason in cases:
        with pytest.raises(InputError) as e:
            validate(rec, bounds)
        assert e.value.reason == reason, rec


def test_projection_groups_missing_and_null_but_keeps_empty(bounds):
    a = project(validate(with_(User=None), bounds))
    b = project(validate(OK, bounds))
    c = project(validate(with_(User=""), bounds))
    assert a["user_name"] is None and b["user_name"] is None
    assert c["user_name"] == ""
    assert a["event_code"] == 1 and type(a["event_code"]) is int


def test_jsonl_parsing_rules(bounds):
    line = json.dumps(OK).encode()
    assert len(parse_jsonl(line + b"\n", bounds)) == 1
    for data, reason in [(line, "truncated"), (line + b"\n" + line + b"\n", "duplicate_event_id"),
                         (b"\n" + line + b"\n", "blank_line"), (line[:-5] + b"\n", "malformed_json"),
                         (b'{"event_id": "a", "event_id": "b"}\n', "duplicate_key"), (b"[1, NaN]\n", "bad_number")]:
        with pytest.raises(InputError) as e:
            parse_jsonl(data, bounds)
        assert e.value.reason == reason


def test_invalid_event_controls_match_expectations(ctx):
    from p19sre.contract import run_controls
    results = run_controls(ctx)
    assert all(r["ok"] for r in results), [r for r in results if not r["ok"]]
    assert {r["suite"] for r in results} == {"unsupported_rules", "invalid_rules", "invalid_events"}


def test_t01_changes_bytes_not_values(ctx):
    made, _ = generate(ctx["base"], ctx["transforms"], ctx["bounds"])
    base = {r["event_id"]: (line, r) for line, r in ctx["base"]}
    for v in made:
        if v["transform"] != "T01":
            continue
        line, rec = base[v["base"]]
        assert v["raw"] != line
        assert {k: x for k, x in v["rec"].items() if k != "event_id"} == {k: x for k, x in rec.items() if k != "event_id"}
        assert list(v["rec"]) == list(reversed(list(rec)))


def test_t02_only_touches_noise(ctx):
    made, _ = generate(ctx["base"], ctx["transforms"], ctx["bounds"])
    base = {r["event_id"]: r for _, r in ctx["base"]}
    for v in (m for m in made if m["transform"] == "T02"):
        b = base[v["base"]]
        assert v["rec"]["fields"] == b["fields"] and v["rec"]["source"] == b["source"]
        assert set(ctx["transforms"]["T02"]["noise"]) <= set(v["rec"]["noise"])
        assert project(v["rec"]) == dict(project(b), event_id=v["event_id"])


def test_t03_applicability_and_scope(ctx):
    cfg = ctx["transforms"]["T03"]
    rec = {"event_id": "E1", "source": {"product": "windows", "category": "process_creation"},
           "fields": {"EventID": 1, "Image": "C:\\Lab\\a.exe", "User": ""}}
    out = t03(rec, cfg)
    assert out["fields"]["Image"] == "c:\\lAB\\A.EXE" and out["fields"]["User"] == "" and out["fields"]["EventID"] == 1
    assert out["source"] == rec["source"] and out["event_id"] == rec["event_id"]
    assert not t03_applies({"fields": {"EventID": 1, "User": "  "}})
    assert not t03_applies({"fields": {"Image": "\\123\\"}})


def test_variants_keep_every_decision(ctx):
    base = {r["event_id"]: r for _, r in ctx["base"]}
    reads_as = ctx["seeded_delta"]["reads_as"]
    for v in ctx["variants"]:
        for r in ctx["rules"].values():
            b = base[v["base"]]
            assert decide(r["ir"], v["rec"]) == decide(r["ir"], b)
            assert decide(r["ir"], v["rec"], reads_as) == decide(r["ir"], b, reads_as)


def test_boundary_edits_change_the_declared_rules(ctx):
    events = {r["event_id"]: r for _, r in ctx["base"] + ctx["boundary"]}
    for e in ctx["transforms"]["boundary_edits"]:
        changed = sorted(rid for rid, r in ctx["rules"].items()
                         if decide(r["ir"], events[e["event_id"]]) != decide(r["ir"], events[e["base"]]))
        assert changed == sorted(e["changes"]) and changed

