import pytest

from p19sre.outcomes import InputError, Unsupported
from p19sre.reference.condition import parse, render
from p19sre.reference.model import decide, fold
from p19sre.reference.rules import from_document, load_rule

SRC = {"product": "windows", "category": "process_creation"}


def rule(detection):
    doc = {"title": "t", "id": "11111111-2222-4333-8444-555555555555", "status": "test",
           "logsource": dict(SRC), "detection": detection}
    return from_document(doc, BOUNDS)


def ev(fields, src=SRC):
    return {"event_id": "T1", "source": dict(src), "fields": fields}


BOUNDS = {"max_condition_tokens": 64, "max_condition_depth": 16, "max_yaml_depth": 16, "max_yaml_aliases": 16,
          "max_yaml_nodes": 4000, "max_file_bytes": 65536}


def test_model_agrees_with_every_hand_label(ctx):
    for rid, r in ctx["rules"].items():
        match = set(ctx["labels"]["rules"][rid]["match"])
        for _, rec in ctx["base"] + ctx["boundary"]:
            assert decide(r["ir"], rec) == (rec["event_id"] in match), (rid, rec["event_id"])


def test_precedence_not_and_or():
    r = rule({"a": {"EventID": 1}, "b": {"EventID": 2}, "c": {"User": "x"}, "condition": "a or b and c"})
    assert r["condition"] == ("or", [("sel", "a"), ("and", [("sel", "b"), ("sel", "c")])])
    assert decide(r, ev({"EventID": 1}))
    assert not decide(r, ev({"EventID": 2}))
    assert decide(r, ev({"EventID": 2, "User": "X"}))
    g = rule({"a": {"EventID": 1}, "b": {"EventID": 2}, "c": {"User": "x"}, "condition": "(a or b) and c"})
    assert not decide(g, ev({"EventID": 1}))
    n = rule({"a": {"EventID": 1}, "b": {"User": "x"}, "condition": "not a and b"})
    assert n["condition"] == ("and", [("not", ("sel", "a")), ("sel", "b")])


def test_null_and_negation_are_two_valued():
    r = rule({"s": {"EventID": 1}, "f": {"User": "LAB\\allowlisted"}, "condition": "s and not f"})
    assert decide(r, ev({"EventID": 1}))
    assert decide(r, ev({"EventID": 1, "User": None}))
    assert not decide(r, ev({"EventID": 1, "User": "lab\\ALLOWLISTED"}))
    nul = rule({"s": {"User": None}, "condition": "s"})
    assert decide(nul, ev({})) and decide(nul, ev({"User": None}))
    assert not decide(nul, ev({"User": ""}))
    empty = rule({"s": {"User": ""}, "condition": "s"})
    assert decide(empty, ev({"User": ""})) and not decide(empty, ev({"User": None})) and not decide(empty, ev({}))


def test_source_gate_and_typed_integers():
    r = rule({"s": {"EventID": 1}, "condition": "s"})
    assert decide(r, ev({"EventID": 1}))
    assert not decide(r, ev({"EventID": 1}, {"product": "linux", "category": "process_creation"}))
    assert not decide(r, ev({"EventID": 2}))


def test_modifiers_and_ascii_fold():
    r = rule({"s": {"CommandLine|contains|all": ["--a", "--b"]}, "condition": "s"})
    assert decide(r, ev({"CommandLine": "x --B --A"}))
    assert not decide(r, ev({"CommandLine": "x --a"}))
    assert fold("\u00c9ABC") == "\u00c9abc"
    s = rule({"s": {"Image|startswith": "C:\\Lab\\", "Image|endswith": "\\p.exe"}, "condition": "s"})
    assert decide(s, ev({"Image": "c:\\lab\\x\\P.EXE"}))
    assert not decide(s, ev({"Image": "C:\\Labs\\p.exe"}))


def test_all_of_expands_by_prefix_only():
    r = rule({"selection_a": {"EventID": 1}, "selection_b": {"User": "u"}, "other": {"User": "zzz"},
              "condition": "all of selection_*"})
    assert r["condition"] == ("and", [("sel", "selection_a"), ("sel", "selection_b")])
    assert render(r["condition"]) == "selection_a and selection_b"


@pytest.mark.parametrize("cond,reason", [
    ("a and", "bad_condition"), ("(a", "bad_condition"), ("a b", "bad_condition"), ("missing", "undefined_selection"),
    ("all of nothing_*", "undefined_selection"), ("a & b", "bad_condition"), ("", "bad_condition"),
])
def test_bad_conditions(cond, reason):
    with pytest.raises(InputError) as e:
        parse(cond, ["a", "b"], BOUNDS)
    assert e.value.reason == reason


@pytest.mark.parametrize("cond,construct", [("1 of a*", "quantifier"), ("all of them", "quantifier"), ("a | count() > 1", "aggregation")])
def test_unsupported_conditions(cond, construct):
    with pytest.raises(Unsupported) as e:
        parse(cond, ["a", "b"], BOUNDS)
    assert e.value.construct == construct


def test_condition_depth_bound():
    with pytest.raises(InputError):
        parse("(" * 20 + "a" + ")" * 20, ["a"], BOUNDS)


@pytest.mark.parametrize("detection,construct", [
    ({"s": {"Image|re": "x"}, "condition": "s"}, "modifier:re"),
    ({"s": {"Image|contains|cased": "x"}, "condition": "s"}, "modifier:cased"),
    ({"s": {"Image|startswith|endswith": "x"}, "condition": "s"}, "modifier_combination"),
    ({"s": {"Image": "C:\\*.exe"}, "condition": "s"}, "wildcard_pattern"),
    ({"s": {"Image": "C:\\\\x"}, "condition": "s"}, "escape_sequence"),
    ({"s": {"Image": "pr\u00f8be"}, "condition": "s"}, "non_ascii_literal"),
    ({"s": {"EventID": "1"}, "condition": "s"}, "value_type"),
    ({"s": {"EventID": True}, "condition": "s"}, "value_type"),
    ({"s": {"Image": 5}, "condition": "s"}, "value_type"),
    ({"s": {"CommandLine|contains|all": ["one"]}, "condition": "s"}, "all_needs_two_values"),
    ({"s": {"User": [None, "x"]}, "condition": "s"}, "null_form"),
    ({"s": {"Hashes": "x"}, "condition": "s"}, "unmapped_field"),
    ({"s": [{"Image": "x"}], "condition": "s"}, "list_of_maps"),
    ({"s": ["keyword"], "condition": "s"}, "keyword_search"),
    ({"s": {"Image": "x"}, "condition": ["s"]}, "condition_list"),
])
def test_unsupported_rule_parts(detection, construct):
    with pytest.raises(Unsupported) as e:
        rule(detection)
    assert e.value.construct == construct


def test_other_logsource_is_unsupported():
    doc = {"title": "t", "id": "11111111-2222-4333-8444-555555555555", "status": "test",
           "logsource": {"product": "linux", "category": "process_creation"}, "detection": {"s": {"EventID": 1}, "condition": "s"}}
    with pytest.raises(Unsupported) as e:
        from_document(doc, BOUNDS)
    assert e.value.construct == "logsource"


def test_yaml_loader_rejects_duplicates_tags_and_bombs():
    with pytest.raises(InputError) as e:
        load_rule(b"a: 1\na: 2\n", BOUNDS)
    assert e.value.reason == "duplicate_key"
    with pytest.raises(InputError) as e:
        load_rule(b"a: !!python/name:os.system x\n", BOUNDS)
    assert e.value.reason == "yaml_tag"
    bomb = b"a: &a [x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
    with pytest.raises(InputError) as e:
        load_rule(bomb, BOUNDS)
    assert e.value.reason == "yaml_alias_limit"
    with pytest.raises(InputError) as e:
        load_rule(b"x" * 70000, BOUNDS)
    assert e.value.reason == "too_large"
    with pytest.raises(InputError) as e:
        load_rule(b"a: [" * 20 + b"1" + b"]" * 20 + b"\n", BOUNDS)
    assert e.value.reason == "yaml_too_deep"
    with pytest.raises(InputError) as e:
        load_rule(b"a: 1\n---\nb: 2\n", BOUNDS)
    assert e.value.reason == "malformed_yaml"
    with pytest.raises(InputError) as e:
        load_rule(b"<<: {a: 1}\n", BOUNDS)
    assert e.value.reason == "yaml_tag"
