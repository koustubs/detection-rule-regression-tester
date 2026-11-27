from pathlib import Path

import pytest
import yaml

from p19sre import grammar

ROOT = Path(__file__).resolve().parents[2]


def profile(name):
    return yaml.safe_load((ROOT / "experiments" / "profiles" / f"{name}.yml").read_text("utf-8"))


@pytest.mark.parametrize("name", ["baseline", "seeded_mapping_fault", "corrected"])
def test_contract_profiles_are_inside_the_grammar(name):
    assert grammar.problems(profile(name)) == []


def change(fn):
    doc = profile("baseline")
    fn(doc)
    return grammar.problems(doc)


def test_postprocessing_is_refused():
    assert change(lambda d: d.update(postprocessing=[{"type": "simple_template", "template": "{query}"}]))


def test_finalizers_and_vars_are_refused():
    assert change(lambda d: d.update(finalizers=[{"type": "concat"}]))
    assert change(lambda d: d.update(vars={"a": "b"}))


def test_unknown_transformation_type_is_refused():
    assert change(lambda d: d["transformations"].append({"type": "query_expression_placeholders", "expression": "x"}))


def test_template_flag_on_add_condition_is_refused():
    assert change(lambda d: d["transformations"][0].update(template=True))


def test_rule_condition_must_be_logsource():
    assert change(lambda d: d["transformations"][0].update(rule_conditions=[{"type": "include_fields", "fields": ["x"]}]))


def test_mapping_values_must_be_text():
    assert change(lambda d: d["transformations"][3]["mapping"].update(Image=["image", "parent_image"]))


def test_not_a_mapping():
    assert grammar.problems(["x"]) == ["pipeline is not a mapping"]
