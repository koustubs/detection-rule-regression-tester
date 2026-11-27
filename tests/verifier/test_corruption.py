import json
import shutil
import sqlite3
from contextlib import closing

import pytest

from p19sre.evidence import write_checksums
from p19sre.jsonio import dumps, sha256
from p19sre.outcomes import EXIT
from p19sre.verify import verify


@pytest.fixture
def bundles(campaign, tmp_path):
    for name in ("principal", "recheck"):
        shutil.copytree(campaign["dir"] / name, tmp_path / name)
    return tmp_path


def load(p):
    return json.loads(p.read_text("utf-8"))


def save(p, obj):
    p.write_bytes(dumps(obj).encode())


def rewrite_record(d, name, fn):
    p = d / "queries" / name
    rec = load(p)
    fn(rec)
    save(p, rec)


def expect_invalid(d, needle):
    write_checksums(d)
    code, rep = verify(d)
    assert code == EXIT["invalid_evidence"], rep
    assert any(needle in x for x in rep["problems"]), rep["problems"]


def test_clean_copies_verify(bundles):
    for name in ("principal", "recheck"):
        code, rep = verify(bundles / name)
        assert code == 0, rep


def test_checksum_tamper_without_refresh(bundles):
    d = bundles / "principal"
    (d / "queries" / "R01__baseline.sql").write_text("SELECT 1", encoding="utf-8")
    code, rep = verify(d)
    assert code == EXIT["invalid_evidence"] and any("checksum mismatch" in x for x in rep["problems"])


def test_removed_query_result(bundles):
    d = bundles / "principal"
    (d / "queries" / "R05__baseline.json").unlink()
    expect_invalid(d, "missing query record R05__baseline.json")


def test_duplicated_evaluation(bundles):
    d = bundles / "principal"
    shutil.copy(d / "queries" / "R05__baseline.json", d / "queries" / "R05__baseline_again.json")
    expect_invalid(d, "unexpected query record R05__baseline_again.json")


def test_duplicate_returned_row(bundles):
    d = bundles / "principal"
    rewrite_record(d, "R05__baseline.json", lambda r: r["execution"]["returned_ids"].append(r["execution"]["returned_ids"][0]))
    expect_invalid(d, "does not follow from the evidence")


def test_parent_data_swapped_into_image_column(bundles):
    d = bundles / "principal"
    with closing(sqlite3.connect(d / "ingestion" / "events.sqlite")) as c:
        c.execute("UPDATE events SET image = parent_image WHERE event_id = 'E013'")
        c.commit()
    expect_invalid(d, "database: value mismatch E013")


def test_changed_observed_event_id(bundles):
    d = bundles / "principal"

    def swap(r):
        ids = r["execution"]["returned_ids"]
        ids[ids.index("E001")] = "E003"
    rewrite_record(d, "R02__baseline.json", swap)
    expect_invalid(d, "stored result sets differ")


def test_altered_expected_set(bundles):
    d = bundles / "principal"
    sets = load(d / "comparison" / "sets.json")
    sets["R01"]["baseline"]["expected"].remove("E002")
    save(d / "comparison" / "sets.json", sets)
    expect_invalid(d, "stored result sets differ")


def test_omitted_variant(bundles):
    d = bundles / "principal"
    p = d / "inputs" / "variants.jsonl"
    lines = p.read_bytes().split(b"\n")
    p.write_bytes(b"\n".join(lines[:5] + lines[6:]))
    expect_invalid(d, "retained variants do not match")


def test_misbound_pipeline(bundles):
    d = bundles / "principal"
    seeded = load(d / "queries" / "R01__seeded_mapping_fault.json")["pipeline_sha256"]
    rewrite_record(d, "R01__baseline.json", lambda r: r.update(pipeline_sha256=seeded))
    expect_invalid(d, "R01__baseline: pipeline binding")


def test_swapped_query_text(bundles):
    d = bundles / "principal"
    q = d / "queries"
    a, b = (q / "R02__baseline.sql").read_bytes(), (q / "R02__seeded_mapping_fault.sql").read_bytes()
    (q / "R02__baseline.sql").write_bytes(b)
    (q / "R02__seeded_mapping_fault.sql").write_bytes(a)
    expect_invalid(d, "sql file missing or does not match its hash")


def test_sql_error_relabelled_as_zero_matches(bundles):
    d = bundles / "principal"

    def relabel(r):
        r["execution"].update(returned_ids=[], error="OperationalError: no such column: image")
    rewrite_record(d, "R03__baseline.json", relabel)
    expect_invalid(d, "R03__baseline: ok status without a clean execution record")


def test_sql_error_relabelled_cleanly_still_fails(bundles):
    d = bundles / "principal"
    rewrite_record(d, "R03__baseline.json", lambda r: r["execution"].update(returned_ids=[]))
    expect_invalid(d, "does not follow from the evidence")


def test_unsupported_rule_marked_passed(bundles):
    d = bundles / "principal"
    rec = load(d / "queries" / "R01__baseline.json")
    rec.update(rule="U01", rule_path="fixtures/rules/unsupported/U01_re.yml")
    save(d / "queries" / "U01__baseline.json", rec)
    controls = load(d / "checks" / "controls.json")
    controls[0]["observed"] = {"status": "supported"}
    save(d / "checks" / "controls.json", controls)
    write_checksums(d)
    code, rep = verify(d)
    assert code == EXIT["invalid_evidence"]
    assert any("unexpected query record U01__baseline.json" in x for x in rep["problems"])
    assert any("stored control diagnoses differ" in x for x in rep["problems"])


def test_forged_recheck_agreement(bundles):
    r = bundles / "recheck"
    agree = load(r / "recheck" / "agreement.json")
    agree["principal_run_id"] = "principal-20260101T000000Z-00000000"
    save(r / "recheck" / "agreement.json", agree)
    expect_invalid(r, "stored recheck agreement differs")


def test_recheck_pointing_at_itself(bundles):
    r = bundles / "recheck"
    m = load(r / "manifest.json")
    m["rechecks"]["dir"] = "recheck"
    save(r / "manifest.json", m)
    expect_invalid(r, "recheck points at itself")


def test_recheck_pointing_outside_its_folder(bundles):
    r = bundles / "recheck"
    m = load(r / "manifest.json")
    m["rechecks"]["dir"] = "../principal"
    save(r / "manifest.json", m)
    expect_invalid(r, "recheck does not name a principal folder")


def test_hidden_extra_database_row(bundles):
    d = bundles / "principal"
    with closing(sqlite3.connect(d / "ingestion" / "events.sqlite")) as c:
        c.execute("INSERT INTO events (event_id, source_product, source_category, image) VALUES ('E999', 'windows', 'process_creation', 'C:\\Lab\\probe.exe')")
        c.commit()
    expect_invalid(d, "database: unexpected row E999")


def test_empty_inventory_does_not_pass(bundles):
    d = bundles / "principal"
    inv = load(d / "inputs" / "inventory.json")
    inv["events"] = []
    save(d / "inputs" / "inventory.json", inv)
    m = load(d / "manifest.json")
    m["counts"] = {k: 0 for k in m["counts"]}
    save(d / "manifest.json", m)
    write_checksums(d)
    code, rep = verify(d)
    assert code == EXIT["invalid_evidence"]
    assert any("inventory does not match" in x for x in rep["problems"])
    assert any("manifest counts do not match" in x for x in rep["problems"])


def test_claimed_pass_on_a_failing_summary(bundles):
    d = bundles / "principal"
    s = load(d / "comparison" / "summary.json")
    s["seeded_control"]["exact"] = False
    save(d / "comparison" / "summary.json", s)
    expect_invalid(d, "stored summary differs")


def test_reduced_bundle_tamper(campaign, tmp_path):
    shutil.copytree(campaign["dir"] / "principal", tmp_path / "principal")
    shutil.copytree(campaign["dir"] / "reduced-false-negative", tmp_path / "red")
    d = tmp_path / "red"
    assert verify(d)[0] == 0
    rep = load(d / "replay.json")
    rep["observed"]["seeded"] = rep["observed"]["baseline"]
    save(d / "replay.json", rep)
    expect_invalid(d, "replay does not show the direction")
