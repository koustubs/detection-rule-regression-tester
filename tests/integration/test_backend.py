import socket
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from p19sre.backend import build, execute, open_readonly, probes
from p19sre.convert import convert
from p19sre.events import project, validate
from p19sre.outcomes import InputError
from p19sre.worker import Worker

ROOT = Path(__file__).resolve().parents[2]

OPTIONS = {"table": "events", "collate_nocase": False}


def profile(name):
    return (ROOT / "experiments" / "profiles" / f"{name}.yml").read_text("utf-8")


def db_for(tmp_path, ctx, ids=None):
    recs = [r for _, r in ctx["base"] + ctx["boundary"] if ids is None or r["event_id"] in ids]
    path = tmp_path / "events.sqlite"
    build(path, [project(r) for r in recs])
    return path, recs


def run_sql(ctx, rid, prof, db):
    conv = convert(ctx["rules"][rid]["text"], profile(prof), OPTIONS, ctx["bounds"]["max_sql_bytes"])
    assert conv["status"] == "ok", conv
    ex = execute(db, conv["sql"], ctx["bounds"])
    assert ex["status"] == "ok", ex
    return conv["sql"], ex["returned_ids"]


def test_every_rule_returns_exactly_the_hand_labelled_ids(tmp_path, ctx):
    db, recs = db_for(tmp_path, ctx)
    for rid in ctx["rules"]:
        _, got = run_sql(ctx, rid, "baseline", db)
        assert sorted(got) == sorted(ctx["labels"]["rules"][rid]["match"]), rid
        assert len(got) == len(set(got))


def test_literal_metacharacters_and_quotes(tmp_path, ctx):
    db, _ = db_for(tmp_path, ctx, {"E025", "E026", "E027", "E028", "E029", "E030", "E031"})
    sql, got = run_sql(ctx, "R04", "baseline", db)
    assert "\\%stage\\_1" in sql
    assert sorted(got) == ["E025", "E026", "E030", "E031"]
    rule = ctx["rules"]["R09"]["text"].replace("LAB\\allowlisted", "LAB\\o''brien")
    conv = convert(rule, profile("baseline"), OPTIONS, 8192)
    assert conv["status"] == "ok" and "o''brien" in conv["sql"]
    path = tmp_path / "q.sqlite"
    recs = [r for _, r in ctx["base"] if r["event_id"] in ("E051", "E045")]
    build(path, [project(r) for r in recs])
    assert execute(path, conv["sql"], ctx["bounds"])["returned_ids"] == ["E045"]


def test_stored_types_follow_the_projection(tmp_path, ctx):
    db, recs = db_for(tmp_path, ctx)
    with closing(sqlite3.connect(db)) as c:
        rows = dict(c.execute("SELECT event_id, typeof(event_code) || '/' || typeof(user_name) FROM events"))
    assert rows["E001"] == "integer/text"
    assert rows["E020"] == "null/null"
    assert rows["E044"] == "integer/null"
    assert rows["E046"] == "integer/text"


def test_build_rejects_bad_projection(tmp_path, ctx, bounds):
    rec = validate({"event_id": "A1", "source": {"product": "windows", "category": "process_creation"},
                    "fields": {"EventID": 1}}, bounds)
    p = project(rec)
    path = tmp_path / "x.sqlite"
    with pytest.raises(sqlite3.IntegrityError):
        build(path, [p, p])
    assert not path.exists()
    bad = dict(p, event_code="1")
    with pytest.raises(InputError) as e:
        build(path, [bad])
    assert e.value.reason == "ingestion_check_failed" and not path.exists()
    build(path, [p])
    with pytest.raises(InputError) as e:
        build(path, [p])
    assert e.value.reason == "database_exists"


@pytest.mark.parametrize("sql", [
    "INSERT INTO events (event_id, source_product, source_category) VALUES ('x', 'a', 'b')",
    "DELETE FROM events",
    "ATTACH DATABASE ':memory:' AS other",
    "PRAGMA writable_schema=ON",
    "SELECT load_extension('x')",
    "SELECT * FROM sqlite_master",
    "SELECT * FROM events WHERE upper(image) = 'X'",
    "SELECT 1; SELECT 2",
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT * FROM c",
])
def test_read_only_execution_denies_everything_else(tmp_path, ctx, sql):
    db, _ = db_for(tmp_path, ctx, {"E001"})
    res = execute(db, sql, ctx["bounds"])
    assert res["status"] == "execution_error" and res["returned_ids"] is None
    with closing(sqlite3.connect(db)) as c:
        assert c.execute("SELECT count(*) FROM events").fetchone()[0] == 1


def test_read_only_connection_cannot_write_even_without_authorizer(tmp_path, ctx):
    db, _ = db_for(tmp_path, ctx, {"E001"})
    with closing(open_readonly(db)) as c:
        c.set_authorizer(None)
        with pytest.raises(sqlite3.OperationalError):
            c.execute("DELETE FROM events")


def test_result_shape_and_progress_budget(tmp_path, ctx):
    db, _ = db_for(tmp_path, ctx)
    shaped = execute(db, "SELECT event_id FROM events", ctx["bounds"])
    assert shaped["status"] == "execution_error" and "columns" in shaped["error"]
    tight = dict(ctx["bounds"], progress_budget_calls=1, progress_interval_ops=1)
    sql = convert(ctx["rules"]["R03"]["text"], profile("baseline"), OPTIONS, 8192)["sql"]
    res = execute(db, sql, tight)
    assert res["status"] == "incomplete" and res["returned_ids"] is None


def test_profiles_do_not_leak_between_conversions(ctx):
    rule = ctx["rules"]["R02"]["text"]
    fresh = convert(rule, profile("baseline"), OPTIONS, 8192)["sql"]
    seq = [convert(rule, profile(p), OPTIONS, 8192)["sql"] for p in ("seeded_mapping_fault", "baseline", "seeded_mapping_fault", "corrected")]
    assert seq[1] == fresh == seq[3]
    assert "parent_image" in seq[0] and seq[0] == seq[2]
    with Worker(120) as w:
        out = [w.run({"rule_text": rule, "pipeline_text": profile(p), "options": OPTIONS, "bounds": ctx["bounds"], "db": None}, 60)
               for p in ("seeded_mapping_fault", "baseline")]
    assert out[1]["conversion"]["sql"] == fresh


def test_conversion_needs_no_network(ctx, monkeypatch):
    def refuse(*a, **k):
        raise OSError("network blocked in test")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    for rid in ctx["rules"]:
        assert convert(ctx["rules"][rid]["text"], profile("baseline"), OPTIONS, 8192)["status"] == "ok"


def test_noise_never_reaches_a_query(ctx):
    for rid in ctx["rules"]:
        sql = convert(ctx["rules"][rid]["text"], profile("baseline"), OPTIONS, 8192)["sql"]
        assert "noise" not in sql and "collector" not in sql and "batch" not in sql


def test_converter_guards_catch_what_the_capability_check_would(ctx):
    u8 = (ROOT / "fixtures/rules/unsupported/U08_unmapped_field.yml").read_text("utf-8")
    res = convert(u8, profile("baseline"), OPTIONS, 8192)
    assert res["status"] == "conversion_error" and res["sql"] is None
    linux = ctx["rules"]["R02"]["text"].replace("product: windows", "product: linux")
    assert convert(linux, profile("baseline"), OPTIONS, 8192)["status"] == "conversion_error"


def test_probes_all_hold():
    results, options = probes()
    assert all(p["ok"] for p in results), [p for p in results if not p["ok"]]
    assert options
