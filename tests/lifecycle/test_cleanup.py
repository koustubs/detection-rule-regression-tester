import json

import pytest

import p19sre.campaign as campaign_mod
import p19sre.evidence as evidence_mod
from p19sre.campaign import run_campaign
from p19sre.cli import main
from p19sre.evidence import Bundle
from p19sre.outcomes import EXIT
from p19sre.worker import Worker


def test_bundle_abort_removes_only_its_partial_dir(tmp_path):
    keep = tmp_path / "keep.txt"
    keep.write_text("x")
    with pytest.raises(RuntimeError, match="boom"):
        with Bundle(tmp_path / "run") as b:
            b.write_text("a.txt", "a")
            raise RuntimeError("boom")
    assert not (tmp_path / "run.partial").exists() and not (tmp_path / "run").exists()
    assert keep.exists()


def test_cleanup_failure_keeps_the_first_error(tmp_path, monkeypatch):
    def broken(path):
        raise PermissionError("locked")
    monkeypatch.setattr(evidence_mod.shutil, "rmtree", broken)
    with pytest.raises(RuntimeError, match="boom") as e:
        with Bundle(tmp_path / "run"):
            raise RuntimeError("boom")
    assert any("cleanup" in n and "locked" in n for n in e.value.__notes__)


def test_failure_mid_campaign_leaves_nothing_behind(tmp_path, monkeypatch, ctx):
    def explode(path, projections):
        raise OSError("disk full")
    monkeypatch.setattr(campaign_mod, "build", explode)
    with pytest.raises(OSError, match="disk full"):
        run_campaign(ctx["path"], tmp_path / "run")
    assert list(tmp_path.iterdir()) == []


def test_worker_timeout_is_killed_and_reaped(ctx):
    task = {"rule_text": ctx["rules"]["R01"]["text"], "pipeline_text": ctx["profiles"]["baseline"]["text"],
            "options": {"table": "events"}, "bounds": ctx["bounds"], "db": None}
    w = Worker(0)
    try:
        assert w.run(task, 0.01) == {"timeout": True}
        assert w.killed == 1 and w.proc is None
        w.start_timeout = 120
        assert w.run(task, 60)["conversion"]["status"] == "ok"
        assert w.started == 2
    finally:
        assert w.close() is True
    assert w.proc is None


def test_worker_survives_external_kill_and_bad_input(ctx):
    task = {"rule_text": ctx["rules"]["R01"]["text"], "pipeline_text": ctx["profiles"]["baseline"]["text"],
            "options": {"table": "events"}, "bounds": ctx["bounds"], "db": None}
    with Worker(120) as w:
        bad = w.run(dict(task, rule_text="title: [unclosed"), 60)
        assert bad["conversion"]["status"] == "conversion_error" and bad["execution"] is None
        proc = w.proc
        proc.kill()
        proc.join(10)
        assert w.run(task, 60)["conversion"]["status"] == "ok"
        assert w.started == 2
    assert not proc.is_alive() and w.proc is None


def test_incomplete_queries_are_not_nonmatches(contract_copy, tmp_path):
    path, refreeze = contract_copy
    bounds_path = path.parent / "bounds.json"
    b = json.loads(bounds_path.read_text("utf-8"))
    b.update(progress_budget_calls=1, progress_interval_ops=1)
    bounds_path.write_text(json.dumps(b, indent=1), encoding="utf-8")
    refreeze()
    out = tmp_path / "slow"
    assert main(["run", "--contract", str(path), "--out", str(out)]) == EXIT["incomplete"]
    s = json.loads((out / "comparison" / "summary.json").read_text("utf-8"))["profiles"]["baseline"]
    assert s["executions_completed"] == 0 and s["pass"] == 0 and s["not_evaluated"] == s["decisions_total"]
    assert main(["verify", str(out)]) == EXIT["incomplete"]


def test_existing_partial_dir_blocks_a_run(tmp_path, ctx):
    (tmp_path / "run.partial").mkdir()
    (tmp_path / "run.partial" / "someone_elses.txt").write_text("keep")
    assert main(["run", "--contract", str(ctx["path"]), "--out", str(tmp_path / "run")]) == EXIT["input_error"]
    assert (tmp_path / "run.partial" / "someone_elses.txt").read_text() == "keep"


def test_slice_command(tmp_path):
    assert main(["slice", "--out", str(tmp_path / "slice")]) == 0
    s = json.loads((tmp_path / "slice" / "slice.json").read_text("utf-8"))
    assert s["verdict"] == "pass" and s["seed_changed_result"] and s["corrected_restored"]
