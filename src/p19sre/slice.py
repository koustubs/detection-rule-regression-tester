import json

from .backend import DDL, build
from .events import project, validate
from .evidence import Bundle
from .identity import REPO, run_id, runtime, stamp
from .jsonio import read
from .worker import Worker

EVENTS = [
    {"event_id": "S-POS", "source": {"product": "windows", "category": "process_creation"},
     "fields": {"EventID": 1, "Image": "C:\\Lab\\probe.exe", "ParentImage": "C:\\Lab\\launcher.exe"}},
    {"event_id": "S-NEG", "source": {"product": "windows", "category": "process_creation"},
     "fields": {"EventID": 1, "Image": "C:\\Lab\\other.exe", "ParentImage": "C:\\Lab\\probe.exe"}},
    {"event_id": "S-OUT", "source": {"product": "linux", "category": "process_creation"},
     "fields": {"EventID": 1, "Image": "C:\\Lab\\probe.exe", "ParentImage": "C:\\Lab\\probe.exe"}},
]
EXPECTED = {"baseline": ["S-POS"], "seeded_mapping_fault": ["S-NEG"], "corrected": ["S-POS"]}
OPTIONS = {"table": "events", "collate_nocase": False}


def run_slice(out):
    bounds = read(REPO / "experiments" / "bounds.json", 65536)
    rule_text = (REPO / "fixtures" / "rules" / "R02.yml").read_text("utf-8")
    with Bundle(out) as b:
        started = stamp()
        recs = [validate(e, bounds) for e in EVENTS]
        b.write_text("inputs/R02.yml", rule_text)
        b.write_text("inputs/events.jsonl", "".join(json.dumps(r) + "\n" for r in recs))
        b.write_text("config/ddl.sql", DDL + ";\n")
        ing = build(b.path("events.sqlite"), [project(r) for r in recs])
        b.write_json("ingestion.json", ing)
        results = {}
        with Worker(bounds["worker_start_s"]) as w:
            for profile in EXPECTED:
                pipeline_text = (REPO / "experiments" / "profiles" / f"{profile}.yml").read_text("utf-8")
                b.write_text(f"config/{profile}.yml", pipeline_text)
                res = w.run({"rule_text": rule_text, "pipeline_text": pipeline_text, "options": OPTIONS,
                             "bounds": bounds, "db": str(b.path("events.sqlite"))}, bounds["query_timeout_s"])
                conv, ex = res.get("conversion") or {}, res.get("execution") or {}
                if conv.get("sql") is not None:
                    b.write_text(f"queries/{profile}.sql", conv["sql"])
                got = sorted(ex.get("returned_ids") or [])
                results[profile] = {"conversion": conv, "execution": ex, "expected": EXPECTED[profile],
                                    "observed": got, "agrees": ex.get("status") == "ok" and got == EXPECTED[profile],
                                    "worker": {k: v for k, v in res.items() if k not in ("conversion", "execution")}}
        ok = all(r["agrees"] for r in results.values())
        changed = results["seeded_mapping_fault"]["observed"] != results["baseline"]["observed"]
        b.write_json("slice.json", {
            "run_id": run_id("slice"), "started": started, "finished": stamp(), "runtime": runtime(),
            "converter_options": OPTIONS, "results": results,
            "seed_changed_result": changed, "corrected_restored": results["corrected"]["agrees"],
            "verdict": "pass" if ok and changed else "fail",
        })
        b.finalize()
    return 0 if ok and changed else 7
