"""Render and compare synthetic aggregate counters offline."""

import argparse
import json
import os
import stat
import sys
from pathlib import Path

MAX_BYTES = 16_384
PROFILE_ORDER = ("baseline", "diagnostic_control", "corrected")
FIELDS = (
    "executions_completed",
    "executions_total",
    "decisions_evaluated",
    "decisions_total",
    "pass",
    "expected_seeded_fn",
    "expected_seeded_fp",
    "unexpected_missing",
    "unexpected_extra",
    "not_evaluated",
)
RUNS = ("principal", "recheck")


def dumps(obj):
    """Original passive JSON formatting from the P19 snapshot."""
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def _unique_keys(pairs):
    obj = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("duplicate JSON key")
        obj[name] = value
    return obj


def _read_fixture(path):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as fixture:
        if not stat.S_ISREG(os.fstat(fixture.fileno()).st_mode):
            raise ValueError("fixture must be a regular file")
        data = fixture.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("fixture exceeds byte limit")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)


def _check(fixture):
    if type(fixture) is not dict or set(fixture) != {"schema", *RUNS}:
        raise ValueError("expected the synthetic aggregate schema")
    if fixture["schema"] != "p19-synthetic-aggregate-v1":
        raise ValueError("only synthetic aggregate fixtures are accepted")
    for run in RUNS:
        table = fixture[run]
        if type(table) is not dict or set(table) != set(PROFILE_ORDER):
            raise ValueError("fixture must contain exactly three named profiles")
        for profile in PROFILE_ORDER:
            row = table[profile]
            if type(row) is not dict or set(row) != set(FIELDS):
                raise ValueError("unexpected aggregate fields")
            if any(type(v) is not int or v < 0 or v > 1_000_000 for v in row.values()):
                raise ValueError("counters must be integers between zero and one million")
            if row["executions_completed"] > row["executions_total"]:
                raise ValueError("completed executions exceed scheduled executions")
            if row["decisions_evaluated"] + row["not_evaluated"] != row["decisions_total"]:
                raise ValueError("decision totals do not reconcile")
            if sum(row[k] for k in FIELDS[4:-1]) != row["decisions_evaluated"]:
                raise ValueError("outcome totals do not reconcile")


def _render_table(prof):
    """Passive table formatting adapted from the P19 report, not its verifier."""
    lines = [
        "| Profile | Queries done | Decisions | Pass | Expected false negatives | Expected false positives | Unexpected missing | Unexpected extra | Not evaluated |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in PROFILE_ORDER:
        s = prof[p]
        lines.append(f"| {p} | {s['executions_completed']}/{s['executions_total']} | {s['decisions_evaluated']}/{s['decisions_total']} | "
                     f"{s['pass']} | {s['expected_seeded_fn']} | {s['expected_seeded_fp']} | {s['unexpected_missing']} | "
                     f"{s['unexpected_extra']} | {s['not_evaluated']} |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render or compare explicitly synthetic aggregate counters.")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args(argv)
    try:
        fixture = _read_fixture(args.fixture)
        _check(fixture)
    except (OSError, ValueError, RecursionError):
        print("error: cannot read a valid synthetic aggregate fixture", file=sys.stderr)
        return 2
    differing = [p for p in PROFILE_ORDER if fixture["principal"][p] != fixture["recheck"][p]]
    if args.format == "json":
        print(dumps({"synthetic": True, "agreed": not differing, "differing_profiles": differing,
                     "principal": fixture["principal"], "recheck": fixture["recheck"]}), end="")
    else:
        print("# Synthetic aggregate report\n\nThese fixtures are invented, not measured project evidence.")
        for run in RUNS:
            print(f"\n## {run.title()}\n\n{_render_table(fixture[run])}")
        print(f"\nAggregate recheck: {'differs for ' + ', '.join(differing) if differing else 'agrees'}.")
    return 1 if differing else 0


if __name__ == "__main__":
    raise SystemExit(main())
