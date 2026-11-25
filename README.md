# Detection Rule Regression Tester: runnable reporting subset

This private runnable adaptation preserves the original aggregate formatting and adds a synthetic input schema, counter comparison, and a standalone CLI. It validates three profiles of synthetic counters, renders two aggregate tables, and compares the principal and recheck counters. It does not convert or execute rules, run detector controls, ingest telemetry, or verify a full evidence bundle. The numbers in the included fixture were invented for the demonstration and are not the historical results.

## Run offline

Requires Python 3.11 or later. No packages, services, network access, or hardware are required.

    python3 -I -B p19_report.py fixtures/synthetic-aggregate.json
    python3 -I -B p19_report.py fixtures/synthetic-aggregate.json --format json
    python3 -B -m unittest discover -s tests

Exit status 0 means the counters agree, 1 means at least one profile differs, and 2 means invalid input. Recheck agreement refers to the counters only, not to equivalence of any underlying decisions.

The original project remains a separate, full benchmark. See [transfer manifest](TRANSFER-MANIFEST.md) for the exact subset and provenance.
