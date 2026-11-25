# Detection Rule Regression Tester

This portfolio note summarizes a controlled experiment. I checked whether a small, labeled set of detection rules kept its intended behavior after conversion and execution in SQLite. I used a reference model to compare expected outcomes with actual query results, then repeated the same cases in a fresh database.

| Check | Recorded outcome |
| --- | ---: |
| Rules and eligible fixture events | 12 and 245 |
| Profiles and rule executions per campaign | 3 and 36 |
| Decisions per campaign | 8,820 |
| Baseline decisions matching their labels | 2,940 of 2,940 |
| Corrected decisions matching their labels | 2,940 of 2,940 |
| Deliberate test-control discrepancies | 444 expected, 0 unexpected |
| Input and unsupported-case controls | 34 of 34 expected diagnoses |

The recheck repeated the same cases and agreed. It is not a second set of unique decisions. The observations apply to the labeled fixture corpus, selected rule semantics and measured SQLite environment, not to production telemetry or arbitrary rules. The labels and reference model are not independently authored. This is an aggregate-only write-up, not a runnable or independently reproducible release.
