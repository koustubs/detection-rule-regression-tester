# finished

state on 10 Nov 2026 (IST), after the fixes from the first review. PR open for a second review, not merged.

- repo: https://github.com/koustubs/detection-rule-semantic-regression-engine (private)
- PR: https://github.com/koustubs/detection-rule-semantic-regression-engine/pull/1 (`update` into `main`)
- reviewed head: `02da26b`. measured source after the fixes: `e2d9b43`, source tree sha256 starts
  `62afe670108ed859` (src, fixtures, experiments, pyproject, lock). the results and docs commit comes after it and
  does not change measured code.
- contract v1 is unchanged, sha256 `f5f5893f7c049dfec543d4e49aeafcd82bd8ce735e7ee2279f1ad6e88da067f6`. hand labels
  and the seeded delta are still the ones committed in `3fcc592`, before any final run.

## review findings and what changed

| id | finding | fix | tests |
|---|---|---|---|
| F01 | a returned id outside the inventory did not count, the run could still pass | missing and extra counts now come from the full set differences, unknown ids get an `unknown_id` discrepancy row, non text ids are an execution error | `tests/integration/test_acceptance.py`, including the ghost pipeline from the review and an unknown id next to a known missing one |
| F02 | verify trusted the SQL as long as its own hash matched | verify checks the converter versions, checks the pipeline against the allow list in `grammar.py`, converts the retained rule again and compares with the stored SQL, for campaign records and for original and reduced queries of a reduction | `tests/verifier/test_links.py` (empty select with refreshed hashes, every reduced role, version mismatch, a pipeline outside the allow list never reaches the converter), `tests/unit/test_grammar.py` |
| F03 | a repeated profile overwrote evidence and inflated counts | refused as an input error before any folder, also in the contract `profile_order`; verify refuses repeated names and checks counts, records and profile totals reconcile | `test_acceptance.py`, `test_links.py` |
| F04 | a recheck or reduction verified even when its principal did not | the referenced principal is verified fully first and has to be a complete passing contract run, plain folder name, one level only; recheck and reduce also refuse to start from such a principal | `test_links.py`, four parent corruptions times both children, plus pointing at a recheck, at itself and outside the folder |
| F05 | the report joined reductions from another principal | report needs the recheck agreement and both reductions to point at the selected principal by run id and folder, with the same source tree, profile hashes and original rule bytes | `test_links.py`, another run of the same contract and a run of a changed contract revision |

found on the way: the stricter verifier showed the old false negative reduction replayed the reducer's own rewrite
of R11 as its "original". that rewrite lists the two `all of` selections the other way round, so the SQL text was
not byte equal to the principal's (same meaning). the reducer now replays the exact original bytes first.
`results/reduced-fn-001` therefore fails the new verifier; `principal-001`, `recheck-001` and `reduced-fp-001` still
pass. all 001 bundles stay untouched as the reviewed baseline and pass with the code at `02da26b`.

## commands and what they gave (Windows 11, python 3.13.12, sqlite 3.51.1, pysigma 2.0.3, backend 2.1.1)

all from a clean tree at `e2d9b43`.

| command | result |
|---|---|
| `python -m pytest -q` | 162 passed |
| `p19 doctor --probes --out results/doctor-002.json` | exit 0 |
| `p19 slice --out results/slice-002` | exit 0 |
| `p19 validate-contract --contract experiments/contract.v1.json` | exit 0 |
| `p19 run --contract experiments/contract.v1.json --out results/principal-002` | exit 0, pass |
| `p19 recheck --from results/principal-002 --out results/recheck-002` | exit 0, agrees |
| `p19 reduce --run results/principal-002 --direction false-negative --out results/reduced-fn-002` | exit 0, R11/E013 size 93 to 22 in 38 attempts |
| `p19 reduce --run results/principal-002 --direction false-positive --out results/reduced-fp-002` | exit 0, R08/E011 size 80 to 22 in 36 attempts |
| `p19 verify` on the four 002 bundles | exit 0 each |
| `p19 report --principal results/principal-002 --recheck results/recheck-002 --reduced results/reduced-fn-002 results/reduced-fp-002 --out results/report-002` | exit 0 |

the review's own reproductions run again against the fixed code: ghost pipeline run exit 6 and verify 5, empty
select in the principal verify 5, empty selects in the reduction verify 5, repeated profile exit 2 with no folder,
recheck and reduction of a principal that claims failure verify 5, report with the 001 reductions next to principal
002 exit 2 with no folder.

## numbers

principal and recheck each: 60 base + 5 boundary + 180 variants = 245 eligible events, 12 rules x 3 profiles = 36
executions, 8820 decisions. same cases twice, not 17640 unique ones.

| profile | pass | expected seeded FN | expected seeded FP | unexpected |
|---|---|---|---|---|
| baseline | 2940/2940 | 0 | 0 | 0 |
| seeded_mapping_fault | 2496/2940 | 340 | 104 | 0 |
| corrected | 2940/2940 | 0 | 0 | 0 |

same as the reviewed run. seeded set exact (444, from 120 hand predicted pairs), R04, R07, R09, R12 unchanged, 25
decoy rows never returned, no returned id outside the inventory, 34 of 34 controls as expected.

CI runs on the PR. its result is shown on the PR checks and is not copied here.

## limits

- labels and model have the same author
- omitted and null are stored the same, so `exists` is unsupported
- ascii case only
- reduced cases are model labelled, anchored to the hand label, and only minimal for the listed moves
- no unexpected converter behaviour showed up in the supported subset, so there is no new finding about the backend
- re-deriving SQL offline shows the query fits the retained rule and pipeline, it does not show the stored ids came
  from running it. hashes show consistency, not who ran it. the recheck is the practical check
- the verifier only re-derives pipelines inside its allow list, an ad hoc pipeline with postprocessing can run but
  its bundle cannot verify
