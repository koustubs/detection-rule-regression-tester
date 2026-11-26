# detection rule semantic regression engine (P19)

Checks whether a Sigma rule still means what it is supposed to mean after a pySigma processing pipeline maps its
fields and the SigmaHQ SQLite backend turns it into SQL that SQLite actually runs. It compares the rows SQLite
returns against hand written expectations, plants one known mapping mistake to make sure the check can see it, and
keeps evidence that can be checked again offline.

pySigma and pysigma-backend-sqlite do the parsing and the SQL, SQLite runs it. The part here is the corpus and
labels, an independent reference model, typed ingestion, the three mapping profiles, bounded read only execution,
the comparison, variants, a reducer, an offline verifier and a fresh recheck.

## result (principal-002 and recheck-002, 10 Nov 2026 IST, source `e2d9b43`)

- 12 owned rules, 60 base events, 5 boundary edits, 180 variants, so 245 events in the table and 36 queries
  (12 rules x 3 profiles), 8820 decisions per run.
- baseline: 2940 of 2940 decisions match the hand labels. corrected: 2940 of 2940.
- seeded fault (`Image` mapped to `parent_image`): exactly the 444 predicted disagreements, 340 false negatives and
  104 false positives, nothing else. R04, R07, R09 and R12 (no Image) returned the same sets as baseline.
- 25 out of scope rows in the table, none returned by any query. no returned id outside the event inventory.
- 9 unsupported rules, 9 invalid rules and 16 invalid events all got the expected diagnosis and never reached the
  converter or the database.
- fresh recheck: new database, new run id, converted and executed again, no differences.
- reduced witnesses: false negative R11 on E013 went from size 93 to 22, false positive R08 on E011 from 80 to 22.
  both replay in a fresh database and the corrected mapping fixes them.
- no unexpected converter behaviour in the supported subset.

Full write up with the query bytes and both chains: [results/report-002/report.md](results/report-002/report.md).

This is agreement on this corpus and lab profile only, not a detection rate and not a claim about Sigma in general.

## after the first review

The first review found five ways a run, a bundle or a report could look fine when it was not. All five are fixed in
`e2d9b43` and each has its own tests:

- a returned id that is not in the inventory now counts as an unexpected extra and the run exits 6 (it used to be
  kept in the sets but left out of the counts)
- `p19 verify` re-derives every stored query from the retained rule, pipeline and pinned converter, and only
  after checking the pipeline against a small allow list, so a swapped query with refreshed hashes no longer passes
- a profile named twice is refused before a folder is made, and the verifier checks the counts reconcile
- a recheck or reduction only verifies if the principal it points at verifies and passed
- `p19 report` refuses a recheck or reductions that belong to another principal

The stricter verifier also showed that the old false negative reduction started from the reducer's own rewrite of
R11, which lists the two `all of` selections the other way round, so its "original" SQL was not byte equal to the
principal's (same meaning, different order). The reducer now replays the exact original bytes first. Because of
that `results/reduced-fn-001` does not pass the new verifier, the other three 001 bundles still do. The 001
results are kept as the reviewed baseline and pass with the code at `02da26b`.

## setup that was tested

Windows 11 AMD64, CPython 3.13.12 (Miniconda), SQLite 3.51.1 inside Python, pySigma 2.0.3,
pysigma-backend-sqlite 2.1.1. CI uses ubuntu-24.04 with Python 3.13.

```
python -m venv .venv
.venv/Scripts/python -m pip install --require-hashes -r requirements.lock
.venv/Scripts/python -m pip install --no-deps --no-build-isolation -e .
```

(on linux use `.venv/bin/python`). No network is needed after install.

## running it

```
p19 doctor --probes
p19 validate-contract --contract experiments/contract.v1.json
p19 slice --out results/slice-003
p19 run --contract experiments/contract.v1.json --out results/principal-003
p19 verify results/principal-003
p19 recheck --from results/principal-003 --out results/recheck-003
p19 verify results/recheck-003
p19 reduce --run results/principal-003 --direction false-negative --out results/reduced-fn-003
p19 reduce --run results/principal-003 --direction false-positive --out results/reduced-fp-003
p19 report --principal results/principal-003 --recheck results/recheck-003 --reduced results/reduced-fn-003 results/reduced-fp-003 --out results/report-003
python -m pytest -q
```

Output folders are never overwritten. `p19 run --contract ... --pipeline some.yml --out ...` checks any other
pipeline against the intended labels (the seeded file this way exits 6). Such a run is real, but `p19 verify` only
accepts it if the pipeline stays inside the allow list in `src/p19sre/grammar.py`.

exit codes: 0 pass, 2 input error, 3 unsupported scope, 4 incomplete, 5 invalid evidence, 6 unexpected semantic
disagreement, 7 failed control or recheck, 8 cleanup failed, 9 oracle conflict.

## layout

| path | what |
|---|---|
| `semantics.md` | the supported subset and how values compare |
| `design.md` | how the parts fit, the oracle, execution limits, evidence and verifier |
| `sources.md` | versions, hashes, licenses, references |
| `src/p19sre/` | the code |
| `fixtures/rules/` | R01 to R12, unsupported U01 to U09, invalid X01 to X09 |
| `fixtures/events/` | base events, boundary edits, invalid events |
| `experiments/` | contract v1 with pinned hashes, profiles, labels, seeded delta, transforms, bounds |
| `results/` | `*-002` are the measured runs after the review fixes, `*-001` the reviewed baseline |
| `tests/` | model, real backend, campaign, acceptance, verifier corruption and link, and cleanup tests |

## limits

- the hand labels and the model share one author, the witnesses are kept small so they can be checked by eye
- omitted and null fields are stored the same, so `exists` is unsupported
- ascii case only
- reduced cases are model labelled (anchored to the hand label) and only minimal for the listed moves
- hashes show consistency, not who ran it, the recheck is the real execution check
- re-deriving a query offline shows the SQL fits the rule and pipeline, not that the stored result ids came from
  running it, that still needs a live run
