# design

## question

Does a Sigma rule keep its intended event match behaviour after a pySigma processing pipeline maps its fields and
the SigmaHQ SQLite backend turns it into a query that SQLite actually runs?

## pieces

```
fixtures + experiments  (contract v1, every file pinned by sha256)
   |
   |-- validate: bounded yaml/json, event types, ids, coverage           -> input_error / unsupported
   |-- reference model on raw events vs hand labels                       -> oracle_conflict stops the run
   |-- ingestion: raw json -> typed projection -> STRICT table -> read back every row and type
   |-- per rule and profile: fresh parse + fresh pipeline + fresh backend -> exact sql bytes
   |      -> read only connection, authorizer, progress handler -> full returned id list
   |-- compare: expected vs returned per (rule, profile, event), attribution chain for every disagreement
   '-- immutable bundle with checksums -> offline verifier -> report
          |-- reducer: real conversion and execution in fresh tiny databases
          '-- recheck: new database, new run id, convert and execute again, compare by policy
```

Code: `src/p19sre/`. `reference/` is the independent model, `convert.py` wraps pySigma, `backend.py` does the
table, the read only execution and the probes, `worker.py` runs conversion and execution in a separate process with
a timeout, `campaign.py` runs and compares, `reducer.py`, `verify.py`, `report.py`.

## three layers of evidence

1. hand labels in `experiments/expected/labels.json` and the hand derived seeded delta in
   `experiments/expected/seeded_delta.json`. both were committed before any final run (see git history).
2. the reference model in `src/p19sre/reference/`. its own tokenizer and parser, direct predicate functions, no
   pySigma objects, no backend escaping helpers, no SQLite, no eval. it has to agree with every hand label, with
   every predicted seeded pair (by deciding each rule with ParentImage read in place of Image), with the declared
   effect of each boundary edit, and with every variant keeping its base decision. any difference is an
   `oracle_conflict` and the run stops before touching the database.
3. what SQLite returns for the converter's exact output.

Limit: the hand labels and the model were written by the same person, so they share one reading of the spec. The
witnesses are small so a reviewer can check them by eye.

## mapping profiles

`baseline` and `corrected` have the same content (different name and file). `seeded_mapping_fault` changes only
`Image: image` to `Image: parent_image`. The contract check parses the three files and refuses the run if the seeded
file changes anything else, or if the change does not match `reads_as` in the delta file. The wrong column exists,
so the query is valid and the fault is about meaning, not about an error.

The seeded expectations are exact pairs. The run passes only if the set of (rule, event, direction) disagreements
under the seeded profile equals the predicted set, the four rules without Image return the same sets as baseline,
and baseline and corrected both match the contract.

## variants

T01 reverses key order at every level (bytes kept, a test checks they differ), T02 adds noise members that are never
projected, T03 flips ascii case in the four text detection fields only. Each variant gets its own evidence id
(`E001.T03`) and links to its base. Expected decisions come from the base label only after the model confirmed the
variant keeps the decision for every rule, with and without the seeded substitution. Boundary edits N01 to N05 are
non equivalent on purpose and have their own labels; the contract states which rules each edit changes and the
model has to agree.

## execution boundary

- the database is built once per run with fixed columns, parameterized inserts, one transaction,
  `journal_mode=DELETE`, `integrity_check`, and a read back of every value and `typeof()` against the projection.
- queries run on `file:...?mode=ro` with `PRAGMA query_only=ON`, an authorizer that allows SELECT, reads of the
  `events` columns and the `like` and `coalesce` functions only, and a progress handler budget.
- only `cursor.execute` on the converter's exact output. result columns must equal the table columns. the full id
  list is kept so duplicates show up.
- conversion and execution run in a spawned worker process. a timeout kills and reaps it and the evaluation is
  `incomplete`, never a nonmatch.

## outcomes and exit codes

`pass`, `expected_seeded_discrepancy`, `semantic_mismatch`, `oracle_conflict`, `conversion_error`,
`execution_error`, `incomplete`, `unsupported`, `input_error`.

exit codes: 0 pass, 1 internal error, 2 input error, 3 unsupported requested scope, 4 incomplete, 5 invalid
evidence, 6 unexpected semantic disagreement, 7 failed control or recheck, 8 cleanup failed, 9 oracle conflict.

An ad hoc run with `--pipeline` compares against the intended labels with no seeded exceptions, so running the
wrong mapping that way exits 6 instead of looking clean. A run with only some of the contract profiles exits 7.

The missing and extra counts come straight from the set differences between the expected set and every returned
id, so an id that is not in the inventory at all (a pipeline that adds a made up row, say) counts as an unexpected
extra, gets its own discrepancy row marked `unknown_id`, and the run exits 6. A returned id that is not text is an
execution error. Campaign, verifier and report all use the same `_verdict` on those counts. A profile named twice in
`--profiles` or in the contract `profile_order` is an input error before any folder is made.

## evidence and verifier

Run folders are written as `<name>.partial` and renamed when complete, with `checksums.json` last. They refuse to
overwrite. `p19 verify` is offline and read only. It does not import anything named in the evidence and never runs
SQL from the bundle. It checks checksums, reloads the retained inputs through the contract hashes, regenerates the
variants, reruns the contract, oracle and control checks, opens the database read only and compares the schema and
every row and type with the raw projection, checks each query record binding (rule, profile, pipeline hash, sql
hash, status consistency, returned ids exist), recomputes all sets, discrepancies, the seeded control and the
verdict from the raw observations, and for a recheck recomputes the agreement with the principal next to it. Saved
pass flags are never trusted.

The verifier also re-derives every retained query. It first checks that the installed pySigma and backend versions
are the ones the run recorded, then checks each pipeline against a small allow list (`grammar.py`: only
`add_condition`, `rule_failure`, `detection_item_failure` and `field_name_mapping` with logsource conditions and
plain text values, no postprocessing, finalizers, templates or vars). Only then are the retained rule and pipeline
converted again and the result compared with the stored SQL and its record. A pipeline outside the allow list is
never handed to the converter, so its bundle cannot verify. The same is done for the original and reduced queries
of a reduction, and the original queries must also equal the principal's queries for that rule.

The manifest profile list must not repeat a name, and the manifest counts, the query records on disk and the
summed profile totals have to agree.

A recheck or a reduction first verifies the principal it points at, fully, and needs it to be a complete passing
contract run. The reference must be a plain folder name next to the bundle, not the bundle itself, and only one
level deep. A recheck is bound to the principal through its recomputed agreement file (principal run id, contract
hash, source tree). A reduction is bound through the principal run id, the source tree, the three profile hashes,
the attempt budget and the original rule and event bytes. `p19 recheck` and `p19 reduce` also refuse to start from
a principal that does not verify.

`p19 report` only joins a recheck and two reductions that point at the selected principal by run id and by folder,
with the same source tree, profile hashes and original rule bytes. Reductions from another run are refused.

Hashes show the bundle is consistent. They do not prove who ran it or that it ran. The fresh recheck is the
practical execution check.

## reducer

Starts from the first declared seeded witness of a direction, checks the principal run really shows it, replays the
exact original rule bytes first (so the original queries are the principal's queries), then tries moves in a fixed order: keep one operand of an and/or, drop a map item, drop a list value, drop an event field,
drop noise, shorten a text field. A move is kept only if the rule is still valid and supported, the event is still
valid and in scope, the model decision stays equal to the original hand label, and a fresh tiny database with real
conversion under baseline, seeded and corrected shows the same direction with corrected agreeing. Errors and
timeouts reject a move. The claim is "no single declared move works on the final case", not global minimality.
