# P19 results

principal run `principal-20261110T105836Z-39d6c327` measured 2026-11-10 (IST), started 2026-11-10T10:58:36Z. recheck `recheck-20261110T105837Z-39c33a83` started 2026-11-10T10:58:37Z.

measured source tree `62afe670108ed859` at git `e2d9b4363b6e` (source clean: True). python 3.13.12 on Windows-11-10.0.26300-SP0, sqlite runtime 3.51.1, pysigma 2.0.3, pysigma-backend-sqlite 2.1.1.

## answer

For the supported subset all 12 rules kept their intended match behaviour after the baseline mapping, pySigma conversion and real SQLite execution: 2940 of 2940 decisions agreed for baseline and 2940 of 2940 for corrected. The deliberate `Image` to `parent_image` mapping fault gave exactly the 444 predicted disagreements (340 false negatives, 104 false positives) and no other change. The four rules that do not use `Image` (R04, R07, R09, R12) returned the same sets as baseline. Putting the mapping back restored every intended result, and the fresh database recheck agreed (no differences).

This is agreement on this owned corpus and lab profile only. It says nothing about detection rates on real traffic, about Sigma features outside the subset, or about the upstream converter in general. No unexpected converter behaviour showed up in the supported subset.

## by profile (principal run)

| profile | queries done | decisions | pass | expected seeded FN | expected seeded FP | unexpected missing | unexpected extra | not evaluated |
|---|---|---|---|---|---|---|---|---|
| baseline | 12/12 | 2940/2940 | 2940 | 0 | 0 | 0 | 0 | 0 |
| seeded_mapping_fault | 12/12 | 2940/2940 | 2496 | 340 | 104 | 0 | 0 | 0 |
| corrected | 12/12 | 2940/2940 | 2940 | 0 | 0 | 0 | 0 | 0 |

## inventory, principal and recheck counted separately

| item | principal | recheck |
|---|---|---|
| base events | 60 | 60 |
| boundary events | 5 | 5 |
| variants | 180 | 180 |
| eligible events | 245 | 245 |
| rules | 12 | 12 |
| profiles | 3 | 3 |
| rule executions | 36 | 36 |
| decisions | 8820 | 8820 |
| unsupported controls | 9 | 9 |
| invalid rule controls | 9 | 9 |
| invalid event controls | 16 | 16 |

recheck decisions passing: baseline 2940, corrected 2940, seeded expected discrepancies 444. These are the same cases run again, not new ones.

## controls

- unsupported rules: 9/9 got the expected diagnosis, none of them reached the converter or the database
- invalid rules: 9/9 got the expected diagnosis, none of them reached the converter or the database
- invalid events: 16/16 got the expected diagnosis, none of them reached the converter or the database

example: U01 is reported `unsupported` with construct `modifier:re` at `detection.selection.CommandLine|re`. It has no query record and no match set.

## seeded fault, full chains

### false negative: R11 on E013

hand label: match (child image ends in probe.exe and has --lab-alpha, parent is other.exe)

original rule:

```yaml
title: p19 R11 all of selection prefix
id: aaef38c2-d649-461a-b913-62a9cb2571e5
status: test
description: synthetic p19 lab rule, test material only
author: p19 lab
logsource:
    product: windows
    category: process_creation
detection:
    selection_img:
        Image|endswith: '\probe.exe'
    selection_cmd:
        CommandLine|contains: '--lab-alpha'
    filter_user:
        User: 'LAB\operator'
    condition: all of selection_*
level: low
```

raw event as stored in the fixture:

```json
{"event_id": "E013", "source": {"product": "windows", "category": "process_creation"}, "fields": {"EventID": 1, "Image": "C:\\Lab\\probe.exe", "ParentImage": "C:\\Lab\\other.exe", "CommandLine": "probe.exe --lab-alpha", "User": "LAB\\operator"}}
```

stored columns: image = `C:\Lab\probe.exe`, parent_image = `C:\Lab\other.exe`

mapping: baseline and corrected send `Image` to `image`, the seeded profile sends `Image` to `parent_image`

baseline query (exact bytes, returned E013):

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND (image LIKE '%\\probe.exe' ESCAPE '\' AND command_line LIKE '%--lab-alpha%' ESCAPE '\')
```

seeded_mapping_fault query (exact bytes, not returned E013):

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND (parent_image LIKE '%\\probe.exe' ESCAPE '\' AND command_line LIKE '%--lab-alpha%' ESCAPE '\')
```

corrected query (exact bytes, returned E013):

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND (image LIKE '%\\probe.exe' ESCAPE '\' AND command_line LIKE '%--lab-alpha%' ESCAPE '\')
```

reduced after 38 attempts, size 93 to 22 (no single move from the declared set succeeded on the final case):

```yaml
title: p19 R11 all of selection prefix
id: aaef38c2-d649-461a-b913-62a9cb2571e5
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: \probe.exe
  condition: selection_img
```

```json
{
 "event_id": "E013",
 "source": {
  "product": "windows",
  "category": "process_creation"
 },
 "fields": {
  "Image": "\\probe.exe"
 }
}
```

fresh tiny database replay: baseline ['E013'], seeded [], corrected ['E013'] (matches the expected direction and correction)

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND parent_image LIKE '%\\probe.exe' ESCAPE '\'
```

### false positive: R08 on E011

hand label: no match (child image is other.exe and user is not empty, parent is probe.exe)

original rule:

```yaml
title: p19 R08 image suffix or empty user
id: 40296c29-01c9-45a5-aade-6db57bb7da04
status: test
description: synthetic p19 lab rule, test material only
author: p19 lab
logsource:
    product: windows
    category: process_creation
detection:
    selection_image:
        Image|endswith: '\probe.exe'
    selection_user:
        User: ''
    condition: selection_image or selection_user
level: low
```

raw event as stored in the fixture:

```json
{"event_id": "E011", "source": {"product": "windows", "category": "process_creation"}, "fields": {"EventID": 1, "Image": "C:\\Lab\\other.exe", "ParentImage": "C:\\Lab\\probe.exe", "CommandLine": "other.exe --lab-run", "User": "LAB\\operator"}}
```

stored columns: image = `C:\Lab\other.exe`, parent_image = `C:\Lab\probe.exe`

mapping: baseline and corrected send `Image` to `image`, the seeded profile sends `Image` to `parent_image`

baseline query (exact bytes, not returned E011):

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND (image LIKE '%\\probe.exe' ESCAPE '\' OR user_name='')
```

seeded_mapping_fault query (exact bytes, returned E011):

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND (parent_image LIKE '%\\probe.exe' ESCAPE '\' OR user_name='')
```

corrected query (exact bytes, not returned E011):

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND (image LIKE '%\\probe.exe' ESCAPE '\' OR user_name='')
```

reduced after 36 attempts, size 80 to 22 (no single move from the declared set succeeded on the final case):

```yaml
title: p19 R08 image suffix or empty user
id: 40296c29-01c9-45a5-aade-6db57bb7da04
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection_image:
    Image|endswith: \probe.exe
  condition: selection_image
```

```json
{
 "event_id": "E011",
 "source": {
  "product": "windows",
  "category": "process_creation"
 },
 "fields": {
  "ParentImage": "\\probe.exe"
 }
}
```

fresh tiny database replay: baseline [], seeded ['E011'], corrected [] (matches the expected direction and correction)

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND parent_image LIKE '%\\probe.exe' ESCAPE '\'
```

## boundary cases from the principal run (baseline profile)

| rule | event | what it shows | hand label | observed |
|---|---|---|---|---|
| R12 | E044 | User omitted | match | returned |
| R12 | E045 | User explicit null | match | returned |
| R12 | E046 | User empty text | no match | not returned |
| R08 | E046 | empty user branch | match | returned |
| R08 | E045 | null is not empty | no match | not returned |
| R09 | E045 | not filter keeps a null user | match | returned |
| R09 | E049 | case variant of the allowlisted user | no match | not returned |
| R04 | E025 | literal %stage_1 | match | returned |
| R04 | E028 | X in place of % | no match | not returned |
| R04 | E029 | X in place of _ | no match | not returned |
| R10 | E019 | probe with EventID 2, grouping check | no match | not returned |
| R02 | E054 | every field matches, linux source | no match | not returned |
| R12 | E059 | User omitted, linux source | no match | not returned |

out of scope rows in the database: 25 (decoys and their variants). returned by any query in any profile: 0.

returned ids that are not in the event inventory, any rule and profile: 0.

R04 query, the % and _ are escaped by the converter:

```sql
SELECT * FROM events WHERE (source_product='windows' AND source_category LIKE 'process\_creation' ESCAPE '\') AND command_line LIKE '%\%stage\_1%' ESCAPE '\'
```

## variants (baseline profile)

| transform | rule | base | base observed | variant | variant observed |
|---|---|---|---|---|---|
| T01 | R02 | E001 | returned | E001.T01 | returned |
| T01 | R02 | E003 | not returned | E003.T01 | not returned |
| T02 | R02 | E001 | returned | E001.T02 | returned |
| T02 | R02 | E003 | not returned | E003.T02 | not returned |
| T03 | R02 | E001 | returned | E001.T03 | returned |
| T03 | R02 | E003 | not returned | E003.T03 | not returned |

E001.T03 stores image `c:\lAB\PROBE.EXE`. 60 T03 variants, 60 T01 and 60 T02. Every variant got the same decision as its base in all three profiles (seeded variants inherit the base delta).

## what came from other projects and what this adds

- pySigma parses the rules and runs the processing pipelines. pysigma-backend-sqlite writes the SQL. SQLite runs it.
- this project adds the frozen corpus and hand labels, the small reference model that checks them, the typed ingestion, the three mapping profiles with an exact predicted fault set, bounded read only execution, the comparison and attribution, the variants, the reducer, the offline verifier and the recheck.

## limits

- hand labels and the reference model were written by the same person, so they share one reading of Sigma. the boundary witnesses are small so they can be checked by eye.
- the projection stores omitted and explicit null the same way, so `exists` is out of scope.
- text comparison is ascii only. non ascii literals are reported unsupported.
- reduced cases are labelled by the model anchored to the original hand label, not by a new hand label, and they are only 1-minimal for the declared moves.
- hashes show the evidence is consistent, they do not prove who ran it. the fresh recheck is the practical check.
