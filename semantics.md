# semantics

This is the meaning the hand labels and the reference model use. It was written before the final campaign and the
contract pins it through `experiments/capability_manifest.json`. Anything not listed here is reported as
`unsupported` and never gets a match verdict.

## scope

Every rule must declare exactly `logsource: {product: windows, category: process_creation}`. The intended predicate
of each rule is

    source.product == "windows" and source.category == "process_creation" and <detection>

The source gate is added by the processing pipeline (`add_condition` on a `logsource` condition), so it shows up in
the generated SQL. Out of scope decoys stay in the database on purpose. Rules with any other logsource are
unsupported, and the pipeline also fails them with a `rule_failure` item as a second guard.

## fields

| sigma field | column | type |
|---|---|---|
| EventID | event_code | integer 0 to 65535 |
| Image | image | ascii text |
| ParentImage | parent_image | ascii text |
| CommandLine | command_line | ascii text |
| User | user_name | ascii text |

Any other detection field is unsupported (`unmapped_field`). It is not dropped quietly.

## values

- text: printable ascii (0x20 to 0x7e). `*` and `?` and a double backslash are the sigma wildcard and escape
  language, which is out of the core (`wildcard_pattern`, `escape_sequence`). Any other backslash is a literal
  character, so Windows paths work as written.
- integer: only for EventID, a real yaml integer. `'1'`, `true` and `1.0` are unsupported value types.
- null: only as a single plain value (`User: null`).
- non ascii text in a rule is unsupported (`non_ascii_literal`).

## detection items

- a selection is a map, its items are joined with and
- a list of values on one field is or
- modifiers: none (equals), `contains`, `startswith`, `endswith`, and `contains|all` with at least two values
- everything else (`re`, `exists`, `cased`, `windash`, base64 ones, list of maps, keyword lists) is unsupported

## condition

Selection names, `and`, `or`, `not`, parentheses and `all of <prefix>*`. Precedence is `not`, then `and`, then
`or`. `all of selection_*` expands to the and of the selections whose names start with the prefix, nothing else
(R11 has a `filter_user` selection to check that). `1 of`, `any of`, `all of them` and `|` aggregations are
unsupported. Depth and token count are bounded.

## how values compare

- text compares ignoring ascii letter case only. no trimming, no command line tokenizing, no path or slash
  normalization, no unicode folding. whitespace counts.
- integers compare as integers. a stored integer 1 matches `EventID: 1` and nothing else.
- a comparison against an absent or null field is **false**. `not` is plain boolean negation of that. this is
  two valued logic on purpose, so sql's three valued NULL handling is not taken as the oracle.
- `field: null` is true when the field is absent or explicitly null. empty text is a value, not null.

## storage

The raw event keeps the difference between an omitted field and an explicit null. The table does not: both become
SQL NULL. Because of that `exists` can not be checked faithfully and is unsupported here. Empty text stays empty
text. No defaults are filled in.

## things observed about the pinned converter (not used as labels)

These come from the live slice and the direct SQLite probes in `config/environment.json` of each run.

- a value with no wildcard and no backslash becomes `field='value'`, which only ignores case because the columns are
  declared `COLLATE NOCASE`. a value with a backslash, `%` or `_` becomes `LIKE ... ESCAPE '\'` with those
  characters escaped, and LIKE ignores ascii case by itself. so R01 (a path) is a LIKE and R08's `User: ''` is `=`.
- `not x` becomes `NOT COALESCE((x), 0)`, which matches the two valued rule above for absent fields.
- `field: null` becomes `field IS NULL`.
- the gate value `process_creation` contains `_`, so it is emitted as a LIKE with an escaped underscore, while
  `windows` is a plain `=`. source roles are validated lowercase tokens so this makes no difference here.
