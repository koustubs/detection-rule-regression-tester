# sources

Checked on 10 November 2026 (IST) while building this.

## reused components (all used unmodified)

| component | version | license | used for |
|---|---|---|---|
| pySigma | 2.0.3, released 2026-11-08, wheel sha256 `d3dedf83850847884fd81bd216596b99f48a5930742d393ca4a3cbbdc720e697` | LGPL-2.1-only | rule parsing, processing pipelines |
| pysigma-backend-sqlite | 2.1.1, released 2026-10-18, wheel sha256 `1fe1941943dcc9ed14a66836b1ed96b1456ad750df84dedb9136a1db979ab967` | LGPL-3.0-only | SQL generation |
| SQLite | 3.51.1 as linked into the tested CPython (Windows), the CI runner has its own | public domain | query execution |
| CPython | 3.13.12 (Miniconda build, Windows 11 AMD64) and 3.13 on ubuntu-24.04 in CI | PSF | runtime, `sqlite3` module |
| PyYAML | 6.0.3 | MIT | the bounded loader is built on its SafeLoader |
| pytest | 9.2.0 | MIT | tests |

Everything is pinned with hashes in `requirements.lock` (made with pip-tools, `--generate-hashes --all-build-deps`).
pySigma 2.0.3 was two days old when picked. The backend 2.1.1 needs pySigma `>=2.0.1,<3.0`. 2.0.3 resolved cleanly
and passed the live slice, so 2.0.2 (the fallback) was not needed. The system `sqlite3.exe` on the test machine is
also 3.51.1 but it is a separate binary and is never used for measurements.

CI actions are pinned by commit: actions/checkout v7.0.1 `3d3c42e5aac5ba805825da76410c181273ba90b1`,
actions/setup-python v7.1.0 `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`, actions/upload-artifact v7.0.2
`cf430e030ddbb5b0abf93d22962f4752f3646cd9`.

## references

| reference | used for |
|---|---|
| Sigma rules specification, sigmahq.io/sigma-specification | selections, conditions, literal values, null notes |
| Sigma modifiers appendix, same site | modifier meaning, `exists` presence vs value |
| Sigma backends and processing pipelines docs, sigmahq.io/docs | what the converter and pipelines are responsible for |
| github.com/SigmaHQ/pySigma-backend-sqlite README and source of 2.1.1 | options (`table`, `collate_nocase`), LIKE and NOT COALESCE forms, limits |
| sqlite.org lang_expr.html | LIKE, ESCAPE, NULL behaviour |
| sqlite.org datatype3.html and stricttables.html | storage classes, NOCASE, STRICT |
| docs.python.org/3/library/sqlite3.html | authorizer, progress handler, uri mode, one statement per execute |

The fixture counts, the lab profile, the seeded mapping and the acceptance rules are this project's own design.
