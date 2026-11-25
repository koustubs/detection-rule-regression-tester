# Private transfer manifest

Reference snapshot: P19 source commit db9a91aeea8005fab08aeaae4bf641d63751865b.

| Included path | Reference and provenance |
| --- | --- |
| README.md | New scope and run instructions; not copied from the project README. |
| p19_report.py | New strict synthetic-input adapter, CLI and comparison; reproduces the passive JSON formatter from src/p19sre/jsonio.py lines 40–41 and adapts the aggregate-only table loop from src/p19sre/report.py lines 129–135. No conversion, verifier or campaign module is imported. |
| fixtures/synthetic-aggregate.json | Newly invented counts; not copied, generated from, or anchored to any original result bundle. |
| tests/test_p19_report.py | New standard-library tests against the actual CLI and invented fixtures. |
| TRANSFER-MANIFEST.md | New private scope and provenance note. |

No other files are proposed. The original private project and its measured evidence are unchanged. The transfer includes a small original-code excerpt and adapted formatting; confirm rights and any applicable terms before redistributing or publishing. No original project license was observed at the reference snapshot. Dependencies, rules, telemetry, archives, experiment code, host metadata, CI and secrets are not included.
