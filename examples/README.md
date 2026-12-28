# Examples

A deterministic corpus: every fixture is hand-built at the byte level
by `build_fixtures.py` (a tiny pure-stdlib PDF writer with an
arithmetic-correct xref), then audited, and the committed reports are
replayed byte-for-byte by CI.

## The corpus and its verdicts

| fixture | pdfcordon verdict (exit) | codes firing | qpdf --check (local cross-check) |
|---------|--------------------------|--------------|------------|
| clean.pdf | CLEAR (0) | - | pass |
| incremental.pdf | CLEAR (0) | PC-018 | pass |
| open-action-js.pdf | REFUSE (2) | PC-001, PC-002 (CRIT combo) | pass |
| launch.pdf | REFUSE (2) | PC-002, PC-004 | pass |
| bomb.pdf | REFUSE (2) | PC-012, PC-013 | pass |
| encrypted.pdf | REFUSE (2) | PC-011 (marker fixture) | exit 3: cannot decrypt |
| hostile.pdf | REFUSE (2) | PC-001, PC-002, PC-003, PC-005 (javascript:), PC-006, PC-007, PC-008, PC-009, PC-010, PC-020, PC-024 | pass |
| objstm-uri.pdf | CAUTION (1) | PC-014, PC-005 | pass |
| xref-lie.pdf | CAUTION (1) | PC-015, PC-021 | exit 3: damaged (by design) |
| shadow.pdf | CAUTION (1) | PC-016, PC-021, PC-025 | exit 3: damaged (by design) |
| truncated.pdf | CAUTION (1) | PC-017 | exit 3: damaged (by design) |
| oddities.pdf | CAUTION (1) | PC-019, PC-023, PC-025 | exit 3: damaged (by design) |

The qpdf column records the *actual local outcome* of `qpdf --check`
(qpdf 11.x on the development machine) and is an honest external
cross-check, not a release gate: the seven intact fixtures pass; the
five that fail are damaged or encrypted **by design**, and pdfcordon
refuses or flags each of them.

`encrypted.pdf` is an encryption-**marker** fixture: the engine fails
closed on the presence of `/Encrypt` — the marker alone makes the
document unauditable, which is the correct behavior regardless of
whether the payload is really encrypted.

## Reproducing

```bash
python3 examples/build_fixtures.py          # rebuild fixtures
bash examples/make-examples.sh              # audit all -> reports/
diff -r <saved copies> examples/reports     # what CI does
```

Everything is deterministic: zlib output is deterministic for a fixed
input and level, and the builder computes xref offsets by arithmetic,
so two runs on any machine produce identical bytes.
