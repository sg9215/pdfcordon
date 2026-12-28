# pdfcordon audit report

* input: `incremental.pdf`
* verdict: **CLEAR**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 746 bytes |
| header version | 1.4 |
| %EOF markers | 2 |
| body objects | 5 |
| xref sections (chained) | 2 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (2)

### PC-018 INFO - Incremental updates present (multiple revisions)

- %EOF markers at bytes: 436, 740; 2 revisions counted

### PC-018 INFO - Incremental updates present (multiple revisions)

- 2 xref sections chained via startxref//Prev at: 553, 280

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
