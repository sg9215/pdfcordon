# pdfcordon audit report

* input: `clean.pdf`
* verdict: **CLEAR**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 463 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 4 |
| xref sections (chained) | 1 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (0)

No findings. The structure is within this audit's gates.
## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
