# pdfcordon audit report

* input: `encrypted.pdf`
* verdict: **REFUSE**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 546 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 5 |
| xref sections (chained) | 1 |
| streams analyzed | 1 |
| encrypted | True |
| remaining decompression budget | 67108864 bytes |

## Findings (1)

### PC-011 CRIT - Encrypted document: contents are opaque to this audit

- /Encrypt present in trailer; stream and string payloads cannot be audited without credentials; failing closed

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
