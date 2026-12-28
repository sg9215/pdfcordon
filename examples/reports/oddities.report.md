# pdfcordon audit report

* input: `oddities.pdf`
* verdict: **CAUTION**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 587 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 4 |
| xref sections (chained) | 1 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (3)

### PC-025 LOW - Trailer /Size disagrees with the highest object number

- /Size 3 but object 4 exists in the body

### PC-019 INFO - %PDF- header not at byte 0 (tolerated within 1024)

- header offset: 20; leading bytes: 'junk-before-header-\x00'

### PC-023 INFO - Stream uses a filter this auditor cannot decode (cited, not guessed)

- stream 4 0 obj; /Filter [/DCTDecode]; opaque filter; raw size 8 bytes

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
