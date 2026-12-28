# pdfcordon audit report

* input: `bomb.pdf`
* verdict: **REFUSE**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 501 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 4 |
| xref sections (chained) | 1 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 65009657 bytes |

## Findings (2)

### PC-013 CRIT - Decompression bomb proven by ratio arithmetic

- stream 4 0 obj; filters [/FlateDecode /FlateDecode]; raw 46 bytes -> decoded 2097152 bytes; ratio 45590.3x over the raw size (threshold 50x and 524288 bytes)

### PC-012 MED - Multi-stage filter chain on a stream

- stream 4 0 obj; /Filter [/FlateDecode /FlateDecode]

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
