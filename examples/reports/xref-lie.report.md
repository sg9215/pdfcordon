# pdfcordon audit report

* input: `xref-lie.pdf`
* verdict: **CAUTION**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 334 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 3 |
| xref sections (chained) | 1 |
| streams analyzed | 0 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (1)

### PC-015 HIGH - xref entry does not match the bytes at its offset

- object 1 declared at offset 64; bytes there: bytes 32..96: '/Catalog /Pages 2 0 R >>\\x0aendobj\\x0a2 0 obj\\x0a<< /Type /Pages /Kids [3'

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
