# pdfcordon audit report

* input: `truncated.pdf`
* verdict: **CAUTION**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 400 bytes |
| header version | 1.4 |
| %EOF markers | 0 |
| body objects | 4 |
| xref sections (chained) | 0 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (5)

### PC-017 MED - File has no %%EOF marker (truncated or corrupt)

- file size: 400 bytes; tail 32 bytes: '000000208 00000 n \ntrailer\n<< /S'

### PC-021 LOW - Object present in body but absent from the xref

- object 1 0 obj at byte 15; not referenced by any parsed xref entry (visible to linear scanners only)

### PC-021 LOW - Object present in body but absent from the xref

- object 2 0 obj at byte 64; not referenced by any parsed xref entry (visible to linear scanners only)

### PC-021 LOW - Object present in body but absent from the xref

- object 3 0 obj at byte 121; not referenced by any parsed xref entry (visible to linear scanners only)

### PC-021 LOW - Object present in body but absent from the xref

- object 4 0 obj at byte 208; not referenced by any parsed xref entry (visible to linear scanners only)

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
