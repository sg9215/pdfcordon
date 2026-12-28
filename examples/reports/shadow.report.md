# pdfcordon audit report

* input: `shadow.pdf`
* verdict: **CAUTION**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 396 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 4 |
| xref sections (chained) | 0 |
| streams analyzed | 0 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (7)

### PC-015 HIGH - startxref offset does not point at an xref section

- startxref 192; bytes there: bytes 168..216: '[0 0 612 792] >>\\x0aendobj\\x0a1 0 obj\\x0a<< /Type /Catalo'

### PC-016 HIGH - Duplicate object number defined in the body

- object 1 0 defined at byte 15 and again at byte 192 (later shadows earlier in linear scans)

### PC-017 MED - No trailer dictionary found (corrupt or hand-crafted)

- xref sections parsed: 0

### PC-021 LOW - Object present in body but absent from the xref

- object 1 0 obj at byte 15; not referenced by any parsed xref entry (visible to linear scanners only)

### PC-021 LOW - Object present in body but absent from the xref

- object 1 0 obj at byte 192; not referenced by any parsed xref entry (visible to linear scanners only)

### PC-021 LOW - Object present in body but absent from the xref

- object 2 0 obj at byte 64; not referenced by any parsed xref entry (visible to linear scanners only)

### PC-021 LOW - Object present in body but absent from the xref

- object 3 0 obj at byte 121; not referenced by any parsed xref entry (visible to linear scanners only)

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
