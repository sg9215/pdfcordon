# pdfcordon audit report

* input: `objstm-uri.pdf`
* verdict: **CAUTION**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 532 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 4 |
| xref sections (chained) | 1 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 67108788 bytes |

## Findings (3)

### PC-005 MED - Action-shaped token inside an object stream (cited as data)

- object stream 4 0 obj; /URI at decoded offset 31

### PC-005 MED - Action-shaped token inside an object stream (cited as data)

- object stream 4 0 obj; /URI at decoded offset 36

### PC-014 INFO - Objects hidden inside object streams (/ObjStm)

- object stream 4 0 obj; declared /N 1, /First 11; 2 object numbers parsed inside: 12, 10

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
