# pdfcordon audit report

* input: `open-action-js.pdf`
* verdict: **REFUSE**
* tool: pdfcordon 1.0.0 (offline, stdlib only)

## File facts

| fact | value |
|------|-------|
| file size | 530 bytes |
| header version | 1.4 |
| %EOF markers | 1 |
| body objects | 5 |
| xref sections (chained) | 1 |
| streams analyzed | 1 |
| encrypted | False |
| remaining decompression budget | 67108864 bytes |

## Findings (3)

### PC-002 CRIT - /OpenAction resolves to /JavaScript - script/program runs at document open

- 1 0 obj (catalog); /OpenAction -> action /S /JavaScript

### PC-001 HIGH - Embedded JavaScript action (/JavaScript or /JS)

- action object 5 0 obj; /JS payload: <binary 13 bytes>

### PC-002 HIGH - Automatic action executed on document open (/OpenAction)

- 1 0 obj (catalog); /OpenAction: ref 5 0 R -> {'/Type': '/Action', '/S': '/JavaScript', '/JS': PdfString(b'app.alert(1);')}

## Notes

- Untrusted content policy: every byte of the input is data to this
  auditor. Instruction-shaped strings are reported (PC-020), never
  followed. URIs are cited, never resolved. JavaScript is never
  executed. No page is ever rendered.
- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to
  HIGH), REFUSE (any CRIT finding, including encrypted input,
  proven bombs, or exceeded budgets).
- Evidence is masked before windowing; PC-024 records the masking.
