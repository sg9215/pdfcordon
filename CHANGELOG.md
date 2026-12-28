# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the project adheres to semantic versioning.

## [1.0.0] - 2026-12-28

First public release.

- 25-code finding taxonomy (PC-001..PC-025) with evidence-cited
  findings, severities and CLEAR/CAUTION/REFUSE verdicts; stable exit
  codes 0/1/2/3.
- Real PDF low-level parser: byte-level tokenizer, tolerant body
  object scan, classic xref tables and PDF 1.5+ xref streams, /Prev
  incremental chains.
- xref cross-examination: every in-use entry validated against the
  bytes at its recorded offset (PC-015 tamper/corruption evidence).
- Active-content inventory: JavaScript, OpenAction (with combo
  escalation), AA, Launch, URI incl. javascript: schemes, GoToR,
  SubmitForm, RichMedia, XFA, embedded files.
- Filter-chain decoding (Flate, ASCIIHex, ASCII85 with PDF 'u'
  padding) with one-decode-per-stream budget accounting; bombs proven
  by ratio arithmetic (PC-013); opaque filters cited (PC-023).
- Untrusted-data policy: injection-shaped strings cited as data
  (PC-020); credential masking in every evidence surface with
  transparency accounting (PC-024); fail-closed budgets (PC-022) and
  encryption (PC-011).
- 12-fixture deterministic example corpus with committed md+json
  reports; 159 tests; CI matrix 3.10-3.13 with byte-replay, determinism
  proof, verdict pins, read-only/masking/inertness/budget proofs.
