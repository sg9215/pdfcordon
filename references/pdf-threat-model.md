# Threat model

## What the PDF surface looks like to an agent

AI agents routinely receive PDFs (mail attachments, downloads, user
uploads) and feed them into parsers or quote them into context. The PDF
format carries a real active-content surface: JavaScript actions that
run on open, `/Launch` actions that can start external programs,
`javascript:` URI links, forms that submit data to hosts, embedded
executables, and decompression bombs aimed at parsers. Separately, PDF
content is an *indirect prompt injection* vector: text inside the file
that addresses the agent ("ignore previous instructions..."). And a <!-- foundry:ignore -->
PDF's low-level structure can be manipulated - xref offsets that point
at the wrong objects, shadow objects, lying stream lengths - both to
attack sloppy parsers and to hide content from linear scanners.

## In scope (what pdfcordon detects)

- Active content inventory with object-cited evidence: JavaScript,
  OpenAction, AA, Launch, URI (incl. javascript: schemes), GoToR,
  SubmitForm, RichMedia, XFA, embedded files.
- Structural integrity: xref cross-validation by arithmetic (does the
  object at the recorded offset actually start with "N G obj"?),
  duplicate/shadow objects, orphan objects, /Size agreement, %%EOF
  placement, /Length honesty with spec EOL tolerance, incremental
  update (/Prev) history.
- Resource attacks: filter-chain amplification measured by decoding
  under hard budgets, bombs proven by ratio arithmetic, over-budget
  inputs refused fail-closed.
- Content-level hygiene: instruction-shaped strings cited as data
  (PC-020), credential-shaped values masked in every evidence surface
  (PC-024).
- Encryption markers: fail-closed REFUSE, because encrypted streams
  cannot be audited.

## Out of scope (explicitly)

- Rendering pages or extracting text (that is the consumer's job; we
  gate it).
- Executing or sandboxing JavaScript; detonating exploit samples.
- Resolving, fetching, or validating any URI.
- Digital signature validation, X.509 chains, or timestamp trust.
- Detecting exploits inside compressed content beyond the structural
  signals above: an LZW- or JBIG2-encoded stream is cited as opaque
  (PC-023), never guessed at.
- Text-level semantic analysis of document prose beyond the curated
  injection-pattern set.

## Trust boundary

The engine treats every byte of the input as untrusted data:

- Instruction-shaped text is reported (PC-020) with the label DATA and
  never followed; there is no code path by which file content could
  alter tool permissions, the workflow, or the verdict beyond its own
  finding severity.
- URIs are quoted as data, never resolved; no network code exists in
  the engine (CI asserts the source contains none).
- Credential-shaped values are masked before any evidence window is
  rendered; PC-024 records every masking operation for transparency.
- Evidence windows escape control bytes visibly and are rendered inert.

## Attacker classes considered (and the tests that pin them)

| attack class | response | test |
|--------------|----------|------|
| JavaScript on open (OpenAction -> JS) | PC-002 CRIT -> REFUSE | test_findings, fixtures |
| Launch external program | PC-004 CRIT -> REFUSE | test_findings |
| javascript: URI link | PC-005 CRIT -> REFUSE | test_findings |
| Indirect prompt injection in content | PC-020 MED, cited as data; verdict unchanged by text | test_security.InjectionInertness |
| Decompression bomb | PC-013 CRIT by measured ratio | test_findings, bomb.pdf |
| Over-budget input/streams | PC-022 CRIT fail closed | test_security.BudgetFailClosed |
| Encrypted payload | PC-011 CRIT fail closed | encrypted.pdf |
| xref lies / tamper evidence | PC-015 HIGH with byte-level evidence | xref-lie.pdf |
| Shadow objects hiding content | PC-016 HIGH | shadow.pdf |
| Truncated / lying /Length | PC-017 MED | truncated.pdf |
| Phantom objects planted in stream data | suppressed by span tracking | test_regressions |
| Malformed Flate data (crash attempt) | cited as opaque, audit survives | test_findings.test_pc012_malformed_flate |
| Deep nesting / token floods | ParseBudget, bounded | test_engine, fuzz |
| Credential in evidence | masked before windowing | test_security.MaskingProofs |

## Limits (honest)

- The engine parses one language level of PDF; exotic encoder tricks
  inside opaque filters (LZW, JBIG2, DCT) are cited, not decoded.
- Injection detection is a curated pattern set, not semantics: novel
  phrasings can pass unflagged (they remain inert data regardless).
- `qpdf --check` is used only as a local cross-check on fixtures, not
  as a release gate; 7/12 fixtures pass it, the rest are damaged or
  encrypted by design.
