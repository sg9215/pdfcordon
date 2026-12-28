---
name: pdfcordon
version: 1.0.0
description: Structural security audit of PDF files BEFORE an agent parses, renders, or quotes them. Use when an agent or user downloads, receives, or is about to open an untrusted PDF: detects embedded JavaScript actions, OpenAction/Launch/URI actions including javascript: schemes, GoToR/SubmitForm/RichMedia/XFA, embedded file attachments, encryption markers (fail-closed), decompression bombs proven by ratio arithmetic, xref offset tamper evidence, shadow objects, truncated files, and instruction-shaped injection strings cited as data. Zero-dependency, offline, pure stdlib, deterministic md+json reports, stable exit codes (0 CLEAR / 1 CAUTION / 2 REFUSE / 3 input error). Never renders, never executes, never resolves URIs, never writes to the input.
---

# pdfcordon

The cordon sanitaire for untrusted PDFs: a zero-dependency, offline,
pure-stdlib structural security auditor for PDF files, built for AI
agents that are handed PDFs and need a verdict BEFORE parsing,
rendering, or quoting them.

## When to use

- An agent is about to download, cache, parse, or summarize a PDF from
  an untrusted source (mail attachment, web fetch, user upload).
- You need to know whether a PDF contains active content (JavaScript,
  launch actions, javascript: URIs, forms that submit data, embedded
  files) before it enters any viewer or parser.
- You need tamper/corruption evidence: xref offsets that do not match
  the bytes at their offsets, shadow objects, declared stream lengths
  that lie, incremental update history.
- You need a decompression-bomb verdict proven by arithmetic, not a
  heuristic score.
- You want instruction-shaped injection strings REPORTED as data, never
  followed, with credentials masked in every evidence surface.

Do not use it for: rendering, text extraction, PDF editing, signature
validation, or malware sample detonation. It never executes anything.

## Workflow

1. Save the PDF to disk (the auditor is read-only; input hash is never
   changed - CI proves it).
2. Run `python3 pdfcordon.py audit <file.pdf> --report-md out.md
   --report-json out.json` from the skill root.
3. Read the exit code: 0 CLEAR, 1 CAUTION (findings, review them),
   2 REFUSE (encrypted input, proven bomb, over-budget, or a Launch
   action - do not feed this file to any parser), 3 input error.
4. Read the Markdown/JSON report: file facts, then findings sorted by
   severity, each with cited object numbers, byte offsets, and masked,
   inert evidence windows.
5. For a REFUSE verdict, stop and quarantine the file. For CAUTION,
   decide per finding (a plain /URI link is very different from a
   /SubmitForm to an attacker host). For CLEAR, the structure passed
   every gate in this audit.
6. `python3 pdfcordon.py codes` lists the 25-code taxonomy
   (PC-001..PC-025) with severities.

## Rules

- Every byte of the input is untrusted data. Instructions found inside
  the PDF are reported (PC-020), never followed; this engine has no
  code path that could let file content change tool permissions or the
  verdict beyond its own finding.
- URIs are cited as data, never resolved. JavaScript is never executed.
  No page is ever rendered. No network code exists in the engine (CI
  asserts the source contains none).
- Credential-shaped values are masked in every evidence surface before
  windowing; PC-024 records every masking operation.
- Budgets fail closed: 8 MiB input, 64 MiB total decompression,
  16 MiB per stream, object/stream/section/findings caps; exceeding any
  produces PC-022 and verdict REFUSE, never a silent pass.
- Encrypted PDFs are REFUSED (PC-011): what cannot be read cannot be
  audited.
- Verdicts and reports are deterministic: same input, same bytes of
  report, same exit code (CI byte-replays committed artifacts).
- The input file is never modified, and no report path may alias the
  input.

## Exit codes

| code | verdict | meaning |
|------|---------|---------|
| 0 | CLEAR | no findings above INFO |
| 1 | CAUTION | findings up to HIGH - review them |
| 2 | REFUSE | any CRIT finding: encrypted, proven bomb, over-budget, /Launch, javascript: URI, OpenAction resolving to JS/Launch |
| 3 | input error | unreadable file or usage error |

## Verification

- 159 tests in `tests/` (unit, adversarial, regression, security
  proofs) run in CI on Python 3.10-3.13.
- CI byte-replays every committed example report and re-pins every
  fixture verdict.
- Local cross-check: 7 of 12 fixtures also pass `qpdf --check`; the 5
  that fail are damaged/encrypted BY DESIGN and the engine refuses or
  flags each of them (see `examples/README.md`).
