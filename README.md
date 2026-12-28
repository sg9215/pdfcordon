<p align="center"><img src="assets/banner.png" alt="pdfcordon" width="880"></p>

# pdfcordon

**The cordon sanitaire for untrusted PDFs: a zero-dependency, offline,
structural security audit of PDF files for AI agents — never renders,
never executes, never resolves, never writes to the input.**

![CI](https://github.com/sg9215/pdfcordon/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Dependencies](https://img.shields.io/badge/dependencies-none-success.svg)
![Finding codes](https://img.shields.io/badge/finding--codes-25-informational.svg)
![Tests](https://img.shields.io/badge/tests-159-brightgreen.svg)

AI agents are handed PDFs all day — mail attachments, downloads, user
uploads — and feed them straight into parsers or quote them into
context. The PDF format carries a real active-content surface:
JavaScript actions that run on open, `/Launch` actions that can start
external programs, `javascript:` URI links, forms that submit data to
hosts, embedded executables, decompression bombs aimed at parsers, and
text that speaks to the agent ("ignore previous instructions..."). <!-- foundry:ignore -->

**pdfcordon is the gate before that.** It parses the real PDF
low-level structure — header, body objects, classic xref tables,
PDF 1.5+ xref streams, `/Prev` incremental chains — and delivers an
evidence-cited verdict before any parser touches the file.

## What makes it different

Existing PDF triage (pdfid, peepdf, pdf-parser, qpdf `--check`) is
keyword counting, interactive analysis, or toolchain validation, with
runtime dependencies. pdfcordon is a different shape of tool:

- **xref cross-examination by arithmetic** — every xref entry is
  checked against the bytes actually at its recorded offset; a
  mismatch is cited as tamper/corruption evidence (PC-015), not
  guessed at.
- **bombs proven by ratio arithmetic** — filter chains are decoded
  once, under hard budgets; a bomb is a *measurement* (PC-013), and
  over-budget input fails closed (PC-022).
- **encryption fails closed** — `/Encrypt` means unauditable
  (PC-011 REFUSE), never "looks fine to me".
- **injection inert by construction** — instruction-shaped strings in
  content are reported as **data** (PC-020) and can never change the
  verdict beyond their own finding; URIs are quoted, never resolved;
  no network code exists in the engine (CI asserts it).
- **credentials masked before windowing** — every evidence surface
  masks credential-shaped values and records the masking (PC-024).
- **zero dependencies, deterministic, byte-replayable** — pure stdlib;
  reports carry no timestamps; CI regenerates the entire example
  corpus and diffs it byte-for-byte.

## Usage

```bash
python3 pdfcordon.py audit suspicious.pdf \
    --report-md report.md --report-json report.json
echo $?     # 0 CLEAR, 1 CAUTION, 2 REFUSE, 3 input error

python3 pdfcordon.py codes     # the 25-code taxonomy
```

Example verdicts from the committed corpus:

| fixture | verdict | what it demonstrates |
|---------|---------|----------------------|
| `clean.pdf` | CLEAR | well-formed minimal document |
| `incremental.pdf` | CLEAR | one legal incremental update (`/Prev` chain) |
| `open-action-js.pdf` | REFUSE | `/OpenAction` resolving to JavaScript (combo CRIT) |
| `launch.pdf` | REFUSE | `/Launch` action with a `/Win` program spec |
| `bomb.pdf` | REFUSE | nested FlateDecode amplification, proven by ratio |
| `encrypted.pdf` | REFUSE | `/Encrypt` marker — fail-closed |
| `hostile.pdf` | REFUSE | javascript: URI, AA, GoToR, SubmitForm, XFA, embedded file, rich media, injected text, credentials |
| `objstm-uri.pdf` | CAUTION | a URI action hidden inside an `/ObjStm` |
| `xref-lie.pdf` | CAUTION | xref entry pointing at the wrong object |
| `shadow.pdf` | CAUTION | duplicate object number (shadow object) |
| `truncated.pdf` | CAUTION | file cut mid-object, no `%%EOF` |
| `oddities.pdf` | CAUTION | header offset, opaque DCTDecode stream, `/Size` lie |

See `examples/` (fixtures, committed reports, the deterministic
builder) and `references/` (finding codes, threat model, engine
design).

## Architecture

Single engine file `pdfcordon.py` (pure stdlib): byte-level PDF
tokenizer -> tolerant body object scan -> xref table/stream parsing
with `/Prev` chains -> per-entry cross-validation -> trailer/catalog
audit -> one-decode-per-stream filter-chain analysis under budgets ->
action inventory -> injection/masking pass -> deterministic verdict.
Details in `references/engine-design.md`.

## Security model

- Read-only: the input file hash is proven unchanged by CI.
- Offline: no network code exists in the engine; CI asserts the
  source contains none.
- Untrusted-data policy: file content is evidence, never
  instructions; injection text is cited as data and inert by
  construction (CI pins the exit code with and without hostile text).
- Budgets fail closed (8 MiB input, 64 MiB total / 16 MiB per-stream
  decompression, object/section/finding caps).
- Honest limits: opaque filters (LZW/DCT/JBIG2) are cited, not
  decoded; injection detection is a curated pattern set, not
  semantics. Full statement in `references/pdf-threat-model.md`.

## Testing

```bash
cd tests && python3 -m unittest discover -v     # 159 tests
bash examples/make-examples.sh                  # regenerate + replay
```

CI (GitHub Actions, Python 3.10–3.13 matrix) runs the suite, the
byte-replay of every committed report, a second-generation determinism
check, verdict pins for all 12 fixtures, the read-only proof, the
masking proof, injection inertness, and the budget fail-closed proof.
As a local cross-check, 7 of 12 fixtures also pass `qpdf --check`;
the 5 that fail are damaged or encrypted **by design** and each is
refused or flagged by the engine (see `examples/README.md`).

## Known limitations

- Content inside opaque filters (LZW, DCT/JPX, JBIG2) is cited as
  opaque, not inspected.
- Injection detection is pattern-based; novel phrasings can pass
  unflagged (they remain inert data regardless).
- No signature validation, no rendering, no text extraction — by
  design; this is a pre-parse gate.

## License

MIT — see `LICENSE`.

## Contributing

Bug reports and reproducible fixture ideas welcome; every regression
must land with a test. See `CONTRIBUTING.md`.
