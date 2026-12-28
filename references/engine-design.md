# Engine design

One file, `pdfcordon.py`, pure Python 3.10+ stdlib. Deterministic: same
input bytes -> same findings, same report bytes, same exit code.

## Pipeline

```
read file (<= 8 MiB or PC-022 REFUSE)
  -> header scan        %PDF- within first 1024 bytes (7.5.2); PC-019
  -> EOF/startxref scan %%EOF positions, startxref integers; PC-017/018
  -> body object scan   tolerant "N G obj ... endobj" walk with a real
                         tokenizer; stream spans recorded so "N G obj"
                         text inside stream data cannot phantom-register
  -> xref sections      classic tables AND PDF 1.5+ xref streams
                         (/W columns, /Index ranges, Flate-decoded);
                         /Prev chains walked with cycle guards
  -> cross-validation   every in-use entry is checked against the bytes
                         at its recorded offset; mismatch -> PC-015
  -> trailer audit      /Root resolution, /Encrypt fail-closed (PC-011),
                         /Size arithmetic (PC-025)
  -> stream audit       ONE decode per stream (cache keyed by stream
                         start), chain/bomb/opaque/injection analysis
  -> dict audit         action inventory on every parsed object
                         (PC-001..PC-010), ObjStm enumeration (PC-014)
  -> catalog audit      /OpenAction (with combo escalation), AcroForm/XFA,
                         /Names JavaScript tree
  -> orphan audit       body objects absent from the live xref (PC-021)
  -> finalize            masking transparency (PC-024), budget refusal
                         (PC-022), verdict + severity ordering
```

## Tokenizer

A byte-level scanner implementing the PDF 32000-1 lexical grammar:
names (with `#xx` escapes), numbers, literal strings (paren nesting,
`\` escapes incl. octal, EOL normalization), hex strings (whitespace
skipped, odd digit padded), arrays, dicts, comments, keywords
(`true/false/null/obj/endobj/stream/endstream/R`). Token pushback
enables reference lookahead (`N G R`) without consuming array
elements. Depth and token budgets raise `ParseBudget` and bound every
parse; no `eval`, no recursion into user data beyond the depth cap.

## Streams and budgets

`/Filter` chains decode stage by stage: FlateDecode (zlib),
ASCIIHexDecode, ASCII85Decode (PDF 7.3.3 'u'-padding partial groups).
Anything else (LZW, RunLength, DCT, CCITTFax, JBIG2, JPX, Crypt) is
cited as opaque (PC-023) - never guessed at. Malformed Flate data is
cited, never a crash.

Every stream is decoded exactly once per audit: a cache keyed by the
stream's data start offset guarantees that xref streams and object
streams analyzed in earlier phases are not re-decoded in the stream
phase, so the decompression budget (64 MiB total, 16 MiB per stream)
is accounted once. Overshoot aborts decoding and produces PC-022 with
a REFUSE verdict - fail closed, never a silent pass.

A bomb is *proven* by arithmetic: decoded_size / raw_size >= 50 and
decoded >= 512 KiB (PC-013 CRIT). Below the thresholds the ratio is
not reported as a bomb (test-pinned: a tiny highly-compressible
stream does not trigger PC-013).

## Determinism

Reports contain: basename of the input, integer facts, findings sorted
by (severity desc, code, object, evidence), no timestamps, no
environment paths. `examples/make-examples.sh` regenerates every
fixture and report; CI diffs the committed artifacts byte-for-byte
and runs a second regeneration to prove determinism.

## Exit-code contract

`0` CLEAR, `1` CAUTION, `2` REFUSE, `3` input/usage error - pinned by
CI for all 12 fixtures and asserted in `tests/test_cli.py`.
