# Finding codes

pdfcordon emits codes PC-001..PC-025. Severities: INFO (1), LOW (2),
MED (4), HIGH (8), CRIT (16). Verdict rules: any CRIT -> REFUSE; any
LOW..HIGH -> CAUTION; INFO-only -> CLEAR. Every finding cites object
numbers and byte offsets; evidence is masked before windowing.

| code | severity | fires when | evidence cited |
|------|----------|------------|----------------|
| PC-001 | HIGH | an action dict with `/S /JavaScript`, a `/JS` key, or a `/Names /JavaScript` tree exists | object id, /JS payload size or masked preview |
| PC-002 | HIGH (CRIT combo) | catalog `/OpenAction` present; array form is LOW; resolves to JS or Launch -> CRIT | object id, resolved action |
| PC-003 | MED | any dict carries an `/AA` additional-actions dictionary | object id, trigger keys (e.g. /PO, /O, /E) |
| PC-004 | CRIT | an action with `/S /Launch` (starts an external program) | object id, `/Win` parameters |
| PC-005 | MED (CRIT if `javascript:`) | an action with `/S /URI` and a `/URI` string | object id, the URI quoted as data |
| PC-006 | MED | an action with `/S /GoToR` (remote document) | object id |
| PC-007 | HIGH | an action with `/S /SubmitForm` (network exfiltration channel) | object id, `/F` target | <!-- foundry:ignore -->
| PC-008 | HIGH | `/Type /RichMedia` or `/RichMediaInstance`/`/RichMediaConfiguration` (Flash-era content) | object id |
| PC-009 | MED | `/XFA` XML forms (in any dict, or catalog `/AcroForm/XFA`) | object id, XFA shape |
| PC-010 | HIGH | `/Type /EmbeddedFile`, `/FileAttachment`, or an `/EF` dict (attachments) | object id, /EF keys, filename |
| PC-011 | CRIT | trailer carries `/Encrypt` | fail-closed: unauditable without credentials |
| PC-012 | MED | a stream with a multi-stage `/Filter` chain | object id, the chain |
| PC-013 | CRIT | decoded size / raw size >= 50x and decoded >= 512 KiB | raw bytes, decoded bytes, measured ratio |
| PC-014 | INFO | `/Type /ObjStm` object streams hide objects | declared /N, parsed object numbers |
| PC-015 | HIGH | xref entry does not match the bytes at its recorded offset (corruption or tamper evidence) | object number, declared offset, actual bytes |
| PC-016 | HIGH | an object number defined twice in the body (shadow object; linear scanners may read the wrong one) | both byte offsets |
| PC-017 | MED/HIGH | truncated or structurally corrupt: no %%EOF, EOF far from end, stream `/Length` that lies, missing header | tail bytes, /Length vs measured distance |
| PC-018 | INFO | multiple %%EOF markers / xref sections chained via /Prev (incremental updates) | positions and revision count |
| PC-019 | INFO | `%PDF-` header not at byte 0 (spec tolerance: within 1024) | header offset, leading bytes |
| PC-020 | MED | instruction-shaped strings in content streams (injection text) | pattern name, decoded offset, masked window, labeled DATA |
| PC-021 | LOW | object present in body but absent from the live xref (orphan) | object id, byte offset |
| PC-022 | CRIT | any structural or decompression budget exceeded | which budget and the numbers |
| PC-023 | INFO | a filter this auditor cannot decode (LZW, DCT, JBIG2, malformed Flate) | the filter name, raw size - cited, not guessed |
| PC-024 | INFO | credential-shaped values were masked in evidence surfaces | count and kinds of masking operations |
| PC-025 | LOW | trailer `/Size` disagrees with the highest object number | /Size vs actual |

## Severity rationale

CRIT is reserved for what is unauditable or actively dangerous for an
agent pipeline: encrypted content (cannot be verified), decompression
bombs (proven by arithmetic), exceeded budgets (fail closed), `/Launch`
(program execution), and `javascript:` URIs or `/OpenAction` chains
that execute scripts at document open. Everything else is evidence for
a human (or agent) review decision.

## Budgets (all fail-closed, PC-022)

| budget | default |
|--------|---------|
| input file | 8 MiB |
| total decompression (whole file) | 64 MiB |
| per-stream decompression | 16 MiB |
| indirect objects in body | 10,000 |
| streams analyzed | 20,000 |
| xref sections chained | 64 |
| xref entries | 200,000 |
| findings | 400 |
| dict depth / tokens per object | 64 / 20,000 |
| bomb thresholds | ratio >= 50x and >= 512 KiB decoded |
