# Security policy

## Reporting

Report vulnerabilities by opening a private GitHub security advisory
or contacting the maintainer. Include the minimal reproducer PDF.

## Scope

pdfcordon is an offline, read-only structural auditor. It never
executes file content, resolves URIs, renders pages, or writes to the
input. Its own attack surface is the parser: hostile PDFs are the
input, so parser robustness (bounded depth/tokens, fail-closed
budgets, no crash on malformed data) is the primary security property
and is regression-tested (`tests/test_security.py`).

## Known non-goals

- No signature validation, no encryption support (encrypted input
  fails closed with PC-011).
- Content inside opaque filters is cited, not decoded.
- Injection detection is pattern-based; it is an evidence aid, not a
  semantic firewall. Instructed text is inert data in every code path.
