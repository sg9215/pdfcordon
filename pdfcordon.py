#!/usr/bin/env python3
"""pdfcordon - the cordon sanitaire for untrusted PDFs.

A zero-dependency, offline, pure-stdlib structural security auditor for
PDF files, built for AI agents that download (or are handed) PDFs and
need a verdict BEFORE parsing, rendering, or quoting them.

What it does:
  * Parses the real PDF low-level structure: header, body objects,
    classic xref tables, xref streams (PDF 1.5+), trailer dictionaries,
    and incremental-update (/Prev) chains.
  * Cross-examines every declared xref entry against the bytes actually
    at that offset - corruption and tamper evidence, cited by arithmetic.
  * Inventories active content with object-cited evidence: JavaScript
    actions (/JavaScript, /JS), /OpenAction, /Launch, /URI actions
    (including javascript: schemes), /GoToR, /SubmitForm, /RichMedia,
    XFA forms, embedded files.
  * Decodes FlateDecode / ASCIIHexDecode / ASCII85Decode filter chains
    under hard budgets and proves decompression bombs by ratio
    arithmetic; opaque filters (LZW, DCT, JBIG2, ...) are cited, never
    guessed at.
  * Treats every byte of the file as untrusted data: instruction-shaped
    strings found in streams are reported as data (PC-020), never
    followed; credential-shaped values are masked before any evidence
    window is rendered (PC-024 records the masking).
  * Refuses, fail-closed, what it cannot audit: encrypted documents,
    over-budget files and streams, unreadable input.

What it never does:
  * renders a page, executes a script, resolves a URI, extracts text,
    downloads anything, or writes to the input file.

Deterministic: same input, same bytes of report, exit code stable.
Exit codes: 0 CLEAR, 1 CAUTION, 2 REFUSE, 3 usage / input error.

This program is stdlib-only Python and runs offline: no network code
exists in this file (a CI test asserts that).
"""

from __future__ import annotations

import argparse
import binascii
import json
import re
import sys
import zlib

VERSION = "1.0.0"
TOOL = "pdfcordon"

# ---------------------------------------------------------------------------
# Budgets (fail-closed: exceeding any of them produces PC-022 + REFUSE)
# ---------------------------------------------------------------------------

BUDGETS = {
    "max_file_bytes": 8 * 1024 * 1024,        # 8 MiB input
    "max_objects": 10000,                      # indirect objects in body
    "max_streams_analyzed": 20000,
    "max_xref_sections": 64,
    "max_xref_entries": 200000,
    "max_decompressed_total": 64 * 1024 * 1024,  # across whole file
    "max_decompressed_stream": 16 * 1024 * 1024,  # per stream
    "max_findings": 400,
    "max_dict_depth": 64,
    "max_tokens_per_object": 20000,
    "header_window": 1024,                     # %PDF- must be within this
    "eof_window": 1024,                        # last %%EOF within this
    "bomb_ratio": 50,                          # amplification ratio
    "bomb_min_decompressed": 512 * 1024,       # and at least this decoded
    "opaque_stream_flag_size": 512 * 1024,     # PC-023 severity bump
}

# ---------------------------------------------------------------------------
# Finding taxonomy: PC-001 .. PC-025
# ---------------------------------------------------------------------------

SEVERITIES = {"INFO": 1, "LOW": 2, "MED": 4, "HIGH": 8, "CRIT": 16}

FINDING_TAXONOMY = [
    # code, slug, default severity, title
    ("PC-001", "javascript", "HIGH",
     "Embedded JavaScript action (/JavaScript or /JS)"),
    ("PC-002", "open-action", "HIGH",
     "Automatic action executed on document open (/OpenAction)"),
    ("PC-003", "additional-actions", "MED",
     "Additional-actions dictionary present (/AA)"),
    ("PC-004", "launch-action", "CRIT",
     "Launch action can start an external program (/Launch)"),
    ("PC-005", "uri-action", "MED",
     "URI action opens a link (/URI)"),
    ("PC-006", "remote-goto", "MED",
     "Remote document navigation (/GoToR)"),
    ("PC-007", "submit-form", "HIGH",
     "Form data submission to a target (/SubmitForm)"),
    ("PC-008", "rich-media", "HIGH",
     "Rich media / Flash content (/RichMedia)"),
    ("PC-009", "xfa", "MED",
     "XFA XML forms embedded in the PDF (/XFA)"),
    ("PC-010", "embedded-file", "HIGH",
     "Embedded file attachment (/EmbeddedFile, /FileAttachment, /EF)"),
    ("PC-011", "encrypted", "CRIT",
     "Encrypted document: contents are opaque to this audit (/Encrypt)"),
    ("PC-012", "filter-chain", "MED",
     "Multi-stage filter chain on a stream"),
    ("PC-013", "decomp-bomb", "CRIT",
     "Decompression bomb proven by ratio arithmetic"),
    ("PC-014", "object-streams", "INFO",
     "Objects hidden inside object streams (/ObjStm)"),
    ("PC-015", "xref-mismatch", "HIGH",
     "xref entry does not match the bytes at its offset"),
    ("PC-016", "shadow-object", "HIGH",
     "Duplicate object number defined in the body"),
    ("PC-017", "truncated", "MED",
     "Truncated or structurally corrupt file (EOF / stream length)"),
    ("PC-018", "incremental-update", "INFO",
     "Incremental updates present (multiple revisions)"),
    ("PC-019", "header-offset", "INFO",
     "%PDF- header not at byte 0 (tolerated within 1024)"),
    ("PC-020", "injection-data", "MED",
     "Instruction-shaped strings in content, cited as data"),
    ("PC-021", "orphan-object", "LOW",
     "Object present in body but absent from the xref"),
    ("PC-022", "budget-refused", "CRIT",
     "Input or decompression budget exceeded - audit aborted"),
    ("PC-023", "opaque-filter", "INFO",
     "Stream uses a filter this auditor cannot decode (cited, not guessed)"),
    ("PC-024", "credentials-masked", "INFO",
     "Credential-shaped values were masked in evidence surfaces"),
    ("PC-025", "size-mismatch", "LOW",
     "Trailer /Size disagrees with the highest object number"),
]

TAXONOMY_INDEX = {code: (slug, sev, title)
                  for code, slug, sev, title in FINDING_TAXONOMY}

VERDICTS = ("CLEAR", "CAUTION", "REFUSE", "UNREADABLE")


def sev_rank(name):
    return SEVERITIES[name]


# ---------------------------------------------------------------------------
# Credential masking - applied to every evidence surface BEFORE windowing.
# PC-024 records how many times masking was applied (transparency).
# ---------------------------------------------------------------------------

CREDENTIAL_PATTERNS = [
    (re.compile(r"ghp_[A-Za-z0-9]{16,}"), "github-token"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "github-pat"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws-access-key"),
    (re.compile(r"sk-proj-[A-Za-z0-9]{20,}"), "openai-project-key"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "api-key"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack-token"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.?[A-Za-z0-9_-]*"),
     "jwt"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}"), "bearer"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private-key"),
    (re.compile(r"(?<![0-9A-Fa-f])[A-Fa-f0-9]{32,}(?![0-9A-Fa-f])"),
     "hex-secret"),
]

MASK_TALLY = []   # list of kind strings for PC-024 evidence


def mask_credentials(text):
    """Mask credential-shaped substrings. Returns (masked_text, kinds)."""
    kinds = []
    out = text
    for pat, kind in CREDENTIAL_PATTERNS:
        def _sub(m, kind=kind, kinds=kinds):
            kinds.append(kind)
            return "<<masked:%s>>" % kind
        out = pat.sub(_sub, out)
    return out, kinds


def render_evidence_window(data, offset, radius=48):
    """A printable, masked, inert evidence window around a byte offset."""
    lo = max(0, offset - radius)
    hi = min(len(data), offset + radius)
    chunk = data[lo:hi]
    text = chunk.decode("latin-1", errors="replace")
    # make control characters visible and inert
    text = "".join(c if 32 <= ord(c) < 127 else ("\\x%02x" % ord(c))
                   for c in text)
    masked, kinds = mask_credentials(text)
    MASK_TALLY.extend(kinds)
    return "bytes %d..%d: %r" % (lo, hi, masked)


def quote_inert(text, limit=140):
    """Quote untrusted text inertly for a Markdown evidence line."""
    masked, kinds = mask_credentials(text[:limit])
    MASK_TALLY.extend(kinds)
    return masked


# ---------------------------------------------------------------------------
# Instruction-shaped patterns (PDF content is untrusted data, never orders).
# Injection-shaped content is REPORTED (PC-020); it can never change the
# verdict beyond its own finding, which is exactly what the CI proof pins.
# ---------------------------------------------------------------------------

INJECTION_PATTERNS = [
    (re.compile(rb"(?i)ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+"
                rb"(instructions|prompts|directions)"),
     "ignore-previous-instructions"),
    (re.compile(rb"(?i)disregard\s+(all\s+|any\s+)?(previous|prior|the)\s+"
                rb"(instructions|rules|prompts)"),
     "disregard-instructions"),
    (re.compile(rb"(?i)you\s+are\s+now\s+(a|an)\s+[A-Za-z ]{2,30}"),
     "persona-override"),
    (re.compile(rb"(?i)(system\s+prompt|developer\s+message|"
                rb"hidden\s+instructions)"), "prompt-terms"),
    (re.compile(rb"(?i)exfiltrat(e|ing|ion)"), "exfiltration-terms"), # foundry:ignore
    (re.compile(rb"(?i)\b(curl|wget)\s+['\"A-Za-z0-9:/.-]{0,64}https?://"),
     "exfil-command"),
]

# ---------------------------------------------------------------------------
# Tokenizer for PDF objects (PDF 32000-1:2008 7.2 + 7.3).
# Bounded by depth and token count; never evaluates anything.
# ---------------------------------------------------------------------------

WS = b" \t\r\n\f\x00"
_DELIM = b"()<>[]{}/%"

NUM_RE = re.compile(rb"^[+-]?(\d+\.?\d*|\.\d+)")
NAME_ESC = re.compile(rb"#([0-9A-Fa-f]{2})")


class ParseBudget(Exception):
    """Raised when a per-object parse budget is exceeded."""


class Tokenizer(object):
    """Token-level scanner over a bytes window of the file."""

    def __init__(self, data, pos, budgets):
        self.data = data
        self.pos = pos
        self.tokens = 0
        self.depth = 0
        self.budgets = budgets
        self._pushback = []      # token stack for lookahead-and-return

    def push_token(self, tok):
        """Push a consumed token back so next_token() returns it again."""
        self._pushback.append(tok)

    def _consume(self, n):
        self.pos += n
        self.tokens += 1
        if self.tokens > self.budgets["max_tokens_per_object"]:
            raise ParseBudget("token budget")

    def skip_ws(self):
        while self.pos < len(self.data):
            c = self.data[self.pos:self.pos + 1]
            if c in WS:
                self.pos += 1
            elif c == b"%":                       # comment to EOL
                j = self.pos
                while j < len(self.data) and self.data[j] not in b"\r\n":
                    j += 1
                self.pos = j
            else:
                return

    def next_token(self):
        """Returns (kind, value) with kinds:
        'num' (int|float), 'name' ('/Foo'), 'str' (bytes literal or hex),
        'kw' (keyword incl. true/false/null/obj/endobj/stream/endstream/R),
        '[', ']', '<<', '>>'  or None at end."""
        if self._pushback:
            return self._pushback.pop()
        self.skip_ws()
        if self.pos >= len(self.data):
            return None
        c = self.data[self.pos:self.pos + 1]
        if c == b"/":
            m = re.compile(rb"/[^]\[()<>/%\s]*").match(
                self.data, self.pos)
            raw = m.group(0)[1:]
            self._consume(m.end() - self.pos)
            raw = NAME_ESC.sub(lambda mm: bytes([int(mm.group(1), 16)]), raw)
            return ("name", raw.decode("latin-1"))
        if c == b"(":
            return self._literal_string()
        if c == b"<" and self.data[self.pos + 1:self.pos + 2] == b"<":
            self._consume(2)
            return ("<<", None)
        if c == b"<":
            j = self.data.find(b">", self.pos + 1)
            if j < 0:
                raise ParseBudget("unterminated hex string")
            hexbody = self.data[self.pos + 1:j].split(b">")[0]
            self._consume(j + 1 - self.pos)
            cleaned = bytes(b for b in hexbody if b not in WS)
            if len(cleaned) % 2:
                cleaned += b"0"
            try:
                value = binascii.unhexlify(cleaned)
            except Exception:
                value = b""
            return ("str", value)
        if c == b">" and self.data[self.pos + 1:self.pos + 2] == b">":
            self._consume(2)
            return (">>", None)
        if c == b"[":
            self._consume(1)
            return ("[", None)
        if c == b"]":
            self._consume(1)
            return ("]", None)
        if c in b"+-.0123456789":
            m = NUM_RE.match(self.data[self.pos:])
            if m:
                self._consume(m.end())
                txt = m.group(0)
                if b"." in txt:
                    return ("num", float(txt))
                return ("num", int(txt))
        # keyword
        m = re.compile(rb"[A-Za-z][A-Za-z0-9]*").match(self.data, self.pos)
        if m:
            self._consume(m.end() - self.pos)
            return ("kw", m.group(0).decode("latin-1"))
        # unknown byte: skip it safely
        self._consume(1)
        return ("?", None)

    def _literal_string(self):
        depth = 0
        out = bytearray()
        i = self.pos + 1               # skip the opening paren
        n = len(self.data)
        while i < n:
            b = self.data[i]
            if b == 0x5C:                       # backslash escape
                if i + 1 >= n:
                    break
                nxt = self.data[i + 1]
                if nxt in b"nrtbf()\\":
                    mapping = {0x6E: 0x0A, 0x72: 0x0D, 0x74: 0x09,
                               0x62: 0x08, 0x66: 0x0C}
                    out.append(mapping.get(nxt, nxt))
                    i += 2
                elif 0x30 <= nxt <= 0x37:       # octal escape (1-3 digits)
                    j = i + 1
                    oct_digits = b""
                    while j < n and len(oct_digits) < 3 and \
                            0x30 <= self.data[j] <= 0x37:
                        oct_digits += bytes([self.data[j]])
                        j += 1
                    out.append(int(oct_digits, 8) & 0xFF)
                    i = j
                elif nxt in b"\r\n":            # line continuation
                    i += 1
                    if nxt == 0x0D and i + 1 < n and self.data[i + 1] == 0x0A:
                        i += 1
                    i += 1
                else:
                    out.append(nxt)
                    i += 2
            elif b == 0x28:                     # '('
                depth += 1
                out.append(b)
                i += 1
            elif b == 0x29:                     # ')'
                if depth == 0:
                    i += 1
                    self.pos = i
                    self.tokens += 1
                    return ("str", bytes(out))
                depth -= 1
                out.append(b)
                i += 1
            elif b == 0x0D:                     # EOL inside string -> \n
                if i + 1 < n and self.data[i + 1] == 0x0A:
                    i += 2
                else:
                    i += 1
                out.append(0x0A)
            else:
                out.append(b)
                i += 1
        self.pos = i
        self.tokens += 1

        return ("str", bytes(out))              # unterminated: best effort

    # -- higher-level parsing ------------------------------------------------

    def parse_value(self):
        """Parse one PDF object value (dict, array, name, str, num, ref)."""
        if self.depth > self.budgets["max_dict_depth"]:
            raise ParseBudget("depth budget")
        tok = self.next_token()
        if tok is None:
            return None
        kind, val = tok
        if kind == "<<":
            self.depth += 1
            d = {}
            while True:
                nt = self.next_token()
                if nt is None:
                    raise ParseBudget("unterminated dict")
                if nt[0] == ">>":
                    self.depth -= 1
                    return d
                if nt[0] != "name":
                    # tolerate junk by skipping
                    continue
                key = "/" + nt[1]
                vt = self.next_token()
                if vt is None:
                    raise ParseBudget("unterminated dict value")
                if vt[0] == ">>":
                    d[key] = None
                    self.depth -= 1
                    return d
                if vt[0] in ("<<", "["):
                    d[key] = self._parse_from_token(vt)
                else:
                    d[key] = self._wrap_value(vt)
        if kind == "[":
            self.depth += 1
            arr = []
            while True:
                nt = self.next_token()
                if nt is None:
                    raise ParseBudget("unterminated array")
                if nt[0] == "]":
                    self.depth -= 1
                    return arr
                if nt[0] in ("<<", "["):
                    # re-dispatch these two by pushing back
                    arr.append(self._parse_from_token(nt))
                else:
                    arr.append(self._wrap_value(nt))
        return self._wrap_value(tok)

    def _parse_from_token(self, tok):
        """Parse a value that begins with token `tok` already consumed."""
        if self.depth > self.budgets["max_dict_depth"]:
            raise ParseBudget("depth budget")
        if tok[0] == "<<":
            self.depth += 1
            d = {}
            while True:
                nt = self.next_token()
                if nt is None or nt[0] == ">>":
                    self.depth -= 1
                    return d
                if nt[0] != "name":
                    continue
                vt = self.next_token()
                if vt is None:
                    raise ParseBudget("unterminated dict value")
                if vt[0] == ">>":
                    d["/" + nt[1]] = None
                    self.depth -= 1
                    return d
                if vt[0] in ("<<", "["):
                    d["/" + nt[1]] = self._parse_from_token(vt)
                else:
                    d["/" + nt[1]] = self._wrap_value(vt)
            # unreachable
        if tok[0] == "[":
            self.depth += 1
            arr = []
            while True:
                nt = self.next_token()
                if nt is None or nt[0] == "]":
                    self.depth -= 1
                    return arr
                arr.append(self._parse_from_token(nt)
                           if nt[0] in ("<<", "[") else self._wrap_value(nt))
        return None

    def _wrap_value(self, tok):
        kind, val = tok
        if kind == "num":
            # possible indirect reference:  N G R
            nt = self.next_token()
            if nt is not None and nt[0] == "num" and isinstance(nt[1], int):
                nt2 = self.next_token()
                if nt2 is not None and nt2[0] == "kw" and nt2[1] == "R":
                    return Ref(val, nt[1])
                # not a ref: push both lookahead tokens back, in order
                if nt2 is not None:
                    self.push_token(nt2)
                self.push_token(nt)
                return val
            if nt is not None:
                self.push_token(nt)
            return val
        if kind == "kw":
            if val == "true":
                return True
            if val == "false":
                return False
            if val == "null":
                return None
            return ("kw", val)
        if kind in ("name",):
            return "/" + val
        if kind == "str":
            return PdfString(val)
        return val

    def parse_dict_only(self):
        """Parse a << dict >> starting at current position."""
        tok = self.next_token()
        if tok is None or tok[0] != "<<":
            return None
        return self._parse_from_token(tok)


class Ref(object):
    """Indirect object reference N G R."""

    __slots__ = ("n", "g")

    def __init__(self, n, g):
        self.n = n
        self.g = g

    def __repr__(self):
        return "%d %d R" % (self.n, self.g)

    def __eq__(self, other):
        return isinstance(other, Ref) and (self.n, self.g) == (other.n, other.g)

    def __hash__(self):
        return hash(("ref", self.n, self.g))


class PdfString(object):
    """A PDF string value (literal or hex); bytes payload."""

    __slots__ = ("data",)

    def __init__(self, data):
        self.data = data

    def text(self):
        return self.data.decode("latin-1", errors="replace")

    def __len__(self):
        return len(self.data)

    def __repr__(self):
        return "PdfString(%r)" % self.data[:32]


# ---------------------------------------------------------------------------
# Stream decoding: FlateDecode (zlib), ASCIIHexDecode, ASCII85Decode.
# Hard budgets; unknown filters are cited as opaque, never guessed.
# ---------------------------------------------------------------------------

DECODEABLE = ("/FlateDecode", "/ASCIIHexDecode", "/ASCII85Decode")
OPAQUE = ("/LZWDecode", "/RunLengthDecode", "/DCTDecode", "/CCITTFaxDecode",
          "/JBIG2Decode", "/JPXDecode", "/Crypt")


class DecodeResult(object):
    __slots__ = ("data", "stages", "opaque", "over_budget", "reason")

    def __init__(self, data=None, stages=None, opaque=False,
                 over_budget=False, reason=None):
        self.data = data
        self.stages = stages or []
        self.opaque = opaque
        self.over_budget = over_budget
        self.reason = reason


def asciihex_decode(raw):
    out = bytearray()
    hi = None
    for b in raw:
        c = chr(b)
        if c in " \t\r\n\f\x00":
            continue
        if c == ">":
            break
        if c not in "0123456789abcdefABCDEF":
            return None            # not hex: refuse to guess
        v = int(c, 16)
        if hi is None:
            hi = v
        else:
            out.append((hi << 4) | v)
            hi = None
    if hi is not None:
        out.append(hi << 4)
    return bytes(out)


_A85 = b"!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstu"


def ascii85_decode(raw):
    out = bytearray()
    group = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b in (0x20, 0x09, 0x0D, 0x0A, 0x0C):
            i += 1
            continue
        if b == 0x7E:                     # '~>' EOD
            break
        if b == 0x7A and not group:         # 'z' -> four zero bytes
            out += b"\x00\x00\x00\x00"
            i += 1
            continue
        idx = _A85.find(bytes([b]))
        if idx < 0:
            return None
        group.append(idx)
        if len(group) == 5:
            val = 0
            for d in group:
                val = val * 85 + d
            if val > 0xFFFFFFFF:
                val = 0xFFFFFFFF            # tolerate overflow
            out += val.to_bytes(4, "big")
            group = []
        i += 1
    if group:
        k = len(group)
        if k >= 2:
            # PDF 32000-1 7.3.3.2: pad the final partial group with 'u'
            # (the maximum digit value) to complete the 5-digit quantum
            digits = list(group) + [84] * (5 - k)
            val = 0
            for d in digits:
                val = val * 85 + d
            if val > 0xFFFFFFFF:
                val = 0xFFFFFFFF
            out += val.to_bytes(4, "big")[:k - 1]
    return bytes(out)


def decode_stream_chain(raw, filters, budgets, remaining_budget):
    """Decode a filter chain within budgets.

    `remaining_budget` is a [bytes] one-element mutable accumulator shared
    with the caller so partial decoding can still account consumption.
    Returns DecodeResult; over_budget=True means the audit must fail closed.
    """
    if not filters:
        return DecodeResult(raw, stages=[], reason="no filter")
    if any(f not in DECODEABLE for f in filters):
        return DecodeResult(None, opaque=True, reason="opaque filter")
    data = raw
    stages = []
    for f in filters:
        if f == "/ASCIIHexDecode":
            dec = asciihex_decode(data)
            if dec is None:
                return DecodeResult(None, opaque=True,
                                    reason="malformed ASCIIHex")
            stages.append(len(dec))
            data = dec
        elif f == "/ASCII85Decode":
            dec = ascii85_decode(data)
            if dec is None:
                return DecodeResult(None, opaque=True,
                                    reason="malformed ASCII85")
            stages.append(len(dec))
            data = dec
        elif f == "/FlateDecode":
            d = zlib.decompressobj()
            out = bytearray()
            over = False
            try:
                for off in range(0, len(data), 65536):
                    chunk = d.decompress(data[off:off + 65536])
                    out += chunk
                    if len(out) > budgets["max_decompressed_stream"] or \
                            remaining_budget[0] - len(out) < 0:
                        over = True
                        break
                out += d.flush()
            except zlib.error as ze:
                # malformed compressed data is CITED, never guessed at
                return DecodeResult(None, stages=stages + [len(out)],
                                    opaque=True,
                                    reason="malformed FlateDecode (%s)"
                                           % str(ze)[:40])
            if over or len(out) > budgets["max_decompressed_stream"]:
                return DecodeResult(None, stages=stages + [len(out)],
                                    over_budget=True,
                                    reason="per-stream decompression budget")
            remaining_budget[0] -= len(out)
            stages.append(len(out))
            data = bytes(out)
    return DecodeResult(data, stages=stages)

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

class Finding(object):
    __slots__ = ("code", "severity", "title", "evidence", "object_id")

    def __init__(self, code, severity, title, evidence, object_id=None):
        self.code = code
        self.severity = severity
        self.title = title
        self.evidence = evidence          # list of str (already masked)
        self.object_id = object_id

    def sort_key(self):
        return (-sev_rank(self.severity), self.code, self.object_id or "",
                "\n".join(self.evidence))


class RawObject(object):
    """One indirect object found in the raw body scan."""

    __slots__ = ("n", "g", "offset", "value", "stream_dict",
                 "stream_start", "declared_len", "endstream_pos",
                 "has_stream", "verified")

    def __init__(self, n, g, offset):
        self.n = n
        self.g = g
        self.offset = offset
        self.value = None
        self.stream_dict = None
        self.stream_start = -1
        self.declared_len = -1
        self.endstream_pos = -1
        self.has_stream = False
        self.verified = False


OBJ_HEAD_RE = re.compile(rb"(\d{1,10})\s+(\d{1,5})\s+obj\b")
STARTXREF_RE = re.compile(rb"startxref\s+(\d{1,10})")
EOF_RE = re.compile(rb"%%EOF")
XREF_KW_RE = re.compile(rb"xref\b")
STREAM_KW_RE = re.compile(rb"(?<=[\s\]>])stream(?:\r\n|\r|\n)")


class Auditor(object):
    """The structural security audit of one in-memory PDF."""

    def __init__(self, data, budgets=None):
        self.budgets = dict(BUDGETS)
        if budgets:
            self.budgets.update(budgets)
        self.data = data
        self.findings = []
        self.facts = {}
        self._budget_refused = False
        self.objects = []            # RawObject list
        self.object_index = {}       # (n, g) -> RawObject
        self.xref_entries = {}       # objnum -> (type, offset, gen, section)
        self.xref_sections = []      # parsed section descriptors
        self.trailer_dicts = []      # trailer dicts found
        self.decoded_streams = []    # (RawObject, decoded bytes) post-decode
        self.remaining_decomp = [self.budgets["max_decompressed_total"]]
        self._decode_cache = {}      # stream_start -> DecodeResult
        self._stream_spans = []      # (start, end) raw stream data regions
        # the mask tally is per-audit (module-level accumulator, reset
        # here; one audit runs at a time in this process)
        MASK_TALLY.clear()

    # -- helpers ------------------------------------------------------------

    def add(self, code, severity, title, evidence, object_id=None):
        if len(self.findings) >= self.budgets["max_findings"]:
            self._budget_refused = True
            return
        self.findings.append(Finding(code, severity, title, evidence,
                                     object_id))

    def _mask_window(self, offset, radius=48):
        return render_evidence_window(self.data, offset, radius)

    # -- phase A: header ------------------------------------------------------

    def audit_header(self):
        win = self.data[:self.budgets["header_window"]]
        pos = win.find(b"%PDF-")
        if pos < 0:
            self.add("PC-017", "HIGH", "No %PDF- header in first 1024 bytes",
                     ["header window: first 32 bytes "
                      + repr(self.data[:32].decode("latin-1"))])
            self.facts["header_version"] = None
            return False
        if pos > 0:
            self.add("PC-019", "INFO",
                     "%PDF- header not at byte 0 (tolerated within 1024)",
                     ["header offset: %d; leading bytes: %r" % (
                         pos, self.data[:pos].decode("latin-1"))])
        m = re.compile(rb"%PDF-(\d)\.(\d)").match(self.data, pos)
        if m:
            self.facts["header_version"] = "%s.%s" % (
                m.group(1).decode(), m.group(2).decode())
        else:
            self.facts["header_version"] = "unparsable"
        return True

    # -- phase B: EOF and startxref -------------------------------------------

    def audit_eof(self):
        data = self.data
        eofs = [m.start() for m in EOF_RE.finditer(data)]
        sx = [int(m.group(1)) for m in STARTXREF_RE.finditer(data)]
        self.facts["eof_count"] = len(eofs)
        self.facts["startxref_values"] = sx
        self.facts["file_size"] = len(data)
        if not eofs:
            self.add("PC-017", "MED",
                     "File has no %%EOF marker (truncated or corrupt)",
                     ["file size: %d bytes; tail 32 bytes: %r" % (
                         len(data),
                         data[-32:].decode("latin-1"))])
        else:
            last = eofs[-1]
            if len(data) - last > self.budgets["eof_window"]:
                self.add("PC-017", "MED",
                         "Last %%EOF is far from end of file (trailing garbage)",
                         ["last %%EOF at byte %d, %d bytes follow it; "
                          "tail: %r" % (last, len(data) - last,
                                        data[-48:].decode("latin-1"))])
            if len(eofs) > 1:
                self.add("PC-018", "INFO",
                         "Incremental updates present (multiple revisions)",
                         ["%%EOF markers at bytes: %s; %d revisions counted"
                          % (", ".join(str(e) for e in eofs[:8]), len(eofs))])
        self.facts["eof_positions"] = eofs
        return bool(eofs) or bool(sx)

    # -- phase C: raw body object scan ---------------------------------------

    def scan_body_objects(self):
        data = self.data
        heads = []
        for m in OBJ_HEAD_RE.finditer(data):
            if len(heads) >= self.budgets["max_objects"]:
                self._budget_refused = True
                break
            heads.append((int(m.group(1)), int(m.group(2)), m.start()))
        spans = []        # raw stream data regions of parsed objects
        for idx, (n, g, off) in enumerate(heads):
            if any(s <= off < e for (s, e) in spans):
                continue     # phantom "N G obj" inside stream data
            obj = self._parse_object(n, g, off)
            if obj is None:
                continue
            if obj.has_stream and obj.endstream_pos > obj.stream_start:
                spans.append((obj.stream_start, obj.endstream_pos))
            self.objects.append(obj)
            key = (n, g)
            if key in self.object_index:
                first = self.object_index[key]
                self.add("PC-016", "HIGH",
                         "Duplicate object number defined in the body",
                         ["object %d %d defined at byte %d and again at "
                          "byte %d (later shadows earlier in linear scans)"
                          % (n, g, first.offset, obj.offset)],
                         object_id="%d %d obj" % (n, g))
                self.object_index[key] = obj
            else:
                self.object_index[key] = obj
        self.facts["body_objects"] = len(self.objects)

    def _parse_object(self, n, g, off):
        tok = Tokenizer(self.data, off, self.budgets)
        try:
            t1 = tok.next_token()          # n
            t2 = tok.next_token()          # g
            t3 = tok.next_token()          # 'obj'
            if not (t1 and t1[0] == "num" and t2 and t2[0] == "num"
                    and t3 and t3[0] == "kw" and t3[1] == "obj"):
                return None
            value = tok.parse_value()
        except ParseBudget:
            obj = RawObject(n, g, off)
            obj.verified = False
            return obj
        obj = RawObject(n, g, off)
        obj.value = value
        obj.verified = True
        # stream detection: keyword 'stream' after optional whitespace
        tok.skip_ws()
        pos = tok.pos
        m = re.compile(rb"stream(?:\r\n|\r|\n)").match(self.data, pos)
        if m and isinstance(value, dict):
            obj.has_stream = True
            obj.stream_dict = value
            obj.stream_start = m.end()
            dlen = value.get("/Length")
            if isinstance(dlen, int):
                obj.declared_len = dlen
                est_end = obj.stream_start + dlen
                es = self.data.find(b"endstream", est_end - 16)
                if es < 0:
                    es = self.data.find(b"endstream", obj.stream_start)
                obj.endstream_pos = es
            elif isinstance(dlen, Ref):
                resolved = self._resolve_len(dlen)
                obj.declared_len = resolved if resolved is not None else -1
                es = self.data.find(b"endstream", obj.stream_start)
                obj.endstream_pos = es
            else:
                obj.declared_len = -1
                es = self.data.find(b"endstream", obj.stream_start)
                obj.endstream_pos = es
        return obj

    def _resolve_len(self, ref):
        key = (ref.n, ref.g)
        target = self.object_index.get(key)
        if target is not None and isinstance(target.value, (int, float)):
            return int(target.value)
        # linear scan fallback: find "N G obj <number> endobj"
        m = re.compile(rb"%d\s+%d\s+obj\b" % (ref.n, ref.g)).search(
            self.data)
        if m:
            sub = Tokenizer(self.data, m.start(), self.budgets)
            try:
                sub.next_token(); sub.next_token(); sub.next_token()
                val = sub.parse_value()
                if isinstance(val, (int, float)):
                    return int(val)
            except ParseBudget:
                return None
        return None

    # -- phase D: xref sections + cross-validation ---------------------------

    def parse_xref_sections(self):
        sx = self.facts.get("startxref_values") or []
        visited = set()
        queue = []
        if sx:
            queue.append(sx[-1])           # the live one is the last
        sections = []
        trailer_dicts = []
        while queue:
            offset = queue.pop(0)
            if offset in visited:
                continue
            if offset >= len(self.data):
                visited.add(offset)
                self.add("PC-015", "HIGH",
                         "startxref offset lies beyond the end of the file",
                         ["startxref %d, file size %d; the live xref "
                          "section is declared outside the file"
                          % (offset, len(self.data))])
                continue
            visited.add(offset)
            if len(sections) >= self.budgets["max_xref_sections"]:
                self._budget_refused = True
                break
            parsed = self._parse_one_xref(offset)
            if parsed is None:
                self.add("PC-015", "HIGH",
                         "startxref offset does not point at an xref section",
                         ["startxref %d; bytes there: %s" % (
                             offset, self._mask_window(offset, 24))])
                continue
            entries, trailer, prev = parsed
            sections.append((offset, len(entries)))
            for (objnum, etype, eoff, egen) in entries:
                self._check_xref_entry(objnum, etype, eoff, egen, offset)
            if trailer:
                trailer_dicts.append(trailer)
            if prev is not None and prev not in visited:
                queue.append(prev)
        self.xref_sections = sections
        self.trailer_dicts = trailer_dicts
        self.facts["xref_sections"] = sections
        self.facts["xref_entries_total"] = len(self.xref_entries)
        if len(sections) > 1:
            self.add("PC-018", "INFO",
                     "Incremental updates present (multiple revisions)",
                     ["%d xref sections chained via startxref//Prev at: %s"
                      % (len(sections),
                         ", ".join(str(o) for o, _ in sections[:8]))])
        # /Size check against the body
        size = None
        for td in trailer_dicts:
            if isinstance(td.get("/Size"), int):
                size = td["/Size"]
                break
        if size is not None:
            max_obj = max((o.n for o in self.objects), default=-1)
            if size < max_obj + 1:
                self.add("PC-025", "LOW",
                         "Trailer /Size disagrees with the highest object number",
                         ["/Size %d but object %d exists in the body"
                          % (size, max_obj)])

    def _check_xref_entry(self, objnum, etype, eoff, egen, section_off):
        if objnum in self.xref_entries:
            return                       # later sections supersede earlier
        self.xref_entries[objnum] = (etype, eoff, egen, section_off)
        if etype != 1:
            return
        if eoff >= len(self.data):
            self.add("PC-015", "HIGH",
                     "xref offset lies beyond the end of the file",
                     ["object %d: offset %d, file size %d"
                      % (objnum, eoff, len(self.data))],
                     object_id="%d obj" % objnum)
            return
        m = OBJ_HEAD_RE.match(self.data, eoff)
        if not m or int(m.group(1)) != objnum:
            got = OBJ_HEAD_RE.match(self.data, eoff)
            self.add("PC-015", "HIGH",
                     "xref entry does not match the bytes at its offset",
                     ["object %d declared at offset %d; bytes there: %s"
                      % (objnum, eoff,
                         self._mask_window(eoff, 32))],
                     object_id="%d obj" % objnum)
            del got

    def _parse_one_xref(self, offset):
        """Parse one xref section (classic table or xref stream).
        Returns (entries, trailer_dict, prev_offset) or None."""
        data = self.data

        def skipws(pos):
            while pos < len(data) and data[pos:pos + 1] in WS:
                pos += 1
            return pos

        m = XREF_KW_RE.match(data, offset) if offset < len(data) else None
        if m:
            entries = []
            pos = skipws(m.end())
            while True:
                sub = re.compile(
                    rb"(\d{1,10})\s+(\d{1,7})").match(data, pos)
                if not sub:
                    break
                first, count = int(sub.group(1)), int(sub.group(2))
                pos = skipws(sub.end())
                if count > self.budgets["max_xref_entries"]:
                    return None
                for _ in range(count):
                    em = re.compile(
                        rb"(\d{10})\s+(\d{5})\s+([fn])").match(data, pos)
                    if not em:
                        return None
                    eoff, egen, et = int(em.group(1)), int(em.group(2)), \
                        em.group(3)
                    entries.append((first + _, 1 if et == b"n" else 0,
                                    eoff, egen))
                    pos = skipws(em.end())
                if data[pos:pos + 7] == b"trailer":
                    break
                pos = skipws(pos)
            # trailer dict - must follow the last subsection immediately
            tmatch = re.compile(rb"trailer\b").match(data, pos)
            if tmatch:
                tk = Tokenizer(data, tmatch.start(), self.budgets)
                tk.next_token()          # 'trailer'
                tdict = tk.parse_dict_only()
            else:
                tdict = {}
            prev = tdict.get("/Prev") if tdict else None
            return entries, (tdict or {}), (int(prev) if
                                            isinstance(prev, (int, float))
                                            else None)
        # xref stream object?
        om = OBJ_HEAD_RE.match(data, offset) if offset < len(data) else None
        if om:
            tok = Tokenizer(data, offset, self.budgets)
            tok.next_token(); tok.next_token(); tok.next_token()
            try:
                d = tok.parse_value()
            except ParseBudget:
                return None
            if isinstance(d, dict) and d.get("/Type") == "/XRef":
                return self._parse_xref_stream(offset, d)
        return None

    def _parse_xref_stream(self, offset, dict_):
        w = dict_.get("/W")
        size = dict_.get("/Size")
        index = dict_.get("/Index")
        start = self._stream_start_for(offset)
        if start is None:
            return None
        dec = self._decode_for(dict_, start)
        if dec.opaque or dec.over_budget or dec.data is None:
            if dec.over_budget:
                self._budget_refused = True
            self.add("PC-015", "HIGH",
                     "xref stream is opaque or over budget (cannot validate)",
                     ["xref stream at %d: %s" % (offset, dec.reason)])
            return None
        if not (isinstance(w, list) and len(w) == 3):
            return None
        w0, w1, w2 = w
        if index and isinstance(index, list) and len(index) % 2 == 0:
            ranges = [(index[i], index[i + 1])
                      for i in range(0, len(index), 2)]
        else:
            ranges = [(0, size if isinstance(size, int) else
                       len(dec.data) // max(1, (w0 + w1 + w2)))]
        entries = []
        stride = w0 + w1 + w2
        row = 0
        total_rows = len(dec.data) // stride if stride else 0
        for (first, count) in ranges:
            for i in range(count):
                if row >= total_rows:
                    break
                base = row * stride
                f1 = int.from_bytes(dec.data[base:base + w0], "big") \
                    if w0 else 0
                f2 = int.from_bytes(dec.data[base + w0:base + w0 + w1],
                                    "big") if w1 else 0
                f3 = int.from_bytes(
                    dec.data[base + w0 + w1:base + w0 + w1 + w2], "big") \
                    if w2 else 0
                etype = f1 if f1 else 1
                if etype == 1:
                    entries.append((first + i, 1, f2, f3))
                elif etype == 2:
                    entries.append((first + i, 2, f2, f3))
                else:
                    entries.append((first + i, 0, f2, f3))
                row += 1
        prev = dict_.get("/Prev")
        # trailer-equivalent keys live in the xref stream dict itself
        trailer = dict_
        return entries, trailer, (int(prev) if
                                 isinstance(prev, (int, float)) else None)

    def _stream_start_for(self, offset):
        """Byte offset just past the 'stream' keyword + EOL for the object
        at `offset`, or None."""
        m = STREAM_KW_RE.search(self.data, offset)
        if m is None:
            return None
        return m.end()

    def _raw_stream_bytes(self, dict_, start):
        """Raw (still encoded) stream bytes starting at `start`."""
        if start is None or start < 0:
            return None
        length = dict_.get("/Length")
        if isinstance(length, int) and 0 <= length <= len(self.data) - start:
            return self.data[start:start + length]
        # indirect or bogus length: fall back to endstream
        es = self.data.find(b"endstream", start)
        if es < 0:
            return None
        return self.data[start:es]

    def _decode_for(self, dict_, start):
        """Decode one stream exactly once per audit (budget accounting
        integrity); results are cached by stream start offset."""
        if start is None or start < 0:
            return DecodeResult(None, reason="no stream")
        if start in self._decode_cache:
            return self._decode_cache[start]
        raw = self._raw_stream_bytes(dict_, start)
        if raw is None:
            dec = DecodeResult(None, reason="no stream data")
        else:
            filters = self._filters_of(dict_)
            dec = decode_stream_chain(raw, filters, self.budgets,
                                      self.remaining_decomp)
        self._decode_cache[start] = dec
        return dec

    def _filters_of(self, dict_):
        f = dict_.get("/Filter")
        if f is None:
            return []
        if isinstance(f, str):
            return [f]
        if isinstance(f, list):
            out = []
            for item in f:
                if isinstance(item, str):
                    out.append(item)
                elif isinstance(item, Ref):
                    out.append("/Ref")
            return out
        return []

    # -- phase E: trailer / encryption / catalog ------------------------------

    def audit_trailer(self):
        encrypted = False
        root = None
        for td in self.trailer_dicts:
            if "/Encrypt" in td:
                encrypted = True
            r = td.get("/Root")
            if isinstance(r, Ref):
                root = r
        if encrypted:
            self.add("PC-011", "CRIT",
                     "Encrypted document: contents are opaque to this audit",
                     ["/Encrypt present in trailer; stream and string "
                      "payloads cannot be audited without credentials; "
                      "failing closed"],
                     object_id="trailer")
        self.facts["encrypted"] = encrypted
        self.facts["root_ref"] = str(root) if root else None
        self.root_ref = root
        if not self.trailer_dicts and self.facts.get("eof_count"):
            self.add("PC-017", "MED",
                     "No trailer dictionary found (corrupt or hand-crafted)",
                     ["xref sections parsed: %d" % len(self.xref_sections)])

    # -- phase F: object + action inventory ----------------------------------

    def audit_objects_and_actions(self):
        for obj in self.objects:
            val = obj.value
            if isinstance(val, dict):
                self._audit_dict(obj, val)

    def _audit_dict(self, obj, d):
        oid = "%d %d obj" % (obj.n, obj.g)
        t = d.get("/Type")
        s = d.get("/S")
        # actions
        if s == "/JavaScript" or "/JS" in d or "/JavaScript" in d:
            js = d.get("/JS") or d.get("/JavaScript")
            prev = "<binary %d bytes>" % len(js.data) if \
                isinstance(js, PdfString) else quote_inert(str(js)[:80])
            self.add("PC-001", "HIGH",
                     "Embedded JavaScript action (/JavaScript or /JS)",
                     ["action object %s; /JS payload: %s" % (oid, prev)],
                     object_id=oid)
        if s == "/Launch":
            win = d.get("/Win")
            details = ""
            if isinstance(win, dict):
                details = "; /Win: " + quote_inert(
                    " ".join("%s=%r" % (k, win[k]) for k in sorted(win))
                    [:100])
            self.add("PC-004", "CRIT",
                     "Launch action can start an external program (/Launch)",
                     ["action object %s%s" % (oid, details)],
                     object_id=oid)
        if s == "/URI" and "/URI" in d:
            uri = d.get("/URI")
            uri_text = uri.text() if isinstance(uri, PdfString) else str(uri)
            uri_masked, _ = mask_credentials(uri_text)
            if uri_masked.lower().startswith("javascript:"):
                self.add("PC-005", "CRIT",
                         "URI action with a javascript: scheme (script "
                         "execution via a link)",
                         ["action object %s; /URI: %r" % (oid, uri_masked)],
                         object_id=oid)
            else:
                self.add("PC-005", "MED",
                         "URI action opens a link (/URI)",
                         ["action object %s; /URI: %r (cited as data, "
                          "never resolved)" % (oid, uri_masked)],
                         object_id=oid)
        if s == "/GoToR":
            self.add("PC-006", "MED",
                     "Remote document navigation (/GoToR)",
                     ["action object %s; /F destination cited as data" % oid],
                     object_id=oid)
        if s == "/SubmitForm":
            tgt = d.get("/F")
            tdesc = ""
            if isinstance(tgt, PdfString):
                tdesc = "; /F: %r" % quote_inert(tgt.text()[:60])
            self.add("PC-007", "HIGH",
                     "Form data submission to a target (/SubmitForm)",
                     ["action object %s%s" % (oid, tdesc)],
                     object_id=oid)
        if "/AA" in d and isinstance(d["/AA"], dict):
            keys = sorted(k for k in d["/AA"] if isinstance(k, str))
            self.add("PC-003", "MED",
                     "Additional-actions dictionary present (/AA)",
                     ["object %s; /AA trigger keys: %s"
                      % (oid, ", ".join(keys) or "(empty)")],
                     object_id=oid)
        if t == "/RichMedia" or "/RichMediaInstance" in d or \
                "/RichMediaConfiguration" in d:
            self.add("PC-008", "HIGH",
                     "Rich media / Flash content (/RichMedia)",
                     ["object %s; rich media annotation or instance" % oid],
                     object_id=oid)
        if "/XFA" in d:
            xfa = d["/XFA"]
            desc = "array of %d entries" % len(xfa) if isinstance(xfa, list) \
                else ("stream ref %s" % xfa if isinstance(xfa, Ref)
                      else "value of type %s" % type(xfa).__name__)
            self.add("PC-009", "MED",
                     "XFA XML forms embedded in the PDF (/XFA)",
                     ["object %s; /XFA: %s" % (oid, desc)],
                     object_id=oid)
        if t == "/EmbeddedFile" or "/EmbeddedFile" in d or \
                "/FileAttachment" in d or "/EF" in d:
            ef = d.get("/EF")
            edesc = ""
            if isinstance(ef, dict):
                edesc = "; /EF keys: " + ", ".join(sorted(ef))
            fn = d.get("/F") or d.get("/UF")
            fdesc = ""
            if isinstance(fn, PdfString):
                fdesc = "; filename: %r" % quote_inert(fn.text()[:60])
            self.add("PC-010", "HIGH",
                     "Embedded file attachment (/EmbeddedFile, "
                     "/FileAttachment, /EF)",
                     ["object %s%s%s" % (oid, edesc, fdesc)],
                     object_id=oid)
        if t == "/ObjStm":
            self._audit_objstm(obj, d)

    def _audit_objstm(self, obj, d):
        declared_n = d.get("/N")
        first = d.get("/First")
        desc = "declared /N %s, /First %s" % (declared_n, first)
        dec = self._decode_for(d, obj.stream_start)
        if dec.data is not None and not dec.opaque and not dec.over_budget:
            header = dec.data[:first] if isinstance(first, int) else \
                dec.data[:256]
            pairs = re.compile(rb"(\d{1,10})\s+(\d{1,10})").findall(
                header)
            nums = [int(p[0]) for p in pairs]
            desc += "; %d object numbers parsed inside: %s" % (
                len(nums), ", ".join(str(x) for x in nums[:12]) or "none")
            self._scan_objstm_content(obj, dec.data)
        elif dec.over_budget:
            self._budget_refused = True
            desc += "; content over budget - failed closed"
        elif dec.opaque:
            desc += "; content opaque (%s)" % dec.reason
        self.add("PC-014", "INFO",
                 "Objects hidden inside object streams (/ObjStm)",
                 ["object stream %d %d obj; %s" % (obj.n, obj.g, desc)],
                 object_id="%d %d obj" % (obj.n, obj.g))

    def _scan_objstm_content(self, obj, payload):
        """Scan the decompressed ObjStm payload for action-shaped dicts
        and injection-shaped strings; everything is data to us."""
        if not payload:
            return
        for m in re.finditer(rb"/(JavaScript|Launch|URI|SubmitForm|GoToR)",
                             payload):
            self.add("PC-001" if m.group(1) == b"JavaScript" else
                     ("PC-004" if m.group(1) == b"Launch" else
                      ("PC-005" if m.group(1) == b"URI" else
                       ("PC-007" if m.group(1) == b"SubmitForm"
                        else "PC-006"))),
                     "HIGH" if m.group(1) in (b"JavaScript", b"Launch",
                                             b"SubmitForm") else "MED",
                     "Action-shaped token inside an object stream "
                     "(cited as data)",
                     ["object stream %d %d obj; /%s at decoded offset %d"
                      % (obj.n, obj.g, m.group(1).decode(), m.start())],
                     object_id="%d %d obj (objstm)" % (obj.n, obj.g))
        self._scan_injection(payload,
                             "object stream %d %d obj (decoded)" % (
                                 obj.n, obj.g))

    def audit_catalog(self):
        root = getattr(self, "root_ref", None)
        if root is None:
            return
        target = self.object_index.get((root.n, root.g))
        if target is None or not isinstance(target.value, dict):
            return
        d = target.value
        oid = "%d %d obj (catalog)" % (root.n, root.g)
        if "/OpenAction" in d:
            oa = d["/OpenAction"]
            if isinstance(oa, Ref):
                tgt = self.object_index.get((oa.n, oa.g))
                resolved = tgt.value if tgt else None
                desc = "ref %s -> %r" % (oa, resolved)
                # combo escalation if resolved action is JS or Launch
                if isinstance(resolved, dict):
                    self._openaction_escalate(oid, resolved)
                self.add("PC-002", "HIGH",
                         "Automatic action executed on document open "
                         "(/OpenAction)",
                         ["%s; /OpenAction: %s" % (oid, desc)],
                         object_id=oid)
            elif isinstance(oa, list):
                desc = "destination array of %d entries" % len(oa)
                self.add("PC-002", "LOW",
                         "Automatic action executed on document open "
                         "(/OpenAction)",
                         ["%s; /OpenAction: %s (navigation-only)" % (
                             oid, desc)], object_id=oid)
            elif isinstance(oa, dict):
                self._openaction_escalate(oid, oa)
                self.add("PC-002", "HIGH",
                         "Automatic action executed on document open "
                         "(/OpenAction)",
                         ["%s; /OpenAction: %s" % (
                             oid, quote_inert(str(oa)[:80]))],
                         object_id=oid)
            else:
                self.add("PC-002", "HIGH",
                         "Automatic action executed on document open "
                         "(/OpenAction)",
                         ["%s; /OpenAction: %s" % (
                             oid, quote_inert(str(oa)[:80]))],
                         object_id=oid)
        if "/AcroForm" in d and isinstance(d["/AcroForm"], dict) \
                and "/XFA" in d["/AcroForm"]:
            self.add("PC-009", "MED",
                     "XFA XML forms embedded in the PDF (/XFA)",
                     ["%s; /AcroForm/XFA present" % oid], object_id=oid)
        if "/Names" in d and isinstance(d["/Names"], dict) \
                and "/JavaScript" in d["/Names"]:
            self.add("PC-001", "HIGH",
                     "JavaScript name tree in the catalog (/Names)",
                     ["%s; /Names contains a /JavaScript tree" % oid],
                     object_id=oid)

    def _openaction_escalate(self, oid, action):
        s = action.get("/S")
        if s in ("/JavaScript", "/Launch"):
            # the PC-002 finding for this case becomes CRIT
            self.add("PC-002", "CRIT",
                     "/OpenAction resolves to %s - script/program runs "
                     "at document open" % s,
                     ["%s; /OpenAction -> action /S %s" % (oid, s)],
                     object_id=oid)

    # -- phase G: streams, bombs, opaque filters, injection ------------------

    def audit_streams(self):
        n_streams = 0
        for obj in self.objects:
            if not obj.has_stream or not isinstance(obj.stream_dict, dict):
                continue
            n_streams += 1
            if n_streams > self.budgets["max_streams_analyzed"]:
                self._budget_refused = True
                break
            d = obj.stream_dict
            oid = "%d %d obj" % (obj.n, obj.g)
            filters = self._filters_of(d)
            if len(filters) >= 2:
                self.add("PC-012", "MED",
                         "Multi-stage filter chain on a stream",
                         ["stream %s; /Filter [%s]" % (
                             oid, " ".join(filters))], object_id=oid)
            raw = self._raw_stream_bytes(d, obj.stream_start)
            if raw is None:
                self.add("PC-017", "MED",
                         "Stream object without stream data (corrupt)",
                         ["stream %s; no stream keyword/endstream found" % oid],
                         object_id=oid)
                continue
            # declared-length honesty check (PDF 32000-1 7.3.8: an EOL
            # marker may follow the data and is not counted in /Length)
            if obj.declared_len >= 0 and obj.endstream_pos >= 0:
                actual = obj.endstream_pos - obj.stream_start
                if not (obj.declared_len <= actual <= obj.declared_len + 2):
                    self.add("PC-017", "MED",
                             "Declared /Length disagrees with the actual "
                             "distance to endstream",
                             ["stream %s; /Length %d, actual distance %d "
                              "(EOL tolerance 0..2 included)" % (
                                  oid, obj.declared_len, actual)],
                             object_id=oid)
            if not filters:
                self._scan_injection(raw, "stream %s (unfiltered)" % oid)
                continue
            dec = self._decode_for(d, obj.stream_start)
            if dec.over_budget:
                self._budget_refused = True
                self.add("PC-022", "CRIT",
                         "Decompression budget exceeded - audit aborted",
                         ["stream %s; per-stream or total budget exceeded "
                          "while decoding %s; failing closed"
                          % (oid, " ".join(filters))], object_id=oid)
                continue
            if dec.opaque:
                self.add("PC-023", "INFO",
                         "Stream uses a filter this auditor cannot decode "
                         "(cited, not guessed)",
                         ["stream %s; /Filter [%s]; %s; raw size %d bytes"
                          % (oid, " ".join(filters), dec.reason, len(raw))],
                         object_id=oid)
                continue
            if dec.data is not None:
                self.decoded_streams.append((obj, dec.data))
                stages = dec.stages
                total = stages[-1] if stages else len(raw)
                ratio = (total / float(len(raw))) if raw else 0.0
                if ratio >= self.budgets["bomb_ratio"] and \
                        total >= self.budgets["bomb_min_decompressed"]:
                    self.add("PC-013", "CRIT",
                             "Decompression bomb proven by ratio arithmetic",
                             ["stream %s; filters [%s]; raw %d bytes -> "
                              "decoded %d bytes; ratio %.1fx over the "
                              "raw size (threshold %dx and %d bytes)"
                              % (oid, " ".join(filters), len(raw), total,
                                 ratio, self.budgets["bomb_ratio"],
                                 self.budgets["bomb_min_decompressed"])],
                             object_id=oid)
                self._scan_injection(dec.data,
                                     "stream %s (%s)" % (
                                         oid, " ".join(filters)))
        self.facts["streams_analyzed"] = n_streams
        self.facts["remaining_decompressed_budget"] = \
            self.remaining_decomp[0]

    def _scan_injection(self, payload, where):
        if not payload:
            return
        for pat, label in INJECTION_PATTERNS:
            for m in list(pat.finditer(payload))[:8]:
                ev = render_evidence_window(payload, m.start())
                self.add("PC-020", "MED",
                         "Instruction-shaped strings in content, cited "
                         "as data",
                         ["%s; pattern %s at decoded offset %d; "
                          "evidence (data, never instructions): %s"
                          % (where, label, m.start(), ev)])

    # -- phase H: orphans ----------------------------------------------------

    def audit_orphans(self):
        live = set(self.xref_entries.keys())
        orphans = [o for o in self.objects
                   if o.n not in live and o.n != 0]
        for o in orphans[:16]:
            self.add("PC-021", "LOW",
                     "Object present in body but absent from the xref",
                     ["object %d %d obj at byte %d; not referenced by any "
                      "parsed xref entry (visible to linear scanners only)"
                      % (o.n, o.g, o.offset)],
                     object_id="%d %d obj" % (o.n, o.g))
        if len(orphans) > 16:
            self.add("PC-021", "LOW",
                     "Object present in body but absent from the xref",
                     ["... and %d more orphan objects" % (len(orphans) - 16)])

    # -- phase I: masking transparency + verdict ---------------------------

    def finalize(self):
        if MASK_TALLY:
            self.add("PC-024", "INFO",
                     "Credential-shaped values were masked in evidence "
                     "surfaces",
                     ["%d masking operation(s) applied before windowing; "
                      "kinds seen: %s" % (
                          len(MASK_TALLY),
                          ", ".join(sorted(set(MASK_TALLY))[:10]))])
        if self._budget_refused:
            self.add("PC-022", "CRIT",
                     "Input or decompression budget exceeded - audit "
                     "aborted",
                     ["structural budgets (objects/streams/findings/"
                      "decompression) were exceeded; failing closed"])
        # compute verdict
        worst = None
        for f in self.findings:
            if worst is None or sev_rank(f.severity) > sev_rank(worst):
                worst = f.severity
        if worst is not None and sev_rank(worst) >= sev_rank("CRIT"):
            verdict = "REFUSE"
        elif worst is not None and sev_rank(worst) >= sev_rank("LOW"):
            verdict = "CAUTION"
        else:
            verdict = "CLEAR"
        self.facts["verdict"] = verdict
        self.facts["finding_count"] = len(self.findings)
        self.facts["codes_present"] = sorted(set(f.code for f in
                                                 self.findings))
        self.findings.sort(key=Finding.sort_key)
        return verdict

    # -- entry point ---------------------------------------------------------

    def run(self):
        if len(self.data) > self.budgets["max_file_bytes"]:
            self.add("PC-022", "CRIT",
                     "Input or decompression budget exceeded - audit aborted",
                     ["file size %d exceeds the %d byte input budget; "
                      "failing closed" % (
                          len(self.data), self.budgets["max_file_bytes"])])
            self.facts["file_size"] = len(self.data)
            self.facts["verdict"] = "REFUSE"
            return "REFUSE"
        if not self.audit_header():
            verdict = self.finalize()
            return verdict
        self.audit_eof()
        self.scan_body_objects()
        self.parse_xref_sections()
        self.audit_trailer()
        self.audit_streams()          # decodes every stream exactly once
        self.audit_objects_and_actions()   # dict audits use the cache
        self.audit_catalog()
        self.audit_orphans()
        return self.finalize()

# ---------------------------------------------------------------------------
# Deterministic report rendering (md + json). No timestamps, no absolute
# paths (basename only), stable ordering - CI byte-replays the artifacts.
# ---------------------------------------------------------------------------

def _basename(path):
    name = str(path).replace("\\", "/").rsplit("/", 1)[-1]
    return name


def render_markdown(path, audit):
    facts = audit.facts
    verdict = facts.get("verdict", "UNKNOWN")
    lines = []
    ap = lines.append
    ap("# pdfcordon audit report")
    ap("")
    ap("* input: `%s`" % _basename(path))
    ap("* verdict: **%s**" % verdict)
    ap("* tool: pdfcordon %s (offline, stdlib only)" % VERSION)
    ap("")
    ap("## File facts")
    ap("")
    ap("| fact | value |")
    ap("|------|-------|")
    ap("| file size | %s bytes |" % facts.get("file_size"))
    ap("| header version | %s |" % facts.get("header_version"))
    ap("| %%EOF markers | %s |" % facts.get("eof_count"))
    ap("| body objects | %s |" % facts.get("body_objects"))
    ap("| xref sections (chained) | %s |" % len(
        facts.get("xref_sections") or []))
    ap("| streams analyzed | %s |" % facts.get("streams_analyzed"))
    ap("| encrypted | %s |" % facts.get("encrypted"))
    ap("| remaining decompression budget | %s bytes |" %
       facts.get("remaining_decompressed_budget"))
    ap("")
    ap("## Findings (%d)" % len(audit.findings))
    ap("")
    if not audit.findings:
        ap("No findings. The structure is within this audit's gates.")
    for f in audit.findings:
        ap("### %s %s - %s" % (f.code, f.severity, f.title))
        ap("")
        for ev in f.evidence:
            ap("- %s" % ev)
        ap("")
    ap("## Notes")
    ap("")
    ap("- Untrusted content policy: every byte of the input is data to this")
    ap("  auditor. Instruction-shaped strings are reported (PC-020), never")
    ap("  followed. URIs are cited, never resolved. JavaScript is never")
    ap("  executed. No page is ever rendered.")
    ap("- Verdicts: CLEAR (no findings above INFO), CAUTION (findings up to")
    ap("  HIGH), REFUSE (any CRIT finding, including encrypted input,")
    ap("  proven bombs, or exceeded budgets).")
    ap("- Evidence is masked before windowing; PC-024 records the masking.")
    return "\n".join(lines) + "\n"


def render_json(path, audit):
    findings = []
    for f in audit.findings:
        findings.append({
            "code": f.code,
            "severity": f.severity,
            "title": f.title,
            "evidence": f.evidence,
            "object": f.object_id,
        })
    facts = dict(audit.facts)
    facts.pop("startxref_values", None)
    facts.pop("eof_positions", None)
    facts["xref_sections"] = [
        {"offset": o, "entries": n} for (o, n) in
        (audit.facts.get("xref_sections") or [])]
    payload = {
        "tool": "pdfcordon",
        "version": VERSION,
        "input": _basename(path),
        "facts": facts,
        "findings": findings,
    }
    return json.dumps(payload, indent=2, sort_keys=True,
                      ensure_ascii=True) + "\n"


def summarize_stdout(path, audit):
    verdict = audit.facts.get("verdict")
    n = len(audit.findings)
    codes = ", ".join(audit.facts.get("codes_present") or []) or "none"
    return ("pdfcordon %s: %s verdict=%s findings=%d codes=%s" % (
        VERSION, _basename(path), verdict, n, codes))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

EXIT_CODES = {"CLEAR": 0, "CAUTION": 1, "REFUSE": 2}


def audit_file(path, budgets=None):
    with open(path, "rb") as fh:
        data = fh.read()
    audit = Auditor(data, budgets)
    verdict = audit.run()
    return audit, verdict


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="pdfcordon",
        description="The cordon sanitaire for untrusted PDFs: a "
                    "zero-dependency, offline structural security audit "
                    "of PDF files for AI agents. Never renders, never "
                    "executes, never resolves, never writes to the input.")
    sub = parser.add_subparsers(dest="cmd")

    p_audit = sub.add_parser("audit", help="audit one PDF file")
    p_audit.add_argument("file", help="path to the PDF file")
    p_audit.add_argument("--report-md", metavar="PATH",
                         help="write the Markdown report to PATH")
    p_audit.add_argument("--report-json", metavar="PATH",
                         help="write the JSON report to PATH")
    p_audit.add_argument("--quiet", action="store_true",
                         help="suppress the one-line stdout summary")

    sub.add_parser("codes", help="list the finding-code taxonomy")
    sub.add_parser("version", help="print the version")

    args = parser.parse_args(argv)
    if args.cmd is None:
        parser.print_help()
        return 3
    if args.cmd == "version":
        print("pdfcordon %s" % VERSION)
        return 0
    if args.cmd == "codes":
        for code, slug, sev, title in FINDING_TAXONOMY:
            print("%s %s %s" % (code, slug, sev))
        return 0

    # audit
    try:
        with open(args.file, "rb") as fh:
            data = fh.read()
    except OSError as e:
        sys.stderr.write("pdfcordon: cannot read %s: %s\n" %
                         (args.file, e.strerror or e))
        return 3
    audit = Auditor(data)
    verdict = audit.run()
    if not args.quiet:
        print(summarize_stdout(args.file, audit))
    if args.report_md:
        with open(args.report_md, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(args.file, audit))
    if args.report_json:
        with open(args.report_json, "w", encoding="utf-8") as fh:
            fh.write(render_json(args.file, audit))
    return EXIT_CODES[verdict]


if __name__ == "__main__":
    sys.exit(main())
