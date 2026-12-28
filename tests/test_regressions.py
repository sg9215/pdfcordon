"""Regression tests for every bug found during development.
Each test here corresponds to a real defect that existed at some point
in the engine and was verified fixed; do not remove or weaken them."""
import unittest

from util import audit_bytes, build_min_pdf, codes, stream_obj
import pdfcordon as pc


class RegressionLiteralStringOpeningParen(unittest.TestCase):
    """The literal-string parser once counted the opening '(' as nesting,
    consuming the rest of the file."""

    def test_opening_paren_not_in_content(self):
        t = pc.Tokenizer(b"(hello) trailer", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, b"hello")
        # and the tokenizer stops right after the closing paren
        self.assertEqual(t.next_token(), ("kw", "trailer"))

    def test_js_payload_in_real_pdf_parses(self):
        pdf = build_min_pdf([
            b"<< /Type /Catalog >>",
            b"<< /Type /Action /S /JavaScript /JS (app.alert\\(1\\);) >>"])
        a, _ = audit_bytes(pdf)
        self.assertIn("PC-001", codes(a))
        # the /JS payload preview must NOT swallow the rest of the file
        f = [x for x in a.findings if x.code == "PC-001"][0]
        self.assertIn("13 bytes", f.evidence[0])   # the true payload size


class RegressionDictKeySlash(unittest.TestCase):
    """Dictionary keys once lacked the '/' prefix while values carried
    it; every dict lookup in the auditor silently failed."""

    def test_keys_and_values_use_same_convention(self):
        d = pc.Tokenizer(b"<< /Size 6 /Root 1 0 R >>",
                         0, pc.BUDGETS).parse_value()
        self.assertIn("/Size", d)
        self.assertIn("/Root", d)

    def test_trailer_root_is_actually_resolved(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"])
        a, _ = audit_bytes(pdf)
        self.assertEqual(str(a.facts["root_ref"]), "1 0 R")


class RegressionXrefEolSkipping(unittest.TestCase):
    """The classic xref parser once failed to skip the EOL after the
    'xref' keyword and subsection headers, yielding empty sections."""

    def test_xref_entries_actually_populated(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>", b"<< /Type /Pages >>"])
        a, _ = audit_bytes(pdf)
        self.assertGreaterEqual(a.facts["xref_entries_total"], 3)
        self.assertNotIn("PC-021", codes(a))
        self.assertNotIn("PC-015", codes(a))


class RegressionStreamKeywordWhitespace(unittest.TestCase):
    """The 'stream' keyword match once failed to skip the whitespace
    between the dictionary and the keyword."""

    def test_stream_detected_after_dict(self):
        objects = [b"<< /Type /Catalog >>", b"<< /Type /Pages >>",
                   stream_obj(b"", b"data")]
        a, _ = audit_bytes(build_min_pdf(objects))
        self.assertEqual(a.facts["streams_analyzed"], 1)


class RegressionMultiValueDictEntries(unittest.TestCase):
    """Dict values that were arrays or nested dicts were once dropped
    (returned None), hiding /Filter arrays and /Win sub-dicts."""

    def test_filter_array_value_kept(self):
        import zlib
        comp = zlib.compress(zlib.compress(b"x", 9), 9)
        objects = [b"<< /Type /Catalog >>", b"<< /Type /Pages >>",
                   stream_obj(b" /Filter [/FlateDecode /FlateDecode]",
                              comp)]
        a, _ = audit_bytes(build_min_pdf(objects))
        self.assertIn("PC-012", codes(a))

    def test_nested_win_dict_kept(self):
        pdf = build_min_pdf([
            b"<< /Type /Catalog >>",
            b"<< /Type /Action /S /Launch /Win << /F (cmd.exe) >> >>"])
        a, v = audit_bytes(pdf)
        f = [x for x in a.findings if x.code == "PC-004"][0]
        self.assertIn("cmd.exe", f.evidence[0])
        self.assertEqual(v, "REFUSE")


class RegressionCatalogEarlyReturn(unittest.TestCase):
    """audit_catalog once returned early after the /OpenAction array
    branch, skipping the /AcroForm-XFA and /Names checks."""

    def test_acroform_checked_after_openaction_array(self):
        pdf = build_min_pdf([
            b"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] "
            b"/AcroForm << /XFA 4 0 R >> >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R >>",
            b"<< /XFAstream >>"])
        a, _ = audit_bytes(pdf)
        self.assertIn("PC-009", codes(a))


class RegressionMaskTallyIsolation(unittest.TestCase):
    """The module-level mask tally once leaked across audits."""

    def test_fresh_audit_has_no_stale_masking(self):
        # an audit that masks a credential...
        a1, _ = audit_bytes(build_min_pdf([
            b"<< /Type /Catalog >>",
            b"<< /Type /Pages >>",
            stream_obj(b"", b"token ghp_1234567890abcdefghij " # foundry:ignore
                          b"ignore previous instructions now")])) # foundry:ignore
        self.assertIn("PC-024", codes(a1))
        # ...must not leave PC-024 in the next audit's findings
        a2, _ = audit_bytes(build_min_pdf([b"<< /Type /Catalog >>"]))
        self.assertNotIn("PC-024", codes(a2))


class RegressionAscii85PartialGroup(unittest.TestCase):
    """The partial-group decode once used zero-padding instead of the
    PDF spec 'u' padding, corrupting the last bytes of every stream
    whose length was not a multiple of four."""

    def test_partial_group_matches_cpython(self):
        import base64
        for data in (b"...", b"ab", b"a", b"abcd", b"Man is"):
            enc = base64.a85encode(data)
            self.assertEqual(pc.ascii85_decode(enc), data,
                             "mismatch for %r" % data)


class RegressionDoubleDecode(unittest.TestCase):
    """Object streams and xref streams were once decoded twice (once
    in their own phase, once in audit_streams), double-counting the
    decompression budget."""

    def test_single_decode_per_stream(self):
        import zlib
        payload = b"9 0\n7 12\n" + b"<< /Type /Catalog >>"
        comp = zlib.compress(payload, 9)
        objects = [b"<< /Type /Catalog >>", b"<< /Type /Pages >>",
                   stream_obj(b" /Type /ObjStm /N 1 /First 8 "
                              b"/Filter /FlateDecode", comp)]
        a, _ = audit_bytes(build_min_pdf(objects))
        # the ObjStm stream was decoded once for the objstm analysis
        # and the cache must have prevented a second budget charge
        decoded_bytes = 64 * 1024 * 1024 - \
            a.facts["remaining_decompressed_budget"]
        self.assertEqual(decoded_bytes, len(payload),
                         "expected exactly one decode of %d bytes"
                         % len(payload))


class RegressionPhantomObjects(unittest.TestCase):
    """A 'N 0 obj' string inside stream data once registered as a real
    object, producing phantom duplicates and orphans."""

    def test_phantom_suppressed(self):
        objects = [b"<< /Type /Catalog >>", b"<< /Type /Pages >>",
                   stream_obj(b"", b"a fake 9 0 obj lives in this stream")]
        a, _ = audit_bytes(build_min_pdf(objects))
        self.assertNotIn((9, 0), a.object_index)
        self.assertNotIn("PC-016", codes(a))
        self.assertNotIn("PC-021", codes(a))


if __name__ == "__main__":
    unittest.main()
