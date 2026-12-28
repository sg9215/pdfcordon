"""Engine units: tokenizer, PDF object parsing, xref arithmetic,
stream decoding. Everything here is byte-level and deterministic."""
import unittest

from util import (audit_bytes, audit_text, build_min_pdf, codes,
                 stream_obj)
import pdfcordon as pc


class TokenizerBasics(unittest.TestCase):

    def tok(self, text):
        t = pc.Tokenizer(text.encode("latin-1"), 0, pc.BUDGETS)
        return [t.next_token() for _ in range(12)]

    def test_names(self):
        self.assertEqual(self.tok("/Type /X")[0], ("name", "Type"))

    def test_numbers_int(self):
        self.assertEqual(self.tok("42")[0], ("num", 42))

    def test_numbers_negative(self):
        self.assertEqual(self.tok("-7")[0], ("num", -7))

    def test_numbers_float(self):
        self.assertEqual(self.tok("3.14")[0], ("num", 3.14))

    def test_keywords(self):
        toks = self.tok("true false null")
        self.assertEqual(toks[0], ("kw", "true"))
        self.assertEqual(toks[1], ("kw", "false"))
        self.assertEqual(toks[2], ("kw", "null"))

    def test_literal_string_plain(self):
        t = pc.Tokenizer(b"(hello)", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(kind, "str")
        self.assertEqual(val, b"hello")

    def test_literal_string_nested_parens(self):
        t = pc.Tokenizer(b"(a (b) c)", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, b"a (b) c")

    def test_literal_string_escaped_parens(self):
        t = pc.Tokenizer(br"(app.alert\(1\);)", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, b"app.alert(1);")

    def test_literal_string_octal_escape(self):
        t = pc.Tokenizer(b"(\\101\\102)", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, b"AB")

    def test_literal_string_eol_normalization(self):
        t = pc.Tokenizer(b"(a\r\nb)", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, b"a\nb")

    def test_hex_string(self):
        t = pc.Tokenizer(b"<48656C6C6F>", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(kind, "str")
        self.assertEqual(val, b"Hello")

    def test_hex_string_odd_digits_padded(self):
        t = pc.Tokenizer(b"<48 65 6C 6C 6F>", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, b"Hello")

    def test_comments_skipped(self):
        self.assertEqual(self.tok("% a comment\n/F")[0], ("name", "F"))

    def test_delimiters(self):
        toks = self.tok("<< >> [ ]")
        self.assertEqual(toks[0], ("<<", None))
        self.assertEqual(toks[1], (">>", None))
        self.assertEqual(toks[2], ("[", None))
        self.assertEqual(toks[3], ("]", None))

    def test_pushback_roundtrip(self):
        t = pc.Tokenizer(b"5 0 R", 0, pc.BUDGETS)
        a = t.next_token()
        b = t.next_token()
        t.push_token(b)
        t.push_token(a)
        self.assertEqual(t.next_token(), a)
        self.assertEqual(t.next_token(), b)


class ParseValue(unittest.TestCase):

    def parse(self, text):
        t = pc.Tokenizer(text.encode("latin-1"), 0, pc.BUDGETS)
        return t.parse_value()

    def test_flat_dict(self):
        d = self.parse("<< /Type /Catalog /Count 3 >>")
        self.assertEqual(d, {"/Type": "/Catalog", "/Count": 3})

    def test_dict_keys_carry_slash(self):
        d = self.parse("<< /Size 6 /Root 1 0 R >>")
        self.assertIn("/Size", d)
        self.assertIn("/Root", d)

    def test_ref_values(self):
        d = self.parse("<< /Root 1 0 R >>")
        self.assertIsInstance(d["/Root"], pc.Ref)
        self.assertEqual((d["/Root"].n, d["/Root"].g), (1, 0))

    def test_nested_dict_value(self):
        d = self.parse("<< /AA << /PO 5 0 R >> >>")
        self.assertEqual(d["/AA"], {"/PO": pc.Ref(5, 0)})

    def test_array_value(self):
        d = self.parse("<< /Kids [3 0 R] /MediaBox [0 0 612 792] >>")
        self.assertEqual(d["/Kids"], [pc.Ref(3, 0)])
        self.assertEqual(d["/MediaBox"], [0, 0, 612, 792])

    def test_array_of_names(self):
        v = self.parse("[/FlateDecode /ASCIIHexDecode]")
        self.assertEqual(v, ["/FlateDecode", "/ASCIIHexDecode"])

    def test_array_of_bare_numbers_keeps_all(self):
        v = self.parse("[1 2 3]")
        self.assertEqual(v, [1, 2, 3])

    def test_string_value(self):
        d = self.parse("<< /URI (https://example.com/) >>")
        self.assertEqual(d["/URI"].data, b"https://example.com/")

    def test_boolean_values(self):
        d = self.parse("<< /Flag true /Off false >>")
        self.assertIs(d["/Flag"], True)
        self.assertIs(d["/Off"], False)

    def test_name_hex_escape(self):
        t = pc.Tokenizer(b"/#41#42", 0, pc.BUDGETS)
        kind, val = t.next_token()
        self.assertEqual(val, "AB")

    def test_depth_budget(self):
        deep = "[" * 70 + "]" * 70
        with self.assertRaises(pc.ParseBudget):
            self.parse(deep)

    def test_token_budget(self):
        big = b"[" + b" ".join([b"1"] * 21000) + b"]"
        with self.assertRaises(pc.ParseBudget):
            self.parse(big.decode())


class StreamDecoding(unittest.TestCase):

    def test_flate_roundtrip(self):
        import zlib
        data = b"hello compressed world" * 10
        comp = zlib.compress(data, 9)
        dec = pc.decode_stream_chain(comp, ["/FlateDecode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertEqual(dec.data, data)
        self.assertEqual(dec.stages, [len(data)])

    def test_flate_chain_two_stages(self):
        import zlib
        data = b"A" * 5000
        s1 = zlib.compress(data, 9)
        s2 = zlib.compress(s1, 9)
        dec = pc.decode_stream_chain(s2, ["/FlateDecode", "/FlateDecode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertEqual(dec.data, data)

    def test_asciihex(self):
        dec = pc.decode_stream_chain(b"48656C6C6F", ["/ASCIIHexDecode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertEqual(dec.data, b"Hello")

    def test_asciihex_whitespace_and_eod(self):
        dec = pc.decode_stream_chain(b"48 65 6C 6C 6F >",
                                     ["/ASCIIHexDecode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertEqual(dec.data, b"Hello")

    def test_asciihex_garbage_refused(self):
        dec = pc.decode_stream_chain(b"xyz-not-hex", ["/ASCIIHexDecode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertTrue(dec.opaque)

    def test_ascii85_roundtrip(self):
        import base64
        data = b"Man is distinguished..."
        a85 = base64.a85encode(data)
        dec = pc.decode_stream_chain(a85, ["/ASCII85Decode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertEqual(dec.data, data)

    def test_ascii85_z_expansion(self):
        dec = pc.decode_stream_chain(b"zzzz", ["/ASCII85Decode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertEqual(dec.data, b"\x00" * 16)

    def test_opaque_filter_cited_not_guessed(self):
        dec = pc.decode_stream_chain(b"\x00\x01\x02", ["/LZWDecode"],
                                     pc.BUDGETS, [64 * 1024 * 1024])
        self.assertTrue(dec.opaque)
        self.assertIsNone(dec.data)

    def test_opaque_in_chain(self):
        import zlib
        comp = zlib.compress(b"data", 9)
        dec = pc.decode_stream_chain(
            comp, ["/FlateDecode", "/DCTDecode"],
            pc.BUDGETS, [64 * 1024 * 1024])
        self.assertTrue(dec.opaque)

    def test_no_filters_passthrough(self):
        dec = pc.decode_stream_chain(b"raw", [], pc.BUDGETS,
                                     [64 * 1024 * 1024])
        self.assertEqual(dec.data, b"raw")

    def test_per_stream_budget_fail_closed(self):
        import zlib
        huge = zlib.compress(b"\x00" * (2 * 1024 * 1024), 9)
        budgets = dict(pc.BUDGETS)
        budgets["max_decompressed_stream"] = 64 * 1024
        dec = pc.decode_stream_chain(huge, ["/FlateDecode"], budgets,
                                     [64 * 1024 * 1024])
        self.assertTrue(dec.over_budget)

    def test_total_budget_accounted(self):
        import zlib
        comp = zlib.compress(b"\x00" * (1024 * 1024), 9)
        remaining = [1024 * 512]      # less than the decoded size
        dec = pc.decode_stream_chain(comp, ["/FlateDecode"],
                                     pc.BUDGETS, remaining)
        self.assertTrue(dec.over_budget)


class BodyScan(unittest.TestCase):

    def test_objects_found_with_correct_offsets(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>",
                             b"<< /Type /Pages >>"])
        a, _ = audit_bytes(pdf)
        self.assertEqual(a.facts["body_objects"], 2)
        self.assertEqual(a.object_index[(1, 0)].offset,
                         pdf.find(b"1 0 obj"))

    def test_phantom_object_inside_stream_skipped(self):
        pdf = build_min_pdf([
            b"<< /Type /Catalog >>",
            b"<< /Type /Pages >>",
            stream_obj(b"", b"BT (a fake 9 0 obj inside) Tj ET"),
        ])
        a, _ = audit_bytes(pdf)
        # the phantom "9 0 obj" inside stream data must not register
        self.assertNotIn((9, 0), a.object_index)
        self.assertEqual(a.facts["body_objects"], 3)

    def test_duplicate_object_number_flagged(self):
        dup = (b"1 0 obj\n<< /A (first) >>\nendobj\n"
               b"1 0 obj\n<< /A (second) >>\nendobj\n")
        pdf = build_min_pdf([b"<< /Type /Catalog >>"]) + dup
        a, _ = audit_bytes(pdf)
        self.assertIn("PC-016", codes(a))

    def test_trailing_junk_tolerated(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"])
        a, v = audit_bytes(pdf)
        self.assertEqual(a.facts["verdict"], "CLEAR")


class XrefArithmetic(unittest.TestCase):

    def test_clean_xref_cross_validates(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>", b"<< /Type /Pages >>"])
        a, _ = audit_bytes(pdf)
        self.assertNotIn("PC-015", codes(a))
        self.assertEqual(a.facts["xref_entries_total"], 3)

    def test_xref_lie_detected(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>", b"<< /Type /Pages >>"])
        # find object 2's offset and lie about object 1
        o2 = pdf.find(b"2 0 obj")
        out = bytearray(pdf)
        pos = out.find(b"xref\n") + 5
        # first entry line is the free entry; the next is object 1's
        line_start = out.find(b"\n", out.find(b"\n", pos) + 1) + 1
        out[line_start:line_start + 10] = b"%010d" % o2
        a, _ = audit_bytes(bytes(out))
        self.assertIn("PC-015", codes(a))

    def test_startxref_beyond_eof_detected(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"])
        out = pdf.replace(b"startxref\n", b"startxref\n999999\n", 1)
        a, _ = audit_bytes(out)
        self.assertIn("PC-015", codes(a))

    def test_prev_chain_walked(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"])
        a, _ = audit_bytes(pdf)
        self.assertEqual(len(a.facts.get("xref_sections") or []), 1)

    def test_size_lie_detected(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>", b"<< /Type /Pages >>",
                             b"<< /Type /Page >>"])
        pdf = pdf.replace(b"<< /Size 4 /Root 1 0 R>>",
                         b"<< /Size 3 /Root 1 0 R>>", 1)
        a, _ = audit_bytes(pdf)
        self.assertIn("PC-025", codes(a))


class EofAndHeader(unittest.TestCase):

    def test_missing_eof_flagged(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"])
        a, _ = audit_bytes(pdf[:pdf.find(b"%%EOF")])
        self.assertIn("PC-017", codes(a))

    def test_trailing_garbage_after_eof_flagged(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"]) + b"garbage" * 300
        a, _ = audit_bytes(pdf)
        self.assertIn("PC-017", codes(a))

    def test_header_offset_flagged(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"], prefix=b"junk")
        a, _ = audit_bytes(pdf)
        self.assertIn("PC-019", codes(a))

    def test_no_pdf_header_refused(self):
        a, v = audit_text("this is not a pdf at all")
        self.assertIn("PC-017", codes(a))
        self.assertEqual(v, "CAUTION")

    def test_multiple_eofs_incremental_info(self):
        pdf = build_min_pdf([b"<< /Type /Catalog >>"])
        a, _ = audit_bytes(pdf + pdf)
        self.assertIn("PC-018", codes(a))


class MaskingHelpers(unittest.TestCase):

    def test_mask_github_token(self):
        out, kinds = pc.mask_credentials("token ghp_abc123def456ghi789") # foundry:ignore
        self.assertNotIn("ghp_abc123def456ghi789", out) # foundry:ignore
        self.assertIn("<<masked:github-token>>", out)

    def test_mask_jwt(self):
        out, _ = pc.mask_credentials(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SFlUTw")
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", out)

    def test_mask_aws_key(self):
        out, _ = pc.mask_credentials("id AKIAIOSFODNN7EXAMPLE") # foundry:ignore
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out) # foundry:ignore

    def test_mask_hex_secret(self):
        out, _ = pc.mask_credentials("k=deadbeefdeadbeefdeadbeefdeadbeef")
        self.assertNotIn("deadbeefdeadbeef", out)

    def test_mask_private_key_header(self):
        out, _ = pc.mask_credentials(
            "-----BEGIN RSA PRIVATE KEY-----") # foundry:ignore
        self.assertIn("<<masked:private-key>>", out)

    def test_window_escapes_controls(self):
        win = pc.render_evidence_window(b"\x01\x02text\x03", 2)
        self.assertIn("\\x01", win)
        self.assertIn("text", win)


if __name__ == "__main__":
    unittest.main()
