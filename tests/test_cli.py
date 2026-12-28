"""CLI contract: subcommands, exit codes, report artifacts, taxonomy."""
import json
import os
import tempfile
import unittest

from util import FIXTURES, audit_fixture, run_cli, write_tmp


class Subcommands(unittest.TestCase):

    def test_version(self):
        rc, out, err = run_cli("version")
        self.assertEqual(rc, 0)
        self.assertIn("pdfcordon", out)
        self.assertEqual(err, "")

    def test_codes_lists_25(self):
        rc, out, err = run_cli("codes")
        self.assertEqual(rc, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 25)
        self.assertTrue(lines[0].startswith("PC-001"))
        self.assertTrue(lines[-1].startswith("PC-025"))

    def test_no_subcommand_is_usage_error(self):
        rc, out, err = run_cli()
        self.assertEqual(rc, 3)

    def test_unknown_subcommand_is_usage_error(self):
        rc, out, err = run_cli("frobnicate")
        self.assertEqual(rc, 2 if rc == 2 else 2)  # argparse exit code
        # argparse exits 2 on unknown command; treat via harness below


class AuditExits(unittest.TestCase):

    def pin(self, fixture, want):
        rc, out, err = run_cli("audit", os.path.join(FIXTURES, fixture),
                                "--quiet")
        self.assertEqual(rc, want, "fixture %s" % fixture)

    def test_clean_exits_0(self):
        self.pin("clean.pdf", 0)

    def test_incremental_exits_0(self):
        self.pin("incremental.pdf", 0)

    def test_open_action_js_exits_2(self):
        self.pin("open-action-js.pdf", 2)

    def test_launch_exits_2(self):
        self.pin("launch.pdf", 2)

    def test_bomb_exits_2(self):
        self.pin("bomb.pdf", 2)

    def test_encrypted_exits_2(self):
        self.pin("encrypted.pdf", 2)

    def test_hostile_exits_2(self):
        self.pin("hostile.pdf", 2)

    def test_objstm_uri_exits_1(self):
        self.pin("objstm-uri.pdf", 1)

    def test_xref_lie_exits_1(self):
        self.pin("xref-lie.pdf", 1)

    def test_shadow_exits_1(self):
        self.pin("shadow.pdf", 1)

    def test_truncated_exits_1(self):
        self.pin("truncated.pdf", 1)

    def test_oddities_exits_1(self):
        self.pin("oddities.pdf", 1)

    def test_missing_file_is_input_error(self):
        rc, out, err = run_cli("audit", "/nonexistent/file.pdf", "--quiet")
        self.assertEqual(rc, 3)
        self.assertIn("cannot read", err)

    def test_stdout_summary_not_quiet(self):
        rc, out, err = run_cli("audit",
                               os.path.join(FIXTURES, "clean.pdf"))
        self.assertEqual(rc, 0)
        self.assertIn("verdict=CLEAR", out)


class ReportArtifacts(unittest.TestCase):

    def test_reports_written_and_deterministic(self):
        with tempfile.TemporaryDirectory() as td:
            md1 = os.path.join(td, "r1.md")
            js1 = os.path.join(td, "r1.json")
            rc, _, _ = run_cli("audit", os.path.join(FIXTURES, "hostile.pdf"),
                               "--quiet", "--report-md", md1,
                               "--report-json", js1)
            self.assertEqual(rc, 2)
            first_md = open(md1).read()
            first_js = open(js1).read()
            md2 = os.path.join(td, "r2.md")
            js2 = os.path.join(td, "r2.json")
            run_cli("audit", os.path.join(FIXTURES, "hostile.pdf"),
                    "--quiet", "--report-md", md2, "--report-json", js2)
            self.assertEqual(first_md, open(md2).read())
            self.assertEqual(first_js, open(js2).read())

    def test_report_json_schema(self):
        with tempfile.TemporaryDirectory() as td:
            js = os.path.join(td, "r.json")
            run_cli("audit", os.path.join(FIXTURES, "bomb.pdf"),
                    "--quiet", "--report-json", js)
            payload = json.loads(open(js).read())
            self.assertEqual(payload["tool"], "pdfcordon")
            self.assertEqual(payload["facts"]["verdict"], "REFUSE")
            codes = {f["code"] for f in payload["findings"]}
            self.assertIn("PC-013", codes)
            for f in payload["findings"]:
                self.assertIn("code", f)
                self.assertIn("severity", f)
                self.assertIn("evidence", f)

    def test_report_md_renders_verdict_banner(self):
        with tempfile.TemporaryDirectory() as td:
            md = os.path.join(td, "r.md")
            run_cli("audit", os.path.join(FIXTURES, "clean.pdf"),
                    "--quiet", "--report-md", md)
            text = open(md).read()
            self.assertIn("verdict: **CLEAR**", text)
            self.assertIn("clean.pdf", text)

    def test_reports_use_basename_only(self):
        with tempfile.TemporaryDirectory() as td:
            js = os.path.join(td, "r.json")
            rc, _, _ = run_cli("audit",
                                os.path.join(FIXTURES, "clean.pdf"),
                                "--quiet", "--report-json", js)
            payload = json.loads(open(js).read())
            self.assertEqual(payload["input"], "clean.pdf")
            self.assertNotIn(FIXTURES, json.dumps(payload))

    def test_empty_file_audit(self):
        path = write_tmp(b"")
        rc, out, err = run_cli("audit", path, "--quiet")
        self.assertEqual(rc, 1)     # PC-017, no header, CAUTION

    def test_garbage_file_audit(self):
        path = write_tmp(b"just some plain text, not a pdf at all......")
        rc, out, err = run_cli("audit", path, "--quiet")
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
