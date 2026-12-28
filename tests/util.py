"""Test helpers: import the engine from the repo root and give every
test file a tiny common API."""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pdfcordon as pc  # noqa: E402

FIXTURES = os.path.join(ROOT, "examples", "fixtures")


def audit_bytes(data, budgets=None):
    """Audit raw bytes; returns (Auditor, verdict)."""
    a = pc.Auditor(data, budgets)
    verdict = a.run()
    return a, verdict


def audit_text(text):
    return audit_bytes(text.encode("latin-1"))


def codes(a):
    """Sorted unique finding codes of an Auditor."""
    return sorted(set(f.code for f in a.findings))


def fixture(name):
    with open(os.path.join(FIXTURES, name), "rb") as fh:
        return fh.read()


def audit_fixture(name):
    return audit_bytes(fixture(name))


def codes_fixture(name):
    a, _ = audit_fixture(name)
    return codes(a)


def write_tmp(data, suffix=".pdf"):
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def run_cli(*argv):
    """Run the CLI as a subprocess; returns (exit-code, stdout, stderr)."""
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "pdfcordon.py")] + list(argv),
        capture_output=True, text=True, timeout=120, cwd=ROOT)
    return proc.returncode, proc.stdout, proc.stderr


def build_min_pdf(objects, trailer_extra=b"", prefix=b""):
    """A minimal hand-built PDF string with an arithmetic-correct xref.
    `objects` is a list of raw object bodies (bytes)."""
    out = bytearray(prefix + b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for i, body in enumerate(objects, 1):
        offsets[i] = len(out)
        out += b"%d 0 obj\n" % i
        out += body
        out += b"\nendobj\n"
    xref_pos = len(out)
    n = len(objects)
    out += b"xref\n"
    out += b"0 %d\n" % (n + 1)
    out += b"0000000000 65535 f \n"
    for i in range(1, n + 1):
        out += b"%010d 00000 n \n" % offsets[i]
    out += (b"trailer\n<< /Size %d /Root 1 0 R%s>>\n"
            % (n + 1, trailer_extra))
    out += b"startxref\n" + str(xref_pos).encode() + b"\n%%EOF\n"
    return bytes(out)


def stream_obj(dict_extra, data):
    return (b"<< /Length %d%s>>\nstream\n" % (len(data), dict_extra)
            + data + b"\nendstream")
