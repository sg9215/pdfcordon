#!/usr/bin/env bash
# Regenerate the example corpus deterministically:
#   1. rebuild every fixture byte-for-byte
#   2. audit each fixture and write .report.md + .report.json
# CI replays this script and diffs against the committed artifacts.
set -euo pipefail
cd "$(dirname "$0")"

python3 build_fixtures.py

for f in fixtures/*.pdf; do
    name="$(basename "$f" .pdf)"
    python3 ../pdfcordon.py audit "$f" \
        --report-md "reports/${name}.report.md" \
        --report-json "reports/${name}.report.json" \
        --quiet || true
done

echo "regenerated $(ls reports | wc -l) report files"
