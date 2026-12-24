#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Golden vectors of report model v2: one model, rendered as JSON, Markdown and HTML.
# Implements: NORM-039, SCOPE-063, D-129
#
# The model is built from the committed evidence of the published sample run (the same bytes
# scripts/docs/sample_report.py renders), so anyone can regenerate the vectors from a clone.
# The release version is pinned, like the report identifier and time, so the vectors change
# when the report changes and not when the version number does. Updating them is a reviewed
# change: `--check` never writes.
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="test-vectors/report-v2/v1/sample.{json,md,html}"
# meta:binaries="python3"
# =============================================================================
"""usage: report_v2.py [--check]   (writes or checks test-vectors/report-v2/v1/sample.*)"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "docs"))

from isedraf.report import render                          # noqa: E402
import sample_report                                       # noqa: E402

VECTORS = os.path.join(ROOT, "test-vectors", "report-v2", "v1")
PINNED_VERSION = "vector"


def model():
    """The v2 model of the sample run, with the release version pinned."""
    cwd = os.getcwd()
    try:
        m = sample_report.build()
    finally:
        os.chdir(cwd)
    m["report"]["engine_version"] = PINNED_VERSION
    m["provenance"]["engine_version"] = PINNED_VERSION
    return m


def rendered():
    m = model()
    return {"sample.json": render.to_json(m), "sample.md": render.to_markdown(m),
            "sample.html": render.to_html(m)}


def main(argv):
    check = "--check" in argv[1:]
    stale = []
    for name, text in sorted(rendered().items()):
        path = os.path.join(VECTORS, name)
        if check:
            try:
                with open(path, "rb") as fh:
                    current = fh.read().decode("utf-8")
            except OSError:
                current = None
            if current != text:
                stale.append(name)
            continue
        os.makedirs(VECTORS, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(text.encode("utf-8"))
        print("  generated test-vectors/report-v2/v1/%s" % name)
    if stale:
        for name in stale:
            print("  FAIL  test-vectors/report-v2/v1/%s does not match the report renderer" % name)
        print("  run: python3 scripts/vectors/report_v2.py   (and review the difference)")
        return 1
    if check:
        print("  OK    report v2 vectors reproduce byte-for-byte")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
