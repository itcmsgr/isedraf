# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: A scan that read nothing or did not finish is never a clean result.
# Implements: D-90, GOV-002
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temp-only"
# meta:binaries="python3"
# =============================================================================
"""scripts/ci/scan_result.py. The results have the form OSV-Scanner 2.8.1 was observed to write
and the form Semgrep documents; the packages are invented."""
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts", "ci"))

import scan_result                                                     # noqa: E402

PINS = "# a comment\nExample_Tool==1.2.3 --hash=sha256:00\nother==4 \\\n    --hash=sha256:11\n"


def package(name, version, *ids):
    entry = {"package": {"name": name, "version": version, "ecosystem": "PyPI"}}
    if ids:
        entry["vulnerabilities"] = [{"id": i} for i in ids]
    return entry


def answer(*packages):
    return {"results": [{"source": {"path": "/x", "type": "lockfile"}, "packages": list(packages)}]}


CLEAN = answer(package("example-tool", "1.2.3"), package("other", "4"))
SEMGREP = {"version": "1.190.0", "results": [{"check_id": "a"}],
           "errors": [{"level": "warn", "type": "Timeout"}],
           "paths": {"scanned": ["lib/isedraf/cli.py", ".github/workflows/lint.yml"]}}
SARIF = {"runs": [{"tool": {"driver": {"rules": [{"id": "a"}]}}, "results": [{"ruleId": "a"}]}]}


class Osv(unittest.TestCase):
    def problems(self, status, result, requirements=PINS):
        return scan_result.osv(status, result, requirements)[0]

    def test_every_pin_looked_up_and_nothing_known_is_clean(self):
        self.assertEqual(self.problems("0", CLEAN), [])

    def test_a_known_vulnerability_fails_whatever_the_exit_status(self):
        found = answer(package("example-tool", "1.2.3", "EXAMPLE-1"), package("other", "4"))
        for status in ("0", "1"):
            self.assertEqual(self.problems(status, found),
                             ["known vulnerability: example-tool 1.2.3: EXAMPLE-1"])

    def test_a_scan_that_read_nothing_or_something_else_fails(self):
        for result in ({}, {"results": []}, answer(), answer(package("other", "4")),
                       answer(package("example-tool", "1.2.4"), package("other", "4"))):
            self.assertRegex(" ".join(self.problems("0", result)), "the file pins")

    def test_a_file_that_pins_nothing_fails(self):
        self.assertRegex(" ".join(self.problems("0", answer(), "# empty\n")), "pins no package")
        self.assertRegex(" ".join(self.problems("0", CLEAN, PINS + "loose>=1\n")), "exact pin")

    def test_a_scan_that_did_not_finish_fails(self):
        # Observed: 127 with a complete list of packages when the service cannot be reached.
        for status in ("127", "128", "130", ""):
            self.assertRegex(" ".join(self.problems(status, CLEAN)), "did not finish")
        self.assertRegex(" ".join(self.problems("1", CLEAN)), "does not hold")


class Semgrep(unittest.TestCase):
    def test_findings_are_reported_and_do_not_fail(self):
        problems, summary = scan_result.semgrep(SEMGREP, SARIF)
        self.assertEqual(problems, [])
        self.assertIn("1 findings", summary)

    def test_a_scan_that_did_not_read_the_code_fails(self):
        for change in (lambda r, s: r.pop("paths"), lambda r, s: r["paths"]["scanned"].pop(0),
                       lambda r, s: r["paths"]["scanned"].pop(1), lambda r, s: r.pop("errors"),
                       lambda r, s: r["errors"].append({"level": "error", "type": "x"}),
                       lambda r, s: s["runs"][0]["tool"]["driver"].update(rules=[]),
                       lambda r, s: s.update(runs=[]), lambda r, s: s["runs"][0]["results"].pop()):
            result, sarif = copy.deepcopy(SEMGREP), copy.deepcopy(SARIF)
            change(result, sarif)
            self.assertTrue(scan_result.semgrep(result, sarif)[0], (result, sarif))


class Command(unittest.TestCase):
    def test_the_exit_status(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)

        def saved(name, content):
            path = os.path.join(folder, name)
            with open(path, "w") as fh:
                fh.write(content if isinstance(content, str) else json.dumps(content))
            return path

        pins, clean, empty = saved("r.txt", PINS), saved("a", CLEAN), saved("b", "")
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(scan_result.main(["osv", "0", clean, pins]), 0)
            self.assertEqual(scan_result.main(["osv", "128", empty, pins]), 1)
            self.assertEqual(scan_result.main(["osv", "0", empty, pins]), 1)
            self.assertEqual(scan_result.main(["semgrep", saved("c", SEMGREP), saved("d", SARIF)]), 0)
            self.assertEqual(scan_result.main(["semgrep", os.path.join(folder, "none"), clean]), 1)
            self.assertEqual(scan_result.main([]), 64)


if __name__ == "__main__":
    unittest.main()
