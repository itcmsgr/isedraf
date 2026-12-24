# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The sample reports of a release show what they should and name no real machine.
# Implements: D-88, D-90, SCOPE-063
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""The sample reports of a release."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts", "docs"))

import release_samples as samples                                       # noqa: E402


class Samples(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.model = samples.model()
        cls.files = samples.forms(cls.model)

    def test_five_forms_under_fixed_names(self):
        self.assertEqual(sorted(self.files), ["isedraf-sample-report." + end
                                              for end in ("csv", "html", "json", "md", "xlsx")])
        self.assertTrue(all(self.files.values()))

    def test_it_shows_a_failure_a_change_untested_areas_and_frameworks(self):
        results = set(r["result"] for r in self.model["native_results"]["results"])
        self.assertTrue({"PASS", "FAIL", "NOT_EVALUATED"} <= results, results)
        text = self.files["isedraf-sample-report.md"].decode("utf-8")
        for word in ("MODIFIED", "NOT_TESTED", "ISO-27001-2022", "backup2"):
            self.assertIn(word, text)

    def test_every_form_says_that_the_host_is_invented(self):
        for name in ("html", "md", "json"):
            self.assertIn(b"no real host is described", self.files["isedraf-sample-report." + name])
        with zipfile.ZipFile(io.BytesIO(self.files["isedraf-sample-report.xlsx"])) as book:
            self.assertIn(b"no real host is described",
                          b"".join(book.read(n) for n in book.namelist()))

    def test_a_name_of_the_building_machine_is_found_in_every_form(self):
        self.assertEqual(samples.leaks(self.files, samples.builder_names()), [])
        self.assertEqual(samples.leaks(self.files, [samples.HOST]),
                         [n for n in sorted(self.files) if not n.endswith(".csv")])

    def test_nothing_is_written_when_one_is_found(self):
        with tempfile.TemporaryDirectory() as base:
            target = os.path.join(base, "out")
            with mock.patch.object(samples, "model", return_value=self.model), \
                    mock.patch.object(samples, "builder_names", return_value=[samples.HOST]), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(samples.main(["x", target]), 1)
            self.assertFalse(os.path.exists(target))


if __name__ == "__main__":
    unittest.main()
