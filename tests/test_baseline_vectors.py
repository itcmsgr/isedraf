# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: v0.4 golden vectors: production reproduces the independently generated values.
# Implements: NORM-039, SCOPE-073, SCOPE-074, SCOPE-045, SCOPE-047
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""test-vectors/v04/v1: profile hash, BL-000001, section projections."""
import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
VEC = ROOT / "test-vectors" / "v04" / "v1"
V09 = ROOT / "test-vectors" / "v09" / "v1"

from isedraf.baseline import parts, profile, projection, revision  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts" / "vectors"))
import v04_tables                                                # noqa: E402
import v09_tables                                                # noqa: E402


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((VEC / "cases.json").read_text())
        cls.expected = json.loads((VEC / "expected.json").read_text())

    def test_tables_are_the_production_tables(self):
        """A reclassification changes the vectors visibly (SCOPE-047)."""
        self.assertEqual(json.loads((VEC / "tables.json").read_text()), v04_tables.tables())

    def test_reference_reproduces(self):
        out = subprocess.run([sys.executable, str(ROOT / "scripts" / "vectors" /
                                                  "v04_reference.py"), "--check"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(out.returncode, 0, out.stdout)

    def test_profile(self):
        packaged = profile.lookup("v0.4-default-1", 1)
        self.assertEqual(self.cases["profile"], packaged)
        self.assertEqual(profile.profile_bytes(packaged).decode("utf-8"),
                         self.expected["profile_canonical"])
        self.assertEqual(profile.profile_hash(packaged), self.expected["profile_hash"])

    def test_baseline_revision(self):
        b = self.expected["baseline"]
        self.assertEqual(revision.revision_hash(b["manifest_hash"],
                                                self.expected["profile_hash"]),
                         b["revision_hash"])

    def test_sections(self):
        for case, exp in zip(self.cases["sections"], self.expected["sections"]):
            self.assertEqual(case["case"], exp["case"])
            name, sect = case["name"], case["section"]
            self.assertEqual(projection.projection_bytes(name, sect).decode("utf-8"),
                             exp["projection_canonical"], case["case"])
            self.assertEqual(projection.state_hash(name, sect), exp["state_hash"])
            self.assertEqual(projection.method_fingerprint(name, sect),
                             exp["method_fingerprint"])


class Wider(unittest.TestCase):
    """D-140: the profile of new approvals and the state objects it adds."""

    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((V09 / "cases.json").read_text())
        cls.expected = json.loads((V09 / "expected.json").read_text())

    def test_tables_are_the_production_tables(self):
        self.assertEqual(json.loads((V09 / "tables.json").read_text()), v09_tables.tables())

    def test_reference_reproduces(self):
        out = subprocess.run([sys.executable, str(ROOT / "scripts" / "vectors" /
                                                  "v09_reference.py"), "--check"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(out.returncode, 0, out.stdout)

    def test_profile_and_revision(self):
        self.assertEqual(self.cases["profile"], profile.default())
        self.assertEqual(profile.profile_bytes(profile.default()).decode("utf-8"),
                         self.expected["profile_canonical"])
        self.assertEqual(profile.profile_hash(profile.default()), self.expected["profile_hash"])
        b = self.expected["baseline"]
        self.assertEqual(revision.revision_hash(b["manifest_hash"], self.expected["profile_hash"]),
                         b["revision_hash"])

    def test_sections_and_parts(self):
        found = {}
        for case, exp in zip(self.cases["sections"], self.expected["sections"]):
            name, sect = case["name"], case["section"]
            if name in projection.SECTIONS:
                got = projection.state_hash(name, sect), projection.method_fingerprint(name, sect)
            else:
                facts = parts.facts(parts.BY_NAME[name], sect)
                self.assertIsNone(facts["error"], case["case"])
                got = facts["state_hash"], facts["method"]
            self.assertEqual(got, (exp["state_hash"], exp["method_fingerprint"]), case["case"])
            found[case["case"]] = exp["state_hash"]
        for same in (("sudo", "sudo-line-moved"),
                     ("mounts-declared", "mounts-declared-lines-exchanged"),
                     ("auditsys-declared", "auditsys-declared-comment-added")):
            self.assertEqual(found[same[0]], found[same[1]])
        for other in (("sudo", "sudo-empty"), ("pam", "pam-reordered"),
                      ("auditsys-declared", "auditsys-declared-rules-reordered")):
            self.assertNotEqual(found[other[0]], found[other[1]])


if __name__ == "__main__":
    unittest.main(verbosity=1)
