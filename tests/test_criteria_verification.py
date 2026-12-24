# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The native criteria verification matrix: its rows, its validity, `explain`.
# Implements: D-134, D-130, EVAL-002, EVAL-009
#
# docs/development/V0_7X_CRITERIA_VERIFICATION_MATRIX_DESIGN.md: the column rules of every
# measured_status, the signed digest, the acceptance entry, a recheck that follows only the
# criterion's own dependencies, and the two different messages of `isedraf explain`.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3 git"
# =============================================================================
"""D-134: where each native criterion has been verified."""
import copy
import importlib.util
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import audit, catalog, explain                 # noqa: E402
from isedraf.catalog import verification                    # noqa: E402
from isedraf.summary import WIDTH                           # noqa: E402
from isedraf.supervisor import contracts                    # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "criteria_verification", str(ROOT / "scripts" / "docs" / "criteria_verification.py"))
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


def source_rows():
    return json.loads((ROOT / gen.SOURCE_REL).read_text(encoding="utf-8"))["rows"]


def flat(lines):
    """Wrapped lines as one string with single spaces, so a phrase is found across a wrap."""
    return " ".join(" ".join(lines).split())


def row(vid):
    return copy.deepcopy([r for r in source_rows() if r["verification_id"] == vid][0])


def as_measured():
    """audit.METHODS with the mounts parser the committed rows were measured with (version 1;
    v0.9 raised it), so that a test sees the effect of its own change only."""
    methods = copy.deepcopy(audit.METHODS)
    methods["mounts"]["parser_version"] = "1"
    return methods


class Rows(unittest.TestCase):

    def setUp(self):
        self.registry = catalog.load()[0]

    def problems(self, r):
        return gen.row_problems(r, self.registry)

    def test_the_committed_rows_keep_every_rule(self):
        for r in source_rows():
            self.assertEqual(self.problems(r), [], r["verification_id"])
            self.assertEqual(gen.acceptance_problems(r), [], r["verification_id"])

    def test_a_fixture_relabelled_lab_confirmed_is_refused(self):
        r = row("VER-0005")
        r["measured_status"] = "LAB_CONFIRMED"
        found = " ".join(self.problems(r))
        self.assertIn("needs a real platform", found)
        self.assertIn("needs an independent reading", found)

    def test_any_signed_field_changed_breaks_the_digest(self):
        for field, value in (("distro_version_id", "13"), ("arch", "arm64"), ("result", "FAIL"),
                             ("independent_result", "22 compared")):
            r = row("VER-0001")
            r[field] = value
            self.assertIn("summary_sha256 is not the digest", " ".join(self.problems(r)), field)

    def test_ran_not_verified_has_no_reading_and_no_agreement(self):
        r = row("VER-0001")
        r.update(measured_status="RAN_NOT_VERIFIED")
        self.assertIn("has no independent reading", " ".join(self.problems(r)))
        r.update(independent_check=None, independent_result=None, agreement="AGREES")
        self.assertIn("agreement 'AGREES', expected None", " ".join(self.problems(r)))
        r.update(agreement=None)
        r["summary_sha256"] = gen.summary_digest(r)
        self.assertEqual(self.problems(r), [])

    def test_a_mismatch_needs_disagreement(self):
        r = row("VER-0003")
        r.update(measured_status="MISMATCH")
        r["summary_sha256"] = gen.summary_digest(r)
        self.assertIn("expected 'DISAGREES'", " ".join(self.problems(r)))
        r.update(agreement="DISAGREES")
        r["summary_sha256"] = gen.summary_digest(r)
        self.assertEqual(self.problems(r), [])

    def test_the_acceptance_entry_must_say_the_same(self):
        r = row("VER-0002")
        r["scenario"] = "another scenario"
        self.assertIn("the acceptance entry", " ".join(gen.acceptance_problems(r)))
        r = row("VER-0002")
        r["acceptance_ref"] = "docs/development/V0_7X_RELEASE_ACCEPTANCE.md#VER-0001"
        self.assertIn("does not name", " ".join(gen.acceptance_problems(r)))


class Validity(unittest.TestCase):
    """A recheck follows only the criterion's own dependencies (owner, 2026-12-02)."""

    def setUp(self):
        self.registry = catalog.load()[0]

    def test_every_committed_row_is_current_unless_its_criterion_changed(self):
        # Back-fill (design section 10): ISE-ACCOUNT-003 was at version 1 in the 0.6.0-rc1
        # build and is at version 2 now, so its four rows from that build need a recheck.
        # v0.9 raised the parser version of four sections that committed rows read, so every row
        # of a criterion that reads one of them needs a recheck too. Every other row is current.
        rechecks, by_method = [], {}
        for r in source_rows():
            raised = [name for name in ("loginpolicy", "mounts", "ssh", "sudo")
                      if name in r["sections"]]
            old = (r["criterion_id"], r["criterion_version"]) == ("ISE-ACCOUNT-003", 1)
            want = "NEEDS_RECHECK" if old or raised else "CURRENT"
            self.assertEqual(gen.validity(r, self.registry), want, r["verification_id"])
            if old:
                rechecks.append(r["verification_id"])
            for name in raised:
                by_method[name] = by_method.get(name, 0) + 1
        self.assertEqual(len(rechecks), 4, rechecks)
        self.assertEqual(by_method, {"loginpolicy": 13, "mounts": 9, "ssh": 26, "sudo": 8})

    def test_a_shadow_access_change_touches_account_006_only(self):
        changed = copy.deepcopy(contracts.CONTRACTS)
        changed["read_shadow_v1"]["timeout_seconds"] += 1
        with mock.patch.object(contracts, "CONTRACTS", changed), \
                mock.patch.object(audit, "METHODS", as_measured()):
            self.assertEqual(gen.validity(row("VER-0001"), self.registry), "NEEDS_RECHECK")
            self.assertEqual(gen.validity(row("VER-0003"), self.registry), "CURRENT")

    def test_a_pam_parser_change_touches_neither(self):
        methods = as_measured()
        methods["pam"]["parser_version"] = "99"
        with mock.patch.object(audit, "METHODS", methods):
            for vid in ("VER-0001", "VER-0003", "VER-0005"):
                self.assertEqual(gen.validity(row(vid), self.registry), "CURRENT", vid)

    def test_a_mounts_parser_change_touches_the_storage_rows(self):
        methods = as_measured()
        with mock.patch.object(audit, "METHODS", methods):
            for vid in ("VER-0001", "VER-0003", "VER-0005"):
                self.assertEqual(gen.validity(row(vid), self.registry), "CURRENT", vid)
        methods["mounts"]["parser_version"] = "2"
        with mock.patch.object(audit, "METHODS", methods):
            self.assertEqual(gen.validity(row("VER-0003"), self.registry), "NEEDS_RECHECK")
            self.assertEqual(gen.validity(row("VER-0005"), self.registry), "NEEDS_RECHECK")
            self.assertEqual(gen.validity(row("VER-0001"), self.registry), "CURRENT")


class Explain(unittest.TestCase):

    def test_the_installed_matrix_is_read_and_rendered_within_the_width(self):
        matrix = verification.load()
        for cid in ("ISE-ACCOUNT-006", "ISE-STORAGE-002", "ISE-STORAGE-001", "ISE-SSH-001"):
            lines = explain.verified_lines(cid, matrix)
            self.assertTrue(lines[1].startswith("Verified on (matrix "), cid)
            self.assertTrue(all(len(l) <= WIDTH for l in lines), cid)
        text = flat(explain.verified_lines("ISE-ACCOUNT-006", matrix))
        self.assertIn("debian 12 amd64, Full Audit, build 78e5f5f", text)
        self.assertIn("unchanged host: PASS, independently confirmed", text)
        self.assertIn("FAIL, by fixture", text)
        # Back-fill: ISE-SSH-001 has rows from 0.6.0-rc1, and ISE-ACCOUNT-003's rows from that
        # build show the recheck (version 1 then, 2 now).
        text = flat(explain.verified_lines("ISE-SSH-001", matrix))
        self.assertIn("debian 12 amd64, Full Audit, build bf0c0a6", text)
        self.assertIn("PASS, ran, not independently verified", text)
        text = flat(explain.verified_lines("ISE-ACCOUNT-003", matrix))
        self.assertIn("not independently verified, NEEDS_RECHECK", text)
        self.assertTrue(all(len(l) <= WIDTH
                            for l in explain.verified_lines("ISE-ACCOUNT-003", matrix)))
        # A criterion with no row says so.
        none = dict(matrix, rows=[r for r in matrix["rows"]
                                  if r["criterion_id"] != "ISE-SSH-001"])
        self.assertIn(explain.NO_ROW, flat(explain.verified_lines("ISE-SSH-001", none)))

    def test_needs_recheck_is_shown_beside_the_outcome(self):
        matrix = {"matrix_version": "0" * 64, "rows": [dict(row("VER-0003"),
                                                            current_validity="NEEDS_RECHECK")]}
        text = flat(explain.verified_lines("ISE-STORAGE-002", matrix))
        self.assertIn("PASS, independently confirmed, NEEDS_RECHECK", text)

    def test_unreadable_data_is_not_reported_as_unverified(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cases = {"missing.json": None, "bad.json": b"{", "wrong.json": b'{"schema_version": 9}'}
        reasons = []
        for name, data in cases.items():
            path = os.path.join(d, name)
            if data is not None:
                with open(path, "wb") as fh:
                    fh.write(data)
            with self.assertRaises(verification.Unreadable) as ctx:
                verification.load(path)
            reasons.append(str(ctx.exception))
        self.assertEqual(reasons[0], "not installed")
        lines = explain.verified_lines("ISE-ACCOUNT-006", unreadable=reasons[1])
        self.assertIn("could not be read (not valid JSON)", flat(lines))
        self.assertNotIn(explain.NO_ROW, flat(lines))


if __name__ == "__main__":
    unittest.main(verbosity=0)
