# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The run summary at the top of a report: six lines that agree with their sections.
# Implements: D-129, REC-005, CMP-001
#
# 0.7.1 (owner, 2026-12-04): each count equals the section it names; a missing or failing
# evaluation and a comparison not performed are never shown as zero; the snapshot verifying
# and the stored evaluation failing are both visible; the JSON report does not change.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""0.7.1: the run summary at the top of the report."""
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import report                                            # noqa: E402
from isedraf.report import render, run_summary, views                 # noqa: E402
import test_evaluate as slice_                                         # noqa: E402

FIXED = {"generated_at": "2026-12-04T00:00:00Z", "report_id": "RPT-20261204T000000Z-0000"}


def result(cid, res, severity=None):
    return {"criterion_id": cid, "result": res, "finding_severity": severity}


def model(**parts):
    base = {"identity_evidence": {"available": True, "snapshot_id": "SDS-X",
                                  "run_mode": "FULL_AUDIT", "state_root_class": "SYSTEM_PRODUCTION",
                                  "verification": {"verified": True, "problems": []}},
            "inventory": {"subdomains": {"platform": {"data": {
                "pretty_name": "Debian GNU/Linux 12 (bookworm)", "architecture": "x86_64"}}}},
            "audit_sections": {}, "native_results": {"status": "NOT_SHOWN", "reason": "r"},
            "baseline_comparison": {"status": "NOT_EVALUATED", "reason": "not evaluated"}}
    base.update(parts)
    # The counts are the model builder's (v0.8, views.py); the summary only words them.
    base.update(views.build(base, {}))
    return dict((label, text) for label, text, _target in run_summary.lines(base))


def evaluated(results, needs=()):
    return {"status": "EVALUATED", "evaluation_id": "EVL-X", "results": results,
            "not_evaluated": {"needs_full_audit": list(needs)}}


class Lines(unittest.TestCase):

    def test_a_full_audit_says_results_and_no_route_explanation(self):
        res = ([result("A%d" % i, "PASS") for i in range(11)] + [result("F", "FAIL", "low")]
               + [result("N%d" % i, "NOT_EVALUATED") for i in range(4)])
        lines = model(native_results=evaluated(res))
        self.assertEqual(lines["Run"], "SDS-X, Full Audit, Debian GNU/Linux 12 (bookworm) x86_64")
        self.assertEqual(lines["Native criteria"], "16 results: 11 PASS, 1 FAIL, 4 NOT_EVALUATED")
        self.assertEqual(lines["Findings"], "1: F (low)")

    def test_a_standard_audit_counts_what_needs_a_full_audit_from_the_recorded_summary(self):
        res = [result("A", "PASS")] + [result("N%d" % i, "NOT_EVALUATED") for i in range(3)]
        lines = model(identity_evidence={"available": True, "snapshot_id": "SDS-S",
                                         "state_root_class": "USER_PRODUCTION",
                                         "verification": {"verified": True, "problems": []}},
                      native_results=evaluated(res, needs=("N0", "N1")))
        self.assertTrue(lines["Run"].startswith("SDS-S, Standard Audit, "))
        self.assertEqual(lines["Native criteria"],
                         "4 results: 1 PASS, 0 FAIL, 3 NOT_EVALUATED (2 need a Full Audit)")
        self.assertEqual(lines["Findings"], "0: this evaluation recorded no finding")

    def test_areas_name_not_tested_and_error(self):
        sections = {"accounts": {"collection_status": "COLLECTED", "title": "Local accounts"},
                    "sudo": {"collection_status": "NOT_TESTED", "title": "sudo"},
                    "pam": {"collection_status": "ERROR", "title": "PAM"},
                    "mounts": {"collection_status": "PARTIAL", "title": "Mounts"}}
        self.assertEqual(model(audit_sections=sections)["Areas"],
                         "4 areas: 1 collected, 1 partial (Mounts), 1 not tested (sudo), "
                         "1 error (PAM)")
        clean = {"accounts": {"collection_status": "COLLECTED", "title": "Local accounts"}}
        self.assertEqual(model(audit_sections=clean)["Areas"],
                         "1 area: 1 collected, 0 partial, 0 not tested")

    def test_zero_findings_and_zero_changes_need_a_valid_evaluation_and_a_comparison(self):
        for native, words in (({"status": "NO_EVALUATION", "reason": "run `isedraf evaluate`"},
                               "not evaluated: run `isedraf evaluate`"),
                              ({"status": "DOES_NOT_VERIFY", "evaluation_id": "EVL-B",
                                "problems": ["p1", "p2"]},
                               "the stored evaluation EVL-B does NOT verify (2 problems)")):
            lines = model(native_results=native)
            self.assertIn(words, lines["Native criteria"])
            self.assertTrue(lines["Findings"].startswith("none shown, because "), lines)
            self.assertNotIn("0", lines["Findings"].split(",")[0])
            if native["status"] == "DOES_NOT_VERIFY":
                self.assertTrue(lines["Baseline"].startswith("none shown, because the stored"))
        self.assertEqual(model()["Baseline"], "no comparison: not evaluated")
        self.assertEqual(model(baseline_comparison={"status": "NO_BASELINE"})["Baseline"],
                         "no approved baseline was in force when this run was evaluated")
        compared = {"status": "COMPARED", "baseline_revision": "BLR-1",
                    "profile": {"profile_id": "default"}, "changes": []}
        self.assertEqual(model(baseline_comparison=compared)["Baseline"],
                         "compared with baseline BLR-1 (profile default): no change rows")
        compared["changes"] = [{"primitive": "MODIFIED"}, {"primitive": "NOT_COMPARABLE"}]
        self.assertEqual(model(baseline_comparison=compared)["Baseline"],
                         "compared with baseline BLR-1 (profile default): 2 change rows "
                         "(1 MODIFIED, 1 NOT_COMPARABLE)")
        compared.update(status="NOT_COMPARED", reason="the method changed")
        self.assertEqual(model(baseline_comparison=compared)["Baseline"],
                         "not compared with baseline BLR-1 (profile default): the method changed")

    def test_evidence_names_what_the_verifier_checked(self):
        self.assertEqual(model()["Evidence"], "verifies: " + run_summary.STORE_SCOPE)
        scoped = {"available": True, "snapshot_id": "SDS-X", "run_mode": "FULL_AUDIT",
                  "verification": {"verified": True, "problems": [], "scope": "the chain only"}}
        self.assertEqual(model(identity_evidence=scoped)["Evidence"], "verifies: the chain only")
        scoped["verification"] = {"verified": False, "problems": ["a"]}
        self.assertEqual(model(identity_evidence=scoped)["Evidence"],
                         "does NOT verify: 1 problem; see Evidence")


class OnARealStore(slice_.Slice):
    """A DEV audit and evaluation of the fixture host, rendered as `isedraf report` does."""

    def build(self, artifact=None):
        committed = report.committed_run(self.store)
        return report.build(self.store, committed["sections"]["inventory"]["evidence"],
                            inventory_artifact=artifact,
                            audit_sections=committed["sections"],
                            audit_digests=committed["digests"],
                            coverage_manifest=committed.get("evidence_limits"),
                            snapshot_id=committed["snapshot_id"], **FIXED)

    def test_every_count_equals_its_section_and_every_link_has_its_target(self):
        self.audit()
        self.evaluate()
        m = self.build()
        lines = dict((label, text) for label, text, _t in run_summary.lines(m))
        results = m["native_results"]["results"]
        counts = m["native_results"]["result_counts"]
        self.assertTrue(lines["Native criteria"].startswith("%d results: " % len(results)))
        for name, n in counts.items():
            if n:
                self.assertIn("%d %s" % (n, name), lines["Native criteria"])
        statuses = [s["collection_status"] for s in m["audit_sections"].values()]
        self.assertTrue(lines["Areas"].startswith("%d areas: %d collected"
                                                  % (len(statuses), statuses.count("COLLECTED"))))
        self.assertEqual(lines["Evidence"], "verifies: " + run_summary.STORE_SCOPE)
        md, html = render.to_markdown(m), render.to_html(m)
        self.assertLess(md.index("## Run summary"), md.index("## Audit sections"))
        headings = set(re.findall(r"^## (.+)$", md, re.M))
        ids = set(re.findall(r' id="([^"]+)"', html))
        for _label, text, (anchor, html_id, heading) in run_summary.lines(m):
            self.assertIn(heading, headings)
            self.assertEqual(anchor, "#" + heading.lower().replace(" ", "-"))
            self.assertIn(html_id[1:], ids)
            self.assertIn(text.replace("|", "\\|"), md)

    def test_the_json_report_does_not_carry_the_summary(self):
        self.audit()
        self.evaluate()
        rendered = render.to_json(self.build())
        self.assertNotIn("Run summary", rendered)
        self.assertNotIn("run_summary", json.loads(rendered))
        # 0.7.1: the inventory artifact is the run's, so two renderings of one store agree.
        self.assertEqual(rendered, render.to_json(self.build()))

    def test_a_verified_snapshot_beside_a_stored_evaluation_that_fails(self):
        self.audit()
        self.evaluate()
        (name,) = self.evaluations()
        path = os.path.join(self.store, "evaluations", name, "results.json")
        os.chmod(path, 0o600)
        with open(path, "ab") as fh:
            fh.write(b" ")
        m = self.build()
        lines = dict((label, text) for label, text, _t in run_summary.lines(m))
        self.assertEqual(lines["Evidence"], "verifies: " + run_summary.STORE_SCOPE)
        self.assertIn("the stored evaluation %s does NOT verify" % name, lines["Native criteria"])
        self.assertTrue(lines["Findings"].startswith("none shown, because the stored evaluation"))
        self.assertTrue(lines["Baseline"].startswith("none shown, because the stored evaluation"))
        self.assertNotIn("not been evaluated", lines["Baseline"])
        # The detailed Baseline section says the same: an evaluation exists and fails.
        self.assertEqual(m["baseline_comparison"]["status"], "NOT_SHOWN")
        detail = "Not shown: the stored evaluation %s exists but does not verify" % name
        for text in (render.to_markdown(m), render.to_html(m)):
            self.assertIn("verifies: ", text)
            self.assertIn("does NOT verify", text)
            self.assertIn(detail, text)
            self.assertNotIn("not been evaluated", text)

    def test_a_run_not_evaluated_by_this_engine_says_so(self):
        self.audit()
        lines = dict((label, text) for label, text, _t in run_summary.lines(self.build()))
        self.assertTrue(lines["Native criteria"].startswith("not evaluated: "))
        self.assertTrue(lines["Findings"].startswith("none shown, because not evaluated"))
        self.assertTrue(lines["Baseline"].startswith("no comparison: "))


class CollectionTime(slice_.Slice):
    """0.7.1 (owner, 2026-12-04): the report says when the inventory was collected, from the
    run's record, and never the time of the rendering."""

    def build(self, root=None):
        committed = report.committed_run(self.store)
        return report.build(root or self.store, committed["sections"]["inventory"]["evidence"],
                            audit_sections=committed["sections"],
                            audit_digests=committed["digests"],
                            snapshot_id=committed["snapshot_id"])

    def test_the_same_old_snapshot_opened_twice_gives_the_same_answer(self):
        from unittest import mock
        from isedraf import ids
        self.audit()
        first = self.build()
        with mock.patch.object(ids, "now_utc", return_value="2099-01-01T00:00:00Z"):
            second = self.build()
        ident = first["identity_evidence"]
        for m in (first, second):
            inv = m["inventory"]
            self.assertEqual(inv["collected_at"], ident["created_at"])
            self.assertEqual(inv["collection_id"], "INV" + ident["snapshot_id"][3:])
            self.assertIn("| Collected (UTC) | %s |" % ident["created_at"], render.to_markdown(m))
        self.assertEqual(first["inventory"]["artifact_digest"],
                         second["inventory"]["artifact_digest"])
        self.assertNotIn("2099", json.dumps(second["inventory"], default=str))

    def test_a_run_without_a_recorded_time_says_not_recorded(self):
        self.audit()
        inv = report.committed_run(self.store)["sections"]["inventory"]["evidence"]
        art = report.model.run_inventory_artifact(inv, {"snapshot_id": "SDS-X"})
        self.assertIsNone(art["core"]["collected_at"])
        self.assertIsNone(art["core"]["collection_id"])
        m = self.build()
        m["inventory"].update(collected_at=None, collection_id=None)
        md = render.to_markdown(m)
        self.assertIn("| Collected (UTC) | not recorded |", md)
        self.assertIn("| Collection ID | not recorded |", md)


if __name__ == "__main__":
    unittest.main(verbosity=0)
