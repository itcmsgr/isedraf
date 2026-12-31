# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The first page: one state per subject, three attention groups, five answers per item.
# Implements: SCOPE-022, SCOPE-063, REC-005, CMP-001, OUT-020
#
# No word for the whole run while a part is missing; a block that is not in the report is said to be
# missing; an operational observation changes no result and no severity.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""v0.9: the report's first page."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf.report import layout, overview, render, workbook          # noqa: E402
from isedraf.shared import text as prose                               # noqa: E402
import report_scenarios as scenarios                                   # noqa: E402
import test_report_pages as pages_                                     # noqa: E402

OBSERVED = {"kind": "NO_AUDIT_RULES", "title": "No audit rule is loaded",
            "observed": "the kernel holds no audit rule", "matters": "the audit subsystem records "
            "no event that depends on a rule", "unknown": "whether another tool records events",
            "next": "list the loaded rules on the host", "ref": "audit_sections.auditsys"}

# What a run stored before v0.9.0 holds when no other level was short.
OLD = ("LEVEL_NOT_COLLECTED: not every level of the audit subsystem was fully collected: ; the "
       "declared configuration is at level %s.")


def tiles(m):
    return dict((row[0], row[1:]) for row in layout._tiles(m))


def text(cell):
    return render._md_spans(render._spans(cell), {})


class FirstPage(pages_.Parity, unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.built = dict((sid, scenarios.build(sid)) for sid in ("S01", "S02", "S03", "S11"))

    def fresh(self, sid):
        return json.loads(json.dumps(self.built[sid]))

    def rebuilt(self, m):
        m["overview"] = overview.build(m)
        return m

    def section(self, m, title):
        return "\n".join(pages_.md_units(render.to_markdown(m))[title])

    def test_all_criteria_evaluated_is_not_a_complete_run(self):
        """The fault of v0.8: every criterion evaluated read as a complete run beside PARTIAL evidence."""
        m = self.fresh("S02")
        m["report"]["status"] = "PARTIAL"
        m["audit_sections"]["time"].update(collection_status="PARTIAL", reason="HELPER_FAILED: x y")
        from isedraf.report import views
        m["posture"] = views.posture(m)
        m = self.rebuilt(m)
        notice = layout.coverage_notice(m)
        self.assertTrue(notice.startswith("54 of 54 native criteria evaluated. "
                                          "Evidence collection: PARTIAL (11 COLLECTED, 1 PARTIAL"))
        first = render.to_markdown(m).split("# 2. Host Profile\n")[0]
        for words in ("COMPLETE", "Complete evaluation", "complete evaluation"):
            self.assertNotIn(words, first)

    def test_a_coverage_only_area_still_counts_against_the_word_complete(self):
        """report.status leaves the audit subsystem out; the first page does not."""
        m = self.fresh("S02")
        self.assertEqual(m["report"]["status"], "COMPLETE")
        self.assertEqual(overview.evidence_state(m), "COMPLETE")
        m["audit_sections"]["auditsys"]["collection_status"] = "PARTIAL"
        self.assertEqual(overview.evidence_state(m), "PARTIAL")
        self.assertEqual(text(tiles(self.rebuilt(m))["Evidence collection"][0]), "PARTIAL")

    def test_each_audit_level_keeps_its_own_status(self):
        m = self.fresh("S01")
        levels = m["audit_visibility"]["levels"]
        for lv, state in zip(levels, ("COLLECTED", "COLLECTED", "NOT_TESTED", "ERROR")):
            lv["status"] = state
        head, detail = tiles(self.rebuilt(m))["Audit evidence"]
        self.assertEqual(text(head), "2 of 4 evidence levels collected (DERIVED)")
        self.assertEqual(text(detail), "declared COLLECTED · active COLLECTED · observed "
                                       "NOT_TESTED · operational health ERROR")

    def test_collected_levels_do_not_hide_an_event_nobody_records(self):
        """All levels collected and two kinds of event not recorded: both are on the first page."""
        m = self.fresh("S02")
        for lv in m["audit_visibility"]["levels"]:
            lv["status"] = "COLLECTED"

        def said(*answers):
            m["recording"] = {"classes": [{"title": "Kind %d" % i, "answer": a}
                                          for i, a in enumerate(answers)]}
            found = tiles(self.rebuilt(m))
            self.assertIn("4 of 4 evidence levels", text(found["Audit evidence"][0]))
            return [text(c) for c in found["Recording of security events"]]
        head, detail = said("OBSERVED", "NOT_CONFIGURED", "CONFIGURED_IN_PART", "NOT_CONFIGURED")
        self.assertEqual(head, "**REVIEW REQUIRED** 2 of 4 event kinds not configured (DERIVED)")
        self.assertIn("not configured: Kind 1, Kind 3 · recorded in part: Kind 2", detail)
        head, _detail = said("OBSERVED", "NOT_ESTABLISHED")
        self.assertEqual(head, "**REVIEW REQUIRED** 1 of 2 event kinds not established (DERIVED)")
        head, _detail = said("OBSERVED", "NOT_OBSERVED_IN_WINDOW", "CONFIGURED")
        self.assertEqual(head, "3 of 3 event kinds without a gap")

    def test_a_missing_block_is_said_and_a_present_one_is_read_by_name(self):
        m = self.fresh("S01")
        for _line, block in overview.OPTIONAL:
            m.pop(block, None)                   # as in a report made before the block existed
        m = self.rebuilt(m)
        for name in ("Comparison with an earlier run", "Run history",
                     "Recording of security events"):
            self.assertEqual(text(tiles(m)[name][1]), "not available in this report", name)
        self.assertIn("no view was asked for", text(tiles(m)["Framework views"][1]))
        for line, block in overview.OPTIONAL:
            m[block] = {"status": "COMPARED", "summary": "one line about %s" % block}
        m = self.rebuilt(m)
        self.assertEqual([text(c) for c in tiles(m)["Run history"]],
                         ["COMPARED", "one line about history"])
        m["history"] = {"status": None}
        self.assertEqual(text(tiles(self.rebuilt(m))["Run history"][0]), "AVAILABLE")

    def test_a_stored_reason_that_names_no_level_is_not_repeated(self):
        """A run of an earlier version: the evidence keeps its text, no format shows it."""
        for state, head, want in (
                ("COLLECTED", "", None), ("PARTIAL", "", prose.DECLARED_SHORT % "PARTIAL"),
                ("PARTIAL", "PERMISSION_DENIED: x; ",
                 "PERMISSION_DENIED: x; " + prose.DECLARED_SHORT % "PARTIAL")):
            stored = head + OLD % state
            self.assertEqual(prose.recorded(stored), want)
            m = self.fresh("S02")
            m["audit_sections"]["auditsys"].update(collection_status=state, reason=stored)
            m["audit_visibility"].update(status=state, reason=None,
                                         reason_ref="audit_sections.auditsys.reason",
                                         incomplete_areas=[] if state == "COLLECTED" else
                                         ["audit_sections.auditsys"])
            m = self.rebuilt(m)
            sheets = " ".join("%s" % (cells.get("detail"),)
                              for _sheet, rows in workbook.tables(m) for cells in rows)
            for shown in (render.to_markdown(m), render.to_html(m), sheets):
                self.assertNotIn("fully collected: ;", shown)
                self.assertEqual(prose.DECLARED_SHORT % state in shown, state == "PARTIAL")
            self.assertEqual(json.loads(render.to_json(m))["audit_sections"]["auditsys"]["reason"],
                             stored)
        for other in (None, "", 7, "X: a.", "LEVEL_NOT_COLLECTED: not every level of the audit "
                      "subsystem was fully collected: ACTIVE ERROR; the declared configuration is "
                      "at level COLLECTED."):
            self.assertEqual(prose.recorded(other), other)

    def test_observations_stay_apart_from_results(self):
        before = self.fresh("S03")
        m = self.fresh("S03")
        m["observations"] = [OBSERVED]
        m = self.rebuilt(m)
        for block in ("native_results", "posture", "worklist", "priorities", "criteria"):
            self.assertEqual(m[block], before[block], block)
        words = self.section(m, "What needs attention")
        for part in ("No audit rule is loaded", "whether another tool records events",
                     "list the loaded rules on the host", layout.OBSERVATION_RULE):
            self.assertIn(part, words)
        cards = self.section(m, "Work list")
        for label in ("What was observed", "Why it matters", "What supports it",
                      "What remains unknown", "What to verify next"):
            self.assertIn(label + " | ", cards)
        self.assertLess(cards.index(layout.GROUP_DECISIONS), cards.index("Observation 1:"))
        md, page = render.to_markdown(m), render.to_html(m)
        mdu, parsed = pages_.md_units(md), pages_.html_units(page)
        for title in ("What needs attention", "Work list", "At a glance"):
            self.assertEqual(mdu[title], parsed.units[title], title)

    def test_no_observation_block_is_not_an_empty_list(self):
        m = self.fresh("S01")
        del m["observations"]
        self.assertIn("Operational observations: not available in this report.",
                      self.section(self.rebuilt(m), "What needs attention"))
        m["observations"] = []
        words = self.section(self.rebuilt(m), "What needs attention")
        self.assertIn("None was recorded in what this run read.", words)
        self.assertNotIn("not available", words)

    def test_the_three_groups_are_in_order_and_every_limit_says_what_to_check(self):
        for sid, m in self.built.items():
            words = self.section(m, "What needs attention")
            places = [words.index(g) for g in (layout.GROUP_DECISIONS, layout.GROUP_OBSERVATIONS,
                                               layout.GROUP_LIMITS)]
            self.assertEqual(places, sorted(places), sid)
            for row in layout._limit_rows(m):
                if text(row[1])[:1] != "0" and "no coverage" not in text(row[2]):
                    self.assertGreater(len(text(row[3])), 1, (sid, row))

    def test_an_important_result_gives_the_five_answers(self):
        m = self.built["S03"]
        for ref in m["priorities"]["items"]:
            item = layout.resolve(m, ref)
            rows = dict((part, text(value)) for part, _label, value in layout.card_rows(m, item))
            for part in layout.FIVE_ANSWERS:
                self.assertGreater(len(rows[part]), 2, (ref, part))
            self.assertIn("sections/", rows["supports"])
            self.assertIn("Limits of this result: ", rows["uncertain"])
        self.assertIn(": the five answers", self.section(m, "Priorities"))

    def test_without_an_evaluation_nothing_is_counted_as_zero(self):
        m = self.built["S11"]
        self.assertEqual(text(tiles(m)["Items that need attention"][0]), "not established")
        self.assertTrue(layout.coverage_notice(m).startswith("No evaluation is shown"))


if __name__ == "__main__":
    unittest.main(verbosity=0)
