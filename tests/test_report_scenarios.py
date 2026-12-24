# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The report of each synthetic scenario says what the scenario holds, in every format.
# Implements: D-79, NORM-034, OUT-013, CMP-001
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Report scenarios S01-S15 (owner, 2026-12-22) and the reading-level rules."""
import itertools
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import report_scenarios as scenarios                                   # noqa: E402
import test_report_guidance as guidance_                               # noqa: E402
import test_report_pages as pages_                                     # noqa: E402
from isedraf import catalog, exitcodes                                 # noqa: E402
from isedraf.report import brief, frameworks, knowledge, layout        # noqa: E402
from isedraf.report import overview, render, views                     # noqa: E402

NOT_EVIDENCE = "REPORT PACKAGE - NOT EVIDENCE"
IMPORTED = {"evidence_origin": "IMPORTED", "collection_method": "OFFLINE_SCRIPT",
            "collector_version": "0.9.0", "collected_as_root": True,
            "collection_started_claimed": "2026-01-02T03:04:05Z",
            "collection_finished_claimed": "2026-01-02T03:05:05Z",
            "imported_at": "2026-01-03T00:00:00Z", "transferred_by": None,
            "bundle_digest": "sha256:0", "collector_script": None}
ALLOWED = ("PASS", "FAIL", "MANUAL_REVIEW", "NOT_APPLICABLE", "NOT_EVALUATED")


class Scenarios(pages_.Parity, guidance_.Checks, unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.built = dict((sid, scenarios.build(sid)) for sid, _t in scenarios.SCENARIOS)

    def units(self, sid):
        return pages_.html_units(render.to_html(self.built[sid])).units

    def category(self, sid, name):
        (found,) = [c for c in self.built[sid]["worklist"]["categories"] if c["category"] == name]
        return found["count"]

    def test_every_scenario_is_labelled_and_the_same_in_every_format(self):
        for sid, m in self.built.items():
            if sid == "S15":
                continue
            with self.subTest(sid):
                md, page, _parsed = self.assert_pages(m)
                for text in (md, page):
                    self.assertIn(scenarios.LABEL, text)
                    self.assertIn(m["report_identity"]["content_digest"], text)
                self.assert_guidance(m)
                self.assert_html(m)

    def test_the_categories_hold_every_item_once(self):
        for sid, m in self.built.items():
            if sid == "S15":
                continue
            refs = [r for c in m["worklist"]["categories"] for r in c["item_refs"]]
            self.assertEqual(sorted(refs), sorted("worklist.items.%s" % k
                                                  for k in m["worklist"]["order"]), sid)

    def test_results_that_need_a_decision_reach_every_level(self):
        for sid, name, kind in (("S03", "FAILED_CRITERIA", "FAIL"),
                                ("S04", "MANUAL_REVIEWS", "MANUAL_REVIEW"),
                                ("S08", "BASELINE_CHANGES", "BASELINE_CHANGE")):
            with self.subTest(sid):
                count = self.category(sid, name)
                self.assertGreater(count, 0)
                rows = [u for u in self.units(sid)["Priorities"] if " | %s | " % kind in u]
                self.assertEqual(len(rows), count)
                page = [p for p in self.built[sid]["pages"]["order"] if p["id"] == "overview"][0]
                (part,) = [s for s in page["sections"] if s["id"] == "priorities"]
                self.assertNotIn("levels", part)
                self.assertEqual(page["levels"], list(views.LEVELS))

    def test_coverage_is_stated_from_the_counts(self):
        for sid, words in (("S01", "8 of 41 native criteria evaluated."),
                           ("S02", "41 of 41 native criteria evaluated."),
                           ("S05", "33 of 41 native criteria evaluated. A criterion that was not"),
                           ("S10", "No evaluation is shown"),
                           ("S11", "No evaluation is shown")):
            self.assertTrue(layout.coverage_notice(self.built[sid]).startswith(words),
                            (sid, layout.coverage_notice(self.built[sid])))

    def test_unknown_counts_are_never_zero(self):
        for sid in ("S10", "S11"):
            for name in ("FAILED_CRITERIA", "MANUAL_REVIEWS", "CRITERIA_NEED_FULL_AUDIT",
                         "BASELINE_CHANGES"):
                self.assertIsNone(self.category(sid, name), (sid, name))
        self.assertIsNone(self.category("S06", "BASELINE_CHANGES"))
        self.assertEqual(self.category("S07", "BASELINE_CHANGES"), 0)

    def test_integrity_words_are_not_results(self):
        for sid, evidence, evaluation in (("S01", "VERIFIED", "VERIFIED"),
                                          ("S09", "DOES_NOT_VERIFY", None),
                                          ("S10", "VERIFIED", "DOES_NOT_VERIFY"),
                                          ("S11", "VERIFIED", "NOT_VERIFIED")):
            state = self.built[sid]["posture"]["verification"]
            self.assertEqual(state["evidence_state"], evidence, sid)
            if evaluation:
                self.assertEqual(state["evaluation_state"], evaluation, sid)
            rows = " ".join(self.units(sid)["What was verified"])
            self.assertIn(evidence, rows)
            for word in ALLOWED:
                self.assertIsNone(re.search(r"\b%s\b" % word, rows), (sid, word))
        self.assertEqual(self.built["S10"]["criteria"]["items"], {})

    def test_a_failed_check_is_said_on_every_page_and_sheet(self):
        for sid, words in (("S09", "The stored evidence does NOT verify"),
                           ("S10", "The stored evaluation does NOT verify"), ("S01", None)):
            m = self.built[sid]
            page, md = render.to_html(m), render.to_markdown(m)
            for text in (re.split(r'<section class="page', page)[1:],
                         re.split(r"^# \d\. ", md, flags=re.M)[1:]):
                self.assertEqual(len(text), len(views.PAGES))
                for part in text:
                    if words:
                        self.assertIn(words, part, sid)
                    else:
                        self.assertNotIn("NOT verify.", part)
            self.assertEqual("VERIFICATION FAILED" in page, words is not None, sid)

    def marked(self, evidence, evaluation, export, imported):
        """S01 with these states; only what the header and the integrity words read is changed."""
        m = json.loads(render.to_json(self.built["S01"]))
        m["posture"]["verification"].update(evidence_state=evidence, evaluation_state=evaluation)
        m["identity_evidence"]["verification"]["verified"] = {
            views.VERIFIED: True, views.DOES_NOT_VERIFY: False}.get(evidence)
        if export:
            m["export"] = {"kind": export[0], "label": export[1], "reasons": [],
                           "statements": ["A statement."], "replaced": None}
        if imported:
            m["identity_evidence"]["import_provenance"] = dict(IMPORTED)
        return m

    def test_the_print_header_carries_each_state_that_applies_and_no_other(self):
        """v0.9: a sanitized or imported report printed VERIFICATION FAILED on every sheet."""
        words = {None: None, ("SANITIZED", NOT_EVIDENCE): "SANITIZED REPORT - NOT EVIDENCE",
                 ("SANITIZED", "EVIDENCE"): "SANITIZED REPORT - NOT EVIDENCE",
                 ("RESTRICTED", NOT_EVIDENCE): "RESTRICTED REPORT - NOT EVIDENCE",
                 ("RESTRICTED", "EVIDENCE"): "RESTRICTED REPORT"}
        states = (views.VERIFIED, views.DOES_NOT_VERIFY, views.NOT_VERIFIED)
        for evidence, evaluation, export, imported in itertools.product(
                states, states, words, (False, True)):
            case = (evidence, evaluation, export, imported)
            m = self.marked(*case)
            failed = views.DOES_NOT_VERIFY in (evidence, evaluation)
            want = [w for w in ("VERIFICATION FAILED - see What was verified" if failed else None,
                                words[export], "IMPORTED EVIDENCE" if imported else None) if w]
            page = render.to_html(m)
            style = page.split("<style>")[1].split("</style>")[0]
            self.assertEqual(re.findall(r'@top-center\{content:"([^"]*)"', style),
                             [" · ".join(want)] if want else [], case)
            self.assertEqual("VERIFICATION FAILED" in page, failed, case)
            self.assertEqual(re.search("does NOT verify[.,]", page) is not None, failed, case)

    def test_verified_in_an_exported_copy_is_about_the_original(self):
        for kind, words in (("SANITIZED", views.BEFORE_EXPORT),
                            ("RESTRICTED", views.BEFORE_RESTRICTED)):
            said = "VERIFIED: " + words
            m = self.marked(views.VERIFIED, views.VERIFIED, (kind, NOT_EVIDENCE), False)
            for label, value in layout.cover(m):
                if label in ("Stored evidence", "Displayed evaluation"):
                    self.assertEqual(render._md_spans(render._spans(value), {}), said, label)
            units = pages_.html_units(render.to_html(m)).units
            md = pages_.md_units(render.to_markdown(m))
            for found in (units, md):
                for title, times in (("At a glance", 2), ("What was verified", 2), ("Evidence", 1)):
                    text = " ".join(found[title]).replace("VERIFIED says", "")
                    self.assertEqual((text.count(said), len(re.findall(r"\bVERIFIED\b", text))),
                                     (times, times), title)
                self.assertIn(words, " ".join(found["Run summary"]))
            kept = json.loads(render.to_json(m))["posture"]["verification"]
            self.assertEqual((kept["evidence_state"], kept["evaluation_state"]),
                             (views.VERIFIED, views.VERIFIED))
            m = self.marked(views.NOT_VERIFIED, views.DOES_NOT_VERIFY, (kind, NOT_EVIDENCE), False)
            self.assertNotIn(said, render.to_markdown(m))
        self.assertNotIn(views.BEFORE_EXPORT, render.to_html(self.built["S01"]))

    def test_an_expected_state_is_shown_only_beside_a_result_that_did_not_meet_it(self):
        for sid in ("S01", "S03", "S04", "S05"):
            m = self.built[sid]
            for item in m["criteria"]["items"].values():
                result = views.resolve(m, item["result_ref"])["result"]
                self.assertEqual(item["expected"] is not None,
                                 result in ("FAIL", "MANUAL_REVIEW"), (sid, item))
        self.assertFalse(any(u.startswith("Expected by") for u in self.units("S01")["Work list"]))
        self.assertTrue(any(u.startswith("Expected by") for u in self.units("S03")["Work list"]))

    def test_the_digest_links_the_formats_and_not_two_reports(self):
        m = self.built["S01"]
        other = json.loads(render.to_json(m))
        other["report"]["report_id"], other["report"]["generated_at"] = "RPT-X", "later"
        digest = m["report_identity"]["content_digest"]
        self.assertEqual(scenarios.report.content_digest(other), digest)
        other["target"]["hostname"] = "another"
        self.assertNotEqual(scenarios.report.content_digest(other), digest)

    def test_no_evidence_is_refused(self):
        code, out, err = self.built["S15"]
        self.assertEqual((code, out), (exitcodes.USAGE_OR_ENGINE, ""))
        self.assertIn("no committed audit run", " ".join(err.split()))

    def test_a_scenario_is_reproducible(self):
        def masked(m):
            return re.sub(r"[0-9a-f]{16,64}|[0-9]{8}T[0-9]{6}Z|[0-9-]{10}T[0-9:]{8}Z", "#",
                          render.to_markdown(m))
        self.assertEqual(masked(scenarios.build("S08")), masked(self.built["S08"]))


class ReadingLevels(unittest.TestCase):

    def test_a_reading_path_names_only_pages_its_level_shows(self):
        """v0.9: the Management path named Host Profile and Frameworks, which it hides."""
        titles = dict(views.PAGES)
        _title, text = knowledge.article("reading-paths")
        paths = dict(line.split(": ", 1) for line in text[:len(views.LEVELS)])
        self.assertEqual([word.upper() for word in paths], list(views.LEVELS))
        for word, path in paths.items():
            named = [pid for pid in titles if titles[pid] in path]
            self.assertGreater(len(named), 2, word)
            for pid in named:
                self.assertIn(word.upper(), views.PAGE_LEVELS[pid], (word, pid))
            left = path
            for pid in named:
                left = left.replace(titles[pid], "")
            self.assertIsNone(re.search(r"\b(?!Overview)[A-Z][a-z]+", left), left)

    def test_a_hidden_target_page_shows_the_overview(self):
        """Each page a level leaves out has a rule that shows the Overview instead."""
        style = render._navigation_style()
        for pid, _title in views.PAGES:
            for level in views.LEVELS:
                rule = ("body:has(#level-%s:checked):has(#page-%s:target,#page-%s :target) "
                        "#page-overview" % (level.lower(), pid, pid))
                self.assertEqual(rule in style, level not in views.PAGE_LEVELS[pid], (pid, level))

    def test_a_link_to_a_hidden_place_is_marked(self):
        page = render.to_html(scenarios.build("S01"))
        self.assertIn('<a class="away-management" href="#kc-figure-kinds">', page)
        self.assertNotIn('class="away-auditor', page)


def words(blocks):
    """The text of blocks as a reader sees it, one block or row on a line."""
    out = []
    for b in blocks:
        if b[0] == "h3":
            out.append(b[1])
        elif b[0] == "p":
            out.append(brief.plain(b[1]))
        elif b[0] == "list":
            out += [brief.plain(item) for item in b[1]]
        else:
            out += [" | ".join(brief.plain(c) for c in row) for row in [b[1] or []] + b[2]]
    return "\n".join(out)


class PrintedManagement(unittest.TestCase):
    """v0.9: the Management level prints four groups on three or four sheets."""

    @classmethod
    def setUpClass(cls):
        cls.built = dict((sid, scenarios.build(sid)) for sid, _t in scenarios.SCENARIOS
                         if sid != "S15")
        cls.registry = catalog.load()[0]
        known = set(c["criterion_id"] for c in cls.registry["criteria"])
        base = os.path.join(HERE, "..", "frameworks")
        cls.packs = [frameworks.load(os.path.join(base, name, "pack.json"), known)
                     for name in sorted(os.listdir(base))]
        cls.large = cls.worst(cls)

    def rebuilt(self, m, packs=()):
        m.update(views.build(m, self.registry, packs))
        m["overview"] = overview.build(m)
        return m

    def fresh(self, sid):
        return json.loads(json.dumps(self.built[sid]))

    def worst(self):
        """41 criteria with 12 failed, five of them worsened, long names, 12 areas not whole, 30
        limitations, 60 host changes, 20 runs, every pack."""
        m = json.loads(json.dumps(self.built["S03"]))
        names = ["a-service-account-with-a-long-name-%03d" % i for i in range(60)]
        failed = [r for r in m["native_results"]["results"] if r["result"] == "FAIL"]
        for r in failed[12:]:
            r.update(result="PASS", finding_severity=None)
        for r in failed[:12]:
            r["reason"] = "SYNTHETIC: %s" % ", ".join(names)

        def extent(state, before, added):
            return {"state": state, "counted": "accounts", "before": before, "after": 60,
                    "added": added, "removed": [], "reason": None}
        persistent = [{"criterion_id": r["criterion_id"], "category": "PERSISTENT",
                       "old_result": "FAIL", "new_result": "FAIL", "evolution": extent(
                           *(("WORSENED", 10, names[:50]) if i >= 5 else ("UNCHANGED", 60, [])))}
                      for i, r in enumerate(failed[:10])]
        m["run_comparison"].update(
            {"status": "COMPARED", "reason": None,
             "from": {"snapshot_id": "SDS-EARLIER", "collected_at": "2026-01-01T00:00:00Z"},
             "skipped": [{"snapshot_id": "SDS-%d" % i, "reason": "OTHER_RUN_MODE"} for i in range(9)],
             "parts": [], "coverage_changes": [
                 {"part": name, "change": "LOST", "old_status": "COLLECTED", "new_status": "PARTIAL"}
                 for name in sorted(m["audit_sections"])],
             "host_changes": [{"part": "accounts.passwd", "change": "MODIFIED", "entity": name,
                               "fields": [{"field": "comment", "old": "x " * 80, "new": "y " * 80}]}
                              for name in names],
             "results": {"status": "COMPARED", "reason": None, "persistent": persistent, "changes": [
                 {"criterion_id": r["criterion_id"], "category": "NEW", "old_result": "PASS",
                  "new_result": "FAIL", "evolution": extent("INITIAL", None, [])}
                 for r in failed[10:12]]},
             "counts": {"host_changes": 60, "coverage_changes": 12, "result_changes": 2,
                        "persistent_findings": 10, "findings_worsened": 5,
                        "parts_not_comparable": 0}})
        m["history"].update(status="SHOWN", total=31, shown=20,
                            runs=m["history"]["runs"][-1:] * 20)
        for name, area in m["audit_sections"].items():
            area.update(collection_status="PARTIAL",
                        reason="PERMISSION_DENIED: /etc/%s/%s was not read" % (name, names[0]))
        m["evidence_limitations"] = {"recorded": True, "note": "n", "items": [
            {"section": sorted(m["audit_sections"])[i % 12], "source": "/etc/%d" % i,
             "status": "NOT_TESTED", "reason": "PERMISSION_DENIED: x y", "impact": ["None."]}
            for i in range(30)]}
        m["target"]["hostname"] = scenarios.LONG_HOST
        m["assessment"]["notes"] = "A sentence of notes. " * 40
        return self.rebuilt(self, m, self.packs)

    def sheets(self, m):
        found = brief.groups(m)
        self.assertEqual([title for title, _b, _new in found], list(brief.TITLES))
        self.assertTrue(all(new for _t, _b, new in found[:3]))
        return [words(blocks) for _t, blocks, _new in found]

    def test_the_four_groups_hold_what_they_name(self):
        one, two, three, four = self.sheets(self.large)
        for part, text in ((scenarios.LONG_HOST, one), ("Evidence integrity", one),
                           ("No score, percentage or saving is computed", one),
                           ("41 of 41 native criteria evaluated", one),
                           ("Changes since the earlier run", two), ("SDS-EARLIER", two),
                           ("Changes since the approved baseline", two), ("Audit visibility", two),
                           ("What this host records", two), ("not a compliance result", three),
                           ("What was verified", three),
                           ("Suggested role", four), ("Suggested next steps", four),
                           (self.large["report_identity"]["content_digest"], four)):
            self.assertIn(part, text)

    def test_the_first_finding_and_every_worsened_one_are_on_the_first_sheet(self):
        one = self.sheets(self.large)[0]
        said = self.large["overview"]["material"]
        first = views.resolve(self.large, said["first_finding"])
        self.assertIn("Finding to look at first | " + layout.subject(
            self.large, first["subject_ref"]), one)
        self.assertEqual(len(said["worsened"]), 5)
        (row,) = [line for line in one.split("\n") if line.startswith("Findings that worsened")]
        for ref in said["worsened"]:
            self.assertIn(views.resolve(self.large, ref)["criterion_id"], row)
        self.assertIn("worsened, 10 to 60 accounts", row)

    def test_every_cut_is_stated_with_its_number_and_place(self):
        blocks = [b for _t, b, _new in brief.groups(self.large)]
        text = [words(b) for b in blocks]

        def rows(sheet, header):
            (table,) = [b for b in blocks[sheet] if b[0] == "table" and b[1] and b[1][0] == header]
            return len(table[2])
        items = len(self.large["priorities"]["items"])
        for sheet, header, total, place in ((0, "Item", items, brief.PRIORITIES),
                                            (3, "Criterion", 12, brief.WORK)):
            try:
                left = total - rows(sheet, header)
            except ValueError:
                left = total
            if left:
                self.assertIn("%d more not printed here" % left, text[sheet])
            self.assertIn("In full: %s." % place if left else "in full: %s." % place, text[sheet])
        self.assertIn("%d more host changes are not printed here." % (60 - rows(1, "Part")), text[1])
        self.assertIn("and 9 more", text[1])                     # of 12 coverage changes
        self.assertIn("9 OTHER_RUN_MODE", text[1])
        self.assertIn("All of it: %s." % brief.RUNS, text[1])
        self.assertIn("lists 20 of 31 committed runs", text[1])
        self.assertIn("Recorded evidence limitations: 30 (DERIVED).", text[2])
        self.assertRegex(text[2], r"\d+ more not printed here")
        for sheet, places in ((0, ("In full: ",)), (1, ("All of it: ",)), (2, ("In full: ",)),
                              (3, ("in full: ", "In full: "))):
            if brief.CUT in text[sheet]:
                self.assertTrue(any(p in text[sheet] for p in places), sheet)
        self.assertEqual(brief.cut("short", 10), "short")
        self.assertEqual(brief.cut("one two three", 9), "one two" + brief.CUT)

    def test_the_estimated_height_of_each_sheet_is_bounded(self):
        """No browser runs here; the pages of a real print were counted when SHEET was set."""
        for sid, m in list(self.built.items()) + [("large", self.large)]:
            spare = brief.SHEET - brief.HEADING
            alerts = brief.height([("p", a, "alert") for a in layout.page_alerts(m)])
            states = brief.STATES if layout.print_states(m) else 0
            found = brief.groups(m)
            for i, (_t, blocks, _new) in enumerate(found):
                room = spare - (brief.MASTHEAD + alerts if i == 0 else states)
                self.assertLessEqual(brief.height(blocks), room, (sid, i + 1))
                for block in blocks:
                    if block[0] == "table":
                        self.assertLessEqual(len(block[2]), 16, (sid, i + 1))

    def test_nothing_missing_is_shown_as_zero(self):
        one, two, three, four = self.sheets(self.built["S11"])
        self.assertIn("not known: the criteria were not evaluated", one)
        self.assertIn("not compared with an earlier run", one)
        self.assertIn("Not compared: NO_EARLIER_RUN", two)
        self.assertIn("Not shown: the run has not been evaluated", two)
        self.assertIn("Not shown: no framework view", three)
        self.assertIn("not established", three)
        self.assertIn("Not known: the criteria were not evaluated", four)
        self.assertIn("No approved baseline: nothing was compared.",
                      self.sheets(self.built["S06"])[1])
        m = self.fresh("S01")
        for name in ("run_comparison", "history", "recording", "observations"):
            m.pop(name)
        two = self.sheets(self.rebuilt(m))[1]
        self.assertIn("Not compared: no comparison in this report.", two)
        self.assertIn("Recording of security events: not available in this report.", two)
        self.assertIn("Operational observations: not available in this report.", two)

    def test_framework_counts_stay_apart(self):
        three = self.sheets(self.large)[2]
        self.assertEqual(len(self.packs), 8)
        for i, pack in enumerate(self.large["frameworks"]["packs"]):
            (row,) = [r for r in three.split("\n") if r.startswith(
                "%s, %s | " % (pack["name"], pack["version"]))]
            counts = dict((r["relationship"], "%d (DERIVED)" % r["count"])
                          for r in pack["relationships"])
            self.assertEqual(row.split(" | ")[1:], [counts.get(k, "—") for k in
                                                    frameworks.RELATIONSHIPS])
        self.assertIn(brief.FRAMEWORK_COUNTS, three)
        self.assertIn(frameworks.NOTICE, three)
        self.assertNotIn("Total", three)

    def test_each_failed_criterion_has_its_role_step_and_extent(self):
        m = self.fresh("S03")
        four = self.sheets(m)[3]
        for key in m["worklist"]["order"][:5]:
            item = m["worklist"]["items"][key]
            (row,) = [r for r in four.split("\n") if r.startswith(layout.subject(
                m, item["subject_ref"]) + " | ")]
            _name, role, step, since = row.split(" | ")
            self.assertEqual(role, item["guidance"]["suggested_role"].replace("_", " ").lower())
            self.assertEqual(step, brief.cut(item["guidance"]["verify_next"], brief.REASON))
            self.assertEqual(since, "not compared")
        four = self.sheets(self.large)[3]
        self.assertIn("Worsened, 10 to 60 accounts", four)
        for row in self.large["native_results"]["results"]:       # a row, or its name below them
            if row["result"] == "FAIL":
                self.assertIn(row["criterion_id"], four)

    def printed(self, m):
        page = render.to_html(m)
        (found,) = re.findall(r'<div class="brief">.*?(?=<section class="page)', page, re.S)
        return page, found

    def test_no_warning_is_lost(self):
        """Each page alert is on the first sheet, and its state on every other one."""
        exported = self.fresh("S01")
        exported["export"] = {"kind": "SANITIZED", "label": NOT_EVIDENCE, "reasons": ["A reason"],
                              "statements": ["A statement."], "replaced": None}
        imported = self.fresh("S01")
        imported["identity_evidence"]["import_provenance"] = dict(IMPORTED)
        for m in (self.built["S09"], self.built["S10"], exported, imported, self.built["S01"]):
            _page, found = self.printed(m)
            sheets = found.split('<div class="sheet">')[1:]
            self.assertIn(len(sheets), (3, 4))
            for spans in layout.page_alerts(m):
                self.assertIn(render._html_spans(spans), sheets[0])
            states = render._esc(" · ".join(layout.print_states(m)))
            for sheet in sheets[1:] if states else ():
                self.assertIn('<div class="alert"><strong>%s</strong></div>' % states, sheet)
            text = self.sheets(m)
            self.assertIn(layout.UNPRIVILEGED_NOTE, text[0])
            self.assertIn(layout.DEV_NOTE, text[0])
            self.assertIn(layout.coverage_notice(m), text[0])
            checks = m["posture"]["verification"]
            for state in (checks["evidence_state"], checks["evaluation_state"]):
                self.assertIn(state, text[0])
                self.assertIn(state, text[2])

    def test_only_the_management_level_prints_it(self):
        page, _found = self.printed(self.built["S01"])
        style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
        screen, paper = style.split("@media print{nav.menu{display:none}")
        shown = [rule for rule in re.findall(r"([^{}]+)\{([^{}]*)\}", style)
                 if ".brief" in rule[0] and "display" in rule[1]]
        self.assertEqual([(s.strip(), d) for s, d in shown],
                         [(".cover,.brief", "display:none"),
                          ("#level-management:checked~main .brief", "display:block")])
        self.assertIn(".cover,.brief{display:none}", screen)
        self.assertIn("#level-management:checked~main .page,#level-management:checked~main .cover"
                      " dl{display:none}", paper)
        self.assertEqual(page.count('<div class="brief">'), 1)

    def test_the_other_formats_do_not_have_it(self):
        for m in (self.built["S01"], self.large):
            before = json.dumps(m, sort_keys=True)
            brief.groups(m)
            self.assertEqual(json.dumps(m, sort_keys=True), before)
            for text in (render.to_markdown(m), render.to_json(m), render.to_csv(m)):
                for part in brief.TITLES + (brief.ABOUT, brief.CUT):
                    self.assertNotIn(part, text)

    def test_what_paper_leaves_out_elsewhere_is_printed_once(self):
        """The five answers of the Overview are rows of the item's cards in the work list; a note
        of a framework pack is left out only behind the same words on the same page."""
        m = self.large
        blocks = layout.section_blocks(m, "worklist")
        cards = [b for b in blocks if b[0] == "card"]
        shared = [row for b in cards if b[1].startswith("Applies to each") for row in b[2]]
        five = [b for b in layout.section_blocks(m, "priorities") if b[0] == "card"]
        self.assertTrue(five)
        for card in five:
            name = card[1].rsplit(": the five answers", 1)[0]
            (full,) = [b for b in cards if re.sub(r"^\d+\. ", "", b[1]) == name]
            for row in card[2]:
                self.assertIn(row, full[2] + shared)
        page = render.to_html(m)
        self.assertEqual(page.count('<details class="card repeat">'), len(five))
        section = page[page.index('id="page-frameworks"'):page.index('id="page-administrator"')]
        for text in set(re.findall(r'<p class="[^"]*repeat">(.*?)</p>', section)):
            self.assertRegex(section[:section.index("repeat\">" + text)],
                             r'<p(?: class="note")?>' + re.escape(text))
        outside = page.replace(section, "")
        self.assertIsNone(re.search(r'<p class="[^"]*repeat"', outside))
        self.assertIn(".repeat{display:none}", page.split("@media print{nav.menu")[1])


if __name__ == "__main__":
    unittest.main()
