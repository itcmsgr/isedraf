# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Framework packs: rules, the view beside a run, CSV and explain.
# Implements: D-65, D-111, D-112, OUT-016
#
# The packs used for the rules and the views are invented. The packs in frameworks/ are read too: each
# is held to the same rules, and their links are compared with the written review of the criteria.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Framework packs (v0.8)."""
import csv
import glob
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, HERE)

from isedraf import catalog, report                                    # noqa: E402
from isedraf.report import (framework_relations, frameworks, layout, render,  # noqa: E402
                            views)
from isedraf.summary import within_terminal                             # noqa: E402
import report_scenarios as scenarios                                   # noqa: E402
import test_report_model_v2 as v2_                                     # noqa: E402

REGISTRY = catalog.load()[0]
CRITERIA = set(c["criterion_id"] for c in REGISTRY["criteria"])


def example(name="EXAMPLE-FW"):
    return {
        "schema_version": 1, "framework": name, "name": "Invented Example Framework",
        "version": "1.0", "source": "an invented source", "source_url": "https://example.invalid/",
        "mapping_version": "0.1 (draft)", "mapping_date": "2026-12-22", "origin": "OPEN_AUTHORITY",
        "scope": "every item of part X", "out_of_scope": "part Y",
        "notice": ["Invented for a test; nobody endorsed it."],
        "items": [
            {"item": "X.1", "host_scope": "Root is the only account with UID 0.",
             "relationship": "SUPPORTS", "criteria": ["ISE-ACCOUNT-001"], "areas": [],
             "out_of_host_scope": "Other hosts."},
            {"item": "X.2", "host_scope": "sudo asks for authentication.",
             "relationship": "PARTIALLY_SUPPORTS", "criteria": ["ISE-PRIV-001"],
             "areas": ["sudo"], "not_covered": "=Group rights.", "out_of_host_scope": "The policy."},
            {"item": "X.3", "host_scope": "Doors are not observed.",
             "relationship": "NO_NATIVE_EVIDENCE", "criteria": [], "areas": [],
             "not_covered": "Everything physical.", "out_of_host_scope": "The site."}]}


def reference(name="EXAMPLE-REF"):
    return {
        "schema_version": 1, "kind": "REFERENCE_ONLY", "framework": name,
        "name": "Invented Reference Framework", "version": "2.0", "source": "an invented source",
        "source_url": "https://example.invalid/ref", "mapping_version": "0.1 (draft)",
        "mapping_date": "2026-12-22", "review_status": "PROPOSED",
        "scope": "a few identifiers", "out_of_scope": "everything else",
        "rights": {"provenance": "invented for a test", "terms": "invented terms", "unverified": ["all"]},
        "notice": ["Identifiers invented for a test."],
        "items": [
            {"item": "R-1(a)", "relationship": "SUPPORTS", "criteria": ["ISE-ACCOUNT-001"],
             "areas": [], "rationale": "It shows who holds UID 0.", "review_status": "PROPOSED",
             "confidence_note": "Invented."},
            {"item": "R-2", "relationship": "PARTIALLY_SUPPORTS",
             "criteria": ["ISE-ACCOUNT-001", "ISE-SSH-003"], "areas": ["ssh"],
             "rationale": "It shows how root may log in.", "review_status": "PROPOSED",
             "confidence_note": "Invented."},
            {"item": "R-3", "relationship": "PARTIALLY_SUPPORTS", "criteria": ["ISE-SSH-003"],
             "areas": [], "rationale": "The global setting only.", "review_status": "PROPOSED",
             "confidence_note": "Invented."}]}


class Directory(unittest.TestCase):
    def setUp(self):
        self.packs = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.packs)
        self.put(example())

    def put(self, pack, name=None):
        path = os.path.join(self.packs, (name or pack["framework"]) + ".json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(pack, fh)
        return path


class Rules(Directory):
    def test_a_sound_pack_has_no_problem(self):
        self.assertEqual(frameworks.problems(example(), CRITERIA), [])

    def test_every_broken_rule_is_named(self):
        def change(**fields):
            pack = example()
            pack["items"][1].update(fields)
            return pack
        cases = [
            (change(criteria=["ISE-NONE-001"]), "unknown criterion ISE-NONE-001"),
            (change(areas=["nowhere"]), "unknown area nowhere"),
            (change(relationship="COVERED"), "unknown relationship"),
            (change(relationship="NO_NATIVE_EVIDENCE"), "disagree"),
            (change(criteria=[], areas=[]), "disagree"),
            (change(not_covered=" "), "not_covered is missing"),
            (change(host_scope=None), "host_scope is missing"),
            (change(out_of_host_scope=""), "out_of_host_scope is missing"),
            (change(item="X.1"), "listed twice"),
            (change(criteria="ISE-PRIV-001"), "must be lists"),
            (dict(example(), notice=[]), "rights and attribution"),
            (dict(example(), items=[]), "no items"),
            (dict(example(), schema_version=2), "not of schema"),
            (dict(example(), origin="USER_SUPPLIED"), "origin is not one of"),
            (dict(example(), framework="../x"), "not an identifier")]
        for pack, words in cases:
            self.assertTrue(any(words in p for p in frameworks.problems(pack, CRITERIA)), words)

    def test_a_sound_reference_pack_has_no_problem(self):
        self.assertEqual(frameworks.problems(reference(), CRITERIA), [])
        self.assertEqual(frameworks.kind(example()), "CONTENT")
        self.assertEqual(frameworks.problems(dict(example(), kind="CONTENT"), CRITERIA), [])

    def test_a_reference_pack_has_no_place_for_the_text_of_a_framework(self):
        for field in ("title", "text", "requirement", "description", "guidance", "remediation",
                      "translation", "host_scope", "not_covered", "crosswalk"):
            pack = reference()
            pack["items"][0][field] = "Words of the framework."
            self.assertIn("R-1(a): %s is not a field of a reference" % field,
                          frameworks.problems(pack, CRITERIA))
            self.assertIn("%s is not a field of a reference-only pack" % field,
                          frameworks.problems(dict(reference(), **{field: "x"}), CRITERIA))

    def test_identifiers_as_official_publications_write_them(self):
        for name in ("A.5.16", "21(2)(i)", "15(2)(θ)", "IA-5(1)", "XX-09-255045", "5.1.20"):
            pack = reference()
            pack["items"][0]["item"] = name
            self.assertEqual(frameworks.problems(pack, CRITERIA), [], name)

    def test_every_broken_reference_rule_is_named(self):
        def change(**fields):
            pack = reference()
            pack["items"][1].update(fields)
            return pack
        cases = [
            (change(criteria=[], areas=[]), "no native criterion or area"),
            (change(criteria=["ISE-NONE-001"]), "unknown criterion ISE-NONE-001"),
            (change(areas=["nowhere"]), "unknown area nowhere"),
            (change(criteria=None), "must be lists"),
            (change(relationship="NO_NATIVE_EVIDENCE"), "unknown relationship"),
            (change(item="R-2 Restrict root login"), "not an identifier"),
            (change(item="Restrict-root-login"), "not an identifier"),
            (change(item="R-3\n"), "not an identifier"),
            (change(item="R-1(a)"), "listed twice"),
            (change(rationale=" "), "rationale is missing"),
            (change(rationale="x" * 601), "longer than 600"),
            (change(confidence_note=None), "confidence_note is missing"),
            (change(review_status="APPROVED"), "review_status is not one of"),
            (dict(reference(), review_status="REVIEWED"), "in a pack that says REVIEWED"),
            (dict(reference(), review_status=None), "review_status is missing"),
            (dict(reference(), rights={"terms": "x"}), "rights must hold"),
            (dict(reference(), rights=None), "rights must hold"),
            (dict(reference(), notice=[]), "rights and attribution"),
            (dict(reference(), schema_version=2), "not of schema"),
            (dict(reference(), framework="../x"), "not an identifier"),
            (dict(reference(), items=[]), "no items"),
            (dict(reference(), items=["R-1"]), "not an object"),
            (dict(reference(), kind="OTHER"), "kind is not one of"),
            (dict(example(), review_status="APPROVED"), "review_status is not one of")]
        for pack, words in cases:
            self.assertTrue(any(words in p for p in frameworks.problems(pack, CRITERIA)), words)

    def test_the_list_names_every_installed_pack(self):
        self.put(reference())
        self.put(dict(example("BAD-FW"), items=[]))
        with open(os.path.join(self.packs, "BROKEN.json"), "w", encoding="utf-8") as fh:
            fh.write("{")
        found = frameworks.catalogue(REGISTRY, self.packs)
        self.assertEqual(found["status"], "LISTED")
        rows = dict((r["framework"], r) for r in found["packs"])
        self.assertEqual(sorted(rows), ["BAD-FW", "BROKEN", "EXAMPLE-FW", "EXAMPLE-REF"])
        self.assertEqual([(rows[n]["status"], rows[n]["kind"], rows[n]["review_status"])
                          for n in ("EXAMPLE-FW", "EXAMPLE-REF", "BAD-FW")],
                         [("VALID", "CONTENT", "NOT_RECORDED"),
                          ("VALID", "REFERENCE_ONLY", "PROPOSED"), ("REFUSED", None, None)])
        self.assertEqual(rows["BAD-FW"]["problem"], "no items")
        self.assertTrue(rows["BROKEN"]["problem"])

    def test_no_directory_and_an_unreadable_one_differ(self):
        absent = frameworks.catalogue(REGISTRY, os.path.join(self.packs, "absent"))
        self.assertEqual((absent["status"], absent["packs"]), ("LISTED", []))
        with mock.patch.object(frameworks.os, "listdir", side_effect=PermissionError(13, "no")):
            denied = frameworks.catalogue(REGISTRY, self.packs)
            with self.assertRaisesRegex(frameworks.PackError, "could not be listed"):
                frameworks.select("all", REGISTRY, self.packs)
        self.assertEqual((denied["status"], denied["packs"]), ("UNREADABLE", []))
        self.assertIn("could not be listed", denied["problem"])

    @unittest.skipIf(os.geteuid() == 0, "file permissions do not bind root")
    def test_a_pack_that_cannot_be_read_is_listed_as_refused(self):
        os.chmod(self.put(reference()), 0)
        rows = frameworks.catalogue(REGISTRY, self.packs)["packs"]
        self.assertEqual([r["status"] for r in rows], ["VALID", "REFUSED"])

    def test_selection(self):
        self.put(example("OTHER-FW"))
        def names(wanted):
            return [p["framework"] for p in frameworks.select(wanted, REGISTRY, self.packs)]
        self.assertEqual(names("EXAMPLE-FW"), ["EXAMPLE-FW"])
        self.assertEqual(names("OTHER-FW,EXAMPLE-FW,OTHER-FW"), ["OTHER-FW", "EXAMPLE-FW"])
        self.assertEqual(names("all"), ["EXAMPLE-FW", "OTHER-FW"])
        for wanted in ("NONE-FW", "../EXAMPLE-FW", "EXAMPLE-FW,"):
            with self.assertRaises(frameworks.PackError):
                names(wanted)

    def test_unreadable_and_misnamed_packs_are_refused(self):
        with open(os.path.join(self.packs, "BROKEN.json"), "w", encoding="utf-8") as fh:
            fh.write('{"schema_version": 1, "schema_version": 1}')
        self.put(example(), "MISNAMED")
        for wanted in ("BROKEN", "MISNAMED"):
            with self.assertRaises(frameworks.PackError):
                frameworks.select(wanted, REGISTRY, self.packs)

    def test_no_pack_installed_is_said(self):
        with self.assertRaisesRegex(frameworks.PackError, "no framework pack is installed"):
            frameworks.select("all", REGISTRY, os.path.join(self.packs, "absent"))

    def test_every_pack_of_the_repository_is_sound(self):
        for path in glob.glob(os.path.join(REPO, "frameworks", "*", "pack.json")):
            pack = frameworks.load(path, CRITERIA)
            self.assertEqual(pack["framework"], os.path.basename(os.path.dirname(path)))


class Review(unittest.TestCase):
    """The packs of the repository beside docs/development/V0_*_CRITERIA_MAPPING_REVIEW.md."""
    REVIEWS = {"0.9.0": "V0_9_CRITERIA_MAPPING_REVIEW.md",
               "0.10.0": "V0_10_CRITERIA_MAPPING_REVIEW.md"}
    NAMES = {"ISO 27001": "ISO-27001-2022", "ISO 27002": "ISO-27002-2022",
             "NIST SP 800-53": "NIST-800-53", "NIS 2 (EU)": "NIS2-EU",
             "NIS 2 (Greece)": "NIS2-GR-5160", "EU 2024/2690": "EU-2024-2690",
             "ADAE 304/2025": "ADAE-304-2025", "RHEL 9 STIG": "DISA-STIG-RHEL9"}
    STATES = ("LINKED", "NO_RELEVANT_REFERENCE", "PENDING_REVIEW")

    def setUp(self):
        self.packs = dict((p["framework"], p) for p in (
            frameworks.load(path, CRITERIA)
            for path in glob.glob(os.path.join(REPO, "frameworks", "*", "pack.json"))))
        self.reviewed, found = {}, []
        for version, name in self.REVIEWS.items():
            with open(os.path.join(REPO, "docs", "development", name), encoding="utf-8") as fh:
                rows = [[c.strip() for c in line.strip().strip("|").split("|")]
                        for line in fh if line.startswith("| `ISE-")]
            self.reviewed[version] = set(r[0].strip("`") for r in rows)
            found += rows
        self.assertEqual([r for r in found if len(r) != 4], [])
        self.rows = dict((r[0].strip("`"), r[1:]) for r in found)
        self.assertEqual(len(self.rows), len(found), "a criterion has two rows")

    def links(self, cid):
        """{framework: [item]}: the items of the packs that name the criterion."""
        named = dict((name, [i["item"] for i in pack["items"] if cid in i["criteria"]])
                     for name, pack in self.packs.items())
        return dict((name, items) for name, items in named.items() if items)

    def test_every_criterion_is_linked_or_has_a_written_reason(self):
        self.assertEqual(len(self.packs), 8)
        for cid in sorted(CRITERIA):
            if self.links(cid):
                continue
            self.assertIn(cid, self.rows, "no pack names it and the review does not either")
            self.assertIn(self.rows[cid][0], self.STATES[1:], cid)
            self.assertTrue(self.rows[cid][2], "%s: no reason" % cid)

    def test_the_review_has_one_row_for_each_criterion_since_0_9_0(self):
        for version, count in (("0.9.0", 20), ("0.10.0", 13)):
            added = set(c["criterion_id"] for c in REGISTRY["criteria"]
                        if c["introduced_in"] == version)
            self.assertEqual(self.reviewed[version], added)
            self.assertEqual(len(added), count)

    def test_the_review_and_the_packs_name_the_same_items(self):
        for cid, (status, linked, reasons) in self.rows.items():
            said = {}
            told = [part.strip().split(": ")[0] for part in reasons.split(";")]
            for part in linked.split(";") if linked else []:
                name, items = part.strip().split(": ")
                said[self.NAMES[name]] = [re.sub(r"^5\.2\.10 no\. ", "5.2.10.", i)
                                         for i in items.split(", ")]
            self.assertEqual(said, self.links(cid), cid)
            self.assertIn(status, self.STATES, cid)
            self.assertEqual(status == "LINKED", bool(said), cid)
            for name in set(self.packs) - set(said):
                self.assertIn(name, [self.NAMES.get(t) for t in told], cid)

    def test_items_without_native_evidence(self):
        gaps = dict((name, [i["item"] for i in pack["items"]
                            if i["relationship"] == "NO_NATIVE_EVIDENCE"])
                    for name, pack in self.packs.items())
        self.assertEqual(dict((n, items) for n, items in gaps.items() if items), {
            "ADAE-304-2025": ["5.2.1", "5.2.6", "5.2.7", "5.2.9", "5.2.10." + "1", "8.3.1", "8.3.3"],
            "EU-2024-2690": ["6.9", "11.1", "11.4", "11.7"]})

    def test_every_pack_is_still_a_draft(self):
        for name, pack in self.packs.items():
            self.assertTrue(pack["mapping_version"].endswith("(draft)"), name)
            self.assertNotEqual(pack.get("review_status"), "REVIEWED", name)
            self.assertEqual([i["item"] for i in pack["items"]
                              if i.get("review_status") == "REVIEWED"], [], name)


class Views(Directory, v2_.Checks):
    def models(self, sid="S01"):
        """(without, with) the pack, from one run."""
        real = report.build
        packs = frameworks.select("all", REGISTRY, self.packs)
        plain = scenarios.build(sid)
        with mock.patch.object(report, "build",
                               lambda *a, **k: real(*a, framework_packs=packs, **k)):
            return plain, scenarios.build(sid)

    def test_the_native_report_is_the_same_with_and_without_a_pack(self):
        case = scenarios.Scenario()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.audit()
        case.evaluate()
        packs = frameworks.select("all", REGISTRY, self.packs)
        run = report.committed_run(case.store)
        def build(**more):
            return report.build(case.store, run["sections"]["inventory"]["evidence"],
                                audit_sections=run["sections"], audit_digests=run["digests"],
                                coverage_manifest=run.get("evidence_limits"),
                                snapshot_id=run["snapshot_id"], **dict(scenarios.FIXED, **more))
        plain, with_pack = build(), build(framework_packs=packs)
        self.assertEqual(sorted(plain), sorted(with_pack))
        for block in plain:
            if block not in ("frameworks", "pages", "report_identity", "overview"):
                self.assertEqual(plain[block], with_pack[block], block)
        # v0.9: the first page says whether a framework view is shown, and differs in that line only.
        lines = [[x for x in m["overview"]["lines"] if x["ref"] != "frameworks"]
                 for m in (plain, with_pack)]
        self.assertEqual(lines[0], lines[1])
        self.assertEqual(len(lines[0]), len(plain["overview"]["lines"]) - 1)
        self.assertEqual(dict(plain["overview"], lines=None), dict(with_pack["overview"], lines=None))
        self.assertNotEqual(plain["report_identity"], with_pack["report_identity"])
        self.assert_references_resolve(with_pack)
        self.assert_no_copied_values(with_pack)

    def test_the_overview_counts_frameworks_and_leaves_their_titles_to_their_page(self):
        self.put(reference())
        plain, m = self.models()
        shown = render._md_spans(render._spans(
            dict((t[0], t[2]) for t in layout._tiles(m))["Framework views"]), {})
        self.assertTrue(shown.startswith("2 frameworks (DERIVED) · 6 references (DERIVED)"), shown)
        document = dict((p["id"], json.dumps(s)) for p, s in layout.document(m))
        for pack in m["frameworks"]["packs"]:
            self.assertNotIn(pack["name"], document["overview"])
            self.assertIn(pack["name"], document["frameworks"])
        self.assertEqual(m["frameworks"]["counts"], {
            "installed": 2, "frameworks": 2, "references": 6, "supports": 2,
            "partially_supports": 3, "no_native_evidence": 1,
            "criteria_with_several_references": 2,
            "overlap_groups": len(m["frameworks"]["overlap"]["shared"])})
        self.assertEqual(set(plain["frameworks"]["counts"].values()), {None})

    def test_what_a_pack_can_show_stays_beside_what_the_run_found(self):
        _plain, m = self.models()
        page = layout.document(m)[[p for p, _t in views.PAGES].index("frameworks")][1]
        self.assertEqual([s["id"] for s, _t, _b in page],
                         ["framework-views", "pack-example-fw", "framework-overlap",
                          "framework-gaps"])
        rows = [b for b in page[1][2] if b[0] == "table" and b[1]][0][2]
        self.assertIn(("status", "SUPPORTS"), rows[0][2])
        self.assertIn(("status", "PASS"), rows[0][3])
        self.assertIn(("status", "PARTIALLY_SUPPORTS"), rows[1][2])
        self.assertIn(("status", "NOT_EVALUATED"), rows[1][3])
        self.assertIn("no native evidence", rows[2][3])
        for text in (render.to_html(m), render.to_markdown(m)):
            self.assertIn("nobody endorsed it", text)
            self.assertIn("not an assessment of the organization", text)
            self.assertIn("Everything physical.", text)

    def test_overlap_relates_each_native_criterion_to_the_references_of_each_pack(self):
        self.put(reference())
        _plain, m = self.models()
        self.assert_references_resolve(m)
        self.assert_no_copied_values(m)
        rows = dict((r["native"], r) for r in m["frameworks"]["overlap"]["rows"])
        def named(native):
            return [(r["framework"], r["item"]) for r in rows[native]["references"]]
        self.assertEqual(named("criterion:ISE-ACCOUNT-001"),          # one criterion, several
                         [("EXAMPLE-FW", "X.1"), ("EXAMPLE-REF", "R-1(a)"),
                          ("EXAMPLE-REF", "R-2")])
        self.assertEqual(named("criterion:ISE-SSH-003"),              # one reference, several
                         [("EXAMPLE-REF", "R-2"), ("EXAMPLE-REF", "R-3")])
        self.assertEqual(rows["criterion:ISE-SSH-003"]["evidence"], ["native-area:ssh"])
        shared = dict((r["evidence"], r) for r in m["frameworks"]["overlap"]["shared"])
        self.assertEqual(shared["native-area:ssh"]["references"],
                         [{"framework": "EXAMPLE-REF", "item": "R-2"},
                          {"framework": "EXAMPLE-REF", "item": "R-3"}])
        self.assertEqual(shared["native-area:ssh"]["native"],
                         ["criterion:ISE-SSH-003", "native-area:ssh"])
        self.assertNotIn("native-area:sudo", shared)        # X.2 alone rests on it
        for text in (render.to_html(m), render.to_markdown(m)):
            self.assertIn("References that share the same evidence", text)

    def test_every_criterion_reads_a_known_area(self):
        reads = framework_relations.evidence_areas(REGISTRY)
        self.assertEqual(set(reads), CRITERIA)
        for cid, areas in reads.items():
            self.assertTrue(areas, cid)
            self.assertTrue(set(areas) <= set(frameworks.TITLES), cid)

    def test_gaps_stay_inside_the_declared_scope(self):
        self.put(reference())
        _plain, m = self.models()
        gaps = [(g["framework"], g["item"], g["gap"]) for g in m["frameworks"]["gaps"]]
        self.assertIn(("EXAMPLE-FW", "X.3", "NO_NATIVE_EVIDENCE"), gaps)
        self.assertNotIn("X.1", [g[1] for g in gaps])
        listed = set((p["framework"], i["item"]) for p in m["frameworks"]["packs"]
                     for i in p["items"])
        self.assertTrue(set(g[:2] for g in gaps) <= listed)
        # Standard Audit: the SSH criterion was not evaluated, so its references are gaps of
        # this run and never a failure.
        self.assertIn(("EXAMPLE-REF", "R-3", "NOT_ESTABLISHED_IN_THIS_RUN"), gaps)
        self.assertNotIn("R-2", [g[1] for g in gaps])       # ISE-ACCOUNT-001 has a result

    def test_no_framework_item_has_a_result_or_a_percentage(self):
        self.put(reference())
        _plain, m = self.models()
        for pack in m["frameworks"]["packs"]:
            for row in pack["items"]:
                self.assertFalse(set(row) & {"result", "status", "score", "coverage"})
        for section in ("framework-views", "pack-example-ref", "framework-overlap",
                        "framework-gaps"):
            text = json.dumps(layout.section_blocks(m, section))
            self.assertNotIn("%", text)
        rows = [b for b in layout.section_blocks(m, "pack-example-ref") if b[0] == "table"][1]
        self.assertEqual(rows[1][:3], ["Reference", "Relationship", "This run found"])
        self.assertNotIn(("status", "PASS"), rows[2][0][1])
        # A PASS stands directly behind the native criterion it belongs to.
        self.assertEqual(rows[2][0][2][:3],
                         [("code", "ISE-ACCOUNT-001"), " ", ("status", "PASS")])

    def test_the_notice_is_shown_where_references_appear(self):
        self.put(reference())
        plain, m = self.models()
        for text in (render.to_html(m), render.to_markdown(m)):
            self.assertIn(frameworks.NOTICE, text)
            self.assertIn("PROPOSED", text)
            self.assertIn("It shows who holds UID 0.", text)
        rows = list(csv.DictReader(io.StringIO(render.to_csv(m), newline="")))
        self.assertTrue(all(frameworks.NOTICE in r["rights"] for r in rows))
        mine = [r for r in rows if r["pack_kind"] == "REFERENCE_ONLY"]
        self.assertEqual([r["item"] for r in mine], ["R-1(a)", "R-2", "R-3"])
        self.assertEqual(mine[0]["technical_rationale"], "It shows who holds UID 0.")
        self.assertEqual(set(r["review_status"] for r in mine), {"PROPOSED"})
        self.assertNotIn(frameworks.NOTICE, render.to_markdown(plain))

    def test_the_page_says_why_it_shows_no_view(self):
        def page(listing):
            real = report.build
            with mock.patch.object(report, "build", lambda *a, **k: real(
                    *a, framework_listing=listing, **k)):
                m = scenarios.build("S01")
            return m["frameworks"], json.dumps(layout.section_blocks(m, "framework-views"))
        block, text = page(None)
        self.assertEqual(block["installed_status"], "NOT_LISTED")
        self.assertIn("did not read the list", text)
        block, text = page(frameworks.catalogue(REGISTRY, os.path.join(self.packs, "absent")))
        self.assertEqual((block["status"], block["installed"]), ("NOT_SHOWN", []))
        self.assertIn("no framework pack is installed", text)
        block, text = page(frameworks.catalogue(REGISTRY, self.packs))
        self.assertEqual([(r["framework"], r["shown"]) for r in block["installed"]],
                         [("EXAMPLE-FW", False)])
        self.assertIn("no framework view was asked for", text)
        self.assertIn("isedraf report --framework EXAMPLE-FW", text)
        block, text = page({"status": "UNREADABLE", "problem": "denied", "packs": []})
        self.assertIn("could not be read: denied.", text)
        self.assertNotIn("no framework pack is installed", text)
        self.put(dict(example(), items=[]))
        block, text = page(frameworks.catalogue(REGISTRY, self.packs))
        self.assertIn("every installed framework pack was refused", text)
        self.assertIn("no items", text)
        self.assertEqual(block["commands"], ["isedraf explain --frameworks"])

    def test_a_run_without_an_evaluation_shows_no_result(self):
        _plain, m = self.models("S11")
        rows = m["frameworks"]["packs"][0]["items"]
        self.assertEqual([c["ref"] for c in rows[0]["criteria"]], [None])
        self.assertIn("ISE-ACCOUNT-001=NOT_EVALUATED", render.to_csv(m))
        self.assertIn("NOT_EVALUATED", render.to_html(m))

    def test_csv_of_the_items_and_of_the_criteria(self):
        plain, m = self.models()
        items = list(csv.DictReader(io.StringIO(render.to_csv(m), newline="")))
        self.assertEqual([r["item"] for r in items], ["X.1", "X.2", "X.3"])
        self.assertEqual(items[0]["native_results"], "ISE-ACCOUNT-001=PASS")
        self.assertEqual(items[1]["not_covered"], "'=Group rights.")      # OUT-016
        self.assertTrue(all("nobody endorsed it" in r["rights"] for r in items))
        native = list(csv.DictReader(io.StringIO(render.to_csv(plain), newline="")))
        want = dict((r["criterion_id"], r["result"]) for r in plain["native_results"]["results"])
        self.assertEqual(dict((r["criterion"], r["result"]) for r in native), want)
        self.assertEqual(set(r["stored_evidence"] for r in native), {"VERIFIED"})

    def test_a_csv_row_says_that_its_evidence_does_not_verify(self):
        rows = list(csv.DictReader(io.StringIO(render.to_csv(scenarios.build("S09")), newline="")))
        self.assertTrue(rows)
        self.assertEqual(set(r["stored_evidence"] for r in rows), {"DOES_NOT_VERIFY"})

    def test_csv_cells_are_guarded_and_quoted(self):
        for first in ("=", "+", "-", "@", "\t"):
            self.assertEqual(render._csv_cell(first + "1"), '"\'%s1"' % first)
        self.assertEqual(render._csv_cell("\r1"), '"\'\\x0d1"')   # guarded, shown
        self.assertEqual(render._csv_cell('a "b", c'), '"a ""b"", c"')
        self.assertEqual(render._csv_cell("a\nb"), '"a b"')
        self.assertEqual(render._csv_cell(None), '""')


class Commands(Directory):
    def setUp(self):
        super(Commands, self).setUp()
        self.case = scenarios.Scenario()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        patch = mock.patch.object(frameworks, "DIRECTORY", self.packs)
        patch.start()
        self.addCleanup(patch.stop)

    def test_report_and_csv(self):
        self.case.audit()
        code, out, err = self.case.run_cli(["report", "--csv"])
        self.assertIn(code, (0, 2))
        self.assertEqual(len(out.splitlines()), 1)
        self.assertIn("no evaluation", err)
        self.case.evaluate()
        code, out, _err = self.case.run_cli(["report", "--csv", "--framework", "EXAMPLE-FW"])
        self.assertIn(code, (0, 2))
        self.assertEqual(len(out.splitlines()), 4)
        code, out, _err = self.case.run_cli(["report", "--framework", "all"])
        self.assertIn("Invented Example Framework", out)
        code, out, _err = self.case.run_cli(["report"])
        self.assertNotIn("nobody endorsed it", out)       # no view, only the list of packs
        self.assertNotIn("Everything physical.", out)
        self.assertIn("not asked for", out)
        code, out, err = self.case.run_cli(["report", "--framework", "NONE-FW"])
        self.assertEqual((code, out), (64, ""))
        self.assertIn("installed: EXAMPLE-FW", err)
        code, out, _err = self.case.run_cli(["report", "--csv", "--save"])
        self.assertTrue(out.strip().endswith(".csv"))
        self.assertEqual(os.stat(out.strip()).st_mode & 0o777, 0o600)

    def test_explain(self):
        code, out, _err = self.case.run_cli(["explain", "--framework", "EXAMPLE-FW", "X.2"])
        self.assertEqual(code, 0)
        words = " ".join(out.split())
        for part in ("ISE-PRIV-001", "PARTIALLY_SUPPORTS", "Group rights.", "The policy.",
                     "That the item is met", "nobody endorsed it"):
            self.assertIn(part, words)
        code, _out, err = self.case.run_cli(["explain", "--framework", "EXAMPLE-FW", "X.9"])
        self.assertEqual(code, 64)
        self.assertIn("not an item", err)
        code, _out, _err = self.case.run_cli(["explain", "X.2"])
        self.assertEqual(code, 64)

    def narrow(self, text):
        self.assertEqual([l for l in text.splitlines()
                          if len(l) > 79 and not within_terminal(l)], [])

    def test_the_list_of_packs(self):
        self.put(reference())
        self.put(dict(example("BAD-FW"), items=[]))
        code, out, err = self.case.run_cli(["explain", "--frameworks"])
        self.assertEqual((code, err), (0, ""))
        words = " ".join(out.split())
        for part in ("EXAMPLE-REF (REFERENCE_ONLY)", "EXAMPLE-FW (CONTENT)", "PROPOSED",
                     "NOT_RECORDED", "BAD-FW REFUSED: it is not shown anywhere. no items",
                     frameworks.NOTICE):
            self.assertIn(part, words)
        self.narrow(out)
        for extra in (["X.1"], ["--framework", "EXAMPLE-FW"]):
            code, out, _err = self.case.run_cli(["explain", "--frameworks"] + extra)
            self.assertEqual((code, out), (64, ""))

    def test_the_list_without_a_pack_and_without_access(self):
        with mock.patch.object(frameworks, "DIRECTORY", os.path.join(self.packs, "absent")):
            code, out, _err = self.case.run_cli(["explain", "--frameworks"])
            self.assertEqual(code, 0)
            self.assertIn("No framework pack is installed.", out)
            self.narrow(out)
            _code, out, _err = self.case.run_cli(["explain", "ISE-ACCOUNT-001"])
            self.assertNotIn("Framework references", out)
        with mock.patch.object(frameworks.os, "listdir", side_effect=PermissionError(13, "no")):
            code, out, _err = self.case.run_cli(["explain", "--frameworks"])
        self.assertEqual(code, 64)
        self.assertIn("could not be listed", out)

    def test_a_criterion_lists_its_references(self):
        self.put(reference())
        code, out, _err = self.case.run_cli(["explain", "ISE-ACCOUNT-001"])
        self.assertEqual(code, 0)
        words = " ".join(out.split())
        for part in ("EXAMPLE-FW X.1: SUPPORTS (CONTENT, NOT_RECORDED)",
                     "EXAMPLE-REF R-1(a): SUPPORTS (REFERENCE_ONLY, PROPOSED)",
                     "EXAMPLE-REF R-2: PARTIALLY_SUPPORTS", frameworks.NOTICE):
            self.assertIn(part, words)
        self.assertNotIn("R-3", words)
        self.narrow(out)
        _code, out, _err = self.case.run_cli(["explain", "ISE-AUTH-001"])
        self.assertIn("No reference names this criterion.", out)

    def test_one_reference_is_explained(self):
        self.put(reference())
        code, out, _err = self.case.run_cli(["explain", "--framework", "EXAMPLE-REF", "R-2"])
        self.assertEqual(code, 0)
        words = " ".join(out.split())
        for part in ("It shows how root may log in.", "PROPOSED", frameworks.NOTICE,
                     "nothing of the framework's text"):
            self.assertIn(part, words)
        self.narrow(out)

    def test_the_report_command_names_the_installed_packs(self):
        self.put(reference())
        self.case.audit()
        _code, out, _err = self.case.run_cli(["report", "--framework", "EXAMPLE-REF"])
        self.assertIn("not asked for", out)          # EXAMPLE-FW is installed too
        self.assertIn("in this report", out)
        self.put(dict(example(), items=[]))          # a refused pack never stops the report
        code, out, _err = self.case.run_cli(["report"])
        self.assertIn(code, (0, 2))
        self.assertIn("REFUSED", out)


if __name__ == "__main__":
    unittest.main()
