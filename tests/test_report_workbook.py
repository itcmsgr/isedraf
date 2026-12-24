# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The XLSX workbook: container, nine sheets, values, limits and the untrusted input.
# Implements: D-12, OUT-013, OUT-016, SCOPE-063, NORM-034
#
# The runtime may not import zipfile or xml (D-84); the tests do, so an independent reader checks
# every part that lib/isedraf/report/workbook.py writes by hand.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""The workbook of a report (v0.9)."""
import copy
import io
import json
import os
import re
import shutil
import sys
import tempfile
import tracemalloc
import unittest
import xml.etree.ElementTree as ET
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))
sys.path.insert(0, HERE)

from isedraf import cli, commands, summary                              # noqa: E402
from isedraf.launcher import outer                                      # noqa: E402
from isedraf.report import layout, render, views, workbook              # noqa: E402
from isedraf.report import model as report_model                       # noqa: E402
import report_scenarios as scenarios                                    # noqa: E402
import test_report_frameworks as packs_                                 # noqa: E402

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
NAMES = ["00_Overview", "01_Host_Profile", "02_Security", "03_Audit", "04_History_Delta",
         "05_Frameworks", "06_GAP_Analysis", "07_Actions", "08_Evidence"]
# The order the schema gives the children of a worksheet.
ORDER = ["sheetPr", "dimension", "sheetViews", "sheetFormatPr", "cols", "sheetData", "autoFilter",
         "mergeCells", "hyperlinks", "pageMargins", "pageSetup", "headerFooter", "ignoredErrors"]
_MODELS = {}


def model(sid):
    if sid not in _MODELS:
        _MODELS[sid] = scenarios.build(sid)
    return copy.deepcopy(_MODELS[sid])


def unescape(text):
    return re.sub("_x([0-9A-Fa-f]{4})_", lambda x: chr(int(x.group(1), 16)), text)


class Book(object):
    """One workbook, read back with the standard library."""

    def __init__(self, data):
        self.zip = zipfile.ZipFile(io.BytesIO(data))
        self.xml = dict((n, ET.fromstring(self.zip.read(n))) for n in self.zip.namelist())
        self.names = [s.get("name") for s in self.xml["xl/workbook.xml"].iter(NS + "sheet")]
        self.sheets = dict((n, self.xml["xl/worksheets/sheet%d.xml" % (i + 1)])
                           for i, n in enumerate(self.names))
        self.grids = {}

    def grid(self, name):
        """([{heading: text}] of the table, {reference: text})."""
        if name in self.grids:
            return self.grids[name]
        cells = {}
        for c in self.sheets[name].iter(NS + "c"):
            text = "".join(t.text or "" for t in c.iter(NS + "t"))
            cells[c.get("r")] = unescape(text)
        heads = dict((ref[0], text) for ref, text in cells.items() if ref[1:] == "4")
        rows, r = [], 5
        while "A%d" % r in cells:
            rows.append(dict((h, cells["%s%d" % (col, r)]) for col, h in heads.items()))
            r += 1
        self.grids[name] = rows, cells
        return rows, cells

    def section(self, name, section):
        return [x for x in self.grid(name)[0] if x["Section"] == section]

    def value(self, name, section, item, column="Value"):
        found = [x[column] for x in self.section(name, section) if x["Item"] == item]
        assert len(found) == 1, (name, section, item, found)
        return found[0]


def book(m):
    return Book(workbook.to_xlsx(m))


class Structure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = workbook.to_xlsx(model("S05"))
        cls.book = Book(cls.data)

    def test_the_container_is_sound_stored_sorted_and_undated(self):
        z = self.book.zip
        self.assertIsNone(z.testzip())
        names = z.namelist()
        self.assertEqual(names, sorted(names))
        self.assertEqual(names[0], "[Content_Types].xml")
        for info in z.infolist():
            self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
            self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))

    def test_content_types_and_relationships_name_every_part_and_nothing_outside(self):
        names = set(self.book.zip.namelist())
        types = self.book.xml["[Content_Types].xml"]
        named = set(o.get("PartName")[1:] for o in types if o.tag.endswith("Override"))
        self.assertEqual(named, set(n for n in names if not n.endswith(".rels"))
                         - {"[Content_Types].xml"})
        for part, base in (("_rels/.rels", ""), ("xl/_rels/workbook.xml.rels", "xl/")):
            for rel in self.book.xml[part]:
                self.assertIn(base + rel.get("Target"), names)
                self.assertIsNone(rel.get("TargetMode"))
        for word in ("vba", "externalLink", "connections", "calcChain", "drawing"):
            self.assertFalse([n for n in names if word in n])

    def test_exactly_the_nine_sheets(self):
        self.assertEqual(self.book.names, NAMES)
        self.assertTrue(all(len(n) <= 31 for n in NAMES))

    def test_every_cell_is_text_and_no_cell_is_a_formula(self):
        styles = self.book.xml["xl/styles.xml"].find(NS + "cellXfs")
        self.assertTrue(all(x.get("quotePrefix") == "1" for x in styles))
        for sheet in self.book.sheets.values():
            self.assertEqual(list(sheet.iter(NS + "f")), [])
            for c in sheet.iter(NS + "c"):
                self.assertEqual(c.get("t"), "inlineStr" if len(c) else None)
                self.assertLess(int(c.get("s")), len(styles))

    def test_each_sheet_is_frozen_filtered_and_set_up_for_print(self):
        for name, sheet in self.book.sheets.items():
            self.assertEqual([c.tag[len(NS):] for c in sheet],
                             [o for o in ORDER if sheet.find(NS + o) is not None])
            rows, cells = self.book.grid(name)
            pane = next(sheet.iter(NS + "pane"))
            self.assertEqual((pane.get("state"), pane.get("ySplit")), ("frozen", "4"))
            last = sorted(ref[0] for ref in cells if ref[1:] == "4")[-1]
            self.assertEqual(sheet.find(NS + "autoFilter").get("ref"),
                             "A4:%s%d" % (last, 4 + len(rows)))
            heads = [cells[ref] for ref in cells if ref[1:] == "4"]
            self.assertEqual(len(heads), len(set(heads)))
            page = sheet.find(NS + "pageSetup")
            self.assertEqual((page.get("orientation"), page.get("fitToWidth"),
                              page.get("fitToHeight")), ("landscape", "1", "0"))
            self.assertEqual(sheet.find(NS + "sheetPr/" + NS + "pageSetUpPr").get("fitToPage"),
                             "1")
            for section, _part in workbook.SHEETS[NAMES.index(name)]["parts"]:
                self.assertTrue(self.book.section(name, section), (name, section))
        titles = [d for d in self.book.xml["xl/workbook.xml"].iter(NS + "definedName")
                  if d.get("name") == "_xlnm.Print_Titles"]
        self.assertEqual([x.text for x in titles], ["'%s'!$1:$4" % n for n in NAMES])

    def test_links_stay_inside_the_workbook_and_reach_a_row(self):
        seen = 0
        for sheet in self.book.sheets.values():
            for h in sheet.iter(NS + "hyperlink"):
                self.assertEqual(sorted(h.attrib), ["location", "ref"])
                name, ref = re.match(r"'(.+)'!(A\d+)\Z", h.get("location")).groups()
                self.assertTrue(self.book.grid(name)[1][ref])
                seen += 1
        self.assertGreater(seen, 20)
        rows, cells = self.book.grid("02_Security")
        finding = self.book.section("02_Security", "Findings")[0]
        r = 5 + rows.index(finding)
        to = [h.get("location") for h in self.book.sheets["02_Security"].iter(NS + "hyperlink")
              if h.get("ref") == "B%d" % r][0]
        self.assertTrue(cells[to.split("!")[1].replace("A", "B")].startswith(finding["Item"]))

    def test_the_colours_are_those_of_the_report_and_one_status_has_one_style(self):
        css = render._STYLE.lower()
        used = set(c.get("rgb")[2:].lower() for c in self.book.xml["xl/styles.xml"].iter()
                   if c.get("rgb"))
        for colour in used - {"ffffff"}:
            self.assertIn("#" + colour, css)
        for word, tone in workbook.STATUS_TONES.items():
            back, ink = workbook.TONES[tone]
            rule = [line for line in css.splitlines()
                    if ".%s" % word.lower() in line.split("{")[0].split(",")
                    and "background:#%s;color:#%s" % (back.lower(), ink.lower()) in line]
            self.assertTrue(rule, word)
        styles = {}
        for sheet in self.book.sheets.values():
            for c in sheet.iter(NS + "c"):
                text = "".join(x.text or "" for x in c.iter(NS + "t"))
                if text in ("PASS", "FAIL", "NOT_EVALUATED", "MANUAL_REVIEW"):
                    name = workbook.STYLES[int(c.get("s"))][0].rstrip("+")
                    styles.setdefault(text, set()).add(name)
        self.assertEqual(styles, {"PASS": {"good"}, "FAIL": {"bad"}, "MANUAL_REVIEW": {"review"},
                                  "NOT_EVALUATED": {"neutral"}})

    def test_the_same_report_gives_the_same_bytes(self):
        self.assertEqual(workbook.to_xlsx(model("S05")), self.data)
        again = json.loads(render.to_json(model("S05")))
        self.assertEqual(workbook.to_xlsx(again), self.data)


class Values(unittest.TestCase):
    """What the sheets say is what the JSON report holds."""

    def test_the_overview(self):
        m = model("S05")
        b = book(m)
        for item, want in (("Host", m["target"]["hostname"]),
                           ("Run", m["identity_evidence"]["snapshot_id"]),
                           ("Report ID", m["report"]["report_id"]),
                           ("Content digest", m["report_identity"]["content_digest"])):
            self.assertEqual(b.value("00_Overview", "Summary", item), want)
        self.assertEqual(b.value("00_Overview", "Summary", "Collection status", "Status"),
                         m["report"]["status"])
        results = m["posture"]["results"]
        self.assertEqual(b.value("00_Overview", "Key figures", "Criteria in the evaluation"),
                         str(results["total"]))
        got = dict((x["Status"], x["Value"]) for x in b.section("00_Overview", "Key figures")
                   if x["Item"] == "Criteria with this result")
        self.assertEqual(got, dict((r["result"], str(r["count"])) for r in results["by_result"]))
        for i, text in enumerate(m["limitations"]):
            self.assertEqual(b.value("00_Overview", "Limitations", "Limitation %d" % (i + 1),
                                     "Explanation"), text)

    def test_criteria_and_findings(self):
        m = model("S05")
        b = book(m)
        rows = m["native_results"]["results"]
        got = [(x["Item"], x["Status"], x["Severity"], x["Reason or observation"],
                x["Reason code"], x["Title or value"]) for x in b.section("02_Security", "Criteria")]
        self.assertEqual(got, [
            ("%s v%s" % (r["criterion_id"], r["criterion_version"]), r["result"],
             r["finding_severity"] or "", r["reason"], r["reason_code"],
             m["criteria"]["items"][r["criterion_id"]]["title"]) for r in rows])
        self.assertEqual([x["Item"] for x in b.section("02_Security", "Findings")],
                         [r["criterion_id"] for r in rows if r["finding_severity"]])

    def test_host_values(self):
        m = model("S13")
        b = book(m)
        text = "\n".join(x["Value"] for x in b.grid("01_Host_Profile")[0])
        self.assertIn(scenarios.LONG_HOST, text)
        self.assertIn(scenarios.LONG_PATH, text)
        self.assertIn(scenarios.FULL_ADDRESS, text)
        memory = m["inventory"]["subdomains"]["memory"]["data"]["total_bytes"]
        self.assertEqual(b.value("01_Host_Profile", "Hardware", "memory: total bytes"),
                         str(memory))

    def test_the_work_list_and_its_order(self):
        m = model("S05")
        got = [(x["Kind"], x["Validity"]) for x in book(m).section("07_Actions", "Work list")]
        work = m["worklist"]
        self.assertEqual(got, [(work["items"][k]["kind"], work["items"][k]["validity"])
                               for k in work["order"]])

    def test_every_audited_area_with_its_status_and_digest(self):
        m = model("S01")
        got = dict((x["Evidence file"], (x["Status"], x["Value or digest"]))
                   for x in book(m).section("08_Evidence", "Evidence index"))
        self.assertEqual(got, dict((s["evidence_ref"]["path"], (
            s["collection_status"], s["evidence_ref"]["digest"] or workbook.NOT_HERE))
            for s in m["audit_sections"].values()))

    def test_an_area_no_sheet_names_is_still_shown(self):
        m = model("S01")
        m["audit_sections"]["newarea"] = {
            "collection_status": "PARTIAL", "reason": "half", "title": "New area",
            "summary": [["Facts", 3]], "evidence_ref": {"path": "sections/newarea.json"}}
        rows = book(m).section("08_Evidence", "Other audited areas")
        self.assertEqual([(x["Item"], x["Status"]) for x in rows],
                         [("New area", "PARTIAL"), ("New area: Facts", "")])

    def test_changes(self):
        m = model("S08")
        b = book(m)
        rows = m["baseline_comparison"]["changes"]
        self.assertTrue(rows)
        self.assertEqual([(x["Item"], x["Status"], x["Before"], x["Now"])
                          for x in b.section("04_History_Delta", "Changes")],
                         [(r["section"], r["primitive"], r.get("before_state_hash") or "",
                           r.get("after_state_hash") or "") for r in rows])
        for sid, words in (("S07", "none"), ("S06", workbook.NOT_HERE)):
            self.assertEqual(book(model(sid)).section("04_History_Delta", "Changes")[0]["Value"],
                             words)

    def test_a_report_without_an_evaluation_shows_no_result(self):
        b = book(model("S11"))
        for section in ("Criteria", "Findings", "Observations"):
            rows = b.section("02_Security", section)
            self.assertEqual([(x["Status"], x["Title or value"]) for x in rows],
                             [("NO_EVALUATION", workbook.NOT_HERE)])
        self.assertEqual(b.value("00_Overview", "Key figures", "Findings"), workbook.NOT_HERE)
        every = [c for n in NAMES for c in b.grid(n)[1].values()]
        self.assertNotIn("PASS", every)

    def test_a_failed_verification_is_said_on_every_sheet(self):
        for sid, key in (("S09", "evidence_state"), ("S10", "evaluation_state")):
            b = book(model(sid))
            for name in NAMES:
                self.assertIn(layout.INTEGRITY_NOTICE[key], b.grid(name)[1]["A3"])
        self.assertNotIn("NOT verify", book(model("S01")).grid(NAMES[0])[1]["A3"])

    def test_every_scenario_makes_a_workbook(self):
        for sid, _title in scenarios.SCENARIOS[:-1]:
            self.assertEqual(book(model(sid)).names, NAMES)

    def test_a_framework_pack(self):
        case = packs_.Views("test_a_run_without_an_evaluation_shows_no_result")
        case.setUp()
        self.addCleanup(case.doCleanups)
        _plain, m = case.models()
        b = book(m)
        rows = b.section("05_Frameworks", "Mappings")
        self.assertEqual([(x["Item"], x["Relationship"]) for x in rows],
                         [("EXAMPLE-FW X.1", "SUPPORTS"), ("EXAMPLE-FW X.2", "PARTIALLY_SUPPORTS"),
                          ("EXAMPLE-FW X.3", "NO_NATIVE_EVIDENCE")])
        self.assertIn("ISE-ACCOUNT-001 PASS", rows[0]["Evidence of this run"])
        self.assertEqual(rows[1]["Not covered"], "=Group rights.")
        self.assertEqual([x["Source or value"] for x in b.section("06_GAP_Analysis",
                                                                  "Framework gaps")],
                         ["=Group rights.", "Everything physical."])
        self.assertIn("nobody endorsed it", " ".join(
            x["Evidence of this run"] for x in b.section("05_Frameworks", "Sources and rights")))

    def linked(self, b, sheet, section):
        """{item: (sheet, section) its link leads to} of one section."""
        rows, out = b.grid(sheet)[0], {}
        for h in b.sheets[sheet].iter(NS + "hyperlink"):
            r = int(h.get("ref")[1:]) - 5
            if h.get("ref")[0] == "B" and rows[r]["Section"] == section:
                name, ref = re.match(r"'(.+)'!A(\d+)\Z", h.get("location")).groups()
                out[rows[r]["Item"]] = (name, b.grid(name)[0][int(ref) - 5]["Section"])
        return out

    def test_the_two_summaries_count_each_thing_apart(self):
        case = packs_.Views("test_a_run_without_an_evaluation_shows_no_result")
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.put(packs_.reference())
        _plain, m = case.models()
        b, five, six = book(m), "05_Frameworks", "06_GAP_Analysis"
        for name in (five, six):
            rows = b.grid(name)[0]
            self.assertEqual(rows[0]["Section"], "Summary")
            self.assertIn("never added together", " ".join(rows[0].values()))
            self.assertNotIn("total", " ".join(
                " ".join(x.values()) for x in b.section(name, "Summary")).lower())
        overlap = m["frameworks"]["overlap"]
        got = dict((x["Item"], x["Meaning for one host"]) for x in b.section(five, "Summary")[1:])
        self.assertEqual(got, {
            "Installed frameworks": "2", "Frameworks in this report": "2", "References": "6",
            "SUPPORTS relations": "2", "PARTIALLY_SUPPORTS relations": "3",
            "Native criteria with more than one reference": "2",
            "Overlap groups": str(len(overlap["shared"]))})
        limits = m["posture"]["completeness"]["evidence_limitations"]
        look = [i for i in m["worklist"]["items"].values()
                if i["validity"] == "NEEDS_INVESTIGATION"]
        got = dict((x["Item"], x["Source or value"]) for x in b.section(six, "Summary")[1:])
        self.assertEqual(got, {
            "Items without native evidence": "1", "Partial relations": "3",
            "Evidence limitations": str(limits), "Items to look into": str(len(look)),
            "Areas not collected": str(len(m["audit_visibility"]["incomplete_areas"]))})
        self.assertEqual(self.linked(b, five, "Summary"), {
            "Installed frameworks": (five, "Installed packs"),
            "Frameworks in this report": (five, "Relationships"),
            "References": (five, "Mappings"), "SUPPORTS relations": (five, "Mappings"),
            "PARTIALLY_SUPPORTS relations": (five, "Mappings"),
            "Native criteria with more than one reference": (five, "Overlap"),
            "Overlap groups": (five, "Overlap")})
        self.assertEqual(self.linked(b, six, "Summary"), {
            "Items without native evidence": (six, "Items not established"),
            "Partial relations": (five, "Mappings"),
            "Evidence limitations": (six, "Evidence limitations"),
            "Areas not collected": (six, "Areas not collected"),
            "Items to look into": ("07_Actions", "Work list")})
        self.assertGreater(len(b.section(five, "Overlap")), len(overlap["rows"]))
        self.assertEqual(b.section(six, "Overlap"), [])
        # Without a view nothing about its items is known, and that is not zero.
        plain = book(model("S01"))
        for name, item, column in ((five, "References", "Meaning for one host"),
                                   (six, "Partial relations", "Source or value")):
            self.assertEqual(plain.value(name, "Summary", item, column), workbook.NOT_HERE)

    def test_verified_in_an_exported_copy_is_about_the_original(self):
        m = model("S01")
        self.assertIn("VERIFIED", [x["Status"] for x in book(m).grid("00_Overview")[0]])
        m["export"] = {"kind": "SANITIZED", "label": "REPORT PACKAGE - NOT EVIDENCE",
                       "reasons": [], "statements": [], "replaced": None}
        b, said = book(m), "VERIFIED: " + views.BEFORE_EXPORT
        for name in NAMES:
            cells = b.grid(name)[1]
            self.assertEqual(cells["A2"].count(said), 2)
            for text in cells.values():
                self.assertEqual(len(re.findall(r"\bVERIFIED\b", text)), text.count(said), text)
        for sheet, section, count in (("00_Overview", "Summary", 2), ("00_Overview", "At a glance", 1),
                                      ("08_Evidence", "Verification", 3)):
            self.assertEqual([x["Status"] for x in b.section(sheet, section)].count(said), count)


class Blocks(unittest.TestCase):
    SLOTS = [(s["name"], title, part, [c[0] for c in s["columns"]])
             for s in workbook.SHEETS for title, part in s["parts"] if isinstance(part, str)]

    def test_a_block_that_is_not_in_the_report_is_said(self):
        m = model("S01")
        names = [part for _s, _t, part, _c in self.SLOTS]
        for name in names:              # as in a report made before the block existed
            if name != "provenance":
                holder, _dot, leaf = name.rpartition(".")
                (m.get(holder) or {} if holder else m).pop(leaf, None)
        b = book(m)
        for name in ("run_comparison", "history", "recording", "observations", "overview.lines",
                     "frameworks.overlap", "frameworks.gaps", "export"):
            self.assertIn(name, names)
        for sheet, title, part, columns in self.SLOTS:
            self.assertTrue({"item", "value", "status", "detail"} <= set(columns))
            if part != "provenance":
                self.assertIn(workbook.NOT_HERE, b.section(sheet, title)[0].values())

    def test_a_block_that_is_there_is_shown_whatever_its_shape(self):
        m = model("S01")
        m["history"] = {
            "status": "RECORDED", "count": 2, "host_ref": "target.hostname", "empty": [],
            "runs": [{"run_id": "SDS-1", "result": "PASS", "reason": "first", "areas": 3},
                     {"run_id": "SDS-2", "result": None, "nested": {"a": [1, None]}}]}
        rows = [(x["Item"], x["Status"], x["Value"], x["Explanation"])
                for x in book(m).section("04_History_Delta", "History")]
        none = workbook.NOT_HERE
        self.assertEqual(rows, [
            ("count", "", "2", ""), ("empty", "", "none", ""),
            ("host", "", m["target"]["hostname"], ""),
            ("runs: SDS-1", "PASS", "areas: 3", "first"),
            ("runs: SDS-2", "", "result: %s" % none, ""),
            ("runs: SDS-2 / nested / a", "", "1", ""), ("runs: SDS-2 / nested / a", "", none, ""),
            ("status", "RECORDED", "", "")])

    def test_a_reference_to_a_whole_record_stays_a_path(self):
        m = model("S01")
        m["frameworks"]["overlap"] = {"shared": [], "rows": [
            {"native": "criterion:ISE-ACCOUNT-001", "ref": "criteria.items.ISE-ACCOUNT-001",
             "references": [{"framework": "EXAMPLE-FW", "item": "X.1",
                             "relationship": "SUPPORTS"}], "evidence": ["native-area:accounts"]}]}
        rows = [(x["Item"], x["Relationship"], x["Meaning for one host"])
                for x in book(m).section("05_Frameworks", "Overlap")]
        first = "rows: criterion:ISE-ACCOUNT-001"
        self.assertEqual(rows, [
            (first, "", "ref: criteria.items.ISE-ACCOUNT-001"),
            (first + " / evidence", "", "native-area:accounts"),
            (first + " / references: X.1", "SUPPORTS", "framework: EXAMPLE-FW"),
            ("shared", "", "none")])

    def test_a_pack_of_references_alone(self):
        m = model("S01")
        m["frameworks"].update(status="SHOWN", notice="A reference is not an assessment.", packs=[{
            "framework": "EXAMPLE-REF", "name": "Example", "version": "1", "notice": ["Rights."],
            "kind": "REFERENCE_ONLY", "review_status": "PROPOSED", "relationships": [],
            "items": [{"item": "R.1", "relationship": "SUPPORTS", "host_scope": None,
                       "not_covered": None, "out_of_host_scope": None, "rationale": "Because.",
                       "confidence_note": "Low.", "review_status": "PROPOSED", "areas": [],
                       "criteria": [{"criterion": "criterion:ISE-ACCOUNT-001", "ref": None}]}]}])
        b = book(m)
        got = b.section("05_Frameworks", "Mappings")[0]
        self.assertEqual((got["Item"], got["Meaning for one host"], got["Evidence of this run"],
                          got["Not covered"]),
                         ("EXAMPLE-REF R.1", "Technical rationale: Because.\nConfidence: Low.\n"
                          "Review: PROPOSED", "ISE-ACCOUNT-001 NOT_EVALUATED", workbook.NOT_HERE))
        self.assertEqual(b.value("05_Frameworks", "Sources and rights", "Notice",
                                 "Evidence of this run"), "A reference is not an assessment.")

    def test_an_imported_run_shows_the_time_its_host_stated(self):
        m = model("S01")
        m["identity_evidence"]["import_provenance"] = {
            "collection_finished_claimed": "2026-01-02T03:04:05Z", "evidence_origin": "IMPORTED"}
        b = book(m)
        want = "2026-01-02T03:04:05Z, as the collected host stated"
        self.assertEqual(b.value("00_Overview", "Summary", "Evidence collected (UTC)"), want)
        self.assertIn(want, b.grid("08_Evidence")[1]["A2"])
        self.assertEqual(b.value("08_Evidence", "Import", "evidence origin",
                                 "Value or digest"), "IMPORTED")

    def test_an_alert_is_shown_whole(self):
        alert = [[("strong", "NOT EVIDENCE (sanitized)"), " One reason.", " " + "word " * 100,
                  ("link", "What was verified", "verification-scope")]]
        with mock.patch.object(layout, "page_alerts", lambda _m: alert):
            b = book(model("S01"))
        for name in NAMES:
            text = b.grid(name)[1]["A3"]
            self.assertTrue(text.startswith("NOT EVIDENCE (sanitized) One reason. word word"))
            self.assertEqual((text.count("word"), "What was" in text), (100, False))

    def test_a_block_no_sheet_knows_is_named(self):
        m = model("S01")
        b = book(m)
        self.assertEqual(b.section("08_Evidence", "Not shown")[0]["Value or digest"], "none")
        m["surprise"] = {"a": 1}
        self.assertEqual(book(m).section("08_Evidence", "Not shown")[0]["Item"], "surprise")

    def test_the_personal_data_classes_are_the_models(self):
        m = model("S01")
        rows = book(m).section("08_Evidence", "Personal data")
        self.assertEqual([x["Item"] for x in rows], sorted(m["personal_data"]["classes"]))
        paths = "\n".join(x["Explanation"] for x in rows).split("\n")
        self.assertEqual(sorted(paths), sorted(f["path"] for f in m["personal_data"]["fields"]))

    def test_replaced_personal_values_are_shown_as_they_are(self):
        m = json.loads(render.to_json(model("S01")).replace("synthetic-s01", "HOSTNAME-1"))
        self.assertEqual(book(m).value("00_Overview", "Summary", "Host"), "HOSTNAME-1")


class Text(unittest.TestCase):
    def host(self, text):
        m = model("S01")
        m["target"]["hostname"] = text
        return [x["Value"] for x in book(m).section("00_Overview", "Summary")
                if x["Item"] == "Host"]

    def test_a_value_that_looks_like_a_formula_stays_text(self):
        for text in ("=1+1", "+1", "-1", "@SUM(A1)", "=HYPERLINK(\"http://example.invalid\")",
                     "\t=1", "'=1", "<f>1</f>", "a & b"):
            self.assertEqual(self.host(text), [text])

    def test_forbidden_characters_are_visible(self):
        for text, want in (("a\0b", "a\\x00b"), ("a\x1b[31mb", "a\\x1b[31mb"),
                           ("a\rb", "a\\x0db"), ("a\x7f\x85", "a\\x7f\\x85"),
                           ("a\nb\tc", "a\nb\tc")):
            self.assertEqual(self.host(text), [want])
        for code in (0xffff, 0xdcff, 0x202e, 0x2066):
            self.assertEqual(self.host("a" + chr(code)), ["a\\u%04x" % code])

    def test_text_that_reads_as_a_spreadsheet_escape_is_kept(self):
        self.assertEqual(self.host("_x000D_ and _x0041_x0042_"), ["_x000D_ and _x0041_x0042_"])
        self.assertEqual(workbook.xml("_x000D_"), "_x005F_x000D_")

    def test_a_long_value_goes_on_in_the_next_rows(self):
        for text in ("x" * 32767, "ab" * 60000, chr(0x1f600) * 40000, "line\n" * 700):
            got = self.host(text)
            self.assertTrue(all(len(p.encode("utf-16-le")) // 2 <= 32767 for p in got))
            self.assertTrue(all(p.count("\n") <= workbook.MAX_BREAKS for p in got))
            for part in got[:-1]:
                self.assertTrue(part.endswith(workbook.CONTINUES))
            self.assertEqual("".join(p[:-len(workbook.CONTINUES)] for p in got[:-1]) + got[-1],
                             text)
        self.assertEqual(len(self.host("x" * 32767)), 1)
        self.assertEqual(len(self.host("x" * 32768)), 2)

    def test_a_workbook_over_the_limits_is_refused_never_cut(self):
        m = model("S01")
        for name, value in (("MAX_ROWS", 60), ("MAX_TEXT", 5000)):
            with mock.patch.object(workbook, name, value):
                with self.assertRaises(workbook.Refused) as caught:
                    workbook.to_xlsx(m)
            self.assertEqual(caught.exception.reason, workbook.WORKBOOK_LIMIT)

    def test_a_value_that_references_repeat_is_counted_before_it_is_copied(self):
        """A small file must not become gigabytes: refused while less than the limit is held."""
        long = "x" * 20000
        for rows in ([{"name": "n%d" % i, "a_ref": "limitations.0"} for i in range(2000)],
                     [{"name": long, "below": [{"name": "n%d" % i} for i in range(2000)]}]):
            m = dict(model("S01"), limitations=[long], history=rows)
            with mock.patch.object(workbook, "MAX_TEXT", 2000000):
                tracemalloc.start()
                try:
                    with self.assertRaises(workbook.Refused) as caught:
                        workbook.to_xlsx(m)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
            self.assertEqual(caught.exception.reason, workbook.WORKBOOK_LIMIT)
            self.assertLess(peak, 12000000)              # 40 MB when every row is made first


class Terminal(io.TextIOWrapper):
    def isatty(self):
        return True


class Commands(unittest.TestCase):
    def setUp(self):
        self.case = scenarios.Scenario()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def run_cli(self, *argv, **options):
        raw, err = io.BytesIO(), io.StringIO()
        out = options.get("stream", io.TextIOWrapper)(raw, encoding="utf-8")
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            code = cli.main(list(argv))
        out.flush()
        data = raw.getvalue()
        if code != 70:                       # the root refusal is older text, kept as it is
            for line in err.getvalue().splitlines():
                self.assertTrue(summary.within_terminal(line), line)
        return code, data, err.getvalue()

    def put(self, data, name="report.json"):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def convert(self, path):
        return self.run_cli("report", "--xlsx", "--from-json", path)

    def test_the_users_own_store(self):
        self.case.audit()
        self.case.evaluate()
        code, data, err = self.run_cli("report", "--xlsx")
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(Book(data).names, NAMES)
        code, out, err = self.run_cli("report", "--xlsx", "--save", stream=Terminal)
        path = out.decode("utf-8").strip()
        self.assertTrue(path.endswith(".xlsx"))
        self.assertIn("spreadsheet", err)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, "rb") as fh:
            self.assertEqual(Book(fh.read()).names, NAMES)
        _code, out, _err = self.run_cli("list", "--all")
        self.assertIn(os.path.basename(path), out.decode("utf-8"))

    def test_a_saved_json_report_gives_the_same_workbook_and_opens_no_store(self):
        m = model("S05")
        path = self.put(render.to_json(m))
        with mock.patch.object(cli.stateroot, "resolve", side_effect=AssertionError("a store")):
            code, data, err = self.convert(path)
        self.assertEqual((code, err), (0 if m["report"]["status"] == "COMPLETE" else 2, ""))
        self.assertEqual(data, workbook.to_xlsx(m))

    def test_a_terminal_is_refused_with_the_way_out(self):
        path = self.put(render.to_json(model("S01")))
        for argv in (("report", "--xlsx"), ("report", "--xlsx", "--from-json", path)):
            code, out, err = self.run_cli(*argv, stream=Terminal)
            self.assertEqual((code, out), (64, b""))
            self.assertIn("umask 077", err)

    def refused(self, path, reason):
        code, out, err = self.convert(path)
        self.assertEqual((code, out), (64, b""), reason)
        self.assertIn(reason, err)
        self.assertIn("Nothing was written", err)

    def test_malformed_input_is_refused_by_name(self):
        good = render.to_json(model("S01"))
        m = json.loads(good)
        for data, reason in (
                ("", "JSON_SYNTAX"), ("{", "JSON_SYNTAX"), ("[]", "JSON_TOP_LEVEL_TYPE"),
                ("{}", "JSON_MISSING_KEY"), (b"\xff", "JSON_NOT_UTF8"),
                (good + "x", "JSON_TRAILING_DATA"), ('{"a":1,"a":2}', "JSON_DUPLICATE_KEY"),
                ('{"a":' + "[" * 200 + "]" * 200 + "}", "JSON_DEPTH"), ('{"a":1.5}', "JSON_FLOAT"),
                (json.dumps({"report_schema_version": "9"}), "JSON_WRONG_TYPE"),
                (json.dumps({"report_schema_version": 9}), "JSON_MISSING_KEY"),
                (json.dumps(dict(m, report_schema_version=8)), workbook.UNSUPPORTED),
                (json.dumps(dict(m, report_schema_version=99)), workbook.UNSUPPORTED),
                (json.dumps(dict(m, posture=[])), "JSON_WRONG_TYPE"),
                (good.replace("synthetic-s01", "another-host"), workbook.DIGEST)):
            self.refused(self.put(data), reason)

    def test_an_oversized_file_is_refused(self):
        path = self.put(render.to_json(model("S01")))
        with mock.patch.object(workbook, "MAX_INPUT", 1000):
            self.refused(path, workbook.TOO_LARGE)

    def test_a_file_that_cannot_be_read_is_refused(self):
        self.refused(os.path.join(self.dir, "absent.json"), workbook.UNREADABLE)
        self.refused(self.dir, workbook.UNREADABLE)
        fifo = os.path.join(self.dir, "fifo")
        os.mkfifo(fifo)
        self.refused(fifo, workbook.UNREADABLE)
        if os.geteuid() != 0:
            path = self.put("{}", "private.json")
            os.chmod(path, 0)
            self.refused(path, workbook.UNREADABLE)

    def test_a_wrong_value_anywhere_is_refused_or_shown_never_a_crash(self):
        base, outcomes = json.loads(render.to_json(model("S01"))), set()
        apart = ("report_identity", "personal_data", "figures", "help_refs", "pages")
        for a in sorted(base):
            for b in sorted(base[a]) if isinstance(base[a], dict) and a not in apart else []:
                for bad in ("x", 7, [1], {"x": 1}):
                    m = dict(base, **{a: dict(base[a], **{b: bad})})
                    m["report_identity"] = {"content_digest": report_model.content_digest(m)}
                    data = json.dumps(m).encode("utf-8")
                    with mock.patch.object(workbook, "_read", lambda _path, data=data: data):
                        try:
                            workbook.convert("x")
                            outcomes.add("shown")
                        except workbook.Refused as exc:
                            self.assertEqual(exc.reason, workbook.MALFORMED, (a, b, bad))
                            outcomes.add("refused")
        self.assertEqual(outcomes, {"shown", "refused"})

    def test_options_that_do_not_go_together(self):
        path = self.put(render.to_json(model("S01")))
        for argv in (["--from-json", path], ["--xlsx", "--csv"], ["--xlsx", "--html"],
                     ["--xlsx", "--json"], ["--xlsx", "--from-json", path, "--save"],
                     ["--xlsx", "--from-json", path, "--framework", "all"],
                     ["--xlsx", "--from-json", path, "--profile", path]):
            code, out, err = self.run_cli("report", *argv)
            self.assertEqual((code, out), (64, b""), argv)
            self.assertIn("Nothing was written", err)

    def test_root_and_sudo_are_refused(self):
        path = self.put(render.to_json(model("S01")))
        with mock.patch.object(os, "geteuid", lambda: 0):
            code, out, _err = self.convert(path)
        self.assertEqual((code, out), (70, b""))
        with mock.patch.dict(os.environ, {"SUDO_USER": "alice"}):
            code, out, _err = self.convert(path)
        self.assertEqual((code, out), (70, b""))
        forms = commands.find(("report",))["sudo_forms"]
        self.assertFalse([f for f in forms if "--xlsx" in f or "--from-json" in f])
        with open(outer.__file__, encoding="utf-8") as fh:
            self.assertNotIn("xlsx", fh.read())


if __name__ == "__main__":
    unittest.main()
