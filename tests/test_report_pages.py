# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The eight report pages: identical content in JSON, Markdown and HTML; a static HTML.
# Implements: SCOPE-063, OUT-013, REC-005, NORM-039, D-129
#
# Every table row, paragraph and list item of a section is extracted from the Markdown and
# from the HTML of the same model and compared, section by section, so a figure cannot appear
# in one format and differ or be missing in the other; the section order of both is the
# order the JSON model's `pages` block states. The HTML is checked for what it must never
# hold: a script, an external resource, or a menu link without its target. The golden
# vectors of the sample run reproduce byte for byte.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""v0.8 report pages: one document, three formats."""
import base64
import html.parser
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, os.path.join(REPO, "scripts", "vectors"))
sys.path.insert(0, HERE)

from isedraf.report import layout, logo, render, views                # noqa: E402
import report_v2                                                       # noqa: E402
import test_baseline as baseline_                                      # noqa: E402
import test_evaluate as slice_                                         # noqa: E402
import test_report_model_v2 as v2                                      # noqa: E402

PAGES = ["Overview", "Host Profile", "Security Assessment", "Audit & Visibility",
         "Baseline & Changes", "Frameworks", "Administrator", "Technical & Evidence",
         "Knowledge Centre"]

POLICY = ('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
          'style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\'">')


def md_units(text):
    """{section title: [unit]} from Markdown: table rows (cells), paragraphs, list items."""
    out, current = {}, None
    for line in text.split("\n"):
        if line.startswith("## "):
            current = line[3:]
            out.setdefault(current, [])
            continue
        if line.startswith("# ") or current is None or not line.strip():
            if line.startswith("# "):
                current = None
            continue
        if line.startswith("|"):
            cells = [c.strip().replace("\x00", "|")
                     for c in line.replace("\\|", "\x00").strip("|").split("|")]
            if all(re.match(r"^-+$", c) for c in cells) or not any(cells):
                continue
            out[current].append(" | ".join(md_clean(c) for c in cells))
        elif line.startswith("### "):
            out[current].append(md_clean(line[4:]))
        elif line.startswith("- "):
            out[current].append(md_clean(line[2:]))
        elif line.startswith("> "):
            out[current].append(md_clean(line[2:]))
        else:
            out[current].append(md_clean(line))
    return out


def md_clean(text):
    text = re.sub(r"\[([^\]]*)\]\(#[^)]*\)", r"\1", text)
    text = text.replace("**", "").replace("`", "")
    if text.startswith("*") and text.endswith("*") and len(text) > 1:
        text = text[1:-1]
    text = re.sub(r"(^|[ (])\*([^*]+)\*", r"\1\2", text)
    return text.strip()


class HtmlUnits(html.parser.HTMLParser):
    """The same units from HTML, keyed by the h2 title of the enclosing section."""

    def __init__(self):
        html.parser.HTMLParser.__init__(self, convert_charrefs=True)
        self.units, self.current = {}, None
        self.buf, self.cells, self.row, self.depth = None, None, False, 0
        self.in_h2, self.in_nav, self.ids, self.hrefs = False, False, [], []
        self.brief = 0      # open <div>s of the printed Management report, which is no page

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "div" and (self.brief or attrs.get("class") == "brief"):
            self.brief += 1
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "a" and "href" in attrs:
            self.hrefs.append(attrs["href"])
        if self.brief:
            return
        if tag == "nav":
            self.in_nav = True
        if tag == "h2":
            self.in_h2, self.buf = True, []
        elif tag == "tr":
            self.row, self.cells = True, []
        elif tag in ("td", "th") and self.row:
            self.buf = []
        elif tag in ("p", "li", "h3") and self.current is not None and not self.row:
            self.buf = []

    def handle_endtag(self, tag):
        if self.brief:
            self.brief -= tag == "div"
            return
        if tag == "nav":
            self.in_nav = False
        if tag == "h2" and self.in_h2:
            self.current, self.in_h2 = "".join(self.buf).strip(), False
            self.units.setdefault(self.current, [])
            self.buf = None
        elif tag in ("td", "th") and self.row and self.buf is not None:
            self.cells.append("".join(self.buf).strip())
            self.buf = None
        elif tag == "tr" and self.row:
            if any(self.cells):
                self.units[self.current].append(" | ".join(self.cells))
            self.row, self.cells = False, None
        elif tag in ("p", "li", "h3") and self.buf is not None and not self.row:
            if self.current is not None and tag != "p" or "".join(self.buf).strip():
                self.units[self.current].append("".join(self.buf).strip())
            self.buf = None

    def handle_data(self, data):
        if self.buf is not None:
            self.buf.append(data)


def html_units(text):
    parser = HtmlUnits()
    parser.feed(text)
    return parser


# --- the text-joining property (D6, v0.8 merge) -------------------------------------------
# Prose never ends a sentence twice, never puts a separator next to a full stop, and never
# puts a space before a stop, semicolon or comma: "observed..", "none.;", "a;.", "a;;",
# "a,.", "a.,", "a ,", and a stop inside parentheses followed by another "(a.).". An
# ellipsis ("...") and a relative path ("../", "./") are not faults. Literal evidence values
# are not prose: Markdown code spans and HTML <code> are left out.
NOT_ROOT = unittest.skipIf(os.geteuid() == 0, "file permissions do not bind root")
PUNCTUATION_FAULT = re.compile(
    r"(?<!\.)\.\.(?![./])|\.;|;\.|;;|,\.|\.,|,,|\.\)[.;,]|\s[.;,](?=\s|$)")
# The fields of the JSON model that hold prose (reasons and their bases), at any depth.
PROSE_KEYS = ("reason", "basis", "note", "accounts_section_reason")


def punctuation_faults(where, text):
    return [(where, m.group(0), text[max(0, m.start() - 60):m.end() + 10])
            for m in PUNCTUATION_FAULT.finditer(text)]


def markdown_prose(md):
    return re.sub(r"`[^`\n]*`", "`code`", md)


def html_prose(page):
    body = page.split("</style>", 1)[-1]
    body = re.sub(r"<code>.*?</code>", "code", body, flags=re.S)
    body = re.sub(r"</?(a|strong|em|span|code)\b[^>]*>", "", body)
    return html.unescape(re.sub(r"<[^>]+>", "\n", body))


def json_prose(node, path="model"):
    """(path, text) of every prose field of a JSON value."""
    if isinstance(node, dict):
        for key, value in sorted(node.items()):
            if key in PROSE_KEYS and isinstance(value, str):
                yield "%s.%s" % (path, key), value
            else:
                for item in json_prose(value, "%s.%s" % (path, key)):
                    yield item
    elif isinstance(node, list):
        for i, value in enumerate(node):
            for item in json_prose(value, "%s.%d" % (path, i)):
                yield item


class Parity(object):
    """Assertions over the three renderings of one model."""

    maxDiff = None

    def assert_pages(self, m):
        md, page, js = render.to_markdown(m), render.to_html(m), json.loads(render.to_json(m))
        self.assertEqual(js, json.loads(json.dumps(m)))
        # AC-R1: nine pages (report UX contract s2), in the agreed order, in all three formats.
        self.assertEqual([p["title"] for p in js["pages"]["order"]], PAGES)
        self.assertEqual(re.findall(r"^# \d\. (.+)$", md, re.M), PAGES)
        self.assertEqual(re.findall(r"<h1>([^<]+)</h1>", page),
                         [p.replace("&", "&amp;") for p in PAGES])
        titles = [layout.section_title(m, s)
                  for p in js["pages"]["order"] for s in p["sections"]]
        self.assertEqual(re.findall(r"^## (.+)$", md, re.M), titles)
        parsed = html_units(page)
        self.assertEqual(list(parsed.units), titles)
        # Every unit of every section, identical in Markdown and HTML.
        mdu = md_units(md)
        for title in titles:
            self.assertEqual(mdu[title], parsed.units[title], title)
        self.assert_static(page, parsed)
        self.assert_markdown_links(md)
        self.assert_figures(m, mdu)
        for text in (md, page):
            for words in ("compliant", "ready to implement", "safe to apply"):
                self.assertNotIn(words, text.lower())
        self.assert_punctuation(markdown=md, html=page, model=js)
        return md, page, parsed

    def assert_punctuation(self, markdown=None, html=None, model=None, **terminal):
        """D6 (v0.8 merge): the text-joining property over every format of one rendering and
        any terminal view given by name."""
        faults = []
        if markdown is not None:
            faults += punctuation_faults("markdown", markdown_prose(markdown))
        if html is not None:
            faults += punctuation_faults("html", html_prose(html))
        if model is not None:
            for path, text in json_prose(model):
                faults += punctuation_faults(path, text)
        for name, text in sorted(terminal.items()):
            faults += punctuation_faults(name, text)
        self.assertEqual(faults, [])

    def assert_static(self, page, parsed):
        """AC-R2: no script, no external resource, every anchor resolves, ids unique.

        OD-V08-13 (owner, 2026-12-22): the one exception to "no data: source" is the exact
        <img> form of an embedded, checked PNG. Each is verified, then removed, and every
        earlier assertion holds on what is left."""
        images = re.findall(r'<img src="data:image/png;base64,([A-Za-z0-9+/=]+)" alt="[^"<>]+">',
                            page)
        self.assertEqual(len(images), page.lower().count("<img"), "an image in another form")
        self.assertEqual(page.count(POLICY), 1, "the page does not hold its policy once (OUT-012)")
        self.assertEqual(len(images), page.replace(POLICY, "").count("data:"),
                         "a data: URI outside a logo")
        for text in images:
            png = base64.b64decode(text.encode("ascii"), validate=True)
            self.assertLess(len(png), 64 * 1024)
            self.assertEqual(logo.checked(png), png)
            page = page.replace(text, "")
        page = re.sub(r'<img src="data:image/png;base64," alt="[^"<>]+">', "", page)
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("@import", page)
        self.assertNotIn("url(", page)
        self.assertIsNone(re.search(r"(src|href)\s*=\s*[\"']?(https?:|//|data:|file:)", page))
        self.assertIsNone(re.search(r"https?://", page))
        self.assertEqual(len(parsed.ids), len(set(parsed.ids)))
        self.assertTrue(parsed.hrefs)
        for href in parsed.hrefs:
            self.assertTrue(href.startswith("#"), href)
            self.assertIn(href[1:], parsed.ids, href)
        menu = re.search(r'<nav class="menu"[^>]*>(.*?)</nav>', page, re.S).group(1)
        self.assertEqual(re.findall(r'href="#page-([^"]+)"', menu),
                         [pid for pid, _t in views.PAGES])
        style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
        self.assertIn("@media print{nav.menu{display:none}", style)
        # The menu carries no number that a hidden entry could change.
        self.assertIn("nav.menu ol{list-style:none", style)
        self.assertIn(".page{break-before:page", style)
        self.assertIn(".cover{break-after:page}", style)

    def assert_markdown_links(self, md):
        anchors = [render.slug(h) for h in re.findall(r"^#{1,3} (.+)$", md, re.M)]
        self.assertEqual(len(anchors), len(set(anchors)), "repeated heading")
        for target in re.findall(r"\]\(#([^)]+)\)", md):
            self.assertIn(target, anchors)

    def assert_figures(self, m, mdu):
        """The Overview counts are the model's: each one is in its run-summary row."""
        rows = dict((u.split(" | ")[0], u) for u in mdu["Run summary"] if " | " in u)
        posture = m["posture"]
        results = posture["results"]
        if results["total"] is not None:
            self.assertIn("%d result" % results["total"], rows["Native criteria"])
            for r in results["by_result"]:
                if r["count"]:
                    self.assertIn("%d %s" % (r["count"], r["result"]), rows["Native criteria"])
        if posture["areas"]:
            self.assertIn("%d area" % posture["areas"]["total"], rows["Areas"])
            for g in posture["areas"]["groups"]:
                self.assertIn("%d " % g["count"], rows["Areas"])
        if posture["changes"]["rows"]:
            self.assertIn("%d change row" % posture["changes"]["rows"], rows["Baseline"])
        coverage = dict(u.split(" | ", 1) for u in mdu["Coverage limits"] if " | " in u)
        limits = posture["completeness"]["evidence_limitations"]
        if limits is not None:
            self.assertEqual(coverage["Recorded evidence limitations"], "%d" % limits)
        self.assertTrue(coverage["Audit subsystem"].startswith(m["audit_visibility"]["status"]))


class SampleRun(Parity, unittest.TestCase):

    def test_the_golden_vectors_reproduce(self):
        for name, text in sorted(report_v2.rendered().items()):
            with open(os.path.join(report_v2.VECTORS, name), "rb") as fh:
                self.assertEqual(fh.read().decode("utf-8"), text, name)

    def test_the_vectors_carry_identical_figures(self):
        with open(os.path.join(report_v2.VECTORS, "sample.json"), "rb") as fh:
            m = json.loads(fh.read().decode("utf-8"))
        md, page, parsed = self.assert_pages(m)
        with open(os.path.join(report_v2.VECTORS, "sample.md"), "rb") as fh:
            self.assertEqual(fh.read().decode("utf-8"), md)
        with open(os.path.join(report_v2.VECTORS, "sample.html"), "rb") as fh:
            self.assertEqual(fh.read().decode("utf-8"), page)

    def test_unknown_is_visible_on_every_page_that_owns_it(self):
        md, _page, parsed = self.assert_pages(report_v2.model())
        units = parsed.units
        self.assertIn("NOT_TESTED: AUDIT_SUBSYSTEM_NOT_COLLECTED", " ".join(units["Audit subsystem"]))
        self.assertIn("Not shown: no framework view", " ".join(units["Framework views"]))
        self.assertIn("not evaluated", " ".join(units["Priorities"]))
        self.assertTrue(any(u.startswith("Audit subsystem | NOT_TESTED")
                            for u in units["Coverage limits"]))


class EvaluatedRun(Parity, slice_.Slice):

    def test_a_failure_reads_the_same_in_every_format(self):
        self.audit(**{"etc/passwd": slice_.ROOT_ONLY + "toor:x:0:0::/root:/bin/sh\n"})
        self.evaluate()
        m = v2.build_committed(self.store, assessment={"prepared_by": "A. Reviewer",
                                                       "customer": "Example Customer"})
        md, page, parsed = self.assert_pages(m)
        self.assertTrue(any("FAIL" in u for u in parsed.units["Priorities"]))
        self.assertTrue(any("FAIL" in u for u in parsed.units["Work list"]))
        self.assertIn("Prepared by | A. Reviewer", parsed.units["Assessment"])
        self.assertIn('<div class="cover">', page)

    def test_a_run_not_evaluated(self):
        self.audit()
        self.assert_pages(v2.build_committed(self.store))


class Punctuation(Parity, slice_.Slice):
    """D6 (v0.8 merge): the text-joining property over every report format and every terminal
    view of an incomplete run, the state in which the report printed "observed..": an
    unreadable /etc/shadow (accounts PARTIAL beside the password-age table) and a declared
    audit configuration."""

    VIEWS = (("audit", ["audit"]), ("evaluate", ["evaluate"]), ("report", ["report"]),
             ("report_json", ["report", "--json"]), ("report_html", ["report", "--html"]),
             ("verify", ["verify"]), ("list", ["list"]))

    @NOT_ROOT
    def test_an_incomplete_run_in_every_format_and_view(self):
        self.write_host(**v2.AUDIT_DECLARED)
        os.chmod(os.path.join(self.host, "etc/shadow"), 0)
        self.addCleanup(os.chmod, os.path.join(self.host, "etc/shadow"), 0o600)
        out = {}
        for name, argv in self.VIEWS:
            argv = argv + (["--root", self.host] if name == "audit" else [])
            _code, stdout, stderr = self.run_cli(argv)
            out[name] = stdout + stderr
        m = v2.build_committed(self.store)
        self.assertEqual(m["password_max_age"]["accounts_section_status"], "PARTIAL")
        # D7 (v0.8 merge): every limitation reason is `CODE: text` whose text says what
        # happened ("SOURCE_ABSENT: /etc/security/pwquality.conf" said nothing).
        items = m["evidence_limitations"]["items"]
        self.assertTrue(items)
        for item in items:
            self.assertRegex(item["reason"], r"^[A-Z][A-Z0-9_]*: \S+ \S", item)
        self.assert_pages(m)
        self.assert_punctuation(markdown=out.pop("report"), html=out.pop("report_html"),
                                model=json.loads(out.pop("report_json")), **out)

    def test_the_one_implementation_ends_and_joins_once(self):
        from isedraf.shared import text as prose
        self.assertEqual(prose.sentence("nothing was observed."), "nothing was observed.")
        self.assertEqual(prose.sentence("nothing was observed"), "nothing was observed.")
        self.assertEqual(prose.sentence("was it read?"), "was it read?")
        self.assertEqual(prose.sentence("and so on..."), "and so on...")
        self.assertEqual(prose.clause(" read here. "), "read here")
        self.assertEqual(prose.join(["none.", "LEVEL_NOT_COLLECTED: not read."]),
                         "none; LEVEL_NOT_COLLECTED: not read.")
        self.assertEqual(prose.join(["a", "b"]), "a; b")            # unchanged when clean
        self.assertEqual(prose.join_sentence(["a.", "b"]), "a; b.")
        for empty in ([], [None, "", "  "]):
            self.assertIsNone(prose.join(empty))
            self.assertIsNone(prose.join_sentence(empty))
        self.assertIsNone(prose.sentence(None))

    def test_the_property_catches_each_fault(self):
        for text in ("was observed..", "none.; LEVEL", "a;. b", "a;; b", "a,. b", "a., b",
                     "a,, b", "a . b", "a ; b", "a , b", "(a.). b"):
            self.assertTrue(PUNCTUATION_FAULT.search(text), text)
        for text in ("and so on...", "../etc/passwd", "./x", "0.8.0-dev", "a. B; c, d.",
                     "label : value"):
            self.assertIsNone(PUNCTUATION_FAULT.search(text), text)


class ComparedRun(Parity, baseline_.Store):

    def test_a_change_shows_its_state_hashes_in_both_formats(self):
        """0.7.1 HTML left out the before and after state hashes of a MODIFIED section."""
        self.approved_store()
        self.audit(**{"etc/ssh/sshd_config": baseline_.SSHD.replace("PermitRootLogin no",
                                                                    "PermitRootLogin yes")})
        self.evaluate()
        m = v2.build_committed(self.store)
        md, page, parsed = self.assert_pages(m)
        row = m["baseline_comparison"]["changes"][0]
        for text in (md, page):
            self.assertIn(row["before_state_hash"], text)
            self.assertIn(row["after_state_hash"], text)
        self.assertIn("ssh | CHANGED", parsed.units["Baseline comparison"])


if __name__ == "__main__":
    unittest.main(verbosity=0)
