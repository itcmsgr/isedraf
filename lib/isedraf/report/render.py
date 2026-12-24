# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Renderers. They format the model and decide nothing.
# Implements: REC-005, SCOPE-063, OUT-013
#
# Every renderer reads the same model and adds no facts of its own. The content of a report
# is one document (layout.py) built from the model's `pages` block; this module writes that
# document as Markdown or as HTML and nothing else, so the two formats carry the same pages,
# the same sections and the same figures, in the same order. JSON is the model itself.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""JSON, Markdown and HTML, all from the report model and from nothing else."""
import json
import re

from ..shared import text as prose
from . import brief, layout, logo, views
# Re-exported: `isedraf evaluate` and earlier callers read these from here.
from .layout import (COMPARISON_FRAMING, HOW_TO_APPROVE, INTERPRETER_NOT_RECORDED,  # noqa: F401
                     NATIVE_FRAMING, max_age_text, not_evaluated_lines, nss_lines,
                     nullok_lines, observation_text)


def to_json(report, indent=2):
    # A control or direction character stands in a string only, where \uXXXX is the same value.
    return prose.ESCAPED.sub(lambda c: "\\u%04x" % ord(c.group()), json.dumps(
        report, indent=indent, sort_keys=True, ensure_ascii=False)) + "\n"


# --- CSV (OUT-016) ---------------------------------------------------------------------------

_CSV_GUARDED = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value):
    """OUT-016: a cell a spreadsheet would run as a formula gets a leading apostrophe."""
    text = " ".join(("" if value is None else "%s" % (value,)).split("\n"))
    if text.startswith(_CSV_GUARDED):
        text = "'" + text
    text = prose.visible(text)
    return '"%s"' % text.replace('"', '""')


def _csv_criteria(report):
    rows = [["criterion", "title", "area", "result", "severity", "reason_code", "reason",
             "minimum_run", "extent_since_earlier_run", "extent_before", "extent_now", "extent_added",
             "extent_gone"]]
    for cid, entry in sorted((report["criteria"].get("items") or {}).items()):
        found = views.resolve(report, entry["result_ref"])
        since = views.since_ref(report, cid)
        extent = (views.resolve(report, since).get("evolution") if since else None) or {}
        rows.append([cid, entry["title"], entry["area"], found["result"],
                     found.get("finding_severity"), found.get("reason_code"), found["reason"],
                     entry["minimum_run"], extent.get("state"), extent.get("before"),
                     extent.get("after"), " | ".join(extent.get("added") or []),
                     " | ".join(extent.get("removed") or [])])
    return rows


def _csv_frameworks(report, packs):
    rows = [["framework", "version", "item", "meaning_for_one_host", "pack_can_show", "native_results",
             "audited_areas", "not_covered", "outside_the_host", "source", "rights", "pack_kind",
             "technical_rationale", "review_status"]]
    shown = (report.get("frameworks") or {}).get("notice")
    for pack in packs:
        for row in pack["items"]:
            results = [(c["criterion"].split(":", 1)[1],
                        views.resolve(report, views.resolve(report, c["ref"])["result_ref"])
                        ["result"] if c["ref"] else "NOT_EVALUATED") for c in row["criteria"]]
            areas = [(a["area"].split(":", 1)[1],
                      views.resolve(report, a["ref"])["collection_status"] if a["ref"]
                      else "NOT_TESTED") for a in row["areas"]]
            rows.append([pack["name"], pack["version"], row["item"], row["host_scope"],
                         row["relationship"], " | ".join("%s=%s" % r for r in results),
                         " | ".join("%s=%s" % a for a in areas), row["not_covered"],
                         row["out_of_host_scope"], pack["source_url"],
                         " ".join(pack["notice"] + ([shown] if shown else [])), pack["kind"],
                         row["rationale"], row["review_status"] or pack["review_status"]])
    return rows


def to_csv(report):
    """One table for a spreadsheet: the framework items when a framework was asked for, else
    the native criteria. Every row names the run and whether its evidence verified, because a
    row is easily read without the report around it."""
    packs = (report.get("frameworks") or {}).get("packs") or []
    rows = _csv_frameworks(report, packs) if packs else _csv_criteria(report)
    checks = (report.get("posture") or {}).get("verification") or {}
    run = [(report.get("identity_evidence") or {}).get("snapshot_id"),
           checks.get("evidence_state"), checks.get("evaluation_state")]
    head = ["run", "stored_evidence", "displayed_evaluation"]
    if (report.get("identity_evidence") or {}).get("import_provenance"):    # D-136
        run, head = run + ["IMPORTED"], head + ["evidence_origin"]
    if report.get("export"):
        run, head = run + [report["export"]["label"]], head + ["package"]
    return "".join(",".join(_csv_cell(c) for c in row + more) + "\r\n"
                   for row, more in zip(rows, [head] + [run] * (len(rows) - 1)))


# --- Markdown --------------------------------------------------------------------------------

def slug(text):
    """The anchor a Markdown viewer gives a heading: lower case, punctuation dropped, spaces
    to hyphens."""
    return re.sub(r"[^\w\- ]", "", ("%s" % text).lower()).replace(" ", "-")


class _Slugs(object):
    """Heading anchors in document order; a repeated heading gets -1, -2, ... as viewers do."""

    def __init__(self):
        self.seen, self.by_id = {}, {}

    def add(self, text, sid=None):
        base = slug(text)
        n = self.seen.get(base, 0)
        self.seen[base] = n + 1
        anchor = base if n == 0 else "%s-%d" % (base, n)
        if sid is not None:
            self.by_id[sid] = anchor
        return anchor


def _spans(cell):
    if isinstance(cell, list):
        return cell
    if isinstance(cell, tuple):
        return [cell]
    return ["—" if cell is None else "%s" % (cell,)]


# A value of the host is text in Markdown too: no HTML and no link of its own. Character references
# are used, because a backslash of the value before the character would undo a backslash escape.
# The two placeholders are in commands of the report's own text, in code spans, where a reference
# would be shown as it is; as a tag neither means anything.
# A backslash before a pipe or at the end would take the pipe or the mark that follows with it.
_MD_TEXT = ((re.compile(r"<(?!(?:criterion|SDS-id)>)"), "&lt;"), (re.compile(r"\]\("), "]&#40;"),
            (re.compile(r"\\(?=\||\Z)"), "&#92;"))


def _md_text(value):
    text = "%s" % (value,)
    for found, written in _MD_TEXT:
        text = found.sub(written, text)
    return text


def _md_code(value):
    """A code span; a value that could end the span or be markup outside it is written as text."""
    text = "%s" % (value,)
    if not text:
        return ""
    if "`" not in text and _md_text(text) == text:
        return "`%s`" % text
    return _md_text(text).replace("`", "&#96;")


def _md_spans(spans, anchors):
    out = []
    for s in spans:
        if not isinstance(s, tuple):
            out.append(_md_text(s))
        elif s[0] == "code":
            out.append(_md_code(s[1]))
        elif s[0] == "strong":
            out.append("**%s**" % _md_text(s[1]))
        elif s[0] == "em":
            out.append("*%s*" % _md_text(s[1]))
        elif s[0] == "kind":
            out.append("(%s)" % _md_text(s[1]))
        elif s[0] == "status":
            out.append("—" if s[1] is None else _md_text(s[1]))
        elif s[0] == "key":
            continue
        elif s[0] == "link":
            out.append("[%s](#%s)" % (_md_text(s[1]), anchors.get(s[2], s[2])))
    return "".join(out)


def _md_cell(cell, anchors):
    return _md_spans(_spans(cell), anchors).replace("\n", " ").replace("|", "\\|")


def _md_row(cells):
    return "|" + "|".join(" %s " % c if c != "" else " " for c in cells) + "|"


def _md_block(block, anchors):
    kind = block[0]
    if kind == "h3":
        return ["### %s" % _md_text(block[1])]
    if kind == "p":
        text = _md_spans(block[1], anchors)
        return [{"note": "*%s*" % text, "quote": "> %s" % text}.get(block[2], text)]
    if kind == "bar":
        return []    # a picture of the counts beside it; the counts are in the text
    if kind == "card":
        return (["### %s" % _md_text(block[1]), ""]
                + _md_block(("table", None, [[label, value] for _p, label, value in block[2]]),
                            anchors))
    if kind == "list":
        return ["- %s" % _md_spans(item, anchors) for item in block[1]]
    header, rows = block[1], block[2]
    width = max([len(header or [])] + [len(r) for r in rows])
    head = [_md_cell(c, anchors) for c in header] if header else [""] * width
    return ([_md_row(head), "|" + "|".join("---" for _ in range(width)) + "|"]
            + [_md_row([_md_cell(c, anchors) for c in row]) for row in rows])


def _md_sections(sections, anchors):
    out = []
    for _section, title, blocks in sections:
        out += ["## %s" % _md_text(title), ""]
        for block in blocks:
            out += _md_block(block, anchors) + [""]
    return out


def _anchors(doc):
    slugs = _Slugs()
    slugs.add(layout.TITLE)
    for page, sections in doc:
        slugs.add("%d. %s" % (page["number"], page["title"]), "page-%s" % page["id"])
        for section, title, blocks in sections:
            slugs.add(title, section["id"])
            for block in blocks:
                if block[0] in ("h3", "card"):
                    slugs.add(block[1])
    return slugs.by_id


def to_markdown(report):
    doc = layout.document(report)
    anchors = _anchors(doc)
    out = ["# %s" % layout.TITLE, "",
           "Pages: " + " · ".join("[%d. %s](#%s)" % (p["number"], p["title"],
                                                     anchors["page-%s" % p["id"]])
                                  for p, _s in doc), ""]
    for page, sections in doc:
        out += ["# %d. %s" % (page["number"], page["title"]), ""]
        for spans in layout.page_alerts(report):
            out += [_md_spans(spans, anchors), ""]
        out += _md_sections(sections, anchors)
    return prose.visible("\n".join(out) + "\n")


def _section_markdown(sid, title, blocks):
    return _md_sections([({"id": sid}, title, blocks)], {})


def _native_markdown(native, nullok=None, nss=None):
    """The Native criteria section alone, as Markdown lines."""
    return _section_markdown("native-criteria", "Native criteria",
                             layout.native_blocks(native, nullok, nss))


def _max_age_markdown(block):
    """The maximum password age section alone, as Markdown lines; none without the block."""
    if not block:
        return []
    return _section_markdown("max-password-age", "Maximum password age per local account",
                             layout.max_age_blocks(block))


# --- HTML (Report 0.1, D-117; v0.8 pages) -------------------------------------------------------
# No script, no external resource, and the page says so itself (OUT-012). Every value is escaped:
# host-derived text is data, never markup (OUT-013). The menu is plain anchors; printing gives the
# cover, then each page. At the Management level printing gives the four sheets of brief.py instead.

def _esc(value):
    """HTML-escape any value. `html` is not on the runtime import allowlist, so it is done here."""
    text = "" if value is None else prose.visible(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


# The palette is the report's own (owner, 2026-12-22): these values and no others, a navy menu
# from the accent, system fonts. Everything is CSS: no script, no font file, no request.
_STYLE = """
:root{--ink:#1d2330;--muted:#4a5264;--line:#d9dde3;--soft:#f4f6f8;--accent:#1f3a5a;
--card:#fff;--nav:#1f3a5a}
*{box-sizing:border-box}
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;color:var(--ink);
background:var(--soft);overflow-wrap:break-word}
main{margin-left:16rem;padding:0 2rem 3rem;max-width:84rem}
main a,main a:visited{color:var(--accent);text-decoration:underline;text-underline-offset:2px}
main a:hover{text-decoration-thickness:2px}
a:focus-visible,summary:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.topbar{margin:0 -2rem 1.2rem;padding:.8rem 2rem;background:var(--card);
border-bottom:1px solid var(--line);color:var(--muted);font-size:.87rem;overflow-wrap:anywhere}
.topbar strong{color:var(--ink);font-size:1rem}
h1{font-size:1.75rem;line-height:1.2;margin:.4rem 0 1rem}h2{font-size:1.15rem;margin:0 0 .7rem}
h3{font-size:1rem;margin:1.2rem 0 .4rem}
.part{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:1.1rem 1.3rem;margin:0 0 1rem;scroll-margin-top:1rem}
.page{margin-top:1.5rem}

nav.menu{position:fixed;top:0;left:0;bottom:0;width:16rem;overflow-y:auto;background:var(--nav);
color:#fff;padding:1.2rem .9rem;display:flex;flex-direction:column}
.brand{margin:0 .3rem 1.4rem;font-weight:700}
.brand img{display:block;width:100%;max-width:200px;height:auto;margin:0 auto;padding:8px 12px;
background:#fff;border-radius:8px}
nav.menu ol{list-style:none;margin:0 0 1.2rem;padding:0}
nav.menu li a{display:block;color:#e9ecf2;text-decoration:none;padding:.6rem .8rem;
border-radius:7px;border-left:4px solid transparent;margin:2px 0;font-weight:500}
nav.menu li a:hover{text-decoration:underline}
nav.menu a:focus-visible{outline-color:#fff;outline-offset:-3px}
.nav-label{margin:0 .8rem .4rem;font-size:.75rem;letter-spacing:.08em;text-transform:uppercase;
color:#d9dde3}
.levels{margin:0 0 1.2rem;padding:0 .8rem}.levels .nav-label{margin-left:0}
.levels label{display:block;margin:3px 0;padding:.35rem .7rem;border-radius:7px;
border:1px solid #d9dde3;cursor:pointer;color:#fff;font-size:.9rem}
.nav-foot{margin:auto .8rem 0;padding-top:.8rem;border-top:1px solid #4a5264;font-size:.78rem;
color:#d9dde3}.nav-foot p{margin:0 0 .4rem}

.level{position:fixed;top:0;left:0;opacity:0;pointer-events:none}
#level-management:checked~* .not-management,#level-administrator:checked~* .not-administrator,
#level-auditor:checked~* .not-auditor{display:none}
#level-management:checked~nav label[for=level-management],
#level-administrator:checked~nav label[for=level-administrator],
#level-auditor:checked~nav label[for=level-auditor]{background:#e6eefb;color:#1f3a5a;
font-weight:700}
#level-management:focus-visible~nav label[for=level-management],
#level-administrator:focus-visible~nav label[for=level-administrator],
#level-auditor:focus-visible~nav label[for=level-auditor]{outline:3px solid #fff;
outline-offset:2px}
#level-management:checked~main a.away-management,
#level-administrator:checked~main a.away-administrator,
#level-auditor:checked~main a.away-auditor{color:inherit;text-decoration:none;
pointer-events:none}

.scroll{overflow-x:auto;margin:.3rem 0 .8rem}
table{border-collapse:collapse;width:100%;font-size:.93rem}
td,th{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top;
overflow-wrap:break-word}
thead th{background:var(--soft);border-bottom:2px solid var(--line);font-weight:600}
tbody th{font-weight:600;color:var(--muted);width:30%}
tbody th+td:last-child{overflow-wrap:anywhere}
code,.ref{font-family:ui-monospace,Consolas,monospace;font-size:.88em;overflow-wrap:anywhere}
td code{display:inline-block;min-width:9rem;max-width:100%}
code.short{white-space:nowrap;overflow-wrap:normal}td code.short{min-width:0}
.ref,.note{color:var(--muted)}.note{font-size:.93rem}
blockquote{margin:.6rem 0;padding:.1rem .9rem;border-left:3px solid var(--line);
color:var(--muted)}
.notice,.alert{border:1px solid currentColor;border-left-width:6px;border-radius:7px;
padding:.6rem .9rem;margin:.8rem 0;background:#fff3d6;color:#6b4800}
.alert{background:#fde2e2;color:#8a1c1c}
main .notice a,main .alert a{color:inherit}
.page-alert{position:sticky;top:0;z-index:2;margin:0 0 1rem}.page-alert .alert{margin:0 0 .3rem}
.page-alert~.part,.page-alert~.part *{scroll-margin-top:7rem}
.status{display:inline-block;padding:1px 8px;border-radius:9px;font-size:.82rem;font-weight:600;
white-space:nowrap;background:#e9ecf2;color:#39414f}
.COLLECTED,.COMPLETE,.PASS,.VERIFIED{background:#e3f4e8;color:#17602f}
.PARTIAL{background:#fff3d6;color:#6b4800}
.ERROR,.FAIL,.DOES_NOT_VERIFY{background:#fde2e2;color:#8a1c1c}
.MANUAL_REVIEW{background:#e6eefb;color:#1f3a5a}
.kind{font-size:.75rem;color:var(--muted)}

table.identity tbody{display:grid;grid-template-columns:repeat(auto-fit,minmax(15rem,1fr));
gap:.2rem 1.5rem}
table.tiles tbody{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:.8rem}
table.identity tr,table.tiles tr{display:flex;flex-direction:column}
table.identity th,table.identity td,table.tiles th,table.tiles td{border:0;padding:2px 0;
width:auto}
table.identity th,table.tiles th{font-size:.82rem}
table.tiles tr{border:1px solid var(--line);border-top:4px solid var(--accent);
border-radius:8px;padding:.7rem .9rem;background:var(--soft)}
table.tiles td:nth-child(2){font-size:1.2rem;font-weight:700}
table.tiles td:nth-child(2) .status{font-size:1rem}
table.tiles td:nth-child(3){font-size:.85rem;color:var(--muted)}
table.results td:first-child{white-space:nowrap}
.bar{display:flex;gap:2px;height:.8rem;margin:1rem 0 .3rem}
.bar span{display:block;min-width:3px;border-radius:3px}
.key{display:inline-block;width:.7rem;height:.7rem;border-radius:2px;margin-right:.35rem}
.bar span,.key{background:#d9dde3;border:1px solid #4a5264}
.bar .COLLECTED,.bar .PASS,.key.COLLECTED,.key.PASS{background:#17602f}
.bar .PARTIAL,.key.PARTIAL{background:#6b4800}
.bar .FAIL,.bar .ERROR,.key.FAIL,.key.ERROR{background:#8a1c1c}
.bar .MANUAL_REVIEW,.key.MANUAL_REVIEW{background:#e6eefb}
details.card{border:1px solid var(--line);border-radius:8px;margin:.5rem 0;padding:.5rem .9rem}
summary{cursor:pointer}details.card>summary h3{display:inline;margin:0;font-size:.95rem}
details.card .scroll{margin-top:.6rem}details.card th{width:24%}
details.fold>summary{color:var(--accent);margin:.2rem 0 .4rem}
.cover,.brief{display:none}.org-logo img{max-width:14rem;max-height:6rem;background:#fff}

@media screen and (max-width:60rem){nav.menu{position:static;width:auto;padding:.9rem}
.brand{margin-bottom:.8rem}.brand img{max-width:150px;margin:0}
nav.menu ol{display:grid;grid-template-columns:repeat(auto-fit,minmax(9.5rem,1fr))}
nav.menu li a{padding:.55rem .6rem;font-size:.93rem}.levels label{display:inline-block;padding:.5rem .7rem}
.nav-foot,.levels .nav-label{display:none}nav.menu ol,.levels{margin-bottom:.4rem}
main{margin-left:0;padding:0 .9rem 2rem}.topbar{margin:0 -.9rem 1rem;padding:.7rem .9rem}
.part{padding:.9rem}}
@media screen and (max-width:40rem){details.card tr,.kv tr{display:block;
border-bottom:1px solid var(--line);padding:.3rem 0}
details.card th,details.card td,.kv th,.kv td{display:block;width:auto;border:0;padding:2px 0}
.wide table{min-width:36rem}.wide table.results{min-width:0}
table.results thead{display:none}table.results tr{display:block;padding:.5rem 0;
border-bottom:1px solid var(--line)}
table.results td{display:block;border:0;padding:2px 0}
table.results td::before{content:attr(data-label) ": ";font-weight:600;color:var(--muted)}
table.results td:first-child{font-weight:700}table.results td:first-child::before{content:none}}
@media screen and (prefers-color-scheme:dark){:root{--ink:#f4f6f8;--muted:#d9dde3;
--line:#4a5264;--soft:#1d2330;--accent:#e6eefb;--card:#1d2330}
nav.menu{border-right:1px solid #4a5264}thead th,table.tiles tr{background:#39414f}
.org-logo img{padding:6px;border-radius:6px}}
@media print{nav.menu{display:none}.topbar,.level{display:none}
@page{size:A4;margin:16mm 14mm 18mm;@bottom-left{content:"ISEDRAF System Assurance Report";
font:8pt sans-serif}@bottom-right{content:counter(page) " / " counter(pages);
font:8pt sans-serif}}
html{font-size:11.5px}body{background:#fff;font-size:9pt;line-height:1.4}
h1{margin:0 0 .7rem;break-after:avoid}
table.tiles tbody{grid-template-columns:repeat(4,1fr);gap:.5rem}
table.identity tbody{grid-template-columns:repeat(3,1fr)}
details.fold>summary{display:none}main{margin:0;max-width:none;padding:0}
.page{break-before:page;margin:0}.cover{break-after:page}
#level-management:checked~main .page,#level-management:checked~main .cover dl{display:none}
#level-management:checked~main .brief{display:block}
@page brief{margin:14mm 14mm 14mm}.brief{page:brief}
.sheet{font-size:8.5pt;line-height:1.35}.sheet~.sheet{break-before:page}.sheet table{font-size:8pt}
.sheet h1{font-size:14pt;margin:1mm 0 3mm}
.sheet h1~h1{margin-top:8mm}.sheet h3{font-size:10pt;margin:3.5mm 0 1mm}.sheet p{margin:1mm 0}.sheet ul{margin:1mm 0;padding-left:5mm}
.sheet .scroll{margin:1mm 0 2mm}.sheet td,.sheet th{padding:2.5px 5px}
.sheet .notice,.sheet .alert{padding:1.5mm 3mm;margin:1.5mm 0}
.sheet table.tiles tbody{grid-template-columns:repeat(3,1fr);gap:2mm}
.sheet table.tiles tr{padding:1.5mm 2.5mm}.sheet table.tiles td:nth-child(2){font-size:10pt}
.sheet table.identity tbody{grid-template-columns:repeat(4,1fr);gap:0 4mm}
.sheet table.actions td:nth-child(1){width:26%}.sheet table.actions td:nth-child(2){width:13%}
.sheet table.actions td:nth-child(3){width:34%}.sheet table.labels td:first-child{white-space:nowrap}
#level-management:checked~main .cover{display:flex;align-items:center;gap:6mm;margin:0 0 3mm;
border-bottom:2px solid #1f3a5a;break-after:auto;page:brief}
#level-management:checked~main .cover p{margin:0 0 2mm}
#level-management:checked~main .cover .doc-title{flex:1;order:1;font-size:14pt}
#level-management:checked~main .cover .org-logo{order:2}
#level-management:checked~main .cover img{width:auto;height:11mm}
.repeat{display:none}
.page-alert{position:static;break-after:avoid;break-inside:avoid}.cover{display:block}.cover .print-logo img{display:block;width:260px;height:auto}
.cover .doc-title{font-size:24pt;font-weight:700;line-height:1.15;margin:16mm 0 8mm}
.cover dl{display:grid;grid-template-columns:48mm 1fr;margin:0;border-top:2px solid #1f3a5a}
.cover dt,.cover dd{margin:0;padding:5px 0;border-bottom:1px solid #d9dde3;
overflow-wrap:anywhere}.cover dt{font-weight:600}
.part{border:0;border-radius:0;padding:0;margin:0 0 5mm}h2,h3,summary{break-after:avoid}
.scroll{overflow:visible}table{font-size:8.5pt}td,th{padding:4px 5px}
td code{min-width:0}thead{display:table-header-group}
tr,.notice,.alert{break-inside:avoid}
main a,main a:visited{color:inherit;text-decoration:none}
.status,.key,.bar span{border:1px solid currentColor;print-color-adjust:exact;
-webkit-print-color-adjust:exact}
details>summary{list-style:none}
details:not([open])::details-content{content-visibility:visible;height:auto}}
"""


# Only in a report with a state every printed sheet must carry (layout.print_states).
_PRINT_HEADER = """@media print{@page{@top-center{content:"%s";
font:bold 9pt sans-serif;color:#8a1c1c}}}
"""


def _print_header(report):
    """The header of every printed sheet, from fixed words; no rule when no state applies."""
    states = layout.print_states(report)
    return _PRINT_HEADER % " · ".join(states) if states else ""


def _target(pid):
    """The page `pid` or anything in it is what the address names."""
    return ":has(#page-%s:target,#page-%s :target)" % (pid, pid)


def _navigation_style():
    """One page at a time, and the menu entry of the page on screen, by CSS :has(). When
    the named page is not for the chosen reading level, the Overview is shown, never nothing."""
    first = views.PAGES[0][0]
    active = ["body:not(:has(main :target)) nav.menu a[href='#page-%s']" % first]
    shown = ["main:not(:has(:target)) #page-%s" % first]
    for pid, _title in views.PAGES:
        away = [lv.lower() for lv in views.LEVELS if lv not in views.PAGE_LEVELS[pid]]
        active.append("body%s nav.menu a[href='#page-%s']" % (_target(pid), pid))
        for lid in away:
            where = "body:has(#level-%s:checked)%s" % (lid, _target(pid))
            shown.append("%s #page-%s" % (where, first))
            active.append("%s nav.menu a[href='#page-%s']" % (where, first))
    return ("@supports selector(:has(*)){@media screen{main .page{display:none}\n"
            "main .page:target,main .page:has(:target),\n%s{display:block}\n"
            "%s{background:#e6eefb;color:#1f3a5a;border-left-color:#d9dde3;font-weight:700}}}\n"
            % (",\n".join(shown), ",\n".join(active)))


_CODE = re.compile(r"`([^`]+)`")


def _ticks(text):
    """Escaped text, with a span between backticks shown as code (as Markdown shows it)."""
    return _CODE.sub(r"<code>\1</code>", _esc(text))


def _html_spans(spans, away=None):
    """`away` maps a page or section id to the classes of the levels that do not show it, so a
    link that would lead nowhere at a level reads as plain text there."""
    out = []
    for s in spans:
        if not isinstance(s, tuple):
            out.append(_ticks(s))
        elif s[0] == "code":
            # A short identifier stays on one line; a hash or a path may break anywhere.
            out.append("<code%s>%s</code>" % (_cls("short" if len("%s" % (s[1],)) <= 24 else None),
                                              _esc(s[1])))
        elif s[0] == "strong":
            out.append("<strong>%s</strong>" % _ticks(s[1]))
        elif s[0] == "em":
            out.append("<em>%s</em>" % _ticks(s[1]))
        elif s[0] == "kind":
            out.append('<span class="kind">(%s)</span>' % _esc(s[1]))
        elif s[0] == "status":
            out.append('<span class="status %s">%s</span>'
                       % (_esc(s[1]), _esc("—" if s[1] is None else s[1])))
        elif s[0] == "link":
            out.append('<a%s href="#%s">%s</a>' % (_cls((away or {}).get(s[2])), _esc(s[2]),
                                                   _esc(s[1])))
        elif s[0] == "key":
            out.append('<span class="key %s" aria-hidden="true"></span>' % _esc(s[1]))
    return "".join(out)


def _hidden(levels):
    """The classes that hide an element from each reading level it is not for (RUX-09)."""
    if levels is None:
        return ""
    return " ".join("not-%s" % lv.lower() for lv in ("MANAGEMENT", "ADMINISTRATOR", "AUDITOR")
                    if lv not in levels)


def _cls(*names):
    names = [n for n in names if n]
    return ' class="%s"' % _esc(" ".join(names)) if names else ""


def _html_block(block, away=None, repeat=False):
    """`repeat`: print leaves this paragraph out, since the same words are printed before it."""
    kind = block[0]
    if kind == "h3":
        return "<h3>%s</h3>\n" % _esc(block[1])
    if kind == "p":
        text = _html_spans(block[1], away)
        if block[2] == "quote":
            return "<blockquote><p>%s</p></blockquote>\n" % text
        cls = _cls(block[2] if block[2] in ("note", "ref", "notice", "alert") else None,
                   "repeat" if repeat else None)
        return "<p%s>%s</p>\n" % (cls, text)
    if kind == "list":
        return "<ul>\n%s</ul>\n" % "".join("<li>%s</li>\n" % _html_spans(i, away) for i in block[1])
    if kind == "bar":
        # Proportions by flex-grow from the counts: no percentage is computed (RUX-12).
        return '<div class="bar" aria-hidden="true">%s</div>\n' % "".join(
            '<span class="%s" style="flex-grow:%d"></span>' % (_esc(s), int(n))
            for s, n in block[1] if n)
    if kind == "card":
        levels = block[3] or {}
        rows = "".join('<tr%s><th scope="row">%s</th><td>%s</td></tr>\n'
                       % (_cls(_hidden(levels.get(part))), _esc(label),
                          _html_spans(_spans(value), away))
                       for part, label, value in block[2])
        # The five answers of the Overview are rows of the item's card in the work list, which each
        # level that prints this page prints too: paper has them once.
        return ('<details class="card%s"%s>\n<summary><h3>%s</h3></summary>\n<div class="scroll">\n'
                "<table>\n<tbody>\n%s</tbody>\n</table>\n</div>\n</details>\n"
                % (" repeat" if block[3] is None else "", " open" if block[4] else "",
                   _esc(block[1]), rows))
    header, rows = block[1], block[2]
    style = block[3] if len(block) > 3 else None
    # A table with a header scrolls sideways on a small screen; a label and value pair stacks.
    out = ['<div class="scroll%s">\n<table%s>\n' % (" wide" if header else "" if style else " kv",
                                                   _cls(style))]
    if header:
        out.append("<thead><tr>%s</tr></thead>\n" % "".join(
            '<th scope="col">%s</th>' % _html_spans(_spans(c)) for c in header))
    out.append("<tbody>\n")
    for row in rows:
        cells = [_html_spans(_spans(c), away) for c in row]
        if header is None and cells:
            out.append('<tr><th scope="row">%s</th>%s</tr>\n'
                       % (cells[0], "".join("<td>%s</td>" % c for c in cells[1:])))
        elif style == "results":
            # On a small screen each row is a block and each value carries its column's name.
            out.append("<tr>%s</tr>\n" % "".join(
                '<td data-label="%s">%s</td>' % (_esc(h), c) for h, c in zip(header, cells)))
        else:
            out.append("<tr>%s</tr>\n" % "".join("<td>%s</td>" % c for c in cells))
    out.append("</tbody>\n</table>\n</div>\n")
    return "".join(out)


LEVEL_WORDS = (("management", "Management"), ("administrator", "Administrator"),
               ("auditor", "Auditor"))


def _img(text, alt):
    """The one image form a report has: an embedded, checked PNG (logo.py)."""
    return '<img src="%s" alt="%s">' % (logo.source(text), _esc(alt))


def _packaged_img(name):
    text = logo.packaged(name)
    return _img(text, "ISEDRAF") if text else "ISEDRAF"


def _cover(report):
    """The printed cover (hidden on screen): the logos, what was assessed, and the identifiers. At
    the Management level only its logos and title are printed, as the head of the first sheet."""
    out = ['<div class="cover">\n<p class="print-logo">%s</p>\n' % _packaged_img(logo.HEADER)]
    mark = (report.get("assessment") or {}).get("logo")
    if mark:
        out.append('<p class="org-logo">%s</p>\n' % _img(mark["png_base64"], "Organization logo"))
    out.append('<p class="doc-title">%s</p>\n<dl>\n' % _esc(layout.TITLE))
    level = "".join('<span class="%s">%s</span>' % (_hidden([lid.upper()]), word)
                    for lid, word in LEVEL_WORDS)
    rows = [(_esc(label), _html_spans(_spans(value))) for label, value in layout.cover(report)]
    for label, value in rows + [("Reading level", level)]:
        out.append("<dt>%s</dt><dd>%s</dd>\n" % (label, value))
    return "".join(out) + "</dl>\n</div>\n"


def _brief(report):
    """The printed Management report (hidden on screen and at the other levels): brief.py's four
    groups on their sheets, under the logos and the title of the cover. Every sheet names the
    states of the print header itself too, for a browser that does not print page headers."""
    states = layout.print_states(report)
    out = ['<div class="brief">\n<div class="sheet">\n']
    out += ['<div class="alert">%s</div>\n' % _html_spans(spans)
            for spans in layout.page_alerts(report)]
    for i, (title, blocks, new_sheet) in enumerate(brief.groups(report)):
        if i and new_sheet:
            out.append('</div>\n<div class="sheet">\n%s' % (
                '<div class="alert"><strong>%s</strong></div>\n' % _esc(" · ".join(states))
                if states else ""))
        out.append('<h1 class="group">%d. %s</h1>\n' % (i + 1, _esc(title)))
        out += [_html_block(block) for block in blocks]
    return "".join(out) + "</div>\n</div>\n"


def _away(doc):
    """{page or section id: classes of the levels that do not show it}."""
    out = {}
    for page, sections in doc:
        out["page-%s" % page["id"]] = _away_classes(page["levels"])
        for section, _title, _blocks in sections:
            out[section["id"]] = _away_classes([lv for lv in page["levels"]
                                                if lv in section.get("levels", page["levels"])])
    return out


def _away_classes(levels):
    return _hidden(levels).replace("not-", "away-")


def to_html(report):
    """The report as one static page: a menu with the reading levels, then the pages in order.
    Navigation, levels, fold-outs, dark mode and print are CSS."""
    doc = layout.document(report)
    away = _away(doc)
    alerts = "".join('<div class="alert">%s</div>\n' % _html_spans(spans, away)
                     for spans in layout.page_alerts(report))
    if alerts:
        alerts = '<div class="page-alert" role="note">\n%s</div>\n' % alerts
    out = []
    w = out.append
    w('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
      'style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\'">\n'
      '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
      '<title>%s</title>\n<style>%s%s</style>\n</head>\n<body>\n'
      % (_esc(layout.TITLE), _STYLE, _navigation_style() + _print_header(report)))
    for lid, word in LEVEL_WORDS:
        w('<input type="radio" class="level" name="level" id="level-%s" aria-label="%s"%s>\n'
          % (lid, word, " checked" if lid == "auditor" else ""))
    w('<nav class="menu" aria-label="Report pages">\n<p class="brand">%s</p>\n<ol>\n'
      % _packaged_img(logo.SIDEBAR))
    for page, _sections in doc:
        w('<li%s><a href="#page-%s">%s</a></li>\n' % (_cls(_hidden(page.get("levels"))),
                                                    _esc(page["id"]), _esc(page["title"])))
    w('</ol>\n<div class="levels"><p class="nav-label">Reading level</p>\n')
    for lid, word in LEVEL_WORDS:
        w('<label for="level-%s">%s</label>\n' % (lid, word))
    w('</div>\n<div class="nav-foot"><p>Print / Save PDF<br>Ctrl + P · ⌘ + P</p>\n'
      "<p>A reading level changes what is shown and printed. The file always holds the whole "
      "report.</p></div>\n</nav>\n<main>\n")
    scope = report.get("scope") or {}
    w('<p class="topbar"><strong>%s</strong> · %s · %s</p>\n%s'
      % (_esc((report.get("target") or {}).get("hostname") or "host not recorded"),
         _esc(scope.get("route")), _esc(scope.get("privilege_level")),
         _cover(report) + _brief(report)))
    for page, sections in doc:
        w('<section%s id="page-%s">\n<h1>%s</h1>\n'
          % (_cls("page", _hidden(page.get("levels"))), _esc(page["id"]), _esc(page["title"])))
        w(alerts)
        said = []           # the paragraphs of the sections before this one, on this page
        for section, title, blocks in sections:
            w('<section%s id="%s">\n<h2>%s</h2>\n'
              % (_cls("part", _hidden(section.get("levels"))), _esc(section["id"]), _esc(title)))
            if section.get("fold"):
                w('<details class="fold">\n<summary>Show the detail</summary>\n')
            for block in blocks:
                w(_html_block(block, away, section["id"].startswith("pack-") and block in said))
            said += [block for block in blocks if block[0] == "p"]
            if section.get("fold"):
                w("</details>\n")
            w("</section>\n")
        w("</section>\n")
    w("</main>\n</body>\n</html>\n")
    return "".join(out)
