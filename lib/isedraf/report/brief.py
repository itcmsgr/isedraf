# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The printed Management report: four sheets, chosen from the finished report model.
# Implements: REC-005, SCOPE-063, OUT-013
#
# The Management level on paper is one short document, not the pages of the screen one after
# another. It holds nothing of its own: each figure, state and sentence is the model's or
# layout.py's. A text is cut at a fixed length and then carries the word (cut). A list has a fixed
# limit of rows, and fewer when an estimate of the printed height says that its sheet would not
# hold them; the line below it says how many rows are left out and where all of them are.
# Something the report does not have (a comparison, a baseline, a framework view, an evaluation)
# is said in words. render.py prints this at the Management level only; Markdown, JSON, CSV and
# the workbook do not have it.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The printed Management report: [(title, [block])], in the block forms of layout.py."""
from .. import recordingtext
from ..shared import text as prose
from . import layout, views
from .layout import code, fig, para, status, strong
from .views import resolve

TITLES = ("Executive summary and material findings", "Security changes and audit visibility",
          "Framework relations and limits of the evidence", "Actions and next steps")

# The rows of the lists that can be long, from the most to the least that a sheet shows: the first
# choice that the sheet holds is printed. The rest is counted.
SUMMARY_ROWS = ((3, 6), (3, 5), (3, 4), (3, 3), (3, 2), (2, 2), (2, 1), (1, 1), (1, 0), (1, 0, True))
CHANGE_ROWS = ((8, 2), (6, 2), (5, 2), (4, 2), (3, 1), (2, 1), (1, 1), (1, 0))
EVIDENCE_ROWS = ((10, 8), (10, 6), (10, 5), (10, 4), (10, 3), (10, 2), (8, 1), (8, 0))
ACTION_ROWS = tuple((n,) for n in range(16, 0, -1))
NAMES, COVERAGE, RESULTS = 3, 3, 4
# Characters shown of a text that a host or a person can make long.
REASON, SHORT, VALUE, LEVEL = 150, 100, 60, 75
# Assessment details that a crowded first sheet names without their values.
OPTIONAL_DETAILS = ("Role", "Email", "Engagement", "Reference", "Notes")
CUT = " ... (cut)"

# Where the whole list or text is, as page and section of the report on screen.
PRIORITIES = "Overview, Priorities"
RUNS = "Baseline & Changes, Changes since the previous run"
BASELINE = "Baseline & Changes, Baseline comparison"
SUBSYSTEM = "Audit & Visibility, Audit subsystem"
RECORDS = "Audit & Visibility, What this host records"
INCOMPLETE = "Audit & Visibility, Incomplete areas and Full Audit coverage"
LIMITS = "Audit & Visibility, Evidence limitations"
WORK = "Administrator, Work list"

ABOUT = ("This is the short printed report for management; the pages named here are in the HTML "
         "report, at the reading level Administrator or Auditor.")
FRAMEWORK_COUNTS = ("Each count stands on its own and says what a pack can show of one host, not what "
                    "this run found. The counts are never added together. They are not a compliance "
                    "result, not a coverage and not a score.")
BASELINE_FRAMING = ("Approved means accepted, not secure. A changed part needs review; it is not a "
                    "regression or an improvement by itself.")

# The figures of layout.py's tiles that belong to the first sheet; the others have their own.
SUMMARY = ("Criterion results", "Evidence collection", "Evidence integrity", "Approved baseline",
           "Comparison with an earlier run", "Items that need attention")
# Rows of the cover that the first sheet says in its figures, or the last one as identifiers.
IDENTIFIERS = ("Evaluation", "Report ID", "Content digest")
SAID_ELSEWHERE = IDENTIFIERS + ("Evidence collection", "Stored evidence", "Displayed evaluation",
                                "Coverage")


def cut(text, most):
    """`text`, or its beginning with the mark that says so. `_rest` says where all of it is."""
    if not isinstance(text, str) or len(text) <= most:
        return text
    head = text[:most].rsplit(" ", 1)[0]
    if head.count("`") % 2:                       # not in the middle of a code word
        head = head.rsplit("`", 1)[0]
    return prose.clause(head) + CUT


def plain(spans):
    """The words of a cell, without their form."""
    if not isinstance(spans, (list, tuple)):
        return "%s" % (spans,)
    if isinstance(spans, tuple):
        spans = [spans]
    return "".join("%s" % (s,) if not isinstance(s, tuple) else
                   ("(%s)" if s[0] == "kind" else "%s") % (s[1],) for s in spans)


def _marked(block):
    """Whether a text of a table was cut."""
    return any(CUT in plain(cell) for row in block[2] for cell in row)


def _rest(total, most, where, *tables):
    """What a list leaves out: how many rows, and where they and the texts that were cut are."""
    more, marked = total > most, any(_marked(t) for t in tables)
    if not more and not marked:
        return []
    texts = "the texts marked (cut)"
    return [para(strong("%d more" % (total - most)), " not printed here%s. In full: %s."
                 % (", and %s" % texts if marked else "", where)) if more else
            para("%s in full: %s." % (texts[0].upper() + texts[1:], where))]


# --- the height of a sheet, in lines of its text ---------------------------------------------
# An estimate, made a little too high: a renderer has no measure of a font. SHEET is what an A4 sheet
# of the brief holds; ACROSS is the number of characters across it.
# Two lines are kept free for a browser with other fonts.
SHEET, ACROSS = 63, 122
MASTHEAD, HEADING, STATES = 5, 2.6, 2.8
SHARES = {"actions": (26, 13, 34, 27), "material": (30, 70)}


def _wrapped(text, across):
    return max(1, -(-len(text) // max(int(across), 1)))


def _size(cell):
    """The characters a cell takes; a status has a frame around it."""
    marks = cell if isinstance(cell, list) else [cell]
    return plain(cell) + "    " * sum(1 for s in marks if isinstance(s, tuple) and s[0] == "status")


def _table_height(block):
    header, rows = block[1], block[2]
    style = block[3] if len(block) > 3 else None
    cells = [[_size(c) for c in row] for row in rows]
    if style == "identity":
        lines = [1.2 + _wrapped(value, 25) for _label, value in cells]
        return sum(max(lines[i:i + 4]) for i in range(0, len(lines), 4))
    if style == "tiles":
        lines = [2.8 + 1.4 * _wrapped(value, 26) + _wrapped(detail, 40)
                 for _label, value, detail in cells]
        return sum(max(lines[i:i + 3]) for i in range(0, len(lines), 3))
    if style in SHARES:
        shares = SHARES[style]
    else:
        # A browser gives each column a share by its longest cell.
        every = cells + ([[_size(c) for c in header]] if header else [])
        shares = [max(len(row[i]) for row in every) + 2 for i in range(len(every[0]))]
    narrow = 2 if style == "actions" else 0     # words break early in narrow columns
    whole = float(sum(shares)) if style in SHARES else max(float(sum(shares)), ACROSS)
    return (1.6 if header else 0) + 0.7 + sum(
        0.42 + 0.95 * max(_wrapped(c, ACROSS * share / whole - narrow) for c, share in zip(row, shares))
        for row in cells)


def height(blocks):
    """The estimated height of blocks on a sheet, in lines."""
    lines = 0
    for block in blocks:
        if block[0] == "h3":
            lines += 2.2
        elif block[0] == "p":
            framed = block[2] in ("notice", "alert")
            lines += _wrapped(plain(block[1]), 100 if framed else ACROSS) + (1.6 if framed else 0.3)
        elif block[0] == "list":
            lines += 0.5 + sum(_wrapped(plain(item), ACROSS - 5) for item in block[1])
        else:
            lines += _table_height(block)
    return lines


def _fitted(m, sheet, choices, room):
    """The blocks of a sheet with the most rows that `room` holds."""
    for rows in choices:
        blocks = sheet(m, *rows)
        if height(blocks) <= room:
            break
    return blocks


def _listed(texts, most):
    """A list in one sentence, with the number of those left out."""
    return "; ".join(texts[:most]) + (
        "; and %d more" % (len(texts) - most) if len(texts) > most else "")


# --- sheet 1 ---------------------------------------------------------------------------------

def _kind(m, item):
    severity = None
    if item["subject_ref"].startswith("criteria.items."):
        found = resolve(m, resolve(m, item["subject_ref"])["result_ref"])
        severity = found.get("finding_severity")
    return [status(item["kind"])] + ([" %s" % severity] if severity else [])


def _findings(m, first, most):
    """The priorities; `first` is the table above them, whose recorded text is there in full too."""
    refs = (m.get("priorities") or {}).get("items") or []
    if not refs:
        return []
    if not most:
        return _rest(len(refs), 0, PRIORITIES)
    rows = []
    for ref in refs[:most]:
        item = resolve(m, ref)
        rows.append([layout.subject(m, item["subject_ref"]), _kind(m, item),
                     cut(layout._recorded(m, item), SHORT)])
    table = ("table", ["Item", "Kind", "What was recorded"], rows)
    return [("h3", "Material findings, in the order of the work list"), table
            ] + _rest(len(refs), most, PRIORITIES, table, first)


def summary(m, material, findings, crowded=False):
    """Who and what was assessed, the notices, what became worse, the figures, the findings.
    `crowded`: the last choice, with shorter texts and without the optional details."""
    declared = set(words for _key, words in layout.ASSESSMENT_LABELS)
    cover = [(label, cut("%s" % (value,), SHORT if label == "Notes" else VALUE)
              if label in declared else value) for label, value in layout.cover(m)]
    absent = [label for label, _value in cover if crowded and label in OPTIONAL_DETAILS]
    cover = [row for row in cover if row[0] not in absent]
    shown = [["%s" % label, value] for label, value in cover
             if label not in SAID_ELSEWHERE + ("Notes",)] + [["Reading level", "Management"]]
    where = [" In full: Overview, Assessment."] if any(
        CUT in plain(value) for _label, value in cover) else []
    if absent:
        where = ["Not printed here: %s. In full: Overview, Assessment." % ", ".join(absent)]
    notes = [para("Notes: %s" % value, *where) for label, value in cover if label == "Notes"]
    first = layout.material(m, material, NAMES, lambda text: cut(text, VALUE if crowded else REASON))
    return ([("table", None, shown, "identity")]
            + (notes or [para(*where)] * len(where)) + layout._notices(m)
            + [first, ("table", None, [row for row in layout._tiles(m) if row[0] in SUMMARY], "tiles")]
            + _findings(m, first, findings)
            + [para(layout.NO_SCORE, layout.link("Figure kinds", "kc-figure-kinds"), ").")])


# --- sheet 2 ---------------------------------------------------------------------------------

def _counts(m, cmp_):
    out = []
    for key, words in (("host_changes", "host changes"), ("coverage_changes", "coverage changes"),
                       ("result_changes", "result changes"),
                       ("persistent_findings", "findings in both runs"),
                       ("findings_worsened", "worsened"), ("findings_improved", "improved"),
                       ("findings_changed", "changed in extent"),
                       ("parts_not_comparable", "parts not comparable")):
        if key in cmp_["counts"]:
            out += ([" · "] if out else []) + ["%s: " % words] + fig(
                m, "run_comparison.counts.%s" % key)
    return para(*out)


def _since_run(m, most):
    cmp_ = m.get("run_comparison") or {"status": "NOT_SHOWN",
                                       "reason": "no comparison in this report"}
    blocks = [("h3", "Changes since the earlier run")]
    left_out = False
    if cmp_["status"] != "COMPARED":
        blocks.append(para("Not compared: %s Nothing is known of what changed between two runs."
                           % prose.sentence(cmp_.get("reason") or "no reason recorded")))
    else:
        blocks += [para(layout.RUN_FRAMING, style="note"),
                   para("Compared with ", code(cmp_["from"]["snapshot_id"]), ", collected ",
                        layout.dash(cmp_["from"]["collected_at"]), "."), _counts(m, cmp_)]
        host = cmp_["host_changes"]
        if host:
            table = ("table", ["Part", "Change", "Entity", "Before → now"],
                     [[r["part"], r["change"], code(cut(r["entity"], VALUE)),
                       cut(plain(layout._change_text(r)), SHORT)] for r in host[:most]])
            blocks.append(table)
            if len(host) > most:
                blocks.append(para(strong("%d more" % (len(host) - most)),
                                   " host changes are not printed here."))
            left_out = len(host) > most or _marked(table)
        coverage = ["%s %s, %s → %s" % (r["part"], r["change"], r["old_status"], r["new_status"])
                    for r in cmp_["coverage_changes"]]
        if coverage:
            blocks.append(para(strong("Coverage: "), "%s." % _listed(coverage, COVERAGE)))
            left_out = left_out or len(coverage) > COVERAGE
        results = cmp_["results"]
        if results["status"] != "COMPARED":
            blocks.append(para(strong("Criterion results"), " were not compared: %s"
                               % prose.sentence(results["reason"])))
        elif results["changes"]:
            blocks.append(para(strong("Results: "), "%s." % _listed(
                ["%s %s, %s → %s" % (r["criterion_id"], r["category"], layout.dash(r["old_result"]),
                                     layout.dash(r["new_result"])) for r in results["changes"]],
                RESULTS)))
            left_out = left_out or len(results["changes"]) > RESULTS
    skipped = {}
    for s in cmp_.get("skipped") or []:
        skipped[s["reason"]] = skipped.get(s["reason"], 0) + 1
    if skipped:
        blocks.append(para(strong("Earlier runs passed over: "), "%s." % ", ".join(
            "%d %s" % (n, reason) for reason, n in sorted(skipped.items()))))
    more, past = ["All of it: %s." % RUNS] if left_out or skipped else [], m.get("history") or {}
    if past.get("status") == "SHOWN":
        more.append("The history on the page Baseline & Changes lists %d of %d committed runs."
                    % (past["shown"], past["total"]))
    return blocks + ([para(" ".join(more))] if more else [])


def _since_baseline(m):
    cmp_ = m.get("baseline_comparison") or {"status": "NOT_EVALUATED",
                                            "reason": "no comparison in this report"}
    blocks, state = [("h3", "Changes since the approved baseline")], cmp_.get("status")
    if state == "NO_BASELINE":
        blocks.append(para("No approved baseline: nothing was compared."))
        if cmp_.get("unledgered_revision"):
            blocks.append(para("%s exists without its ledger record (an interrupted approval) and "
                               "was not used." % cmp_["unledgered_revision"]))
        return blocks
    if state not in ("COMPARED", "NOT_COMPARED"):
        return blocks + [para("Not shown: %s" % prose.sentence(cmp_.get("reason")
                                                             or "no reason recorded"))]
    blocks += [para("Baseline ", code(cmp_.get("baseline_revision")), ", approved from ",
                    code(cmp_.get("approved_snapshot_id")), ": ", status(state), ". ",
                    BASELINE_FRAMING)]
    if cmp_.get("reason"):
        blocks.append(para(prose.sentence(cmp_["reason"])))
    groups = {}
    for name, category in layout.section_categories(m):
        groups.setdefault(category, []).append(name)
    for category in sorted(groups):
        blocks.append(para(status(category), " %d: %s." % (len(groups[category]),
                                                           ", ".join(groups[category]))))
    apart = [r["section"] for r in cmp_.get("not_tracked") or []]
    if apart:
        blocks.append(para("Not tracked by this baseline: %s. The reasons: %s."
                           % (", ".join(apart), BASELINE)))
    return blocks


def _audit(m):
    levels = (m.get("audit_visibility") or {}).get("levels") or []
    if not levels:
        return [("h3", "Audit visibility"), para("Audit levels: %s." % layout.MISSING)]
    table = ("table", ["Level", "Status", "Reason"],
             [[layout.LEVEL_NAMES[lv["level"]], status(lv["status"]),
               cut(prose.recorded(layout._audit_level_reason(m, lv)) or "—", LEVEL)]
              for lv in levels], "labels")
    return [("h3", "Audit visibility"), table] + _rest(0, 0, SUBSYSTEM, table)


def _recording(m):
    block, blocks = m.get("recording"), [("h3", "What this host records")]
    if not block:
        return blocks + [para("Recording of security events: %s." % layout.MISSING)]
    blocks.append(para("Audit log window: %s. An answer here is not a criterion result."
                       % recordingtext.window_text(block["window"])))
    answers = {}
    for c in block["classes"]:
        answers.setdefault(c["answer_text"], []).append(c["title"])
    blocks.append(("table", ["Answer", "Events"],
                   [[strong(answer), ", ".join(titles)] for answer, titles in answers.items()],
                   "labels"))
    parts, health = {}, []
    for part in block["health"]:
        parts.setdefault(part["status"], []).append(part["title"])
    for state, titles in parts.items():
        health += [" ", status(state), " %s." % ", ".join(titles)]
    return blocks + [para("Operational health:", *health),
                     para("The configuration, the times and the limits of each answer: %s." % RECORDS)]


def _observations(m, most):
    seen = layout._group(m).get("observations") or {}
    if seen.get("count") is None:
        return [para("Operational observations: %s." % layout.MISSING)]
    if not seen["count"]:
        return [para("Operational observations: none was recorded in what this run read.")]
    items = [resolve(m, ref) for ref in seen["items"]]
    if not most:
        return [para("Operational observations: %d. In full: %s." % (len(items), WORK))]
    table = ("table", ["Operational observation", "What was observed"],
             [[strong(layout.dash(x.get("title"))), cut(layout.dash(x.get("observed")), SHORT)]
              for x in items[:most]])
    return [table, para("An operational observation changes no result and no severity.")
            ] + _rest(len(items), most, WORK, table)


def changes(m, host_changes, observations):
    """What changed since the earlier run and since the baseline, and what the host records."""
    return (_since_run(m, host_changes) + _since_baseline(m) + _audit(m)
            + _observations(m, observations) + _recording(m))


# --- sheet 3 ---------------------------------------------------------------------------------

def _frameworks(m, most):
    fw = m.get("frameworks") or {}
    packs, blocks = fw.get("packs") or [], [("h3", "Framework relations")]
    if not packs:
        return blocks + [para("Not shown: %s" % prose.sentence(fw.get("reason")
                                                             or layout.MISSING))]
    kinds = []
    for p in packs:
        kinds += [r["relationship"] for r in p["relationships"] if r["relationship"] not in kinds]
    rows = []
    for i, p in enumerate(packs[:most]):
        at = dict((r["relationship"], j) for j, r in enumerate(p["relationships"]))
        rows.append(["%s, %s" % (p["name"], p["version"])]
                    + [fig(m, "frameworks.packs.%d.relationships.%d.count" % (i, at[k]))
                       if k in at else "—" for k in kinds])
    return (blocks + [("table", ["Framework"] + [[status(k)] for k in kinds], rows)]
            + _rest(len(packs), most, "Frameworks, Framework views")
            + [para(strong(FRAMEWORK_COUNTS)), para(fw.get("notice"), style="note")])


def _limits(m, most):
    found = layout._group(m).get("limits") or {}
    rows, areas = layout._limit_rows(m), len(found.get("areas") or [])
    rest = rows[areas + len(found.get("audit_levels") or []):]
    items, by_section = (m.get("evidence_limitations") or {}).get("items") or [], {}
    for i in views.limitation_indexes(m):
        name = layout.dash(items[i].get("section"))
        by_section[name] = by_section.get(name, 0) + 1
    if by_section:                          # said by area below, with the same total
        rest = [row for row in rest if row[0] != layout.ATTENTION["EVIDENCE_LIMITATIONS"][0]]
    blocks = [("h3", "What this run did not establish")]
    shown = [[row[0], row[1], cut(row[2], SHORT)] for row in rows[:min(areas, most)] + rest]
    if shown:
        table = ("table", ["Limit", "State", "What was not established"], shown)
        blocks += [table] + _rest(areas, most, INCOMPLETE, table)
    elif not by_section and not found.get("audit_levels"):
        blocks.append(para("No limit of an audited area or criterion is recorded."))
    if not m.get("audit_sections"):
        blocks.append(para("No audit sections in this report."))
    if by_section:
        blocks.append(para("Recorded evidence limitations: ", *(
            fig(m, "posture.completeness.evidence_limitations") + [". By area: %s. Each source and "
            "reason: %s." % (", ".join("%s %d" % x for x in by_section.items()), LIMITS)])))
    if layout._data(m, "time").get("synchronized") is False:
        blocks.append(para(strong("CLOCK_UNSYNCHRONIZED."), " Event times observed on this host "
                           "carry no ordering guarantee."))
    more = ["The levels of the audit subsystem that were not collected are on sheet 2."
            ] if found.get("audit_levels") else []
    if m.get("limitations"):
        more.append("%d limitations of the method and of this run: Technical & Evidence, "
                    "Limitations." % len(m["limitations"]))
    return blocks + ([para(" ".join(more))] if more else [])


def evidence(m, packs, areas):
    """The relations to frameworks, what was not established, and what was verified."""
    return _frameworks(m, packs) + _limits(m, areas) + [("h3", "What was verified")] + \
        layout._verification_scope(m)


# --- sheet 4 ---------------------------------------------------------------------------------

def _first_step(item):
    """The first next step of an item's guidance, from the knowledge base."""
    guidance = item.get("guidance") or {}
    if guidance.get("status") != "AVAILABLE":
        return "no written guidance for this item"
    return guidance.get("verify_next") or (guidance.get("action_prerequisites") or ["—"])[0]


def _actions(m, most):
    work = m.get("worklist") or {}
    failed = [work["items"][k] for k in work.get("order") or [] if work["items"][k]["kind"] == "FAIL"]
    blocks = [("h3", "Failed criteria")]
    if ((m.get("posture") or {}).get("results") or {}).get("total") is None:
        return blocks + [para("Not known: the criteria were not evaluated in this report, so no "
                              "action follows from a criterion.")]
    if not failed:
        return blocks + [para("No criterion failed in this run. A criterion that was not evaluated "
                              "is neither passed nor failed.")]
    rows = []
    for item in failed[:most]:
        role = (item.get("guidance") or {}).get("suggested_role")
        since = layout._since(m, item, NAMES) or (
            "A finding in both runs; its extent is not recorded." if item.get("since_ref")
            else "not compared")
        rows.append([layout.subject(m, item["subject_ref"]),
                     role.replace("_", " ").lower() if role else "not recorded",
                     cut(_first_step(item), REASON), cut(since, SHORT)])
    table = ("table", ["Criterion", "Suggested role", "First next step", "Since the earlier run"],
             rows, "actions")
    others = [layout.subject(m, item["subject_ref"]).split(" ")[0] for item in failed[most:]]
    return (blocks + [table] + _rest(len(failed), most, WORK, table)
            + ([para("The others: %s." % ", ".join(others))] if others else []))


def _decisions(m):
    """[category, count, what to check next] of the items that are not a failed criterion."""
    rows = []
    for path, cat in layout._categories(m):
        if cat["count"] and cat["category"] != "FAILED_CRITERIA" and cat["category"] in \
                layout.CHECK_NEXT:
            words, count, _meaning, check, _where = layout._count_row(m, path, cat)
            rows.append([words, count, check])
    return rows


def actions(m, failed):
    """One row for each failed criterion, the other decisions, the suggested next steps, and the
    identifiers of the run and of this report."""
    ids = []
    for label, value in layout.cover(m):
        if label in IDENTIFIERS:
            ids += ([" · "] if ids else []) + [label + " ", value]
    others = _decisions(m)
    return (_actions(m, failed)
            + ([("h3", "Other items that ask for a decision or a look"),
                ("table", ["Category", "Count", "What to check next"], others)] if others else [])
            + [("h3", "Suggested next steps")] + layout._next_steps(m)
            + [para("Every item with its evidence and the commands to investigate it: %s. " % WORK,
                    ABOUT, style="note"), para(*ids, style="ref")])


def groups(m):
    """[(title, blocks, new sheet)]: the four groups of the printed Management report, in order. Each
    starts a sheet; only the last one follows the third on its sheet when both fit there."""
    room = SHEET - HEADING
    alerts = height([("p", spans, "alert") for spans in layout.page_alerts(m)])
    rest = room - (STATES if layout.print_states(m) else 0)
    sheets = (_fitted(m, summary, SUMMARY_ROWS, room - MASTHEAD - alerts),
              _fitted(m, changes, CHANGE_ROWS, rest), _fitted(m, evidence, EVIDENCE_ROWS, rest),
              _fitted(m, actions, ACTION_ROWS, rest))
    joined = height(sheets[2]) + HEADING + 2 + height(sheets[3]) <= rest
    return [(title, blocks, i < 3 or not joined)
            for i, (title, blocks) in enumerate(zip(TITLES, sheets))]
