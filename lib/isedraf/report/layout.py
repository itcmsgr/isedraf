# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: One document per report - pages, sections, tables, paragraphs - that every format writes.
# Implements: REC-005, SCOPE-063, OUT-013, D-129
#
# Markdown and HTML used to be written by two functions that each chose what to show, and
# they drifted: the HTML left out the state hashes of a changed section, the Markdown left out
# each area's facts. Here the content is decided once, as a neutral document built from the
# model's `pages` block, and render.py only writes it as Markdown or as HTML. Nothing here
# counts or ranks evidence: the counts are the model's (views.py); this module words them.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The report document: [(page, [(section, [block])])], format-neutral.

Blocks: ("table", header or None, rows), ("p", spans, style), ("list", [spans]), ("h3", text).
A span is a plain string (backticks mark code, as in the recorded text), or ("code", text),
("strong", text), ("em", text), ("status", value), ("link", text, section id) or ("key", STATUS),
the colour key of a bar beside its count, which Markdown leaves out.
"""
from .. import recordingtext
from ..compare import evolution, loss
from ..shared import text as prose
from . import framework_page, knowledge, overview, run_summary
from . import views
from .views import RESULTS, resolve

TITLE = "ISEDRAF System Assurance Report"

ASSESSMENT_LABELS = (
    ("report_title", "Report title"), ("prepared_by", "Prepared by"), ("role", "Role"),
    ("organization", "Organization"), ("email", "Email"), ("customer", "Customer"),
    ("engagement", "Engagement"), ("reference", "Reference"), ("notes", "Notes"),
)

INTERPRETER_NOT_RECORDED = "not recorded (the run was written before ISEDRAF recorded it)"

UNPRIVILEGED_NOTE = ("This run had no elevated privilege. Facts that need it were NOT_TESTED. "
                     "NOT_TESTED does not mean those controls passed; it means they were not "
                     "observed.")
DEV_NOTE = "Development evidence (DEV): not production evidence."
IMPORTED_ALERT = ("IMPORTED evidence: collected on the host by an offline script or a person, not "
                  "by ISEDRAF itself. The collection time is what that host stated. It can never "
                  "become a baseline.")

NATIVE_FRAMING = ("Native criterion results are separate from collection status. Each one "
                  "is the result of one ISEDRAF criterion over the evidence that criterion "
                  "names, and only that; it is not a verdict on the host. "
                  "`isedraf explain <criterion>` says what a result does not establish.")

COMPARISON_FRAMING = ("The comparison with the approved baseline, as the evaluation recorded it. "
                      "Approved means accepted, not secure. MODIFIED means a section's recorded "
                      "state differs from the approved one; it is REVIEW_REQUIRED, never a "
                      "regression or an improvement by itself. NOT_COMPARABLE is not a change.")
HOW_TO_APPROVE = ("`isedraf baseline approve <SDS-id>` approves a development (DEV) run; "
                  "`sudo isedraf baseline approve` approves the latest complete Full Audit run")


def code(text):
    return ("code", text)


def strong(text):
    return ("strong", text)


def em(text):
    return ("em", text)


def status(value):
    return ("status", value)


_badge = status   # for a function whose loop names a variable `status`


def link(text, target):
    return ("link", text, target)


def kind(word):
    """A figure-kind label (RUX-12): OBSERVED, DERIVED or UNKNOWN."""
    return ("kind", word)


def fig(m, path, text=None):
    """A number of the model with its kind; `text` is its formatted form (the number itself
    when None). A number that could not be established reads `not established`."""
    word = views.figure_kind(m, path)
    try:
        value = resolve(m, path)
    except KeyError:
        value = None
    shown = text if text is not None else ("not established" if value is None else value)
    return ["%s" % (shown,)] + ([" ", kind(word)] if word else [])


def kv(rows):
    return ("table", None, [[label, value] for label, value in rows])


def para(*spans, **style):
    return ("p", list(spans), style.get("style"))


def dash(value):
    return "—" if value in (None, "") else value


# --- wording helpers, shared with `isedraf evaluate` and the tests -------------------------

def _scalar(value):
    if isinstance(value, list):
        return "[" + "; ".join(observation_text(v) if isinstance(v, dict) else _scalar(v)
                               for v in value) + "]"
    return "none" if value is None else "%s" % (value,)


def observation_text(o):
    """One observation as text, whatever criterion made it: every field, in a fixed order.

    Observations differ per criterion (an account line, a UID shared by names, a Match
    declaration), so nothing here assumes one shape; a name with no decodable text is shown
    by its exact bytes. Used by the report and by `isedraf evaluate`."""
    if not isinstance(o, dict):
        return _scalar(o)
    fields = dict(o)
    if "name" in fields and fields["name"] is None and fields.get("name_bytes_hex"):
        fields["name"] = "hex:" + fields["name_bytes_hex"]
    fields.pop("name_bytes_hex", None)
    return ", ".join("%s=%s" % (k, _scalar(fields[k])) for k in sorted(fields))


def nullok_lines(block):
    """D-132 (3): the nullok observation beside ISE-ACCOUNT-002, as plain sentences."""
    if not block:
        return []
    head = "%s report observation (PAM, snapshot %s): " % (block.get("beside"),
                                                         block.get("snapshot_id"))
    state = block.get("status")
    if state == "OBSERVED":
        return [head + "pam_unix with nullok on an auth line in service %s (%s line %s)"
                % (x.get("service"), x.get("source_path"), x.get("source_line"))
                for x in block.get("lines") or []] + [block.get("note")]
    if state == "NOT_OBSERVED":
        return [head + "no auth line of pam_unix carries nullok in the PAM section"]
    if state == "NOT_ESTABLISHED":
        return [head + "no auth line of pam_unix carries nullok in what was read; the PAM "
                "section is %s, so a line in what was not read is not excluded"
                % block.get("pam_section_status")]
    return [head + "not collected; the PAM section is %s"
            % (block.get("pam_section_status") or "absent")]


def max_age_text(row):
    """One account's maximum password age: no limit, a number of days, or not collected."""
    if row.get("max_age") == "NO_LIMIT":
        return "no limit (%s)" % row.get("detail")
    if row.get("max_age") == "DAYS":
        return "%s days (%s)" % (row.get("max_days"), row.get("detail"))
    return "not collected (%s)" % row.get("detail")


def not_evaluated_lines(summary):
    """The NOT_EVALUATED results in two groups, as the model read them (v0.7 owner review)."""
    if not summary or not summary.get("count"):
        return []
    lines = ["%d of %d criteria are NOT_EVALUATED; not evaluated is never a pass or a failure."
             % (summary["count"], summary["of"])]
    if summary["needs_full_audit"]:
        lines.append("%d need a Full Audit (`sudo isedraf audit`), which this run was not: %s."
                     % (len(summary["needs_full_audit"]), ", ".join(summary["needs_full_audit"])))
    if summary["other"]:
        named = ", ".join("%s (%s)" % (o["criterion_id"], o["reason_code"])
                          for o in summary["other"])
        lines.append("%d not evaluated for the reason in its row: %s."
                     % (len(summary["other"]), named))
    return lines


def nss_lines(nss, criterion_id):
    """0.7.1: what NSS declares besides the identity files this criterion read."""
    return ((nss or {}).get("notes") or {}).get(criterion_id) or []


# --- page 1: Overview ------------------------------------------------------------------------

NO_SCORE = ("No score, percentage or saving is computed in this report. Every figure carries "
            "its kind: OBSERVED, DERIVED or UNKNOWN (see ")


def _platform_line(m):
    platform, machine = _data(m, "platform"), _data(m, "machine")
    virt = _tri(machine.get("virtualized"), ("virtual", "physical", "virtualization unknown"))
    if machine.get("hypervisor"):
        virt = "%s (%s)" % (virt, machine["hypervisor"])
    return " · ".join(x for x in (platform.get("pretty_name"), platform.get("architecture"),
                                  virt) if x)


def _modes(m):
    scope, ident = m.get("scope") or {}, m.get("identity_evidence") or {}
    words = [ident.get("run_mode"), scope.get("privilege_level"),
             ident.get("state_root_class") if scope.get("development_evidence") else None]
    out = []
    for word in [w for i, w in enumerate(words) if w and w not in words[:i]]:
        out += ([" "] if out else []) + [status(word)]
    return out or "—"


def _areas_line(m):
    areas = (m.get("posture") or {}).get("areas")
    if not areas:
        return ["no audit sections in this report"]
    out = []
    for i, g in enumerate(areas["groups"]):
        out += ([" · "] if i else []) + ["%d %s" % (g["count"], g["status"])]
    return out + [" ", kind(views.figure_kind(m, "posture.areas.total"))]


def _state(m, name):
    """The state of one line of the first page, as the model recorded it (overview.py); a model
    written before that block existed holds none, and that is said."""
    for row in (m.get("overview") or {}).get("lines") or []:
        if row["line"] == name:
            return row["state"] or NOT_RECORDED
    return NOT_RECORDED


NOT_RECORDED = "NOT_RECORDED"


def coverage_notice(m):
    """How much of the catalog this run evaluated and, beside it, how much evidence was
    collected: two facts, never one word for both and never a verdict."""
    posture = m.get("posture") or {}
    results, areas = posture.get("results") or {}, posture.get("areas")
    total, done = results.get("total"), results.get("evaluated")
    if total is None:
        first = "No evaluation is shown: no criterion result can be read from this report."
    else:
        first = "%d of %d native criteria evaluated." % (done, total)
        if done != total:
            first += " A criterion that was not evaluated is neither passed nor failed."
    counts = " (%s)" % ", ".join("%d %s" % (g["count"], g["status"])
                                 for g in areas["groups"]) if areas else ""
    return "%s Evidence collection: %s%s." % (first, _state(m, "EVIDENCE_COLLECTION"), counts)


INTEGRITY_NOTICE = {
    "evidence_state": "The stored evidence does NOT verify. No result here is supported until the "
                      "verification problems are explained.",
    "evaluation_state": "The stored evaluation does NOT verify, so its results are not shown."}


def page_alerts(m):
    """What every page says first when a check failed: a reader can open any page directly, or
    be given one printed sheet, and must not read a result there without it."""
    checks = (m.get("posture") or {}).get("verification") or {}
    first = []
    package = m.get("export")
    if package:                                     # D-136: said before anything else
        first.append([strong("%s (%s)" % (package["label"], package["kind"]))]
                     + ([" " + ". ".join(package["reasons"]) + "."] if package["reasons"] else [])
                     + [" " + s for s in package["statements"]])
    if (m.get("identity_evidence") or {}).get("import_provenance"):
        first.append([strong(IMPORTED_ALERT)])
    return first + [[strong(INTEGRITY_NOTICE[key]), " ", link("What was verified", "verification-scope")]
            for key in ("evidence_state", "evaluation_state")
            if checks.get(key) == views.DOES_NOT_VERIFY]


# The words of the header on every printed sheet, one for each state that can apply.
VERIFICATION_FAILED = "VERIFICATION FAILED - see What was verified"
IMPORTED_SHEET = "IMPORTED EVIDENCE"


def print_states(m):
    """The states every printed sheet carries, each decided on its own; none when none applies.
    NOT_VERIFIED is neither failed nor verified, and a report that verifies needs no header."""
    checks = (m.get("posture") or {}).get("verification") or {}
    package, out = m.get("export"), []
    if views.DOES_NOT_VERIFY in (checks.get("evidence_state"), checks.get("evaluation_state")):
        out.append(VERIFICATION_FAILED)
    if package:
        restricted = package.get("kind") == "RESTRICTED"
        out.append(("RESTRICTED REPORT" if restricted else "SANITIZED REPORT")
                   + ("" if restricted and package.get("label") == "EVIDENCE"
                      else " - NOT EVIDENCE"))
    if (m.get("identity_evidence") or {}).get("import_provenance"):
        out.append(IMPORTED_SHEET)
    return out


def integrity(m, state):
    """One integrity word. In an exported copy VERIFIED is about the original only."""
    said = views.before_export(m) if state == views.VERIFIED else None
    return [status(state)] + ([": " + said] if said else [])


def _notices(m):
    """What a reader must know before any figure."""
    scope = m.get("scope") or {}
    out = [para(strong(coverage_notice(m)), style="notice")]
    if scope.get("unprivileged"):
        out.append(para(UNPRIVILEGED_NOTE, style="note"))
    if scope.get("development_evidence"):
        out.append(para(DEV_NOTE, style="note"))
    return out


def _identity_rows(m):
    a, t = m.get("assessment") or {}, m.get("target") or {}
    ident = m.get("identity_evidence") or {}
    rows = [("Host", strong(dash(t.get("hostname")))),
            ("Platform", _platform_line(m) or "not recorded"),
            ("Mode", _modes(m)),
            ("Evidence collected (UTC)", ident.get("created_at") or "not recorded")]
    origin = ident.get("import_provenance")
    if origin:
        rows[-1:] = [("Evidence collected (UTC)", "%s, as the collected host stated"
                      % origin["collection_finished_claimed"]),
                     ("Imported (UTC)", origin["imported_at"])]
    if a.get("report_title"):
        rows.insert(0, ("Report title", a["report_title"]))
    if a.get("organization") or a.get("customer"):
        rows.append(("Prepared", " · ".join(
            x for x in (("by %s" % a["organization"]) if a.get("organization") else None,
                        ("for %s" % a["customer"]) if a.get("customer") else None) if x)))
    return rows


def _legend(pairs):
    out = []
    for i, (word, n) in enumerate(pairs):
        out += ([" · "] if i else []) + [("key", word), "%d %s" % (n, word)]
    return out


def _tiles(m):
    posture = m.get("posture") or {}
    results, checks = posture.get("results") or {}, posture.get("verification") or {}
    cmp_ = m.get("baseline_comparison") or {}
    total = results.get("total")
    levels = []
    for i, lv in enumerate((m.get("audit_visibility") or {}).get("levels") or []):
        levels += ([" · "] if i else []) + [LEVEL_NAMES[lv["level"]] + " ", status(lv["status"])]
    counted = (m.get("overview") or {}).get("audit_levels") or {}
    return [
        ["Criterion results",
         fig(m, "posture.results.total", None if total is None
             else "%d of %d evaluated" % (results["evaluated"], total)),
         "not evaluated in this report" if total is None else
         " · ".join("%d %s" % (r["count"], r["result"]) for r in results["by_result"]
                    if r["count"] or r["result"] == "FAIL")],
        ["Evidence collection", status(_state(m, "EVIDENCE_COLLECTION")), _areas_line(m)],
        ["Audit evidence",
         fig(m, "overview.audit_levels.collected", "%d of %d evidence levels collected"
             % (counted.get("collected", 0), counted.get("total", 0))), levels or "—"],
        ["Recording of security events"] + _recording_tile(m),
        ["Evidence integrity", integrity(m, checks.get("evidence_state")),
         ["stored evidence and ledger; displayed evaluation: "]
         + integrity(m, checks.get("evaluation_state"))],
        ["Approved baseline", status(cmp_.get("status")),
         fig(m, "posture.changes.rows", "%d change row(s)" % posture["changes"]["rows"])
         if (posture.get("changes") or {}).get("rows") is not None
         else prose.clause(cmp_.get("reason")) or "—"],
        ["Comparison with an earlier run"] + _optional(m, "RUN_COMPARISON"),
        ["Framework views", status((m.get("frameworks") or {}).get("status")),
         _framework_counts(m) or NOT_ASKED],
        ["Items that need attention"] + _attention_tile(m),
        ["Run history"] + _optional(m, "RUN_HISTORY"),
    ]


LEVEL_NAMES = {"DECLARED": "declared", "ACTIVE": "active", "OBSERVED": "observed",
               "OPERATIONAL_HEALTH": "operational health"}
MISSING = "not available in this report"
NOT_ASKED = ["no view was asked for; ", link("how to add one", "framework-views")]
GAP_WORDS = {"NOT_CONFIGURED": "not configured", "CONFIGURED_IN_PART": "recorded in part",
             "NOT_ESTABLISHED": "not established", "NOT_TESTED": "not tested"}


def _recording_tile(m):
    """What the host is set to record, beside what was collected about it: two different things."""
    block = (m.get("overview") or {}).get("event_recording")
    if not block:
        return _optional(m, "EVENT_RECORDING")
    open_ = [(i, g) for i, g in enumerate(block["gaps"]) if g["count"]]
    if not open_:
        return ["%d of %d event kinds without a gap" % (block["total"], block["total"]),
                [link("What this host records", "recording")]]
    i, first = open_[0]
    names = []
    for _i, g in open_:
        names += ([" · "] if names else []) + ["%s: %s" % (
            GAP_WORDS[g["answer"]], ", ".join(resolve(m, r)["title"] for r in g["items"]))]
    return [[strong("REVIEW REQUIRED"), " "] + fig(
        m, "overview.event_recording.gaps.%d.count" % i, "%d of %d event kinds %s" % (
            first["count"], block["total"], GAP_WORDS[first["answer"]])),
            names + [" — see ", link("What this host records", "recording")]]


def _framework_counts(m):
    """How many frameworks and references are shown; their titles are on the Frameworks page.
    Empty when no view is part of the report."""
    if not (m.get("frameworks") or {}).get("packs"):
        return []
    counts, out = m["frameworks"].get("counts") or {}, []
    for key in ("frameworks", "references"):
        n = counts.get(key)
        out += fig(m, "frameworks.counts.%s" % key,
                   None if n is None else "%d %s" % (n, key[:-1] if n == 1 else key)) + [" · "]
    return out[:-1] + [" — see ", link(TITLES["framework-views"], "framework-views")]


def _optional(m, name):
    """[state, detail] of a block that another part of the report may add."""
    state = _state(m, name)
    if state in (NOT_RECORDED, overview.NOT_AVAILABLE):
        return ["—", MISSING]
    block = m.get(dict(overview.OPTIONAL)[name])
    said = block.get("summary") if isinstance(block, dict) else None
    return [status(state), said if isinstance(said, str) else "shown in its own section"]


def _attention_tile(m):
    """Counts of the two groups that ask for a decision or a look, side by side."""
    parts = []
    for path, cat in _picked(m, "decisions"):
        if cat["count"]:
            parts.append("%s: %d" % (ATTENTION[cat["category"]][0].lower(), cat["count"]))
    seen = _group(m).get("observations") or {}
    parts.append("operational observations: %s" % (MISSING if seen.get("count") is None
                                                    else seen["count"]))
    words = {"LISTED": "listed below", "NONE_LISTED": "none listed",
             "UNKNOWN": "not established"}
    return [words.get(_state(m, "ATTENTION"), "not established"), " · ".join(parts)]


# D-143. The categories of a result change, for a finding that the earlier run did not have.
NEW_WORDS = {"NEW": "new since the earlier run", "REOPENED": "failed again",
             "NEWLY_EVALUATED": "not evaluated in the earlier run",
             "CRITERION_VERSION_CHANGED": "the criterion changed, so the two runs do not compare",
             "CRITERION_ADDED": "the earlier run did not have this criterion"}


def _some(names, most):
    """The names, or the first `most` of them and how many more there are."""
    if most is None or len(names) <= most:
        return ", ".join(names)
    return "%s and %d more" % (", ".join(names[:most]), len(names) - most)


def since_text(row, most=None):
    """One finding beside the earlier run, in words. Never a judgement of the host. `most` names
    of what was added and of what is gone are given; None gives them all."""
    found = row.get("evolution")
    if row["category"] in NEW_WORDS:
        words = NEW_WORDS[row["category"]]
        if row.get("last_known_result"):        # it may have been evaluated in a run before that one
            words += "; last known: %s in %s" % (row["last_known_result"],
                                                 row["last_known_snapshot_id"])
        n = (found or {}).get("after")
        return words if n is None else "%s; %d %s" % (words, n, found["counted"])
    if not found:
        return ""
    out = [evolution.text(found)]
    for label, names in (("added", found["added"]), ("gone", found["removed"])):
        if names:
            out.append("%s: %s" % (label, _some(names, most)))
    if found["reason"]:
        out.append(prose.clause(found["reason"]))
    return "; ".join(out)


def _since(m, item, most=None):
    text = since_text(resolve(m, item["since_ref"]), most) if item.get("since_ref") else ""
    return prose.sentence(text[:1].upper() + text[1:]) if text else None


def _material_rows(m, refs, most=None, names=None, shorten=lambda text: text):
    out = []
    for i, ref in enumerate(refs[:most]):
        r = resolve(m, ref)
        out += (["; "] if i else []) + [strong(r["criterion_id"]), " ",
                                           shorten(since_text(r, names))]
    if most is not None and len(refs) > most:
        out.append("; and %d more, listed in Baseline & Changes: %s" % (
            len(refs) - most, ", ".join(resolve(m, ref)["criterion_id"] for ref in refs[most:])))
    return out or ["none"]


def material(m, most=None, names=None, shorten=lambda text: text):
    """The finding that is first in the work list, and what became worse or new since the earlier
    run. Without a comparison that is said; it is never an empty list. The printed Management
    report limits the findings of a row (`most`), the names of a finding and the recorded text; what
    is left out is counted in the row."""
    said = (m.get("overview") or {}).get("material") or {}
    rows = []
    if said.get("first_finding"):
        item = resolve(m, said["first_finding"])
        since = _since(m, item, names)
        rows.append(["Finding to look at first", [strong(subject(m, item["subject_ref"])), ". ",
                                                  shorten(_recorded(m, item))]
                     + ([" ", em("Since the earlier run:"), " ", shorten(since)]
                                        if since else [])])
    elif ((m.get("posture") or {}).get("results") or {}).get("total") is not None:
        rows.append(["Finding to look at first", "no criterion failed in this run"])
    else:
        rows.append(["Finding to look at first", "not known: the criteria were not evaluated"])
    if said.get("worsened") is None:
        cmp_ = m.get("run_comparison") or {}
        why = cmp_.get("reason") or (cmp_.get("results") or {}).get("reason")
        rows.append(["Findings that worsened", "not compared with an earlier run"
                     + (": %s" % prose.clause(why) if why else "")])
        return ("table", None, rows, "material")
    rows.append(["Findings that worsened", _material_rows(m, said["worsened"], most, names, shorten)])
    if said["new"]:
        rows.append(["Findings the earlier run did not have",
                     _material_rows(m, said["new"], most, names, shorten)])
    if said["unknown"]:
        rows.append(["Findings with an extent that is not known",
                     _material_rows(m, said["unknown"], most, names, shorten)])
    return ("table", None, rows, "material")


def _glance(m):
    """The Overview header (RUX-03): who and what was assessed, the notices, what matters first,
    one tile per subject, two separate coverage bars, and the statement that no score is computed."""
    posture = m.get("posture") or {}
    blocks = [("table", None, [[k, v] for k, v in _identity_rows(m)], "identity")]
    blocks += _notices(m)
    blocks.append(material(m))
    blocks.append(("table", None, _tiles(m), "tiles"))
    areas, results = posture.get("areas"), posture.get("results") or {}
    if areas:
        pairs = [(g["status"], g["count"]) for g in areas["groups"]]
        blocks += [("bar", pairs), para("Evidence collection, %d areas: " % areas["total"],
                                        *_legend(pairs))]
    if results.get("total"):
        pairs = [(r["result"], r["count"]) for r in results["by_result"] if r["count"]]
        blocks += [("bar", pairs), para("Criteria evaluation, %d criteria: " % results["total"],
                                        *_legend(pairs))]
    blocks.append(para(NO_SCORE, link("Figure kinds", "kc-figure-kinds"), ")."))
    return blocks


# category: (words, what it means, where it is listed)
ATTENTION = {
    "VERIFICATION_PROBLEMS": ("Verification problems", "stored bytes do not match their recorded "
                              "hashes", "verification-scope"),
    "FAILED_CRITERIA": ("Failed criteria", "the evidence was sufficient and the criterion was not "
                        "met", "priorities"),
    "BASELINE_CHANGES": ("Changes since the approved baseline", "recorded state differs from the "
                         "approved state; each needs review", "baseline-comparison"),
    "MANUAL_REVIEWS": ("Manual reviews", "the evidence was collected and a person must judge it",
                       "priorities"),
    "CRITERIA_NEED_FULL_AUDIT": ("Criteria that need a Full Audit", "not evaluated: this run could "
                                 "not read the facts they need", "coverage"),
    "CRITERIA_NOT_EVALUATED": ("Criteria not evaluated for another reason", "the reason is in the "
                               "result", "results-by-area"),
    "AREAS_NOT_TESTED": ("Collection areas not tested", "nothing was observed there", "coverage"),
    "AREAS_PARTIAL": ("Collection areas partially collected", "some facts were observed",
                      "coverage"),
    "AREAS_ERROR": ("Collection areas with an error", "the collector did not finish", "coverage"),
    "EVIDENCE_LIMITATIONS": ("Recorded evidence limitations", "sources that were absent or not "
                             "readable", "coverage"),
}
# Why a category has no count.
NOT_COUNTED = {"BASELINE_CHANGES": "not counted: no comparison was made",
               "VERIFICATION_PROBLEMS": "not counted: no committed evidence",
               "EVIDENCE_LIMITATIONS": "not counted: the run recorded no coverage",
               "AREAS_NOT_TESTED": "not counted: no audit section",
               "AREAS_PARTIAL": "not counted: no audit section",
               "AREAS_ERROR": "not counted: no audit section"}
ATTENTION_ALWAYS = ("FAILED_CRITERIA", "MANUAL_REVIEWS")
SEPARATE = ("Separate categories, never added together. Only a failed criterion is a result that "
            "was not met; the other lines say what was not observed or needs a decision.")


def _categories(m):
    """[(path, category block)] of the work list, in the model's order."""
    return [("worklist.categories.%d" % i, c)
            for i, c in enumerate((m.get("worklist") or {}).get("categories") or [])]


# What to check next, per category of the work list.
CHECK_NEXT = {
    "VERIFICATION_PROBLEMS": "Run `isedraf verify` and find out who could write to the evidence "
                             "store.",
    "FAILED_CRITERIA": "Confirm each observation on the host, then find out who depends on the "
                       "setting.",
    "BASELINE_CHANGES": "Compare each change with your change records.",
    "MANUAL_REVIEWS": "Read the recorded facts with the person responsible for the host.",
    "CRITERIA_NEED_FULL_AUDIT": "Run a Full Audit as an authorised administrator.",
    "CRITERIA_NOT_EVALUATED": "Read the reason of each result, then the source it names.",
    "EVIDENCE_LIMITATIONS": "Decide which of these sources matter for this host.",
}
EVALUATE_FIRST = "Evaluate the run (`isedraf evaluate`), then make the report again."
GROUP_DECISIONS = "Failed criteria, manual reviews and other decisions"
GROUP_OBSERVATIONS = "Operational observations"
GROUP_LIMITS = "Limits of the collection"
OBSERVATION_RULE = ("An operational observation is a fact about how this host works. It is not a "
                    "criterion result and changes no result and no severity.")
LEVEL_CHECKS = {
    "DECLARED": "Check whether /etc/audit exists on the host and who can read it.",
    "ACTIVE": "Read the kernel audit status on the host (`auditctl -s`, as root).",
    "OBSERVED": "Look for recent records in the local audit log on the host.",
    "OPERATIONAL_HEALTH": "Read the lost and backlog counters on the host (`auditctl -s`, as "
                          "root).",
}


def _group(m):
    return (m.get("overview") or {}).get("attention") or {}


def _picked(m, group):
    """[(path, category block)] of one group of the attention block."""
    return [(ref, resolve(m, ref)) for ref in _group(m).get(group) or []]


def _count_row(m, path, cat):
    """One category: its count, what the count means and what to check next."""
    words, meaning, where = ATTENTION[cat["category"]]
    return [words, fig(m, path + ".count"),
            meaning if cat["count"] else "none" if cat["count"] == 0
            else NOT_COUNTED.get(cat["category"], "not counted: not evaluated"),
            CHECK_NEXT[cat["category"]] if cat["count"] else
            EVALUATE_FIRST if cat["count"] is None and cat["category"] not in NOT_COUNTED else "—",
            link(TITLES[where], where)]


def _worth_a_row(cat):
    return cat["count"] or cat["count"] is None or cat["category"] in ATTENTION_ALWAYS


def observation_rows(item):
    """The five answers of one operational observation, as its writer recorded them."""
    return [("observation", "What was observed", dash(prose.sentence(item.get("observed")))),
            ("problem", "Why it matters", dash(prose.sentence(item.get("matters")))),
            ("supports", "What supports it", code(item["ref"]) if item.get("ref") else "—"),
            ("uncertain", "What remains unknown", dash(prose.sentence(item.get("unknown")))),
            ("verify_next", "What to verify next", dash(prose.sentence(item.get("next"))))]


def _observations(m):
    """The operational observations, or why none is listed: missing is never an empty list."""
    seen = _group(m).get("observations") or {}
    if seen.get("count") is None:
        return [para("Operational observations: %s." % MISSING)]
    if not seen["count"]:
        return [para("None was recorded in what this run read. What was not read is under the "
                     "limits below.")]
    rows = []
    for ref in seen["items"]:
        item = resolve(m, ref)
        rows.append([strong(dash(item.get("title"))), dash(prose.sentence(item.get("observed"))),
                     dash(prose.sentence(item.get("matters"))),
                     dash(prose.sentence(item.get("unknown"))),
                     dash(prose.sentence(item.get("next")))])
    return [("table", ["Observation", "What was observed", "Why it matters",
                       "What remains unknown", "What to check next"], rows),
            para(em(OBSERVATION_RULE))]


def _limit_rows(m):
    """The limits of the collection: areas, then audit levels, then what is only counted."""
    limits, rows = _group(m).get("limits") or {}, []
    for ref in limits.get("areas") or []:
        item = resolve(m, ref)
        area = resolve(m, item["subject_ref"])
        rows.append([area.get("title") or "—", status(area.get("collection_status")),
                     prose.sentence(prose.recorded(area.get("reason"))) or "no reason recorded",
                     dash((item.get("guidance") or {}).get("verify_next"))])
    for ref in limits.get("audit_levels") or []:
        lv = resolve(m, ref)
        rows.append(["Audit subsystem: %s" % LEVEL_NAMES[lv["level"]], status(lv["status"]),
                     prose.sentence(_audit_level_reason(m, lv)) or "no reason recorded",
                     LEVEL_CHECKS[lv["level"]]])
    for path in limits.get("counts") or []:
        cat = resolve(m, path)
        if _worth_a_row(cat):
            words, count, meaning, check, _where = _count_row(m, path, cat)
            rows.append([words, count, meaning, check])
    return rows


def _attention(m):
    """Three groups that stay apart: what asks for a decision, what the host was observed to
    do, and what this run did not see."""
    rows = [_count_row(m, path, cat) for path, cat in _picked(m, "decisions")
            if _worth_a_row(cat)]
    blocks = [("h3", GROUP_DECISIONS),
              ("table", ["Category", "Count", "What it means", "What to check next", "Where"],
               rows),
              ("h3", GROUP_OBSERVATIONS)] + _observations(m) + [("h3", GROUP_LIMITS)]
    limits = _limit_rows(m)
    blocks.append(("table", ["Limit", "State", "What was not established", "What to check next"],
                   limits) if limits else para("No limit of the collection is recorded."))
    return blocks + [para(em(SEPARATE))]


NEXT_STEPS = {
    "VERIFICATION_PROBLEMS": "Explain the verification problems before relying on any result of "
                             "this report.",
    "FAILED_CRITERIA": "Review each failed criterion with the administrator of this host and decide "
                       "whether it is accepted or changed.",
    "BASELINE_CHANGES": "Confirm whether each change since the baseline was intended.",
    "MANUAL_REVIEWS": "Assign each manual review to a person who can judge the collected evidence.",
    "CRITERIA_NEED_FULL_AUDIT": "Consider a Full Audit (`sudo isedraf audit`) by an authorised "
                                "administrator, to evaluate the criteria this run could not. No "
                                "configuration change follows from a criterion that was not "
                                "evaluated.",
    "AREAS_NOT_TESTED": "Decide whether the areas that were not tested matter for this host, and "
                        "read their reasons.",
    "AREAS_ERROR": "Find out why a collector did not finish before drawing conclusions about its "
                   "area.",
}


def _next_steps(m):
    """Suggested, never ordered: one line per category this report has items in."""
    steps = [NEXT_STEPS[cat["category"]] for _p, cat in _categories(m)
             if cat["count"] and cat["category"] in NEXT_STEPS]
    native = m.get("native_results") or {}
    if native.get("status") == "NO_EVALUATION":
        steps.append("Evaluate the run (`isedraf evaluate`), then make the report again.")
    if (m.get("baseline_comparison") or {}).get("status") == "NO_BASELINE":
        steps.append("When a complete and verified run represents the intended state, consider "
                     "approving it as the baseline, so later changes can be shown.")
    if not steps:
        return [para("No suggested step follows from this report.")]
    return [("list", [[s] for s in steps]),
            para(em("Suggestions for a decision; ISEDRAF changes nothing on the host."))]


EVALUATION_COVERS = ("the one evaluation shown here: its manifest and the digest of each of its "
                     "artifacts, recomputed when this report was built")
EVALUATION_LIMIT = ("Other stored evaluations are not checked, and no criterion is evaluated again. "
                    "The ledger does not bind evaluations; they can be made again from the "
                    "evidence.")
EVIDENCE_LIMIT = ("A local root user can rewrite a store consistently; that is not detected.")


def _verification_scope(m):
    checks = (m.get("posture") or {}).get("verification") or {}
    ident, native = m.get("identity_evidence") or {}, m.get("native_results") or {}
    scope = (ident.get("verification") or {}).get("scope") or run_summary.STORE_SCOPE
    none = views.NOT_VERIFIED
    rows = [["Stored evidence and ledger", integrity(m, checks.get("evidence_state")),
             "nothing: no committed evidence" if checks.get("evidence_state") == none else scope,
             EVIDENCE_LIMIT],
            ["Displayed evaluation", integrity(m, checks.get("evaluation_state")),
             "nothing: %s" % (prose.clause(native.get("reason")) or "no evaluation is shown")
             if checks.get("evaluation_state") == none else EVALUATION_COVERS, EVALUATION_LIMIT]]
    return [("table", ["Check", "Result", "What it covers", "What it does not"], rows),
            para(em("VERIFIED says that stored bytes match their recorded hashes. It is not a "
                    "criterion result and says nothing about the security of the host."))] + (
                [para("This report is an exported copy: %s." % views.before_export(m))]
                if m.get("export") else [])


def cover(m):
    """The printed cover: [(label, value)]. The reading level is added by the renderer, since
    it is chosen while reading."""
    a, r = m.get("assessment") or {}, m.get("report") or {}
    ident, native = m.get("identity_evidence") or {}, m.get("native_results") or {}
    checks = (m.get("posture") or {}).get("verification") or {}
    rows = [row for row in _identity_rows(m) if row[0] != "Prepared"]
    rows += [(label, a[key]) for key, label in ASSESSMENT_LABELS
             if a.get(key) and key != "report_title"]
    rows += [("Evidence collection", status(_state(m, "EVIDENCE_COLLECTION"))),
             ("Stored evidence", integrity(m, checks.get("evidence_state"))),
             ("Displayed evaluation", integrity(m, checks.get("evaluation_state"))),
             ("Coverage", coverage_notice(m)),
             ("Run", code(dash(ident.get("snapshot_id")))),
             ("Evaluation", code(dash(native.get("evaluation_id")))),
             ("Report ID", code(r.get("report_id"))),
             ("Content digest", code(content_digest(m))),
             ("Generated (UTC)", r.get("generated_at"))]
    return rows


def content_digest(m):
    return dash((m.get("report_identity") or {}).get("content_digest"))


def _report(m):
    r, scope = m["report"], m.get("scope") or {}
    ident = m.get("identity_evidence") or {}
    blocks = [para(strong("PRIVILEGE LEVEL: %s · OVERALL EVIDENCE: %s"
                          % (scope.get("privilege_level"), _state(m, "EVIDENCE_COLLECTION"))))]
    blocks.append(kv([("Report ID", code(r["report_id"])),
                      ("Content digest", [code(content_digest(m)), " — the same in every format of "
                                          "this report; the Report ID differs per file"]),
                      ("Generated (UTC)", r["generated_at"]),
                      ("ISEDRAF version", r["engine_version"]),
                      ("Evidence collection", strong(_state(m, "EVIDENCE_COLLECTION"))),
                      ("Collection level", scope.get("route")),
                      ("Collection method", dash(scope.get("collection_method"))),
                      ("Evidence class", dash(ident.get("state_root_class")))]))
    blocks.append(para("This report describes what was ", strong("observed"), ". It contains no "
                       "secure/insecure verdict, because host inventory is evidence and a score "
                       "would be a judgement the data does not support.", style="quote"))
    return blocks


def _assessment(m):
    a = m.get("assessment") or {}
    rows = [(label, a[key]) for key, label in ASSESSMENT_LABELS if a.get(key)]
    if a.get("logo"):
        rows.append(("Organization logo", ["PNG image, ", code(a["logo"]["sha256"])]))
    return [kv(rows)]


def _target(m):
    t = m.get("target") or {}
    return [kv([("Hostname", dash(t.get("hostname"))),
                ("FQDN", t.get("fqdn") or em("not resolvable locally — no resolver was "
                                             "consulted")),
                ("Host ID", code(t["host_id"]) if t.get("host_id") else "—")])]


def _run_summary(m):
    rows = [[label, text, link(heading, html_id[1:])]
            for label, text, (_md, html_id, heading) in run_summary.lines(m)]
    return [("table", ["", "", "Detail"], rows), para(em(run_summary.FRAMING))]


def subject(m, ref):
    """A work-list subject in words, looked up through its reference."""
    if ref.startswith("criteria.items."):
        cid = ref[len("criteria.items."):]
        item = resolve(m, ref)
        row = resolve(m, item["result_ref"])
        return "%s v%s (%s)" % (cid, row.get("criterion_version"), dash(item.get("title")))
    if ref.startswith("baseline_comparison.changes."):
        row = resolve(m, ref)
        return "%s %s" % (row.get("section"), row.get("primitive"))
    if ref.startswith("audit_sections."):
        return resolve(m, ref).get("title") or ref.split(".", 1)[1]
    if ref.startswith("evidence_limitations.items."):
        item = resolve(m, ref)
        return "%s: %s" % (item.get("section"), dash(item.get("source")))
    if ref == "identity_evidence.verification":
        return "Snapshot verification"
    if ref == "native_results":
        return "Stored evaluation %s" % (m.get("native_results") or {}).get("evaluation_id")
    return ref


def _recorded(m, item):
    """The recorded reason of a priority item, through its reference."""
    ref = (item.get("guidance") or {}).get("reasoning_ref")
    if not ref and item["subject_ref"].startswith("criteria.items."):
        ref = "%s.reason" % resolve(m, item["subject_ref"])["result_ref"]
    if ref:
        return prose.sentence(prose.recorded(resolve(m, ref))) or "—"
    if item["subject_ref"] == "identity_evidence.verification":
        return "%d problem(s)" % m["posture"]["verification"]["problems"]
    if item["subject_ref"] == "native_results":
        return "%d problem(s)" % (m["posture"]["results"]["problems"] or 0)
    if item["subject_ref"].startswith("baseline_comparison.changes."):
        return "the recorded state differs from the approved state"
    return "—"


def _priorities(m):
    refs = (m.get("priorities") or {}).get("items") or []
    not_evaluated = ((m.get("posture") or {}).get("results") or {}).get("total") is None
    blocks = []
    if refs:
        rows = []
        for ref in refs:
            item = resolve(m, ref)
            rows.append([subject(m, item["subject_ref"]), status(item["kind"]),
                         _recorded(m, item), dash(_since(m, item))])
        blocks += [("table", ["Item", "Kind", "What was recorded", "Since the earlier run"], rows)]
        for ref in refs:
            item = resolve(m, ref)
            blocks.append(("card", "%s: the five answers" % subject(m, item["subject_ref"]),
                           [row for row in card_rows(m, item) if row[0] in FIVE_ANSWERS],
                           None, False))
        blocks.append(para("Every item, with the commands to investigate it, is in the ",
                           link("Work list", "worklist"), "."))
    if not_evaluated:
        blocks.append(para("No criterion is ranked: the criteria were not evaluated in this "
                           "report (see Run summary)."))
    elif not refs:
        blocks.append(para("No failed criterion, manual review, verification failure or "
                           "recorded change in this report."))
    return blocks


def _coverage(m):
    posture = m.get("posture") or {}
    audit = m.get("audit_visibility") or {}
    sections = m.get("audit_sections") or {}
    incomplete = [resolve(m, ref).get("title") or ref
                  for ref in audit.get("incomplete_areas") or []]
    results = posture.get("results") or {}
    limits = (posture.get("completeness") or {}).get("evidence_limitations")
    levels = []
    for lv in audit.get("levels") or []:
        levels += [" · %s " % LEVEL_NAMES[lv["level"]], status(lv["status"])]
    return [kv([("Audit subsystem", [status(audit.get("status"))] + levels + [
        " — see ", link("Audit subsystem", "audit-subsystem")]),
                ("Areas not completely collected",
                 ", ".join(incomplete) if incomplete
                 else ("none" if sections else "no audit sections in this report")),
                ("Criteria that need a Full Audit",
                 "not shown: not evaluated" if results.get("total") is None
                 else results.get("needs_full_audit")),
                ("Recorded evidence limitations",
                 "coverage not established: no evidence-limits record" if limits is None
                 else limits),
                ("Framework views", _framework_counts(m) or "none in this report")]),
            para(em("Each limit is listed with its reason in Audit & Visibility. NOT_TESTED means "
                    "not observed - never passed."))]


# --- page 2: Host Profile ----------------------------------------------------------------------

CATEGORIES = {"SYSTEM": "System", "PROCESSOR_AND_MEMORY": "Processor and memory",
              "VIRTUALIZATION": "Virtualization", "STORAGE": "Storage",
              "NETWORK": "Network", "TIME": "Time synchronization", "SOFTWARE": "Software"}
ITEMS = {"OPERATING_SYSTEM": "Operating system", "KERNEL": "Kernel",
         "ARCHITECTURE": "Architecture", "INIT_SYSTEM": "Init system", "PROCESSOR": "Processor",
         "LOGICAL_CPUS": "Logical CPUs", "MEMORY": "Memory", "VIRTUALIZED": "Machine",
         "HYPERVISOR": "Hypervisor", "BLOCK_DEVICE": "Block device",
         "ROOT_FILESYSTEM": "Root file system", "ROOT_FILESYSTEM_USE": "Root file system use",
         "INTERFACE": "Interface", "IPV4_ADDRESS": "IPv4 address",
         "DEFAULT_GATEWAY": "Default gateway", "DNS_SERVER": "DNS server", "FQDN": "FQDN",
         "TIME_SYNCHRONIZED": "Clock synchronized", "TIME_PROVIDER": "Time provider",
         "NTP_ENABLED": "Network time enabled", "TIMEZONE": "Time zone",
         "PACKAGE_MANAGER": "Package manager", "INSTALLED_PACKAGES": "Installed packages",
         "SOURCE_IN_USE": "Package source in use"}


def _profile_value(item, value):
    """One profile value in words; units are formatted here, never stored (NORM-034)."""
    if value is None:
        return "not recorded"
    if item == "MEMORY":
        return _gib(value)
    if item == "VIRTUALIZED":
        return _tri(value, ("virtual", "physical", "unknown"))
    if item in ("TIME_SYNCHRONIZED", "NTP_ENABLED"):
        return _tri(value)
    if item == "BLOCK_DEVICE":
        return "%s · %s · %s" % (value.get("name"), "%.1f GB" % (value["size_bytes"] / 1e9)
                                 if value.get("size_bytes") else "size not recorded",
                                 dash(value.get("kernel_subsystem")))
    if item == "ROOT_FILESYSTEM":
        return "%s · %s · %s" % (value.get("source"), value.get("fstype"),
                                 "read-only" if value.get("read_only") else "read-write")
    if item == "ROOT_FILESYSTEM_USE":
        return "%s%% used (a volatile observation)" % round(value["used_permille"] / 10.0, 1)
    if item == "INTERFACE":
        return "%s · %s" % (value.get("name"), value.get("state") or "state not recorded")
    if item == "IPV4_ADDRESS":
        return "%s/%s (%s)" % (value.get("address"), value.get("prefix_length"),
                               value.get("interface"))
    if item == "SOURCE_IN_USE":
        return "%s · %s" % (value.get("name"), ", ".join(a["url"] for a in value["addresses"])
                            or "no address")
    if item == "DNS_SERVER":
        return "%s (%s)" % (value, _placed(value))
    if item == "DEFAULT_GATEWAY":
        return "%s (%s)" % (value.get("gateway") or "—", value.get("interface") or "—")
    return "%s" % (value,)


def _placed(server):
    """Where a DNS server is, from its address alone; who runs it is not known from that."""
    text = server.lower().split("%", 1)[0]
    if text.startswith("127.") or text == "::1":
        return "this host"
    parts = text.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b = int(parts[0]), int(parts[1])
        private = a == 10 or (a, b) in ((192, 168), (169, 254)) or (a == 172 and 16 <= b < 32) \
            or (a == 100 and 64 <= b < 128)
        return "private network" if private else "public address"
    return "private network" if text[:2] in ("fc", "fd") or text.startswith("fe8") \
        else "public address"


def _host_profile(m):
    rows = []
    for cat in (m.get("host_profile") or {}).get("categories") or []:
        for i, item in enumerate(cat["items"]):
            value = resolve(m, item["ref"]) if item.get("ref") else None
            word = views.figure_kind(m, item["ref"]) if item.get("ref") else "UNKNOWN"
            source = ([code(resolve(m, item["source_ref"]) or "—"), " ",
                       status(resolve(m, item["status_ref"]))]
                      if item.get("source_ref") and item.get("status_ref") else "not recorded")
            rows.append([CATEGORIES.get(cat["category"], cat["category"]) if i == 0 else "",
                         ITEMS.get(item["item"], item["item"]),
                         _profile_value(item["item"], value), kind(word), source])
    return [para(em("Collected system inventory, recorded with this run. Each value names the "
                    "method that observed it; the detail of each category follows.")),
            ("table", ["Category", "Item", "Value", "Kind", "Source"], rows)]


# --- page 3: Security Assessment ---------------------------------------------------------------

def _results_by_area(m):
    areas = (m.get("criteria") or {}).get("areas") or []
    if not areas:
        return [para("Not shown: no evaluation in this report; see ",
                     link("Native criteria", "native-criteria"), ".")]
    rows = []
    for a in areas:
        counts = dict((x["result"], x["count"]) for x in a["by_result"])
        other = ", ".join("%d %s" % (x["count"], x["result"]) for x in a["by_result"]
                          if x["result"] not in RESULTS and x["count"])
        rows.append([code(a["area"]), dash(a.get("title")), a["count"]]
                    + [counts.get(r, 0) for r in RESULTS] + [other or "—"])
    return [("table", ["Area", "Description", "Criteria"] + list(RESULTS) + ["Other"], rows,
             "results")]


def native_blocks(native, nullok=None, nss=None):
    """The native results, as the committed evaluation recorded them."""
    blocks = [para(em(NATIVE_FRAMING))]
    if native.get("status") != "EVALUATED":
        blocks.append(para("Not shown: %s (%s)." % (
            prose.clause(native.get("reason")) or prose.join(native.get("problems") or []),
            native.get("status"))))
        if nullok_lines(nullok):
            blocks.append(("list", [[line] for line in nullok_lines(nullok)]))
        return blocks
    blocks.append(para("Evaluation ", code(native.get("evaluation_id"))))
    blocks.append(("table", ["Criterion", "Result", "Severity", "Reason"],
                   [["%s v%s" % (r["criterion_id"], r["criterion_version"]),
                     status(r["result"]), r.get("finding_severity") or "—", r["reason"]]
                    for r in native.get("results") or []], "results"))
    summary = not_evaluated_lines(native.get("not_evaluated"))
    if summary:
        blocks.append(("list", [[line] for line in summary]))
    detail = []
    for r in native.get("results") or []:
        for o in r.get("observations") or []:
            detail.append(["%s observed %s" % (r["criterion_id"], observation_text(o))])
        detail.append(["%s scope: %s" % (r["criterion_id"], r.get("scope"))])
        detail += [["%s NSS: %s" % (r["criterion_id"], line)]
                   for line in nss_lines(nss, r["criterion_id"])]
        if nullok and r["criterion_id"] == nullok.get("beside"):
            detail += [[line] for line in nullok_lines(nullok)]
    if detail:
        blocks.append(("list", detail))
    return blocks


def _native(m):
    return native_blocks(m.get("native_results") or {"status": "NOT_SHOWN",
                                                     "reason": "no native results"},
                         m.get("pam_nullok"), m.get("nss_scope"))


def max_age_blocks(block):
    blocks = [para(em(block.get("note")))]
    if block.get("accounts_section_status") != "COLLECTED":
        blocks.append(para(prose.sentence("The accounts section is %s%s" % (
            block.get("accounts_section_status") or "absent",
            ": " + block["accounts_section_reason"] if block.get("accounts_section_reason")
            else ""))))
    if not block.get("rows"):
        return blocks + [para("No local account record in the committed evidence.")]
    return blocks + [("table", ["Account", "UID", "Maximum password age"],
                      [[dash(r.get("name")), r.get("uid"), max_age_text(r)]
                       for r in block["rows"]])]


# --- page 3: Audit & Visibility ----------------------------------------------------------------



def _audit_level_reason(m, lv):
    if lv.get("ref"):
        return dash(resolve(m, lv["ref"]).get("reason"))
    return dash(lv.get("reason"))


def _audit_subsystem(m):
    audit = m.get("audit_visibility") or {}
    reason = audit.get("reason") or (prose.recorded(resolve(m, audit["reason_ref"]))
                                     if audit.get("reason_ref") else None)
    blocks = [para(status(audit.get("status")), ": %s" % prose.sentence(reason))
              if reason else para(status(audit.get("status"))),
              ("table", ["Level", "Status", "Reason"],
               [[lv["level"], status(lv["status"]), _audit_level_reason(m, lv)]
                for lv in audit.get("levels") or []])]
    if audit.get("time_ref"):
        name = audit["time_ref"].split(".", 1)[1]
        blocks.append(para("The clock that orders recorded events is reported in ",
                           link(resolve(m, audit["time_ref"]).get("title") or name,
                                "section-%s" % name), "."))
    blocks.append(para(em("What each level means:"), " ",
                       link("Audit and visibility levels", "kc-audit-levels"), "."))
    return blocks


def _recording(m):
    """D-76: the recording view. Answers are words of their own, never results."""
    block, blocks = m["recording"], []
    blocks.append(para(em(block["scope"])))
    window = block["window"]
    if window["records"] is None:
        reason = resolve(m, window["reason_ref"]) if window["reason_ref"] else block["reason"]
        blocks.append(para("No audit log window was read: ", prose.sentence(reason)))
    else:
        blocks.append(kv([
            ("Log window", "%s to %s" % (window["oldest_record"] or "unknown",
                                         window["newest_record"] or "unknown")),
            ("Extent", "the whole local log" if window["whole_log"]
             else "a bounded part of the local log, not all of it"),
            ("Records counted", fig(m, "recording.window.records")),
            ("Log files", fig(m, "recording.window.files")),
            ("Parts not read", fig(m, "recording.window.gaps"))]))
    rows = []
    for i, entry in enumerate(block["classes"]):
        seen = entry["observed"] or {}
        observed = [recordingtext.observed_text(entry)]
        if seen.get("events"):
            observed = fig(m, "recording.classes.%d.observed.events" % i) + [
                " events, ", observed[0]]
        rows.append([entry["title"], strong(entry["answer_text"]),
                     recordingtext.configuration_text(entry), observed, entry["source"]])
    blocks.append(("table", ["Event", "Answer", "Configuration", "Observed", "Source"], rows))
    blocks.append(para("Limits of these answers:"))
    limits = []
    for entry in block["classes"]:
        for text in entry["limits"]:
            if text not in [t for t, _names in limits]:
                limits.append((text, []))
            dict(limits)[text].append(entry["title"])
    blocks.append(("list", [["%s (%s)" % (text, ", ".join(names))] for text, names in limits]))
    blocks.append(para("Operational health:"))
    blocks.append(("table", ["Part", "Status", "Observed"],
                   [[p["title"], status(p["status"]), p["text"]] for p in block["health"]]))
    blocks.append(para(prose.sentence(block["forwarding"]), " ", block["protection"]))
    return blocks


def _incomplete_areas(m):
    audit = m.get("audit_visibility") or {}
    blocks = []
    if not m.get("audit_sections"):
        blocks.append(para("No audit sections in this report."))
    elif audit.get("incomplete_areas"):
        blocks.append(("table", ["Area", "Status", "Reason"],
                       [[s.get("title") or ref, status(s.get("collection_status")),
                         dash(prose.recorded(s.get("reason")))]
                        for ref, s in ((r, resolve(m, r)) for r in audit["incomplete_areas"])]))
    else:
        blocks.append(para("Every audited area was collected."))
    needs = audit.get("needs_full_audit") or []
    total = ((m.get("posture") or {}).get("results") or {}).get("total")
    if needs:
        blocks.append(para("Criteria that need a Full Audit (`sudo isedraf audit`), which this run "
                           "was not:"))
        blocks.append(("list", [[subject(m, ref)] for ref in needs]))
    elif total is None:
        blocks.append(para("Which criteria need a Full Audit is not shown: the criteria were not "
                           "evaluated in this report."))
    else:
        blocks.append(para("No evaluated criterion needs a route this run did not have."))
    return blocks


def _evidence_limitations(m):
    limits = m.get("evidence_limitations") or {"recorded": False, "items": [], "note": None}
    blocks = [para(em(limits.get("note")))]
    rows = [limits["items"][i] for i in views.limitation_indexes(m)]
    groups, order = {}, []
    for i in rows:                      # one row for the sources that share every other column
        reason = _without(dash(i["reason"]), i["source"]) if i["source"] else dash(i["reason"])
        key = (dash(i["section"]), dash(i["status"]), reason, " ".join(i["impact"]))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(i)
    if rows:
        blocks.append(("table", ["Section", "Source", "Status", "Reason", "Impact"], [
            [k[0], dash(groups[k][0]["source"]), k[1], dash(groups[k][0]["reason"]), k[3]]
            if len(groups[k]) == 1 else
            [k[0], ["%d sources: " % len(groups[k])] + _listed([dash(i["source"])
                                                               for i in groups[k]]),
             k[1], k[2].replace(EACH_SOURCE, "each of these sources"), k[3]] for k in order]))
    apart = views.collected_without_coverage(m)
    if apart:
        blocks.append(para("Collected, without a record of each source read: %s. This does not "
                           "limit what was observed; the section shows its own status."
                           % ", ".join(apart)))
    return blocks


# --- page 4: Baseline & Changes ----------------------------------------------------------------

def comparison_blocks(cmp_, categories=None):
    blocks = [para(em(COMPARISON_FRAMING))]
    state = cmp_.get("status")
    if state in ("NOT_EVALUATED", "NOT_SHOWN"):
        return blocks + [para("Not shown: %s" % prose.sentence(cmp_.get("reason")))]
    if state == "NO_BASELINE":
        blocks.append(para("No approved baseline: nothing was compared. %s"
                           % prose.sentence(HOW_TO_APPROVE)))
        if cmp_.get("unledgered_revision"):
            blocks.append(para("%s exists without its ledger record (an interrupted approval) "
                               "and was not used." % cmp_["unledgered_revision"]))
        return blocks
    blocks.append(para("Baseline ", code(cmp_.get("baseline_revision")), ", approved from ",
                       code(cmp_.get("approved_snapshot_id")), " · profile ",
                       code((cmp_.get("profile") or {}).get("profile_id")),
                       " · %s" % cmp_.get("applicability")))
    if cmp_.get("reason"):
        blocks.append(para(cmp_["reason"]))
    if cmp_.get("sections"):
        blocks.append(("table", ["Section", "Result", "Collection method changed"],
                       [[name, s.get("result"),
                         {True: "yes", False: "no"}.get(s.get("method_changed"), "—")]
                        for name, s in sorted(cmp_["sections"].items())]))
    if categories:
        blocks.append(("table", ["Section", "Change category"], categories))
    if cmp_.get("not_tracked"):
        blocks.append(para(strong("Not tracked by this baseline:"), " parts the approved run "
                           "did not hold completely. A later run that holds them changes "
                           "nothing here."))
        blocks.append(("list", [["%s is %s: %s" % (r["section"], r["status"], r["reason"])]
                                for r in cmp_["not_tracked"]]))
    rows = cmp_.get("changes") or []
    if not rows:
        return blocks + [para("No change rows: no tracked section's state differs from the "
                              "approved one.")]
    items = []
    for r in rows:
        if r.get("primitive") == "MODIFIED":
            items.append(["%s MODIFIED, %s (state %s → %s)" % (
                r["section"], r.get("interpretation"), r.get("before_state_hash"),
                r.get("after_state_hash"))])
        else:
            items.append(["%s %s: %s" % (r["section"], r.get("primitive"), r.get("reason") or "")])
    return blocks + [("list", items)]


def section_categories(m):
    """[area or tracked part, change category]; the name of a part holds a dot itself."""
    return [[row["ref"].split(".", 2)[2], row["category"]]
            for row in (m.get("changes") or {}).get("sections") or []]


def _baseline(m):
    return comparison_blocks(m.get("baseline_comparison") or {
        "status": "NOT_EVALUATED", "reason": "no comparison in this report"},
        section_categories(m))


COVERAGE_FRAMING = ("What a baseline tracks of each audited area. A part that it does not track can "
                    "change without a baseline change; where a comparison of two runs covers the "
                    "part, that comparison reports it.")
TRACKING_WORDS = {"TRACKED": "tracked", "OPTIONAL": "tracked when collected",
                  "NOT_HELD_BY_THE_APPROVED_RUN": "not tracked: not in the approved run",
                  "OUTSIDE_THE_PROFILE": "not tracked: outside the profile",
                  "NO_STATE_TO_COMPARE": "not tracked: holds no state"}


def coverage_about(block):
    return ("The baseline in force, profile %s." if block["about"] == "BASELINE_IN_FORCE" else
            "No comparison with a baseline is part of this report. This is what a new approval "
            "would track, under profile %s.") % block["profile_id"]


def excluded_text(row):
    return ", ".join("%d %s" % (len(names), kind)
                     for kind, names in sorted(row["excluded_fields"].items()) if names)


def _baseline_coverage(m):
    block = m.get("baseline_coverage")
    if not block:
        return [para(MISSING)]
    rows = []
    for r in block["rows"]:
        rows.append([code(r["part"]), TRACKING_WORDS[r["baseline"]],
                     "yes" if r["between_runs"] == "COMPARED" else "no",
                     status(r["collected_now"] or NOT_RECORDED),
                     "%d; left out: %s" % (len(r["compared_fields"]), excluded_text(r) or "none")
                     if r["compared_fields"] else "—",
                     " ".join([r["reason"]] + ([r["left_out"]] if r["left_out"] else []))])
    return [para(em(COVERAGE_FRAMING)), para(coverage_about(block)),
            ("table", ["Part", "Baseline", "Between two runs", "This run", "Compared fields",
                       "Why"], rows),
            para(strong("Fields that are left out."), " Their names are in the JSON report and in "
                 "the workbook."),
            ("list", [["%s: %s." % (kind, why)]
                      for kind, why in sorted(block["excluded_because"].items())])]


# v0.9. Rows shown of each answer; the total is always stated and the JSON holds every row.
RUN_ROWS = 40
RUN_FRAMING = ("The difference between this run and an earlier one. It needs no baseline and "
               "approves nothing. A coverage change says what a run could see; it is never a "
               "change of the host, and evidence that was lost is never something removed.")


def _more(rows, path):
    return [para("%d more: see " % (len(rows) - RUN_ROWS), code(path), " in the JSON report.")] \
        if len(rows) > RUN_ROWS else []


def _change_text(row):
    if row["change"] != "MODIFIED":
        return dash(None)
    out = []
    for f in row["fields"]:
        out += (["; "] if out else []) + ["%s: " % f["field"], code(_scalar(f["old"])), " → ",
                                          code(_scalar(f["new"]))]
    return out


# D-143. A saved report of an earlier version has no evolution; it then says so.
EVOLUTION_FRAMING = ("The result did not change; the extent says whether the finding concerns more or "
                     "fewer things. A finding that improved still fails.")


def _evolution_row(r):
    found = r.get("evolution")
    if not found:
        return [r["criterion_id"], dash(None), dash(None), dash(None), dash(None)]
    known = found["before"] is not None and found["after"] is not None
    extent = "%d → %d %s" % (found["before"], found["after"], found["counted"]) if known else None
    if found["reason"] and (not known or found["state"] == "UNKNOWN"):
        # Two numbers of an area that was not read whole look like a smaller finding: say why not.
        extent = ("%s: %s" % (extent, prose.clause(found["reason"])) if known
                  else prose.sentence(found["reason"]))
    return [r["criterion_id"], strong(found["state"]) if found["state"] == "WORSENED" else
            found["state"],
            dash(extent),
            dash("; ".join(found["added"]) or None), dash("; ".join(found["removed"]) or None)]


def _run_results(m, cmp_):
    results = cmp_["results"]
    if results["status"] != "COMPARED":
        return [para(strong("Criterion results"), " were not compared: %s"
                     % prose.sentence(results["reason"]))]
    blocks = []
    if results["changes"]:
        blocks.append(("table", ["Criterion", "Category", "Before", "Now"],
                       [[r["criterion_id"], r["category"], dash(r["old_result"]),
                         dash(r["new_result"])] for r in results["changes"]]))
    else:
        blocks.append(para("No criterion result changed."))
    persistent = results["persistent"]
    if not persistent:
        blocks.append(para(strong("Findings in both runs:"), " none"))
        return blocks
    blocks.append(para(strong("Findings in both runs."), " ", em(EVOLUTION_FRAMING)))
    blocks.append(("table", ["Criterion", "Extent", "Before → now", "Added", "Gone"],
                   [_evolution_row(r) for r in persistent]))
    return blocks


def _run_comparison(m):
    cmp_ = m.get("run_comparison") or {"status": "NOT_SHOWN",
                                       "reason": "no comparison in this report"}
    blocks = [para(em(RUN_FRAMING))]
    skipped = cmp_.get("skipped") or []
    if cmp_["status"] == "NO_EARLIER_RUN":
        blocks.append(para("There is no earlier run to compare with: %s"
                           % prose.sentence(cmp_["reason"])))
    elif cmp_["status"] != "COMPARED":
        blocks.append(para("Not compared: %s" % prose.sentence(cmp_.get("reason"))))
    else:
        blocks.append(para("Compared with ", code(cmp_["from"]["snapshot_id"]), ", collected ",
                           dash(cmp_["from"]["collected_at"]), "."))
        base = "run_comparison.counts."
        blocks.append(kv([("Host changes", fig(m, base + "host_changes")),
                          ("Coverage changes", fig(m, base + "coverage_changes")),
                          ("Result changes", fig(m, base + "result_changes")),
                          ("Findings in both runs", fig(m, base + "persistent_findings")),
                          ("Parts compared", fig(m, base + "parts_compared")),
                          ("Parts not comparable", fig(m, base + "parts_not_comparable"))]))
        host = cmp_["host_changes"]
        if host:
            blocks.append(("table", ["Part", "Change", "Entity", "Before → now"],
                           [[r["part"], r["change"], code(r["entity"]), _change_text(r)]
                            for r in host[:RUN_ROWS]]))
            blocks += _more(host, "run_comparison.host_changes")
        coverage = cmp_["coverage_changes"]
        if coverage:
            blocks.append(("table", ["Part", "Coverage", "Before", "Now"],
                           [[r["part"], r["change"], status(r["old_status"]),
                             status(r["new_status"])] for r in coverage]))
        if cmp_.get("audit_loss"):                 # a run compared by an earlier version has none
            blocks.append(para(strong("Audit records lost between the two runs:"), " ",
                               loss.text(cmp_["audit_loss"])))
        blocks += _run_results(m, cmp_)
        apart = [p for p in cmp_["parts"] if p["result"] == "NOT_COMPARABLE"]
        if apart:
            blocks.append(para(strong("Not comparable:")))
            blocks.append(("list", [["%s: %s" % (p["part"], p["reason"])] for p in apart]))
    if skipped:
        blocks.append(para(strong("Runs passed over:")))
        blocks.append(("list", [[code(s["snapshot_id"]), ": %s" % s["reason"]]
                                for s in skipped[:RUN_ROWS]]))
        blocks += _more(skipped, "run_comparison.skipped")
    return blocks


def _count_text(counts, missing):
    return missing if counts is None else ", ".join(
        "%d %s" % (n, name) for name, n in sorted(counts.items())) or "none"


def _history(m):
    past = m.get("history") or {"status": "NOT_SHOWN", "reason": "no history in this report"}
    if past["status"] != "SHOWN":
        return [para("Not shown: %s" % prose.sentence(past.get("reason")))]
    return [para("The committed runs up to this one, oldest first: %d of %d."
                 % (past["shown"], past["total"])),
            ("table", ["Run", "Collected", "Run mode", "Areas", "Results"],
             [[code(r["snapshot_id"]), dash(r["collected_at"]), dash(r["run_mode"]),
               _count_text(r["collection_counts"], r["problem"] or "host identity only"),
               _count_text(r["result_counts"], r["problem"] or "not evaluated")]
              for r in past["runs"]])] + _findings_over_time(past["runs"])


# D-143. Columns of the table of findings over time: the newest runs.
RUNS_ACROSS = 8


def _findings_over_time(runs):
    """How many things each finding concerned, run by run. A number, never a judgement of it."""
    runs = [r for r in runs if r.get("findings") is not None][-RUNS_ACROSS:]
    names = sorted(set(cid for r in runs for cid in r["findings"]))
    if len(runs) < 2 or not names:
        return []

    def cell(r, cid):
        if cid not in r["findings"]:
            return "no finding"
        n = r["findings"][cid]
        if n is not None and cid in (r.get("findings_partly_read") or ()):
            return "FAIL, at least %d" % n
        return "FAIL" if n is None else "FAIL, %d" % n
    return [para(strong("Findings over time."), " The number is how many things the finding concerns, "
                 "where the criterion records them. \"At least\": the area was not read whole in that run, so "
                 "a smaller number is no improvement. No finding can also mean that the criterion "
                 "was not evaluated."),
            ("table", ["Criterion"] + ["%s" % r["collected_at"] for r in runs],
             [[cid] + [cell(r, cid) for r in runs] for cid in names])]


# --- page 5: Frameworks; page 6: Administrator -------------------------------------------------

def _pack_id(pack):
    return "pack-%s" % pack["framework"].lower()


def _frameworks(m):
    fw = m.get("frameworks") or {}
    rules = para(em("How a framework view is read:"), " ",
                 link("Framework view rules", "kc-frameworks"), ".")
    if not fw.get("packs"):
        return ([para("Not shown: %s" % prose.sentence(fw.get("reason")))]
                + framework_page.installed(fw) + [rules])
    rows = []
    for i, p in enumerate(fw["packs"]):
        line = [link("%s %s" % (p["name"], p["version"]), _pack_id(p)), ": "]
        for j, r in enumerate(p["relationships"]):
            line += ([" · "] if j else []) + fig(
                m, "frameworks.packs.%d.relationships.%d.count" % (i, j)) + [
                    " ", status(r["relationship"])]
        rows.append(line)
    return [para(strong("A view of the evidence of one host, not an assessment of the "
                        "organization."), " No item has a result of its own, and an item without "
                 "native evidence is a gap, not a failure.", style="notice"),
            ("list", rows),
            para("The counts are items of the first scope of each pack, by what the pack can "
                 "show. They are not a coverage or a score.")
            ] + framework_page.installed(fw) + [para(fw["notice"], style="note"), rules]


def _found(m, row):
    """What this run found for one item: each native result and each area's own status."""
    found = []
    for c in row["criteria"]:
        result = (resolve(m, resolve(m, c["ref"])["result_ref"])["result"] if c["ref"]
                  else "NOT_EVALUATED")
        found += [code(c["criterion"].split(":", 1)[1]), " ", status(result), " · "]
    for a in row["areas"]:
        name = a["area"].split(":", 1)[1]
        area = resolve(m, a["ref"]) if a["ref"] else {}
        found += [area.get("title") or name, " ",
                  status(area.get("collection_status") or "NOT_TESTED"), " · "]
    return found[:-1] or "nothing: no native evidence bears on it"


def _pack(m, sid):
    """One framework: what the pack can show, and beside it what this run found."""
    pack = [p for p in m["frameworks"]["packs"] if _pack_id(p) == sid][0]
    if pack["kind"] == "REFERENCE_ONLY":
        return framework_page.reference_pack(pack, lambda row: _found(m, row))
    rows = []
    for row in pack["items"]:
        rows.append([[code(row["item"])], row["host_scope"], [status(row["relationship"])],
                     _found(m, row), dash(row["not_covered"]), row["out_of_host_scope"]])
    return [kv([("Framework", "%s, version %s" % (pack["name"], pack["version"])),
                ("Source", "%s, %s" % (pack["source"], pack["source_url"])),
                ("Items shown", pack["scope"]), ("Out of scope", pack["out_of_scope"]),
                ("Mapping", "version %s of %s, by ISEDRAF" % (pack["mapping_version"],
                                                            pack["mapping_date"])),
                ("Pack digest", [code(pack["digest"])])]),
            ("table", ["Item", "Meaning for one host", "The pack can show", "This run found",
                       "Not covered", "Outside the host"], rows, "results"),
            para("The descriptions are ISEDRAF's own words, not the text of the framework.")
            ] + [para(line, style="note") for line in pack["notice"]]


def _worklist(m):
    work = m.get("worklist") or {}
    if not work.get("order") and not (_group(m).get("observations") or {}).get("items"):
        text = "No item in this report needs the administrator."
        if ((m.get("posture") or {}).get("results") or {}).get("total") is None:
            text += " The criteria were not evaluated, so none of them is in the list."
        return [para(text)]
    available = sum(1 for k in work["order"]
                    if (work["items"][k].get("guidance") or {}).get("status") == "AVAILABLE")
    blocks = [para(em(SEPARATE)),
              para(em("What each validity state means:"), " ",
                   link("Work-list validity", "kc-validity-states"),
                   ". Guidance is illustrative; ISEDRAF applies nothing."),
              para("Guidance cards: ", *(fig(m, "worklist.count", "%d of %d with guidance"
                                             % (available, work["count"])) + [". How to read "
                   "them: ", link("Administrator guidance", "kc-guidance"), "."]))]
    levels = (m.get("pages") or {}).get("guidance_levels") or {}
    n, group = 0, None
    for _path, cat in _categories(m):
        items = [resolve(m, ref) for ref in cat["item_refs"]]
        if not items:
            continue
        part = GROUP_DECISIONS if cat["category"] in overview.DECISIONS else GROUP_LIMITS
        if part != group:
            if part == GROUP_LIMITS:
                blocks += _observation_cards(m, levels)
            blocks.append(para(strong("Group: %s." % part)))
            group = part
        words, meaning, _where = ATTENTION[cat["category"]]
        blocks += [("h3", "%s (%d)" % (words, len(items))),
                   para("%s." % (meaning[0].upper() + meaning[1:]))]
        cards = [card_rows(m, item) for item in items]
        shared = [row for row in cards[0] if all(row in c for c in cards)] if len(items) > 1 else []
        if shared:
            blocks.append(("card", "Applies to each of the %d: %s" % (len(items), words.lower()),
                           shared, levels, True))
        for title, rows in _alike(m, items, cards):
            n += 1
            rows = [row for row in rows if row not in shared]
            blocks.append(("card", "%d. %s" % (n, title), rows, levels,
                           cat["category"] in OPEN_CARDS))
    return blocks if group == GROUP_LIMITS else blocks + _observation_cards(m, levels)


EACH_SOURCE = "each source listed below"


def _without(node, source):
    """The content of a card with one source name taken out, so that two cards can be compared."""
    if isinstance(node, str):
        return node.replace(source, EACH_SOURCE)
    if isinstance(node, (list, tuple)):
        return type(node)(_without(x, source) for x in node)
    return node


def _alike(m, items, cards):
    """[(title, rows)] of a category. Sources that were not observed for the same reason share one
    card that names all of them; every other item keeps its own. The model still holds each one."""
    out, groups = [], {}
    for item, rows in zip(items, cards):
        ref = item["subject_ref"]
        source = resolve(m, ref).get("source") if ref.startswith("evidence_limitations.items.") \
            else None
        if not source:
            out.append([subject(m, ref), rows, None])
            continue
        section = dash(resolve(m, ref).get("section"))
        common = _without(rows, source)
        key = "%s\n%r" % (section, common)
        if key not in groups:
            groups[key] = [section, rows, []]
            out.append(groups[key])
            groups[key].append(common)
        groups[key][2].append(source)
    done = []
    for entry in out:
        if entry[2] is None or len(entry[2]) == 1:
            title = entry[0] if entry[2] is None else "%s: %s" % (entry[0], entry[2][0])
            done.append((title, entry[1]))
            continue
        rows = [row for row in entry[3] if row[1] != HOST_VALUES]
        done.append(("%s: %d sources, the same outcome" % (entry[0], len(entry[2])),
                     rows + [("observation", "Sources", _listed(entry[2]))]))
    return done


def _listed(names):
    out = []
    for i, name in enumerate(names):
        out += ([" · "] if i else []) + [code(name)]
    return out


def _observation_cards(m, levels):
    """The operational observations between the decisions and the limits, one card each."""
    refs = (_group(m).get("observations") or {}).get("items") or []
    if not refs:
        return []
    return [para(strong("Group: %s." % GROUP_OBSERVATIONS)), para(OBSERVATION_RULE)] + [
        ("card", "Observation %d: %s" % (i + 1, dash(resolve(m, ref).get("title"))),
         observation_rows(resolve(m, ref)), levels, True) for i, ref in enumerate(refs)]


# Cards that start open: results and decisions. What was not observed starts folded.
OPEN_CARDS = ("VERIFICATION_PROBLEMS", "FAILED_CRITERIA", "BASELINE_CHANGES", "MANUAL_REVIEWS")

# The first five labels are the five answers every item gives, on the Overview and here.
FIVE_ANSWERS = ("observation", "problem", "supports", "uncertain", "verify_next")
HOST_VALUES = "Host values (as recorded, never part of a command)"
GUIDANCE_LABELS = (("observation", "What was observed"), ("since", "Since the earlier run"),
                   ("problem", "Why it matters"),
                   ("supports", "What supports it"), ("uncertain", "What remains unknown"),
                   ("verify_next", "What to verify next"),
                   ("expected", "Expected by the criterion"), ("evidence", "Recorded values"),
                   ("reasoning", "Why it is listed"), ("related", "Related file or service"),
                   ("investigation", "Investigation (read-only)"),
                   ("host_values", HOST_VALUES),
                   ("action_prerequisites", "Suggested next step and prerequisites"),
                   ("verification", "How to verify afterwards"),
                   ("limits_impact", "Limits and operational impact"),
                   ("suggested_role", "Suggested role (advisory)"))


def _value_text(value):
    if isinstance(value, dict):
        return observation_text(value)
    return "%s" % (value,)


def _uncertain(m, refs):
    out = []
    for i, ref in enumerate(refs):
        item = resolve(m, ref)
        out += (["; "] if i else []) + ["%s: %s, %s" % (
            dash(item.get("section")), dash(item.get("source")),
            prose.clause(item.get("reason")) or dash(item.get("status")))]
    return out or ["nothing recorded as not observed for this item"]


def _supports(m, item):
    """The committed evidence an item rests on, with the collection status of each part."""
    out = []
    for i, ref in enumerate(item.get("support_refs") or []):
        area = resolve(m, ref)
        out += (["; "] if i else []) + [code((area.get("evidence_ref") or {}).get("path") or ref),
                                        " ", status(area.get("collection_status"))]
    if out:
        return out
    return {"identity_evidence.verification": "the stored files, their recorded hashes and the "
                                              "ledger",
            "native_results": "the stored evaluation and its recorded hashes"}.get(
                item["subject_ref"], "no committed section of this run")


def _unknown(m, item, refs):
    """What was not observed and, for a result, what the criterion itself does not establish."""
    beyond = [prose.sentence(resolve(m, r)) for r in item.get("beyond_refs") or []]
    out = _uncertain(m, refs)
    return out + ([". Limits of this result: " + " ".join(beyond)] if beyond else [])


def _commands(m, ids):
    known = ((m.get("guidance_commands") or {}).get("commands")) or {}
    out = []
    for i, cid in enumerate(ids):
        entry = known.get(cid) or {}
        out += ([" · "] if i else []) + [code(entry.get("command") or cid)]
        if entry.get("privilege") == "ADMINISTRATOR":
            out.append(" (authorised administrator)")
    return out or ["none for this item"]


# Parts a card leaves out when the report holds nothing for them, instead of printing a dash.
OPTIONAL_PARTS = ("observation", "since", "expected", "evidence", "verify_next", "host_values")


def _criterion_parts(m, ref):
    """(what the criterion expects, the observations it rests on) for a result that did not
    meet it; (None, None) for everything else, a criterion that was not evaluated included."""
    if not ref.startswith("criteria.items."):
        return None, None
    item = resolve(m, ref)
    if not item.get("expected"):
        return None, None
    seen = resolve(m, item["result_ref"]).get("observations") or []
    return item["expected"], "; ".join(observation_text(o) for o in seen) or None


def card_rows(m, item):
    """The rows of one guidance card: (part, label, value). The text is the model's; the card
    only words its labels (RUX-05, contract s8 X-01)."""
    g = item.get("guidance") or {}
    rows = [("kind", "Kind and validity", [status(item["kind"]), " · ",
                                            status(item["validity"])])]
    if g.get("status") != "AVAILABLE":
        return rows + [("problem", "Guidance", [status(g.get("status") or "NOT_AVAILABLE"),
                                                ": no knowledge-base entry for %s"
                                                % ", ".join(g.get("missing") or ["this item"])])]
    recorded = _recorded(m, item)
    expected, evidence = _criterion_parts(m, item["subject_ref"])
    inv = g.get("investigation") or {}
    hosts = [_value_text(resolve(m, r)) for r in inv.get("host_values") or []]
    host_spans = []
    for i, h in enumerate(hosts):
        host_spans += ([" · "] if i else []) + [code(h)]
    values = {"observation": None if recorded == "—" else recorded, "since": _since(m, item),
              "expected": prose.sentence(expected), "evidence": evidence,
              "problem": g.get("problem"), "reasoning": g.get("reasoning"),
              "supports": _supports(m, item),
              "uncertain": _unknown(m, item, g.get("uncertain") or []),
              "verify_next": g.get("verify_next"),
              "related": ", ".join(g.get("related") or []) or "—",
              "investigation": _commands(m, inv.get("commands") or []),
              # A criterion's recorded values are these same values: they are printed once.
              "host_values": None if evidence and evidence == "; ".join(hosts)
              else host_spans or "none recorded",
              "action_prerequisites": " ".join(g.get("action_prerequisites") or []) or "—",
              "verification": g.get("verification"),
              "limits_impact": g.get("limits_impact"),
              "suggested_role": status(g.get("suggested_role"))}
    return rows + [("investigation" if part == "host_values" else part, label,
                    dash(values[part]) if not isinstance(values[part], (list, tuple))
                    else values[part]) for part, label in GUIDANCE_LABELS
                   if values[part] is not None or part not in OPTIONAL_PARTS]


# --- page 7: Technical & Evidence --------------------------------------------------------------

def _import_rows(origin):
    """D-136: where imported evidence comes from. No row for a run collected here."""
    if not origin:
        return []
    return [("Evidence origin", strong(origin["evidence_origin"])),
            ("Collected by", "%s, collector %s, %s"
             % (origin["collection_method"], origin["collector_version"],
                "as root" if origin["collected_as_root"] else "without root")),
            ("Collection time stated by the host (UTC)", "%s to %s"
             % (origin["collection_started_claimed"], origin["collection_finished_claimed"])),
            ("Imported (UTC)", origin["imported_at"]),
            ("Transferred by", origin["transferred_by"] or "not stated"),
            ("Bundle digest", code(origin["bundle_digest"])),
            ("Collection script digest", code(origin["collector_script"])
             if origin["collector_script"] else "not stated")]


def _evidence(m):
    ident, inv = m["identity_evidence"], m["inventory"]
    blocks = [("h3", "Host identity — %s" % ident["maturity"])]
    if not ident["available"]:
        blocks.append(para("No identity evidence in this evidence root: %s"
                           % (ident.get("reason") or "unknown")))
    else:
        rows = [("Snapshot ID", code(ident["snapshot_id"])),
                ("Manifest hash", code(ident["manifest_hash"])),
                ("State hash", code(ident["state_hash"]) if ident.get("state_hash") else "—"),
                ("Ledger record", ["sequence %s, " % ident.get("ledger_sequence"),
                                   code(ident.get("ledger_record_hash"))]),
                ("Run ID", dash(ident.get("run_id"))),
                ("Run created (UTC)", dash(ident.get("created_at"))),
                ("Collection status", ident["collection_status"]),
                ("Evidence root", [code(ident["evidence_root"]),
                                   " (%s)" % ident.get("state_root_class")])]
        if ident.get("run_mode"):
            rows.append(("Run mode", ident["run_mode"]))
        rows.extend(_import_rows(ident.get("import_provenance")))
        if "interpreter" in ident:
            rows.append(("Interpreter", ident["interpreter"] or INTERPRETER_NOT_RECORDED))
        if "acquisition_authority" in m:
            rows.append(("Acquisition authority", m["acquisition_authority"]
                         or "not recorded (no evidence-limits record)"))
        verified = ident["verification"]["verified"]
        rows.append(("Independent verification",
                     integrity(m, views.VERIFIED)
                     + [" — every hash recomputed from the stored preimages"]
                     if verified else status(views.DOES_NOT_VERIFY)))
        if ident["verification"].get("scope"):
            rows.append(("Verification scope", ident["verification"]["scope"]))
        rows += [("Verification problem", p) for p in ident["verification"]["problems"]]
        blocks.append(kv(rows))
    blocks.append(("h3", "Host inventory — %s" % inv["maturity"]))
    blocks.append(kv([("Collection ID", code(inv["collection_id"]) if inv.get("collection_id")
                       else "not recorded"),
                      ("Artifact digest", code(inv["artifact_digest"])),
                      ("Collected (UTC)", inv.get("collected_at") or "not recorded"),
                      ("Inventory schema", inv["schema_version"]),
                      ("Collection status", inv["collection_status"])]))
    blocks.append(para("The artifact digest is a content SHA-256 over the deterministic "
                       "inventory artifact. It is ", strong("not"), " a snapshot hash and the "
                       "inventory is ", strong("not"), " inside the frozen snapshot."))
    return blocks


def _areas(m):
    return [(ref.split(".", 1)[1], resolve(m, ref))
            for ref in (m.get("evidence") or {}).get("areas") or []]


def _audit_sections(m):
    sections = m.get("audit_sections") or {}
    rows = []
    if sections:
        for name, s in _areas(m):
            rows.append([s.get("title") or name, _badge(s.get("collection_status")),
                         dash(prose.recorded(s.get("reason")))])
            for label, status, detail in s.get("dimensions") or []:
                rows.append(["%s · %s" % (s.get("title") or name, label), _badge(status),
                             dash(detail)])
    if not rows:
        return [para("No audit sections in this report.")]
    return [("table", ["Area", "Status", "Reason"], rows),
            para(em("NOT_TESTED means not observed - never passed. Each area's facts and "
                    "evidence reference follow."))]


def _area(m, name):
    s = (m.get("audit_sections") or {}).get(name) or {}
    blocks = [kv([("Collection status", status(s.get("collection_status")))]
                 + [(label, dash(value)) for label, value in s.get("summary") or []])]
    if prose.recorded(s.get("reason")):
        blocks.append(para(prose.recorded(s["reason"]), style="note"))
    ref = s.get("evidence_ref") or {}
    blocks.append(para("evidence: ", code(ref.get("path")), " · ",
                       code(ref.get("digest") or "unbound"), style="ref"))
    return blocks


def _data(m, name):
    return (((m.get("inventory") or {}).get("subdomains") or {}).get(name) or {}).get(
        "data") or {}


def _tri(value, words=("yes", "no", "unknown")):
    return {True: words[0], False: words[1], None: words[2]}[value]


def _gib(value):
    return "%.1f GiB" % (value / (1024.0 ** 3)) if value else "—"


def _platform(m):
    platform, machine = _data(m, "platform"), _data(m, "machine")
    return [kv([("Operating system", dash(platform.get("pretty_name"))),
                ("Version", dash(platform.get("version_id"))),
                ("Family", dash(platform.get("family"))),
                ("Kernel", code(platform.get("kernel_release") or "—")),
                ("Architecture", dash(platform.get("architecture"))),
                ("Init system", dash(platform.get("init_system"))),
                ("Machine", _tri(machine.get("virtualized"), ("virtual", "physical", "unknown"))),
                ("Hypervisor", dash(machine.get("hypervisor"))),
                ("Vendor / product", "%s / %s" % (dash(machine.get("vendor")),
                                                  dash(machine.get("product"))))])]


def _compute(m):
    compute, memory = _data(m, "compute"), _data(m, "memory")
    return [para(em("Hardware observations. They change legitimately on virtualized hosts and do "
                    "not by themselves indicate configuration drift.")),
            kv([("CPU", dash(compute.get("cpu_model"))),
                ("Vendor", dash(compute.get("cpu_vendor"))),
                ("Sockets / cores per socket", "%s / %s" % (compute.get("sockets") or "—",
                                                            compute.get("cores_per_socket")
                                                            or "—")),
                ("Logical CPUs", compute.get("logical_cpus") or "—"),
                ("Memory", _gib(memory.get("total_bytes"))),
                ("Swap", _gib(memory.get("swap_total_bytes")))])]


def _storage(m):
    storage = _data(m, "storage")
    blocks = []
    devices = storage.get("devices") or []
    if devices:
        # D-114. Column headers name the SOURCE, so a reader cannot mistake a kernel flag for a
        # physical fact: "Kernel removable flag", not "Removable".
        blocks.append(("table", ["Device", "Size", "Kernel subsystem", "Queue rotational",
                                 "Kernel removable flag", "Vendor", "Model"],
                       [[code(d["name"]),
                         "%.1f GB" % (d["size_bytes"] / 1e9) if d.get("size_bytes") else "—",
                         dash(d.get("kernel_subsystem")),
                         _tri(d.get("queue_rotational"), ("true", "false", "—")),
                         _tri(d.get("kernel_removable"), ("true", "false", "—")),
                         dash(d.get("vendor")), dash(d.get("model"))] for d in devices]))
        blocks.append(para(em("Kernel-reported block-device attributes. `Queue rotational` and "
                              "`Kernel removable flag` describe how Linux presents the block "
                              "queue; neither establishes the physical storage medium, and a "
                              "block device does not necessarily correspond to one physical "
                              "disk.")))
    filesystems = storage.get("filesystems") or []
    if filesystems:
        blocks.append(("table", ["Mount point", "Source", "Type", "Mode", "Options"],
                       [[code(fs["mount_point"]), code(fs["source"]), fs["fstype"],
                         "read-only" if fs["read_only"] else "read-write",
                         code(",".join(fs["options"][:6]))] for fs in filesystems]))
    utilisation = storage.get("utilisation") or []
    if utilisation:
        blocks.append(para(strong("Utilisation"), " — a volatile observation, not "
                                                  "configuration:"))
        blocks.append(("table", ["Mount point", "Used"],
                       [[code(u["mount_point"]), "%s%%" % round(u["used_permille"] / 10.0, 1)]
                        for u in utilisation]))
    return blocks or [para("No storage was recorded.")]


def _shown(m, key):
    return [resolve(m, ref)
            for ref in ((m.get("evidence") or {}).get("network") or {}).get(key) or []]


def _network(m):
    dns = _data(m, "dns")
    blocks = []
    interfaces = _shown(m, "interfaces")
    if interfaces:
        blocks.append(("table", ["Interface", "State", "MTU"],
                       [[code(i["name"]), i["state"] or "—", i["mtu"] or "—"]
                        for i in interfaces]))
    ipv4 = _shown(m, "ipv4")
    if ipv4:
        blocks.append(para(strong("IPv4")))
        blocks.append(("table", ["Address", "Interface", "Scope"],
                       [[code("%s/%s" % (a["address"], a["prefix_length"])),
                         code(a["interface"]), a["scope"] or "—"] for a in ipv4]))
    stable, volatile = _shown(m, "ipv6_stable"), _shown(m, "ipv6_volatile")
    if stable or volatile:
        blocks.append(para(strong("IPv6")))
        blocks.append(("table", ["Address", "Interface", "Classification"],
                       [[code("%s/%s" % (a["address"], a["prefix_length"])),
                         code(a["interface"]), a["classification"]] for a in stable]
                       + [[code("%s/%s" % (a["address"], a["prefix_length"])),
                           code(a["interface"]), strong(a["classification"])]
                          for a in volatile]))
        if volatile:
            blocks.append(para("Temporary privacy addresses rotate by design (RFC 4941) and are "
                               "reported separately from stable configuration."))
    routes = _data(m, "network").get("default_routes") or []
    if routes:
        blocks.append(("table", ["Default route", "Gateway", "Interface"],
                       [[r["family"], code(r.get("gateway") or "—"),
                         code(r.get("interface") or "—")] for r in routes]))
    servers = dns.get("servers") or []
    spans = [strong("DNS"), " — "]
    for i, server in enumerate(servers):
        spans += ([", "] if i else []) + [code(server)]
    blocks.append(para(*(spans if servers else spans + ["none observed"])))
    if dns.get("method"):
        blocks.append(para("Source: ", code(dns["method"]),
                           " (%s)" % dns["note"] if dns.get("note") else ""))
    settings = dns.get("settings") or []
    if dns.get("resolver"):
        scopes = []
        for s in settings:
            if s["scope"] not in scopes:
                scopes.append(s["scope"])
        said = dict(((s["scope"], s["setting"]), s["value"]) for s in settings)
        blocks.append(para(strong("Protection of DNS answers"), " — ", RESOLVERS[dns["resolver"]]))
        if scopes:
            blocks.append(("table", ["Where", "DNSSEC checked", "DNS over TLS",
                                     "LLMNR (local names)", "Multicast DNS"],
                           [[scope] + [dash(said.get((scope, k)))
                                       for k in ("dnssec", "dnsovertls", "llmnr", "mdns")]
                            for scope in scopes]))
    if dns.get("files"):
        blocks.append(("table", ["File that decides a name", "Leads to", "Owner uid", "Mode"],
                       [[code(f["path"]), code(f["leads_to"]) if f.get("leads_to") else "—",
                         dash(f["uid"]), dash(f["mode_octal"])] for f in dns["files"]]))
    blocks.append(para("Addresses and routes describe local configuration. They do not prove that "
                       "anything outside this host can reach it."))
    return blocks


RESOLVERS = {
    "SYSTEMD_RESOLVED": "the local systemd resolver answers, and these are its settings.",
    "LOCAL": "another DNS program on this host answers; its configuration is not read.",
    "REMOTE": "programs ask the servers above directly; nothing on this host checks an answer."}
SIGNATURES = {"REQUIRED": "checked", "SWITCHED_OFF": "NOT CHECKED", "DEFAULT": "checked (default)",
              "NOT_SET": "not set: the program's default applies"}


def _software(m):
    sub = ((m.get("inventory") or {}).get("subdomains") or {}).get("software")
    if not sub:
        return [para("Not recorded: this run was made by a version that did not collect it.")]
    data, blocks = sub.get("data") or {}, []
    if sub.get("reason"):
        blocks.append(para(status(sub.get("collection_status")), " ", prose.sentence(sub["reason"])))
    sources = data.get("sources")
    if sources is not None:
        on = [s for s in sources if s["enabled"]]
        off = [s for s in sources if not s["enabled"]]
        blocks.append(para(strong("Where software comes from"), " — %d source(s) in use, %d switched "
                           "off." % (len(on), len(off))))
        if on:
            blocks.append(("table", ["Source", "Type", "Address", "Signatures", "File"],
                           [[[code(s["name"]), " %s" % (s.get("detail") or "")], s["kind"],
                             (_listed([a["url"] for a in s["addresses"]]) or ["—"])
                             + ([" from the list ", code(s["mirror_list"])]
                                if s.get("mirror_list") else []),
                             SIGNATURES.get(s["signatures"], s["signatures"]), code(s["file"])]
                            for s in on]))
        if off:
            blocks.append(para("Switched off: ", *(_listed([s["name"] for s in off]) + ["."])))
    packages = data.get("packages")
    if packages is not None:
        blocks.append(para(strong("Installed packages"), " — ",
                           *(fig(m, "inventory.subdomains.software.data.package_count")
                             + [", from the database of ", code(data.get("manager")), "."])))
        blocks.append(("table", ["Package", "Version", "Architecture", "Supplier"],
                       [[code(p["name"]), code(p["version"]), dash(p["architecture"]),
                         "%s%s" % (dash(p["supplier"]), "" if p["state"] == "INSTALLED"
                                   else " (installation not complete)")] for p in packages]))
    blocks.append(para("Programs installed in another way (snap, Flatpak, containers, pip, or by "
                       "hand) are not in this list. The supplier is the one the package names; which "
                       "source a package came from is not recorded by every package manager. Whether a "
                       "version is current or has a known defect is not judged."))
    return blocks


def _time(m):
    t = _data(m, "time")
    rows = [("Timezone", dash(t.get("timezone"))),
            ("NTP provider", t.get("provider") or "none detected"),
            ("NTP enabled", _tri(t.get("ntp_enabled"))),
            (strong("Clock synchronized"), _tri(t.get("synchronized"), ("yes", strong("NO"),
                                                                          "unknown")))]
    if t.get("source"):
        rows.append(("Current source", [code(t["source"]), " (stratum %s)" % t.get("stratum")]))
    if t.get("offset_nanoseconds") is not None:
        rows.append(("Offset", "%s ms" % round(t["offset_nanoseconds"] / 1e6, 3)))
    blocks = [kv(rows),
              para(em("NTP enabled and clock synchronized are different facts."), " Configuration "
                   "says what was intended; synchronization says what is true now.")]
    if t.get("synchronized") is False:
        blocks.append(para(strong("CLOCK_UNSYNCHRONIZED."), " Event times observed on this host "
                           "carry no ordering guarantee (`REC-005`).", style="quote"))
    return blocks


def _collection_completeness(m):
    return [("table", ["Subdomain", "Status", "Method", "Reason"],
             [[row["subdomain"], status(row["collection_status"]), code(row.get("method") or "—"),
               dash(row.get("reason"))] for row in m.get("collection_summary") or []]),
            para("An incomplete observation is reported as incomplete. A missing tool is "
                 "`NOT_TESTED`, a present tool that failed is `ERROR`, and neither is rendered as "
                 "an empty success.")]


def _limitations(m):
    return [("list", [[item] for item in m.get("limitations") or []])]


# --- page 8: Knowledge Centre ------------------------------------------------------------------

def _article(m, article_id):
    _title, text = knowledge.article(article_id)
    blocks = [para(line) for line in text]
    if article_id == "commands":
        known = ((m.get("guidance_commands") or {}).get("commands")) or {}
        blocks.append(("list", [[code(e["command"]), " (%s): %s" % (e["privilege"], e["explains"])]
                                for _cid, e in sorted(known.items())])
                      if known else para("No guidance card in this report names a command."))
    if article_id == "criterion-articles":
        items = (m.get("help_refs") or {}).get("items") or {}
        named = sorted(ref for ref, art in items.items() if art.startswith("criterion:"))
        if named:
            blocks.append(("list", [[code("isedraf explain %s" % ref.rsplit(".", 1)[1]), " — ",
                                     dash(resolve(m, ref).get("title"))] for ref in named]))
    return blocks


SECTIONS = {
    "at-a-glance": _glance, "host-profile": _host_profile, "attention": _attention,
    "next-steps": _next_steps, "verification-scope": _verification_scope,
    "report": _report, "assessment": _assessment, "target": _target,
    "run-summary": _run_summary, "priorities": _priorities, "coverage": _coverage,
    "results-by-area": _results_by_area, "native-criteria": _native,
    "max-password-age": lambda m: max_age_blocks(m["password_max_age"]),
    "recording": _recording,
    "audit-subsystem": _audit_subsystem, "incomplete-areas": _incomplete_areas,
    "evidence-limitations": _evidence_limitations, "baseline-comparison": _baseline,
    "baseline-coverage": _baseline_coverage,
    "framework-overlap": lambda m: framework_page.overlap(m["frameworks"]),
    "framework-gaps": lambda m: framework_page.gaps(m["frameworks"]),
    "run-comparison": _run_comparison, "history": _history,
    "framework-views": _frameworks, "worklist": _worklist, "evidence": _evidence,
    "audit-sections": _audit_sections, "platform": _platform,
    "compute-and-memory": _compute, "storage": _storage, "network": _network, "time": _time,
    "software": _software,
    "collection-completeness": _collection_completeness, "limitations": _limitations,
}


TITLES = {
    "at-a-glance": "At a glance", "host-profile": "Host profile summary",
    "attention": "What needs attention", "next-steps": "Suggested next steps",
    "verification-scope": "What was verified",
    "report": "Report", "assessment": "Assessment", "target": "Target",
    "run-summary": "Run summary", "priorities": "Priorities", "coverage": "Coverage limits",
    "results-by-area": "Results by area", "native-criteria": "Native criteria",
    "max-password-age": "Maximum password age per local account",
    "audit-subsystem": "Audit subsystem", "recording": "What this host records",
    "incomplete-areas": "Incomplete areas and Full Audit coverage",
    "evidence-limitations": "Evidence limitations", "baseline-comparison": "Baseline comparison",
    "baseline-coverage": "What a baseline covers",
    "framework-overlap": "Overlap of the selected packs", "framework-gaps": "Framework gaps",
    "run-comparison": "Changes since the previous run", "history": "History of runs",
    "framework-views": "Framework views", "worklist": "Work list", "evidence": "Evidence",
    "audit-sections": "Audit sections", "platform": "Platform",
    "compute-and-memory": "Compute and memory", "storage": "Storage", "network": "Network",
    "time": "Time", "software": "Software and its sources",
    "collection-completeness": "Collection completeness",
    "limitations": "Limitations",
}


def section_title(m, section):
    """The heading of a section: an audited area's own title, an article's title, or ours."""
    sid = section["id"]
    if "title_ref" in section:
        return resolve(m, section["title_ref"])
    if sid.startswith("kc-"):
        return knowledge.article(sid[len("kc-"):])[0]
    return TITLES[sid]


def section_blocks(m, sid):
    if sid.startswith("section-"):
        return _area(m, sid[len("section-"):])
    if sid.startswith("kc-"):
        return _article(m, sid[len("kc-"):])
    if sid.startswith("pack-"):
        return _pack(m, sid)
    return SECTIONS[sid](m)


def document(m):
    """[(page, [(section, title, blocks)])] in the order of the model's `pages` block."""
    return [(page, [(s, section_title(m, s), section_blocks(m, s["id"]))
                    for s in page["sections"]])
            for page in (m.get("pages") or {}).get("order") or []]
