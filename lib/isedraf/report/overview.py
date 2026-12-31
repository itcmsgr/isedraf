# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The first page of a report: its state lines and what needs attention, in three groups.
# Implements: SCOPE-022, SCOPE-063, REC-005, CMP-001, OUT-020
#
# v0.9. Derived from the other blocks of the model and from nothing else. Every subject keeps its
# own state: criterion results, evidence collection, each audit level, evidence integrity, the
# approved baseline, the comparison with an earlier run and the framework views are never merged
# into one word. A block that another part of ISEDRAF adds (OPTIONAL) is read by its name; when
# the report does not hold it, its line is NOT_AVAILABLE, never an empty success.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The `overview` block of the report model."""

from .views import AUDIT_SECTION, resolve

NOT_AVAILABLE = "NOT_AVAILABLE"
AVAILABLE = "AVAILABLE"
COMPLETE, PARTIAL = "COMPLETE", "PARTIAL"

# Blocks read by name when the report holds them: (line, block).
OPTIONAL = (("RUN_COMPARISON", "run_comparison"), ("RUN_HISTORY", "history"),
            ("EVENT_RECORDING", "recording"))
OBSERVATIONS = "observations"
# The fields of one operational observation; `ref` names the evidence it rests on.
OBSERVATION_FIELDS = ("kind", "title", "observed", "matters", "unknown", "next", "ref")

# The three groups of "What requires attention", by work-list category. An operational
# observation is in none of these categories and changes no result and no severity.
DECISIONS = ("VERIFICATION_PROBLEMS", "FAILED_CRITERIA", "MANUAL_REVIEWS", "BASELINE_CHANGES")
LIMIT_COUNTS = ("CRITERIA_NEED_FULL_AUDIT", "CRITERIA_NOT_EVALUATED", "EVIDENCE_LIMITATIONS")
LIMIT_AREAS = ("AREAS_ERROR", "AREAS_NOT_TESTED", "AREAS_PARTIAL")


def evidence_state(report):
    """COMPLETE only when every area and every inventory subdomain was completely collected.
    `report.status` keeps its own meaning (it leaves out an area that is coverage only)."""
    sections = report.get("audit_sections") or {}
    if (report.get("report") or {}).get("status") != COMPLETE:
        return PARTIAL
    return COMPLETE if all(s.get("collection_status") == "COLLECTED"
                           for s in sections.values()) else PARTIAL


def observations(report):
    """[(reference, item)] of the operational observations, or None without the block."""
    block = report.get(OBSERVATIONS)
    if isinstance(block, dict) and isinstance(block.get("items"), list):
        return [("%s.items.%d" % (OBSERVATIONS, i), x) for i, x in enumerate(block["items"])]
    if isinstance(block, list):
        return [("%s.%d" % (OBSERVATIONS, i), x) for i, x in enumerate(block)]
    return None


def _categories(report):
    found = (report.get("worklist") or {}).get("categories") or []
    return dict((c["category"], (i, c)) for i, c in enumerate(found))


def _attention(report):
    categories = _categories(report)
    seen = observations(report)
    levels = (report.get("audit_visibility") or {}).get("levels") or []
    areas = [ref for name in LIMIT_AREAS if name in categories
             for ref in categories[name][1]["item_refs"]]
    # The audit subsystem is listed by level, so its area line would say the same twice.
    has_levels = AUDIT_SECTION in (report.get("audit_sections") or {})
    if has_levels:
        areas = [r for r in areas if r != "worklist.items.area:%s" % AUDIT_SECTION]
    return {
        "decisions": ["worklist.categories.%d" % categories[n][0] for n in DECISIONS
                      if n in categories],
        "observations": {"state": NOT_AVAILABLE if seen is None else AVAILABLE,
                         "count": None if seen is None else len(seen),
                         "items": [ref for ref, _x in seen or []]},
        "limits": {"counts": ["worklist.categories.%d" % categories[n][0]
                              for n in LIMIT_COUNTS if n in categories],
                   "areas": areas,
                   "audit_levels": ["audit_visibility.levels.%d" % i
                                    for i, lv in enumerate(levels)
                                    if lv["status"] != "COLLECTED"]}}


def _attention_state(attention, report):
    """Whether anything is listed; UNKNOWN when nothing is and the criteria were not counted."""
    listed = any(resolve(report, ref)["count"] for ref in attention["decisions"])
    if listed or attention["observations"]["count"]:
        return "LISTED"
    evaluated = ((report.get("posture") or {}).get("results") or {}).get("total") is not None
    return "NONE_LISTED" if evaluated else "UNKNOWN"


def _material(report):
    """What a manager reads first, by reference: the failed criterion that is first in the work
    list, and what the comparison with an earlier run says of findings (D-143). The lists are None
    when no two runs were compared, which is not the same as an empty list."""
    work = report.get("worklist") or {}
    failed = ["worklist.items.%s" % k for k in work.get("order") or []
              if work["items"][k]["kind"] == "FAIL"]
    results = (report.get("run_comparison") or {}).get("results") or {}
    out = {"first_finding": failed[0] if failed else None, "worsened": None, "new": None,
           "unknown": None}
    if results.get("status") != "COMPARED":
        return out

    def rows(name, keep):
        return ["run_comparison.results.%s.%d" % (name, i)
                for i, r in enumerate(results[name]) if keep(r)]

    def state(row):
        return (row.get("evolution") or {}).get("state")
    out["worsened"] = rows("persistent", lambda r: state(r) == "WORSENED")
    def both(row):          # the criterion changed between the runs, and it failed in both
        return row["old_result"] == row["new_result"] == "FAIL"
    out["new"] = rows("changes", lambda r: r["new_result"] == "FAIL" and not both(r))
    out["unknown"] = (rows("persistent", lambda r: state(r) == "UNKNOWN")
                      + rows("changes", lambda r: state(r) == "UNKNOWN" or both(r)))
    return out


# Answers of the recording view that leave something open, the plainest gap first. An event kind
# that is only not seen in the window can still be recorded, so it is not one of them.
GAPS = ("NOT_CONFIGURED", "CONFIGURED_IN_PART", "NOT_ESTABLISHED", "NOT_TESTED")


def _event_recording(report):
    """How many of the assessed kinds of event the host is set to record. That an evidence level
    was collected says nothing about this. None when the run holds no recording view."""
    kinds = (report.get("recording") or {}).get("classes")
    if not isinstance(kinds, list) or not kinds:
        return None
    return {"total": len(kinds),
            "gaps": [{"answer": word, "count": sum(1 for k in kinds if k["answer"] == word),
                      "items": ["recording.classes.%d" % i for i, k in enumerate(kinds)
                                if k["answer"] == word]} for word in GAPS]}


def build(report):
    """The `overview` block: run it last, after every block it reads is in the model."""
    posture, audit = report.get("posture") or {}, report.get("audit_visibility") or {}
    checks = posture.get("verification") or {}
    levels = audit.get("levels") or []
    attention = _attention(report)
    native = report.get("native_results") or {}

    def line(name, state, ref):
        return {"line": name, "state": state, "ref": ref}
    lines = [
        line("CRITERION_RESULTS", native.get("status"), "posture.results"),
        line("EVIDENCE_COLLECTION", evidence_state(report),
             "posture.areas" if posture.get("areas") else None),
        line("AUDIT_VISIBILITY", audit.get("status"), "audit_visibility.levels"),
        line("EVIDENCE_INTEGRITY", checks.get("evidence_state"), "posture.verification"),
        line("APPROVED_BASELINE", (report.get("baseline_comparison") or {}).get("status"),
             "baseline_comparison"),
        line("FRAMEWORK_VIEWS", (report.get("frameworks") or {}).get("status"), "frameworks"),
        line("ATTENTION", _attention_state(attention, report), "overview.attention")]
    for name, block in OPTIONAL:
        held = report.get(block)
        state = held.get("status") if isinstance(held, dict) else None
        lines.append(line(name, NOT_AVAILABLE if not held else
                          state if isinstance(state, str) else AVAILABLE,
                          block if held else None))
    return {"lines": lines,
            "audit_levels": {"total": len(levels), "collected": sum(
                1 for lv in levels if lv["status"] == "COLLECTED")},
            "event_recording": _event_recording(report),
            "attention": attention,
            "material": _material(report)}
