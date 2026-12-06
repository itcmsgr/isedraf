# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The run summary at the top of a report: six lines, each counting one section below.
# Implements: D-129, REC-005, CMP-001
#
# 0.7.1 (owner, 2026-12-04). Read from the report model already built for the run and from
# nothing else: it collects, evaluates, compares and reads no file. Every count is the count of
# the section it names, so the summary and the detail cannot disagree; it adds no verdict and
# no score, and the JSON report does not carry it. A missing or failing evaluation, and a
# comparison that was not performed, are said as such and never as zero.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The six run-summary lines of a report, from its model."""

from ..summary import STORE_WORDS
from .sections import ORDER

# Where each line's detail is, as (Markdown anchor, HTML id, section heading).
EVIDENCE = ("#evidence", "#run", "Evidence")
AREAS = ("#audit-sections", "#sections", "Audit sections")
NATIVE = ("#native-criteria", "#native-criteria", "Native criteria")
BASELINE = ("#baseline-comparison", "#baseline-comparison", "Baseline comparison")
RUN = EVIDENCE

FRAMING = ("Each line counts the section it names; nothing is judged again here, and "
           "Report status keeps its meaning.")

# What `verify.verify_store` checks when no narrower scope was set (the Full Audit route sets
# its own, `launcher.renderer.SCOPE`).
STORE_SCOPE = ("the ledger chain and every snapshot in the store (manifest hashes, state hashes "
               "and ledger bindings recomputed from the stored files)")

AREA_WORDS = (("COLLECTED", "collected"), ("PARTIAL", "partial"), ("NOT_TESTED", "not tested"),
              ("ERROR", "error"))
ALWAYS_SHOWN = ("COLLECTED", "PARTIAL", "NOT_TESTED")
RESULTS = ("PASS", "FAIL", "MANUAL_REVIEW", "NOT_APPLICABLE", "NOT_EVALUATED")
RESULTS_ALWAYS = ("PASS", "FAIL", "NOT_EVALUATED")
FINDINGS_NAMED = 4


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def route(ident):
    """The run's route in operator words."""
    if ident.get("run_mode") == "FULL_AUDIT":
        return "Full Audit"
    words = STORE_WORDS.get(ident.get("state_root_class"))
    return words[0] if words else (ident.get("run_mode") or "route not recorded")


def run_line(report):
    ident = report.get("identity_evidence") or {}
    if not ident.get("available"):
        return "no committed run: %s" % (ident.get("reason") or "not recorded")
    platform = (((report.get("inventory") or {}).get("subdomains") or {})
                .get("platform") or {}).get("data") or {}
    where = " ".join(v for v in (platform.get("pretty_name"), platform.get("architecture")) if v)
    return "%s, %s, %s" % (ident.get("snapshot_id"), route(ident),
                           where or "platform not collected")


def evidence_line(report):
    ident = report.get("identity_evidence") or {}
    verification = ident.get("verification") or {}
    verified = verification.get("verified")
    if verified is True:
        return "verifies: %s" % (verification.get("scope") or STORE_SCOPE)
    if verified is False:
        return "does NOT verify: %s; see Evidence" % _plural(
            len(verification.get("problems") or []), "problem")
    return "not verified: %s" % (ident.get("reason") or "no committed snapshot")


def areas_line(report):
    sections = report.get("audit_sections")
    if not sections:
        return "no audit sections in this report"
    rank = dict((n, i) for i, n in enumerate(ORDER))
    named = {}
    for name, s in sorted(sections.items(), key=lambda kv: (rank.get(kv[0], len(rank)), kv[0])):
        named.setdefault(s.get("collection_status"), []).append(s.get("title") or name)
    parts = []
    for status, word in AREA_WORDS:
        titles = named.pop(status, [])
        if titles or status in ALWAYS_SHOWN:
            parts.append("%d %s%s" % (len(titles), word,
                                      "" if status == "COLLECTED" or not titles
                                      else " (%s)" % ", ".join(titles)))
    for status, titles in sorted(named.items(), key=lambda kv: str(kv[0])):
        parts.append("%d %s (%s)" % (len(titles), status, ", ".join(titles)))
    return "%s: %s" % (_plural(len(sections), "area"), ", ".join(parts))


def _native_unavailable(native):
    status = native.get("status")
    if status == "DOES_NOT_VERIFY":
        return "the stored evaluation %s does NOT verify (%s); see Native criteria" % (
            native.get("evaluation_id"), _plural(len(native.get("problems") or []), "problem"))
    if status == "NO_EVALUATION":
        return "not evaluated: %s" % native.get("reason")
    return "not shown: %s" % (native.get("reason") or status)


def native_line(report):
    native = report.get("native_results") or {}
    if native.get("status") != "EVALUATED":
        return _native_unavailable(native)
    results = native.get("results") or []
    counts = dict((r, 0) for r in RESULTS)
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    parts = ["%d %s" % (counts[r], r) for r in RESULTS if counts[r] or r in RESULTS_ALWAYS]
    parts += ["%d %s" % (n, r) for r, n in sorted(counts.items()) if r not in RESULTS and n]
    text = "%s: %s" % (_plural(len(results), "result"), ", ".join(parts))
    needs = ((native.get("not_evaluated") or {}).get("needs_full_audit")) or []
    if needs:
        text += " (%d need a Full Audit)" % len(needs)
    return text


def findings_line(report):
    native = report.get("native_results") or {}
    if native.get("status") != "EVALUATED":
        return "none shown, because %s" % _native_unavailable(native)
    found = [r for r in native.get("results") or [] if r.get("finding_severity")]
    if not found:
        return "0: this evaluation recorded no finding"
    named = ", ".join("%s (%s)" % (r["criterion_id"], r["finding_severity"])
                      for r in found[:FINDINGS_NAMED])
    more = len(found) - FINDINGS_NAMED
    return "%d: %s%s" % (len(found), named, " and %d more" % more if more > 0 else "")


def baseline_line(report):
    cmp_ = report.get("baseline_comparison") or {}
    status = cmp_.get("status")
    native = report.get("native_results") or {}
    if native.get("status") == "DOES_NOT_VERIFY":
        # The model's NOT_EVALUATED reason says "not evaluated"; this run was evaluated and its
        # stored evaluation fails verification, so the comparison in it is not shown.
        return "none shown, because %s" % _native_unavailable(native)
    if status == "NO_BASELINE":
        return "no approved baseline was in force when this run was evaluated"
    if status not in ("COMPARED", "NOT_COMPARED"):
        return "no comparison: %s" % (cmp_.get("reason") or "none recorded")
    where = "baseline %s (profile %s)" % (cmp_.get("baseline_revision"),
                                          (cmp_.get("profile") or {}).get("profile_id"))
    if status == "NOT_COMPARED":
        return "not compared with %s: %s" % (where, cmp_.get("reason") or "no reason recorded")
    kinds = {}
    for row in cmp_.get("changes") or []:
        kinds[row.get("primitive")] = kinds.get(row.get("primitive"), 0) + 1
    if not kinds:
        return "compared with %s: no change rows" % where
    return "compared with %s: %s (%s)" % (
        where, _plural(sum(kinds.values()), "change row"),
        ", ".join("%d %s" % (n, k) for k, n in sorted(kinds.items(), key=lambda kv: str(kv[0]))))


def lines(report):
    """[(label, text, (markdown anchor, html id, heading))], in reading order."""
    return [("Run", run_line(report), RUN),
            ("Evidence", evidence_line(report), EVIDENCE),
            ("Areas", areas_line(report), AREAS),
            ("Native criteria", native_line(report), NATIVE),
            ("Findings", findings_line(report), NATIVE),
            ("Baseline", baseline_line(report), BASELINE)]
