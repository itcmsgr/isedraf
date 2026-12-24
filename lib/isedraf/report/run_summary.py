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
# nothing else: it collects, evaluates, compares and reads no file. Every count is made once by
# the model builder (`posture`, views.py) from the section it names, so the summary and the
# detail cannot disagree, and this module only words it; it adds no verdict and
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

from .views import before_export, resolve

# Where each line's detail is, as (Markdown anchor, HTML id, section heading).
EVIDENCE = ("#evidence", "#evidence", "Evidence")
AREAS = ("#audit-sections", "#audit-sections", "Audit sections")
NATIVE = ("#native-criteria", "#native-criteria", "Native criteria")
BASELINE = ("#baseline-comparison", "#baseline-comparison", "Baseline comparison")
RUN = EVIDENCE

FRAMING = ("Each line counts the section it names; nothing is judged again here, and "
           "Report status keeps its meaning.")

# What `verify.verify_store` checks when no narrower scope was set (the Full Audit route sets
# its own, `launcher.renderer.SCOPE`).
STORE_SCOPE = ("the ledger chain and every snapshot in the store (manifest hashes, state hashes "
               "and ledger bindings recomputed from the stored files)")

AREA_WORDS = {"COLLECTED": "collected", "PARTIAL": "partial", "NOT_TESTED": "not tested",
              "ERROR": "error"}
RESULTS_ALWAYS = ("PASS", "FAIL", "NOT_EVALUATED")


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def _posture(report):
    return report.get("posture") or {}


def run_line(report):
    ident = report.get("identity_evidence") or {}
    if not ident.get("available"):
        return "no committed run: %s" % (ident.get("reason") or "not recorded")
    platform = (((report.get("inventory") or {}).get("subdomains") or {})
                .get("platform") or {}).get("data") or {}
    where = " ".join(v for v in (platform.get("pretty_name"), platform.get("architecture")) if v)
    return "%s, %s, %s" % (ident.get("snapshot_id"), (report.get("scope") or {}).get("route"),
                           where or "platform not collected")


def evidence_line(report):
    ident = report.get("identity_evidence") or {}
    verification = ident.get("verification") or {}
    verified = verification.get("verified")
    if verified is True:
        return "%s: %s" % (before_export(report) or "verifies",
                           verification.get("scope") or STORE_SCOPE)
    if verified is False:
        return "does NOT verify: %s; see Evidence" % _plural(
            _posture(report)["verification"]["problems"], "problem")
    return "not verified: %s" % (ident.get("reason") or "no committed snapshot")


def areas_line(report):
    areas = _posture(report).get("areas")
    if not areas:
        return "no audit sections in this report"
    parts = []
    for group in areas["groups"]:
        status = group["status"]
        titles = [resolve(report, ref).get("title") or ref.split(".", 1)[1]
                  for ref in group["areas"]]
        if status in AREA_WORDS:
            parts.append("%d %s%s" % (group["count"], AREA_WORDS[status],
                                      "" if status == "COLLECTED" or not titles
                                      else " (%s)" % ", ".join(titles)))
        else:
            parts.append("%d %s (%s)" % (group["count"], status, ", ".join(titles)))
    return "%s: %s" % (_plural(areas["total"], "area"), ", ".join(parts))


def _native_unavailable(report):
    native = report.get("native_results") or {}
    status = native.get("status")
    if status == "DOES_NOT_VERIFY":
        return "the stored evaluation %s does NOT verify (%s); see Native criteria" % (
            native.get("evaluation_id"),
            _plural(_posture(report)["results"]["problems"], "problem"))
    if status == "NO_EVALUATION":
        return "not evaluated: %s" % native.get("reason")
    return "not shown: %s" % (native.get("reason") or status)


def native_line(report):
    results = _posture(report).get("results") or {}
    if results.get("total") is None:
        return _native_unavailable(report)
    parts = ["%d %s" % (row["count"], row["result"]) for row in results["by_result"]
             if row["count"] or row["result"] in RESULTS_ALWAYS]
    text = "%s: %s" % (_plural(results["total"], "result"), ", ".join(parts))
    if results["needs_full_audit"]:
        text += " (%d need a Full Audit)" % results["needs_full_audit"]
    return text


def findings_line(report):
    findings = _posture(report).get("findings") or {}
    if findings.get("count") is None:
        return "none shown, because %s" % _native_unavailable(report)
    if not findings["count"]:
        return "0: this evaluation recorded no finding"
    named = ", ".join("%s (%s)" % (row["criterion_id"], row["finding_severity"])
                      for row in (resolve(report, ref) for ref in findings["named"]))
    more = findings["more"]
    return "%d: %s%s" % (findings["count"], named, " and %d more" % more if more > 0 else "")


def baseline_line(report):
    cmp_ = report.get("baseline_comparison") or {}
    status = cmp_.get("status")
    headline = _posture(report).get("changes") or {}
    if headline.get("evaluation_does_not_verify"):
        # The model's NOT_EVALUATED reason says "not evaluated"; this run was evaluated and its
        # stored evaluation fails verification, so the comparison in it is not shown.
        return "none shown, because %s" % _native_unavailable(report)
    if status == "NO_BASELINE":
        return "no approved baseline was in force when this run was evaluated"
    if status not in ("COMPARED", "NOT_COMPARED"):
        return "no comparison: %s" % (cmp_.get("reason") or "none recorded")
    where = "baseline %s (profile %s)" % (cmp_.get("baseline_revision"),
                                          (cmp_.get("profile") or {}).get("profile_id"))
    if status == "NOT_COMPARED":
        return "not compared with %s: %s" % (where, cmp_.get("reason") or "no reason recorded")
    if not headline.get("rows"):
        return "compared with %s: no change rows" % where
    return "compared with %s: %s (%s)" % (
        where, _plural(headline["rows"], "change row"),
        ", ".join("%d %s" % (row["count"], row["primitive"]) for row in headline["by_primitive"]))


def lines(report):
    """[(label, text, (markdown anchor, html id, heading))], in reading order."""
    return [("Run", run_line(report), RUN),
            ("Evidence", evidence_line(report), EVIDENCE),
            ("Areas", areas_line(report), AREAS),
            ("Native criteria", native_line(report), NATIVE),
            ("Findings", findings_line(report), NATIVE),
            ("Baseline", baseline_line(report), BASELINE)]
