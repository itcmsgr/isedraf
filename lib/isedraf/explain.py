# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Render one native criterion record - `isedraf explain` and the generated page.
# Implements: D-77, D-80, D-111, D-134, EVAL-001, EVAL-009
#
# Pure: a record in, lines out. The CLI prints them; scripts/docs/criteria_pages.py writes
# the same lines as the generated documentation page, so the two can never say different
# things (EVAL-009: one record, every surface). No state root, no evidence, no evaluation.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""EVAL-009: explaining a criterion is rendering its record."""
from isedraf.shared import text as prose
from isedraf.summary import wrap


LIFECYCLE = "EXPERIMENTAL"          # D-80: every control in the prototype
# D-77, EVAL-009 as amended by D-130: explaining a criterion describes a capability; a baseline and
# its delta belong to an evidence store, so the explanation says where they are shown instead of
# stating something about a store it has not read.
STORE_STATE = ("belongs to an evidence store, not to a criterion: `isedraf evaluate` (or `sudo "
               "isedraf evaluate`) compares the latest run with the store's approved baseline")
STORE_DELTA = ("per run, in the Baseline comparison of the evaluation and of the report "
               "(since 0.4.0)")


# The "Verified on" part (v0.7.x verification matrix design, section 8): lab runs of ISEDRAF
# itself, never a statement about the host being explained.
ROUTES = {"STANDARD_AUDIT": "Standard Audit", "FULL_AUDIT": "Full Audit"}
MEASURED = {"LAB_CONFIRMED": "independently confirmed",
            "MISMATCH": "MISMATCH, the independent reading disagreed",
            "RAN_NOT_VERIFIED": "ran, not independently verified",
            "FIXTURE_ONLY": "by fixture"}
NO_ROW = "No independent verification recorded."
UNREADABLE = "Verification data could not be read (%s); this says nothing about the criterion."


def verified_lines(criterion_id, matrix=None, unreadable=None):
    """The "Verified on" lines for one criterion, from the loaded matrix or the reason it
    could not be loaded. One heading per platform and route (or per fixture file), then one
    line per scenario with its outcome."""
    if unreadable is not None:
        return ["", "Verified on"] + wrap("  ", UNREADABLE % unreadable, 2)
    rows = [r for r in matrix["rows"] if r.get("criterion_id") == criterion_id]
    out = ["", "Verified on (matrix %s)" % matrix["matrix_version"][:12]]
    if not rows:
        return out + wrap("  ", NO_ROW, 2)
    groups = []
    for r in rows:
        if r.get("measured_status") == "FIXTURE_ONLY":
            head = "Fixture, %s" % (r.get("test_file") or "test")
        else:
            head = "%s %s %s, %s, build %s" % (r.get("distro_id"), r.get("distro_version_id"),
                                               r.get("arch"), ROUTES.get(r.get("route"),
                                                                         r.get("route")),
                                               (r.get("build_commit") or "")[:7])
        if head not in [g[0] for g in groups]:
            groups.append((head, []))
        [g for g in groups if g[0] == head][0][1].append(r)
    for head, members in groups:
        out += wrap("  ", head, 4)
        for r in members:
            text = "%s: %s, %s" % (r.get("scenario"), r.get("result"),
                                   MEASURED.get(r.get("measured_status"), r.get("measured_status")))
            if r.get("current_validity") == "NEEDS_RECHECK":
                text += ", NEEDS_RECHECK"
            out += wrap("    ", text, 6)
    return out


def _items(value):
    return value if isinstance(value, list) else [value]


def lines(c):
    """The explanation of one criterion record, as a list of text lines.

    v0.5 terminal rule (owner, 2026-11-20): every line fits 80 columns; prose wraps, and an
    artifact path, a JSON pointer or a command is never split - a pointer gets its own line."""
    sem = c["evaluation_semantics"]
    out = ["%s  (version %d, %s)" % (c["criterion_id"], c["version"],
                                     c.get("lifecycle", LIFECYCLE))]
    if c.get("title"):                    # D-130: the catalogue's short name
        out.append(c["title"])
    if c.get("introduced_in"):
        route = {"STANDARD_AUDIT": "a Standard Audit", "FULL_AUDIT": "a Full Audit"}.get(
            c["minimum_run"]["route"], c["minimum_run"]["route"])
        out += wrap("", "Introduced in ISEDRAF %s. Needs at least %s: %s; that is necessary, "
                    "not sufficient." % (c["introduced_in"], route,
                                         prose.clause(c["minimum_run"]["reason"])), 2)
    out += ["", "Purpose"] + wrap("  ", c["purpose"], 2) + ["", "Why it matters"]
    out += wrap("  ", c["rationale"], 2) + [""]
    out += wrap("Check type      ", c["check_type"], 16)
    out += wrap("Severity        ", "%s (default_severity; a FAIL finding takes it unchanged)"
                % c["default_severity"], 16)
    out += wrap("Applicability   ", c["applicability"], 16) + ["", "Facts required"]
    for f in _items(c["facts_required"]):
        out += wrap("  - ", f, 4)
    out += ["", "Dimensions"]
    for name in ("declared", "resolved", "active"):
        if isinstance(c["dimensions"], dict) and name in c["dimensions"]:
            out += wrap("  %-9s " % name, c["dimensions"][name], 12)
    out += ["", "How it is evaluated"] + wrap("  Input: ", sem["input"], 4)
    out.append("  Evidence is sufficient when:")
    for s in sem["evidence_sufficient_when"]:
        out += wrap("    - ", s, 6)
    out.append("  Results:")
    for rule in sem["rules"]:
        out += wrap("    %-14s " % rule["result"], rule["when"], 19)
    out += wrap("  Never produced: ", ", ".join(sem.get("never_produced", [])), 4)
    out += wrap("  ", sem["determinism"], 2)
    out += ["", "Limitations - what a result does not establish"]
    for s in _items(c["limitations"]):
        out += wrap("  - ", s, 4)
    out += ["", "Evidence pointers"]
    for p in c["evidence_pointers"]:
        out.append("  - %s" % p["artifact"])
        out.append("      %s" % p["pointer"])
        out += wrap("      ", p["role"], 6)
    if c.get("manual_verification"):
        out += ["", "Manual verification (read-only)"] + wrap("  ", c["manual_verification"], 2)
    if c.get("remediation_guidance"):
        out += ["", "Remediation guidance (illustrative; ISEDRAF changes nothing)"]
        out += wrap("  ", c["remediation_guidance"], 2)
    out += [""] + wrap("Baseline state  ", STORE_STATE, 16)
    out += wrap("Delta           ", STORE_DELTA, 16)
    return out
