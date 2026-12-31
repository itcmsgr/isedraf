# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The terminal form of a comparison and of the history (isedraf compare, list --history).
# Implements: OUT-013, SCOPE-077, STORE-016
#
# Both read committed runs of the invoking user's store. The root route has no form of either.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""v0.9: the terminal text of comparison and history."""
import os
import sys

from .. import ledger, stateroot, summary
from ..exitcodes import OK, PRIVILEGE_REFUSED, STATE_ROOT_UNUSABLE, USAGE_OR_ENGINE
from ..importer import store as imported
from . import evolution, loss, runs

NOTHING_WRITTEN = "Nothing was written."
SHOWN_ROWS = 40                                 # of each answer; the total is always stated

ANSWERS = ("Host changes are differences of recorded configuration. Coverage changes say what a "
           "run could see, and are never changes of the host. Nothing here is approved.")


def _bounded(rows, render, lines):
    for row in rows[:SHOWN_ROWS]:
        lines.extend(render(row))
    if len(rows) > SHOWN_ROWS:
        lines.append("  ... %d more; isedraf report --json holds every one"
                     % (len(rows) - SHOWN_ROWS))


def value_text(value):
    """One old or new value on one line."""
    if value is None:
        return "(none)"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(value_text(v) for v in value) or "(empty)"
    if isinstance(value, dict):
        return "; ".join("%s=%s" % (k, value_text(v)) for k, v in sorted(value.items())
                         if v is not None) or "(empty)"
    return "%s" % value


def _host_row(row):
    lines = summary.wrap("  ", "%s %s: %s" % (row["change"], row["part"], row["entity"]), 4)
    if row["change"] in ("ADDED", "REMOVED"):
        return lines
    for f in row["fields"]:
        lines.extend(summary.wrap("      ", "%s: %s -> %s" % (
            f["field"], value_text(f["old"]), value_text(f["new"])), 8))
    return lines


def _coverage_row(row):
    lines = summary.wrap("  ", "%s %s: %s -> %s" % (row["change"], row["part"],
                                                   row["old_status"], row["new_status"]), 4)
    reason = row["old_reason"] if row["change"] == "GAINED" else row["new_reason"]
    return lines + (summary.wrap("      ", reason, 6) if reason else [])


def _result_row(row):
    text = "%s %s: %s -> %s" % (row["category"], row["criterion_id"],
                                row["old_result"] or "(none)", row["new_result"] or "(none)")
    if row["last_known_result"]:
        text += " (last known: %s in %s)" % (row["last_known_result"],
                                            row["last_known_snapshot_id"])
    found = row["evolution"]
    if found:
        text += "; %s" % evolution.text(found)
    lines = summary.wrap("  ", text, 4)
    for word, names in (("added", found["added"]), ("gone", found["removed"])) if found else ():
        if names:
            lines.extend(summary.wrap("      ", "%s: %s" % (word, "; ".join(names)), 8))
    if found and found["reason"] and found["state"] != evolution.NOT_MEASURED:
        lines.extend(summary.wrap("      ", found["reason"], 8))
    return lines


def comparison_text(found):
    lines = []
    add = lambda first, text, indent=2: lines.extend(summary.wrap(first, text, indent))
    if found["from"]:
        for name in ("from", "to"):
            end = found[name]
            add("%-5s" % (name + ":"), "%s, collected %s" % (end["snapshot_id"],
                                                            end["collected_at"]), 6)
    elif found["to"]:
        add("run: ", found["to"]["snapshot_id"], 5)
    if found["skipped"]:
        lines.append("Runs passed over:")
        _bounded(found["skipped"], lambda s: summary.wrap(
            "  ", "%s: %s" % (s["snapshot_id"], s["reason"]), 4), lines)
    if found["status"] != runs.COMPARED:
        add("", "%s. %s" % (found["status"], found["reason"]))
        return "\n".join(lines) + "\n"
    counts, results = found["counts"], found["results"]
    add("", ANSWERS, 0)
    lines.extend(["", "Host changes (%d):" % counts["host_changes"]])
    _bounded(found["host_changes"], _host_row, lines)
    apart = [p for p in found["parts"] if p["result"] == "NOT_COMPARABLE"]
    lines.extend(["", "Compared parts: %d; not comparable: %d" % (counts["parts_compared"],
                                                                  len(apart))])
    for p in apart:
        add("  ", "%s: %s" % (p["part"], p["reason"]), 4)
    lines.extend(["", "Coverage changes (%d):" % counts["coverage_changes"]])
    _bounded(found["coverage_changes"], _coverage_row, lines)
    if results["status"] != runs.COMPARED:
        lines.append("")
        add("Result changes: ", "not compared. %s" % results["reason"])
    else:
        lines.extend(["", "Result changes (%d):" % counts["result_changes"]])
        _bounded(results["changes"], _result_row, lines)
        lines.append("Findings in both runs (%d):" % counts["persistent_findings"])
        _bounded(results["persistent"], _result_row, lines)
    lines.append("")
    add("Audit records lost between the runs: ", loss.text(found["audit_loss"]))
    return "\n".join(lines) + "\n"


def counts_text(counts, missing):
    return missing if counts is None else ", ".join(
        "%d %s" % (n, name) for name, n in sorted(counts.items())) or "none"


def history_text(found, root):
    lines = summary.wrap("Store: ", root, 2)
    lines.extend(["", "History (%d of %d committed runs, oldest first; UTC):"
                  % (found["shown"], found["total"])])
    for r in found["runs"]:
        lines.append("  %s  %s" % (r["snapshot_id"], r["collected_at"]))
        lines.extend(summary.wrap("    ", "%s, ISEDRAF %s" % (
            r["run_mode"] or "run mode not recorded", r["engine_version"] or "not recorded"), 6))
        if r["problem"] and r["collection_counts"] is None:
            lines.append("    not read: %s" % r["problem"])
            continue
        lines.extend(summary.wrap("    areas: ", counts_text(
            r["collection_counts"], "none; the run holds the host identity only"), 6))
        lines.extend(summary.wrap("    results: ", counts_text(
            r["result_counts"], r["problem"] or "not evaluated"), 6))
    if found["shown"] < found["total"]:
        lines.append("  %d older; isedraf list --history --all shows every one"
                     % (found["total"] - found["shown"]))
    if not found["runs"]:
        lines.append("  none yet; start with: isedraf audit")
    return "\n".join(lines) + "\n"


def history(root, show_all, out, err):
    """`isedraf list --history`, after cmd_list resolved and checked the store."""
    try:
        found = runs.history(root, newest=None if show_all else summary.LIST_NEWEST)
    except (ledger.IntegrityFailure, OSError, ValueError) as exc:
        err.write(summary.refusal("%s" % exc, NOTHING_WRITTEN))
        return USAGE_OR_ENGINE
    out.write(history_text(found, root))
    return OK


def _imported_store(root, named):
    """The store of the imported runs named here, or `root` when neither is an import (D-136).
    A comparison of imports is explicit: both runs are named, and both are of one host."""
    where = dict((run["snapshot_id"], run["root"]) for run in imported.imported_runs(root))
    stores = [where.get(snapshot_id) for snapshot_id in named]
    if not any(stores):
        return root
    if None in stores or stores[0] != stores[1]:
        raise runs.Refused("IMPORTED_RUNS_NOT_ONE_HOST", "an imported run is compared only with "
                           "another import of the same host; name both, --from and --to")
    return stores[0]


def cmd_compare(args, refuse_unrecovered, out=None, err=None):
    """`isedraf compare [--from ID] [--to ID]`.
    `refuse_unrecovered(root, err)` is the CLI's own ledger check (STORE-016)."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    try:
        root, state_root_class = stateroot.resolve()
        if os.path.isdir(root) and state_root_class == stateroot.USER_PRODUCTION:
            stateroot.check_user_root(root, os.geteuid())
    except stateroot.PrivilegeRefused as exc:
        err.write(summary.refusal("%s" % exc, "Nothing was read or written."))
        return PRIVILEGE_REFUSED
    except stateroot.StateRootError as exc:
        err.write(summary.refusal("%s" % exc, "Nothing was read or written."))
        return STATE_ROOT_UNUSABLE
    out.write(summary.header("isedraf compare", state_root_class))
    if not os.path.isdir(root):
        out.write("\n".join(summary.wrap("", "No evidence store yet at %s." % root, 2))
                  + "\nStart with: isedraf audit\n")
        return OK
    refused = refuse_unrecovered(root, err)
    if refused is not None:
        return refused
    try:
        named = (getattr(args, "from", None), getattr(args, "to", None))
        found = runs.compare(_imported_store(root, named), *named)
    except (runs.Refused, ledger.IntegrityFailure, OSError, ValueError) as exc:
        err.write(summary.refusal("%s" % exc, NOTHING_WRITTEN, "isedraf list --history"))
        return USAGE_OR_ENGINE
    out.write(comparison_text(found))
    return OK
