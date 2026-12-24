# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The terminal text and the command record of `isedraf recording`.
# Implements: D-76, REC-001, D-129
#
# Formats the block that recording/view.py derived; computes nothing. COMMAND is the record
# commands.py takes.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""isedraf recording: text and command record."""
from isedraf import summary
from isedraf.shared import text as prose

COMMAND = {
    "path": ("recording",),
    "group": "View results",
    "summary": "show what the latest run established about event recording",
    "effect": "RENDERS",
    "privilege": "your normal user, on your store. The system store's view is part of "
                 "`sudo isedraf report`",
    "writes": "nothing; it collects nothing and evaluates nothing",
    "options": (),
    "arguments": (),
    "examples": ("isedraf recording",),
    "exits": {"isedraf recording": (0, 64, 67, 70)},
    "exit_notes": {0: "the view was shown; its answers are not results"},
    "sudo_forms": (),
    "missing": None,
}

STATE_WORDS = {"RECORDS": "records it", "RECORDS_IN_PART": "records it in part",
               "NO_RULE_NEEDED": "needs no rule", "NOT_CONFIGURED": "not configured",
               "NOT_ESTABLISHED": "not established", "NOT_TESTED": "not read",
               "ACTIVE": "active", "KERNEL_DISABLED": "turned off",
               "NO_DAEMON": "no daemon receives records"}


def configuration_text(entry):
    found = entry.get("configuration")
    if not found:
        return "does not apply"
    return "declared rules: %s; loaded rules: %s; kernel and daemon: %s" % tuple(
        STATE_WORDS[found[k]] for k in ("declared", "loaded", "active"))


def observed_text(entry):
    """The observation in words, without its count, so a renderer can label the number."""
    seen = entry.get("observed")
    if not seen:
        return "does not apply"
    if seen["status"] == "NOT_TESTED":
        return "no log window was read"
    if seen["status"] != "OBSERVED":
        return "none in the window"
    return "first %s, last %s" % (seen["oldest"], seen["newest"])


def window_text(window):
    if window["records"] is None:
        return "no audit log window was read"
    return "%d records from %s to %s; %s" % (
        window["records"], window["oldest_record"] or "an unknown time",
        window["newest_record"] or "an unknown time",
        "the whole local log" if window["whole_log"]
        else "a bounded part of the local log, not all of it")


def render(block, observations):
    """The whole text under the command's header."""
    out = summary.wrap("", block["scope"], 0) + [""]
    out += summary.wrap("Audit log window: ", window_text(block["window"]) + ".", 2)
    if block["window"]["gaps"]:
        out += summary.wrap("  ", "%d part(s) of the log could not be read."
                            % block["window"]["gaps"], 2)
    for item in observations:
        out += [""] + summary.wrap("Observation: ", item["title"] + ".", 2)
        for key, words in (("observed", "observed"), ("matters", "why it matters"),
                           ("unknown", "unknown"), ("next", "next")):
            out += summary.wrap("  %s: " % words, item[key], 4)
    for entry in block["classes"]:
        out += [""] + summary.wrap("%s: " % entry["title"], entry["answer_text"], 2)
        out += summary.wrap("  source: ", entry["source"], 4)
        if entry["configuration"]:
            out += summary.wrap("  configuration: ", configuration_text(entry), 4)
            seen = entry["observed"]
            count = "%d event(s), " % seen["events"] if seen["events"] else ""
            out += summary.wrap("  observed: ", count + observed_text(entry), 4)
        out += summary.wrap("  kept: ", entry["persistence"], 4)
        for limit in entry["limits"]:
            out += summary.wrap("  limit: ", limit, 4)
    out += ["", "Operational health of the audit system:"]
    for part in block["health"]:
        out += summary.wrap("  %s: " % part["title"], part["text"], 4)
    out += [""] + summary.wrap("Forwarding: ", prose.sentence(block["forwarding"]), 2)
    out += summary.wrap("", block["protection"], 0)
    return "\n".join(out) + "\n"
