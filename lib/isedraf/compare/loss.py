# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: How many audit records the kernel lost between two committed runs of one boot.
# Implements: CMP-030, D-135, EVAL-001
#
# The kernel counts lost records from the start of the system. One reading says that records were
# lost at some time; two readings of the same boot say whether they are being lost now. Nothing is
# read for this and no run is made longer: both numbers, and the uptime that shows whether the
# system was started again, are evidence the two runs already hold.
#
# Whether two runs belong to one boot is derived: a system that has been up for longer than the
# time between the runs was not started between them. When that is not shown, no number is given.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Audit record loss between two runs."""
import datetime

from ..shared import text as prose

MEASURED, NOT_MEASURED = "MEASURED", "NOT_MEASURED"
# Seconds. A shorter window says little about a stable state.
SHORTEST_WINDOW = 60
# Seconds the clock and the uptime may differ: a run reads its sources one after the other.
TOLERANCE = 60
LIMIT = ("The numbers hold for this time only. A counter that was reset and then grew above its "
         "earlier value is not detected, and a loss after the kernel is not counted.")


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _reading(core, sections):
    """(lost, uptime, time of collection) of one run; None for what it does not hold."""
    audit = (sections.get("auditsys") or {}).get("evidence") or {}
    source = (audit.get("kernel_sources") or {}).get("status") or {}
    counters = audit.get("kernel_counters") or {}
    lost = _number(counters.get("lost")) if source.get("status") == "COLLECTED" else None
    time = (sections.get("time") or {}).get("evidence") or {}
    try:
        at = datetime.datetime.strptime(core.get("created_at") or "", "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        at = None
    return lost, _number(time.get("uptime_seconds")), at


def between(old, new):
    """The loss between two runs, each given as (core, sections), the earlier one first."""
    (lost_a, up_a, at_a), (lost_b, up_b, at_b) = _reading(*old), _reading(*new)
    out = {"status": NOT_MEASURED, "reason": None, "before": lost_a, "now": lost_b, "lost": None,
           "window_seconds": None}

    def no(token, words):
        return dict(out, reason="%s: %s" % (token, words))
    if lost_a is None or lost_b is None:
        return no("READING_MISSING", "a run holds no loss counter of the kernel; only a Full Audit "
                  "reads it")
    if None in (up_a, up_b, at_a, at_b):
        return no("BOOT_NOT_ESTABLISHED", "a run does not hold the uptime or the time it was made, so "
                  "it is not known whether the system was started between them")
    apart = int((at_b - at_a).total_seconds())
    if up_b < up_a or up_b <= apart + TOLERANCE:
        return no("SYSTEM_STARTED_BETWEEN", "the system was started between the two runs, or that "
                  "cannot be excluded, and the counter begins again at each start")
    if abs((up_b - up_a) - apart) > TOLERANCE:
        return no("CLOCK_CHANGED", "the clock and the uptime disagree about the time between the runs")
    if up_b - up_a < SHORTEST_WINDOW:
        return no("WINDOW_TOO_SHORT", "the runs are less than %d seconds apart" % SHORTEST_WINDOW)
    if lost_b < lost_a:
        return no("COUNTER_RESET", "the counter is lower than before, so somebody reset it")
    return dict(out, status=MEASURED, lost=lost_b - lost_a, window_seconds=up_b - up_a)


def _duration(seconds):
    for size, one, many in ((86400, "day", "days"), (3600, "hour", "hours"), (60, "minute", "minutes")):
        if seconds >= 2 * size:
            return "about %d %s" % (seconds // size, many)
    return "%d seconds" % seconds


def text(found):
    """One paragraph for the terminal and for the report."""
    if found["status"] != MEASURED:
        return "not measured. %s" % prose.sentence(found["reason"])
    older = "; the %d from before are older loss" % found["before"] if found["before"] else ""
    return ("%d in %s. The counter stood at %d before and stands at %d now%s. %s"
            % (found["lost"], _duration(found["window_seconds"]), found["before"], found["now"],
               older, LIMIT))
