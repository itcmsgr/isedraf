# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: How criterion results changed between two evaluations, and the life of a finding.
# Implements: CMP-030, CMP-031, EVAL-005, D-143
#
# Pure. A finding is RESOLVED only by a PASS of the same criterion version: a result that is no
# longer evaluated, no longer applicable or made by another version of the criterion is its own
# category. NOT_EVALUATED before means nothing was known, so a FAIL after it is newly evaluated and
# is never called new on the host.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The changes of criterion results between two runs."""
from . import evolution

NEW, RESOLVED, PERSISTENT, REOPENED = "NEW", "RESOLVED", "PERSISTENT", "REOPENED"
NEWLY_EVALUATED = "NEWLY_EVALUATED"
NO_LONGER_EVALUATED = "NO_LONGER_EVALUATED"
NO_LONGER_APPLICABLE = "NO_LONGER_APPLICABLE"
RESULT_CHANGED = "RESULT_CHANGED"
VERSION_CHANGED = "CRITERION_VERSION_CHANGED"
CRITERION_ADDED = "CRITERION_ADDED"
CRITERION_ABSENT = "CRITERION_NOT_IN_LATER_RUN"
CATEGORIES = (NEW, REOPENED, RESOLVED, NEWLY_EVALUATED, NO_LONGER_EVALUATED,
              NO_LONGER_APPLICABLE, RESULT_CHANGED, VERSION_CHANGED, CRITERION_ADDED,
              CRITERION_ABSENT)

FAIL, PASS, NOT_EVALUATED = "FAIL", "PASS", "NOT_EVALUATED"
NOT_APPLICABLE = "NOT_APPLICABLE"


def _category(old, new, failed_before):
    if old is None:
        return CRITERION_ADDED
    if new is None:
        return CRITERION_ABSENT
    if old["criterion_version"] != new["criterion_version"]:
        return VERSION_CHANGED
    before, after = old["result"], new["result"]
    if before == after:
        return PERSISTENT if after == FAIL else None
    if after == NOT_EVALUATED:
        return NO_LONGER_EVALUATED
    if before == NOT_EVALUATED:
        return NEWLY_EVALUATED
    if after == FAIL:
        return REOPENED if failed_before else NEW
    if before == FAIL and after == PASS:
        return RESOLVED
    if before == FAIL and after == NOT_APPLICABLE:
        return NO_LONGER_APPLICABLE
    return RESULT_CHANGED


def _last_known(criterion_id, version, earlier):
    """(result, snapshot id) of the newest earlier run that evaluated this criterion version."""
    for run in earlier:
        row = run["results"].get(criterion_id)
        if row and row["criterion_version"] == version and row["result"] != NOT_EVALUATED:
            return row["result"], run["snapshot_id"]
    return None, None


def _evolution(category, old, new, collected):
    """How the extent of a finding changed (D-143); None for a row that is no finding now or that
    the later run did evaluate."""
    if category == PERSISTENT:
        return evolution.between(old, new, collected)
    if category == NO_LONGER_EVALUATED and old["result"] == FAIL:
        return evolution.lost(old)
    if new is not None and new["result"] == FAIL and category != VERSION_CHANGED:
        return evolution.initial(new)
    return None


def compare_results(old, new, earlier=(), collected=()):
    """(changes, persistent findings). `old` and `new` are {criterion_id: result row};
    `earlier` holds the runs before `old`, newest first, each {snapshot_id, results}; `collected`
    names the areas both runs collected completely."""
    changes, persistent = [], []
    for cid in sorted(set(old) | set(new)):
        a, b = old.get(cid), new.get(cid)
        version = (b or a)["criterion_version"]
        failed_before = any(
            (run["results"].get(cid) or {}).get("result") == FAIL
            and run["results"][cid]["criterion_version"] == version for run in earlier)
        category = _category(a, b, failed_before)
        if category is None:
            continue
        row = {"criterion_id": cid, "category": category,
               "old_result": a["result"] if a else None, "new_result": b["result"] if b else None,
               "old_reason_code": a.get("reason_code") if a else None,
               "new_reason_code": b.get("reason_code") if b else None,
               "old_version": a["criterion_version"] if a else None,
               "new_version": b["criterion_version"] if b else None,
               "last_known_result": None, "last_known_snapshot_id": None,
               "evolution": _evolution(category, a, b, collected)}
        if category == NEWLY_EVALUATED:
            row["last_known_result"], row["last_known_snapshot_id"] = _last_known(
                cid, version, earlier)
        (persistent if category == PERSISTENT else changes).append(row)
    return changes, persistent


def compare_mappings(old, new):
    """Changes of mapping versions: {pack: version} of each run. None when not given."""
    if old is None or new is None:
        return {"status": "NOT_COMPARED",
                "reason": "MAPPINGS_NOT_GIVEN: no mapping versions were given", "changes": []}
    return {"status": "COMPARED", "reason": None,
            "changes": [{"mapping": name, "old_version": old.get(name),
                         "new_version": new.get(name)}
                        for name in sorted(set(old) | set(new))
                        if old.get(name) != new.get(name)]}
