# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The previous comparable run, the comparison of two runs, and the history of a store.
# Implements: CMP-030, CMP-031, SNAP-013, OUT-013
#
# A comparison gives three answers that are never added together: what changed on the host, what a
# run could see that the other could not, and which criterion results changed. It needs no baseline
# and changes none; comparing is not approving.
#
# The previous comparable run is the newest earlier run of the same host identity, store class and
# run mode that verifies. Every run passed over is named with its reason.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Comparison of committed runs, and their history."""
from .. import ledger
from ..status import COLLECTED
from . import delta, evidence, evolution, findings, loss

COMPARED, NOT_COMPARABLE = "COMPARED", "NOT_COMPARABLE"
NO_EARLIER_RUN, NOT_SHOWN = "NO_EARLIER_RUN", "NOT_SHOWN"

UNKNOWN_RUN = "UNKNOWN_RUN"
RUNS_OUT_OF_ORDER = "RUNS_OUT_OF_ORDER"
HOST_MISMATCH = "HOST_MISMATCH"
HOST_NOT_ESTABLISHED = "HOST_IDENTITY_NOT_COLLECTED"
OTHER_STORE_CLASS, OTHER_RUN_MODE = "OTHER_STORE_CLASS", "OTHER_RUN_MODE"
RUN_NOT_EVALUATED = "RUN_NOT_EVALUATED"
NOT_CARRIED = ("EARLIER_RUNS_NOT_CARRIED: the ledger names earlier runs, and none of them is part "
               "of what this report was given")
# AUTH-032: a report that was handed some runs of a store says so of the others; their files are there.
RUN_NOT_CARRIED = "RUN_NOT_CARRIED"
HISTORY_NEWEST = 20
# D-143: the findings of both runs, by what became of their extent.
EVOLUTIONS = (("findings_worsened", evolution.WORSENED), ("findings_improved", evolution.IMPROVED),
              ("findings_changed", evolution.CHANGED))


class Refused(Exception):
    """The request names runs that cannot be compared as asked. args = (token, detail)."""

    def __init__(self, token, detail):
        Exception.__init__(self, token, detail)
        self.token, self.detail = token, detail

    def __str__(self):
        return "%s: %s" % (self.token, self.detail)


def _index(records, snapshot_id):
    for i, r in enumerate(records):
        if r["snapshot_id"] == snapshot_id:
            return i
    raise Refused(UNKNOWN_RUN, "%s is not a committed run of this store" % snapshot_id)


def _collected_host(core):
    identity = (core.get("sections") or {}).get("host_identity") or {}
    return core.get("host_id") if identity.get("collection_status") == COLLECTED else None


def _difference(core, other):
    """Why `other` is not a run of the same host, store class and run mode as `core`, or None."""
    host = _collected_host(other)
    if host is None:
        return HOST_NOT_ESTABLISHED
    if host != _collected_host(core):
        return HOST_MISMATCH
    if other.get("state_root") != core.get("state_root"):
        return OTHER_STORE_CLASS
    return None if other.get("run_mode") == core.get("run_mode") else OTHER_RUN_MODE


def previous(root, records, index, core):
    """(record or None, skipped, carried): the newest earlier comparable run. `carried` is False
    when earlier runs exist and the files of none of them are here."""
    skipped, present = [], 0
    for record in reversed(records[:index]):
        try:
            other = evidence.header(root, record)
            present += 1
            reason = _difference(core, other)
            if reason is None:
                evidence.run(root, record)
                return record, skipped, True
        except evidence.Unusable as exc:
            present += exc.token != evidence.FILES_NOT_PRESENT
            reason = exc.token
        skipped.append({"snapshot_id": record["snapshot_id"], "reason": reason})
    return None, skipped, bool(present) or not index


def _described(record, core, evaluation):
    return {"snapshot_id": record["snapshot_id"], "collected_at": core.get("created_at"),
            "run_mode": core.get("run_mode"), "engine_version": core.get("engine_version"),
            "evaluation_id": evaluation["evaluation_id"] if evaluation else None}


def _none(status, reason, skipped=(), to_id=None):
    return {"status": status, "reason": reason, "from": None,
            "to": {"snapshot_id": to_id} if to_id else None, "skipped": list(skipped),
            "parts": [], "host_changes": [], "coverage_changes": [],
            "results": {"status": NOT_COMPARABLE, "reason": reason, "changes": [],
                        "persistent": []},
            "mappings": findings.compare_mappings(None, None), "counts": None}


def _results(root, records, first, second, cores, stored, chosen, collected):
    """The criterion results of the two runs, with the earlier runs of the same kind."""
    rows = [evidence.results(root, m, r["manifest_hash"]) if m else None
            for m, r in zip(chosen, (records[first], records[second]))]
    if None in rows:
        which = [records[i]["snapshot_id"] for i, r in zip((first, second), rows) if r is None]
        return {"status": NOT_COMPARABLE, "changes": [], "persistent": [],
                "reason": "%s: no evaluation that verifies exists for %s"
                          % (RUN_NOT_EVALUATED, " and ".join(which))}
    earlier = []
    for record in reversed(records[:first]):
        manifest = evidence.choose(stored.get(record["snapshot_id"]) or [], chosen[1])
        if manifest is None:
            continue
        try:
            if _difference(cores[1], evidence.header(root, record)) is not None:
                continue
        except evidence.Unusable:
            continue
        found = evidence.results(root, manifest, record["manifest_hash"])
        if found is not None:
            earlier.append({"snapshot_id": record["snapshot_id"], "results": found})
    changes, persistent = findings.compare_results(rows[0], rows[1], earlier, collected)
    return {"status": COMPARED, "reason": None, "changes": changes, "persistent": persistent}


def _compare(root, records, first, second, skipped, mappings, evaluation_id=None):
    loaded = []
    for i in (first, second):
        try:
            loaded.append(evidence.run(root, records[i]))
        except evidence.Unusable as exc:
            return _none(NOT_COMPARABLE, "%s: %s: %s" % (exc.token, records[i]["snapshot_id"],
                                                         exc.detail), skipped)
    cores = [x[0] for x in loaded]
    stored = evidence.evaluations(root)
    newer = stored.get(records[second]["snapshot_id"]) or []
    newer = [m for m in newer if m["evaluation_id"] == evaluation_id] or newer
    to_eval = evidence.choose(newer)
    from_eval = evidence.choose(stored.get(records[first]["snapshot_id"]) or [], to_eval)
    ends = {"from": _described(records[first], cores[0], from_eval),
            "to": _described(records[second], cores[1], to_eval)}
    reason = next((_difference(cores[1], c) for c in (cores[1], cores[0])
                   if _difference(cores[1], c) in (HOST_NOT_ESTABLISHED, HOST_MISMATCH)), None)
    if reason is not None:
        words = {HOST_MISMATCH: "the two runs are of different hosts",
                 HOST_NOT_ESTABLISHED: "a run did not establish which host it describes"}[reason]
        return dict(_none(NOT_COMPARABLE, "%s: %s" % (reason, words), skipped), **ends)
    parts, host, coverage = delta.compare_sections(loaded[0][1], loaded[1][1])
    collected = [name for name in loaded[1][1] if all(
        (x[1].get(name) or {}).get("collection_status") == COLLECTED for x in loaded)]
    results = _results(root, records, first, second, cores, stored, (from_eval, to_eval), collected)
    evaluated = results["status"] == COMPARED
    out = {"status": COMPARED, "reason": None, "skipped": list(skipped), "parts": parts,
           "host_changes": host, "coverage_changes": coverage, "results": results,
           "audit_loss": loss.between(*loaded),
           "mappings": findings.compare_mappings(*(mappings or (None, None))),
           "counts": {
               "host_changes": len(host), "coverage_changes": len(coverage),
               "result_changes": len(results["changes"]) if evaluated else None,
               "persistent_findings": len(results["persistent"]) if evaluated else None,
               "parts_compared": sum(1 for p in parts if p["result"] != NOT_COMPARABLE),
               "parts_not_comparable": sum(1 for p in parts if p["result"] == NOT_COMPARABLE)}}
    for name, state in EVOLUTIONS:
        out["counts"][name] = sum(1 for r in results["persistent"]
                                  if r["evolution"]["state"] == state) if evaluated else None
    out.update(ends)
    return out


def compare(root, from_id=None, to_id=None, mappings=None, evaluation_id=None):
    """Two runs of one store. Without `to_id`: the newest run; without `from_id`: the previous
    comparable run of it. `mappings`: optional ({pack: version}, {pack: version}).
    Raises Refused, ledger.IntegrityFailure or OSError."""
    records = evidence.records(root)
    if not records:
        return _none(NO_EARLIER_RUN, "NO_COMMITTED_RUN: the store holds no committed run")
    second = _index(records, to_id) if to_id else len(records) - 1
    if from_id is not None:
        first = _index(records, from_id)
        if first >= second:
            raise Refused(RUNS_OUT_OF_ORDER, "%s was not committed before %s"
                          % (from_id, records[second]["snapshot_id"]))
        return _compare(root, records, first, second, (), mappings, evaluation_id)
    sid = records[second]["snapshot_id"]
    if not second:
        return _none(NO_EARLIER_RUN, "NO_EARLIER_RUN: this is the first committed run of the "
                     "store", to_id=sid)
    try:
        core = evidence.header(root, records[second])
    except evidence.Unusable as exc:
        return _none(NOT_COMPARABLE, "%s: %s: %s" % (exc.token, sid, exc.detail), to_id=sid)
    if _collected_host(core) is None:
        return _none(NOT_COMPARABLE, "%s: the run did not establish which host it describes"
                     % HOST_NOT_ESTABLISHED, to_id=sid)
    record, skipped, carried = previous(root, records, second, core)
    if record is None:
        if not carried:
            return _none(NOT_SHOWN, NOT_CARRIED, to_id=sid)
        return _none(NO_EARLIER_RUN, "NO_COMPARABLE_RUN: no earlier run has the same host "
                     "identity, store class and run mode and verifies", skipped, sid)
    return _compare(root, records, _index(records, record["snapshot_id"]), second, skipped,
                    mappings, evaluation_id)


# --- history ------------------------------------------------------------------------------------------

def _counts(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def history(root, up_to=None, newest=None):
    """The committed runs, oldest first, each from its verified manifest, its section files and
    its stored evaluation. `up_to` ends the list at one run; `newest` bounds it."""
    records = evidence.records(root)
    if up_to is not None:
        records = records[:_index(records, up_to) + 1]
    total = len(records)
    records = records[-newest:] if newest else records
    stored, rows = evidence.evaluations(root), []
    for record in records:
        row = {"snapshot_id": record["snapshot_id"], "collected_at": record.get("occurred_at"),
               "run_mode": None, "engine_version": None, "problem": None,
               "collection_counts": None, "evaluation_id": None, "result_counts": None,
               "findings": None, "findings_partly_read": None}
        rows.append(row)
        areas = {}
        try:
            core = evidence.header(root, record)
            row.update({"collected_at": core.get("created_at"), "run_mode": core.get("run_mode"),
                        "engine_version": core.get("engine_version")})
            if evidence.is_audit_run(core):
                areas = dict((name, s.get("collection_status") or "NOT_RECORDED")
                             for name, s in evidence.sections(root, core).items())
                row["collection_counts"] = _counts(areas.values())
        except evidence.Unusable as exc:
            row["problem"] = exc.token
            continue
        chosen = evidence.choose(stored.get(record["snapshot_id"]) or [])
        results = evidence.results(root, chosen, record["manifest_hash"]) if chosen else None
        if results is not None:
            row["evaluation_id"] = chosen["evaluation_id"]
            row["result_counts"] = _counts(r["result"] for r in results.values())
            # D-143: how many things each finding concerned in this run; None is not measured.
            row["findings"] = dict((cid, evolution.extent(r)) for cid, r in sorted(results.items())
                                   if r["result"] == findings.FAIL)
            row["findings_partly_read"] = [
                cid for cid in row["findings"] if cid in evolution.WHOLE_AREA
                and areas.get(evolution.WHOLE_AREA[cid]) != COLLECTED]
        elif chosen:
            row["problem"] = "EVALUATION_DOES_NOT_VERIFY"
    return {"total": total, "shown": len(rows), "runs": rows}


# --- the report's two blocks ----------------------------------------------------------------------------

def _not_carried(compared, past):
    """The same two blocks where the root is the part of a store a report was handed."""
    for row in compared["skipped"]:
        if row["reason"] == evidence.FILES_NOT_PRESENT:
            row["reason"] = RUN_NOT_CARRIED
    for row in past["runs"]:
        if row["problem"] == evidence.FILES_NOT_PRESENT:
            row["problem"] = RUN_NOT_CARRIED


def report_blocks(root, snapshot_id, evaluation_id=None, from_id=None, handed_over=False):
    """`run_comparison` and `history` for the report of one run; never an exception, because a
    report of verified evidence does not depend on the runs before it. `from_id`: the earlier run to
    compare with; `handed_over`: the root holds only the runs the report was given."""
    if snapshot_id is None:
        reason = "NO_COMMITTED_RUN: the report was not made of a committed run"
        return {"run_comparison": _none(NOT_SHOWN, reason),
                "history": {"status": NOT_SHOWN, "reason": reason, "total": None, "shown": 0,
                            "runs": []}}
    try:
        compared = compare(root, from_id, snapshot_id, evaluation_id=evaluation_id)
        past = dict({"status": "SHOWN", "reason": None},
                    **history(root, up_to=snapshot_id, newest=HISTORY_NEWEST))
    except (Refused, ledger.IntegrityFailure, OSError, ValueError) as exc:
        reason = "HISTORY_NOT_READ: %s" % type(exc).__name__
        compared = _none(NOT_SHOWN, reason)
        past = {"status": NOT_SHOWN, "reason": reason, "total": None, "shown": 0, "runs": []}
    if handed_over:
        _not_carried(compared, past)
    return {"run_comparison": compared, "history": past}
