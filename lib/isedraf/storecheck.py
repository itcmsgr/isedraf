# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: `isedraf verify` - the internal integrity of one personal evidence store, read-only.
# Implements: STORE-024, STORE-016, SNAP-014, SNAP-018, SNAP-020, BASE-008, D-127
#
# Read-only by construction: no lock is taken (taking the whole-run lock opens .lock for
# writing), the ledger is never recovered, nothing is created, and stateroot.prepare() is not
# called. It collects nothing and evaluates nothing.
#
# Without the lock a writer may be active, or paused, at any point of SNAP-014's order. The
# result is therefore bound to one version of the ledger: the segments are read once at T0,
# every check works from those bytes and the records they bind, and the segments are read
# again at T1. A different T1 means the store changed: no integrity finding is reported from
# that pass (UNDECIDED_CHANGED, exit 66). On a stable view, only what a live writer cannot
# produce is a PROBLEM (exit 64): damage before the newest segment's last newline (appends
# never rewrite it), a bound snapshot missing or different (its directory is complete before
# its record exists), a bound baseline artifact that does not verify (linked before its
# record). A torn tail can be a live append or an interrupted one, and the bytes cannot tell
# which (design section 8.3): it is UNDECIDED_INCOMPLETE, exit 66, never 64. Directories and
# artifacts without a ledger record, staging under tmp/, and an approval interrupted after its
# ledger record are observations: they change no exit code.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""isedraf verify: read-only verification of the personal evidence store."""
import hashlib
import os

from . import ledger, strictjson, verify
from .baseline import revision

VERIFIED = "VERIFIED"
PROBLEMS = "PROBLEMS"
UNDECIDED_CHANGED = "UNDECIDED_CHANGED"
UNDECIDED_INCOMPLETE = "UNDECIDED_INCOMPLETE"
NO_STORE = "NO_STORE"

STORE_DISCONTINUITY = "STORE_DISCONTINUITY"        # SNAP-018: more than one unledgered SDS-*
NO_LEDGER_RECORD = "directory observed without a matching ledger record"


def _version(root):
    """(token, segments) of the ledger as read now. The token is the ordered (name, length,
    sha256) of every segment: equal tokens at T0 and T1 mean the same bytes were read."""
    segments = ledger.read_segments(root)
    token = tuple((name, len(data), hashlib.sha256(data).hexdigest())
                  for name, data in sorted(segments.items()))
    return token, segments


def _listdir(path):
    try:
        return sorted(os.listdir(path))
    except FileNotFoundError:
        return []


def _bound_snapshot(root, record):
    """Problems of one snapshot the ledger binds. A directory exists complete before its
    record is appended (SNAP-014), so anything wrong here is damage, not a writer's state."""
    sid = record.get("snapshot_id")
    base = os.path.join(root, "snapshots", str(sid))
    if not os.path.isdir(base):
        return ["%s: named by the ledger, but its directory is missing" % sid]
    problems = ["%s: %s" % (sid, p) for p in verify.verify_snapshot(base)]
    if problems:
        return problems
    try:
        with open(os.path.join(base, "manifest.json"), "rb") as fh:
            envelope = strictjson.loads(fh.read(), expect=None)
    except (OSError, ValueError) as exc:
        return ["%s: manifest.json cannot be read: %s" % (sid, exc)]
    if envelope.get("manifest_hash") != record.get("manifest_hash"):
        return ["%s: the manifest hash is not the one its ledger record binds" % sid]
    return []


def _loader(root, bound):
    """load_snapshot for revision.verify, from the T0 records only. It never refuses because
    of a torn tail (evaluate's loader does, through verify_ledger: here that would turn an
    undecided tail into a false baseline failure)."""
    by_id = dict((r.get("snapshot_id"), r) for r in bound)

    def load(snapshot_id):
        record = by_id.get(snapshot_id)
        if record is None:
            raise ValueError("%s is not a snapshot the ledger binds" % snapshot_id)
        problems = _bound_snapshot(root, record)
        if problems:
            raise ValueError("; ".join(problems))
        base = os.path.join(root, "snapshots", snapshot_id)
        with open(os.path.join(base, "manifest.json"), "rb") as fh:
            raw_manifest = fh.read()
        envelope = strictjson.loads(raw_manifest, expect=None)
        core = envelope["manifest_core"]
        data = {"manifest.json": raw_manifest}
        for path in sorted(core.get("auxiliary_artifacts", {})):
            if path.startswith("sections/"):
                with open(os.path.join(base, path), "rb") as fh:
                    data[path] = fh.read()
        return core, envelope["manifest_hash"], data
    return load


def check(root, store_class, between=None):
    """The verification of one existing store. Reads only. `between` (tests) runs after the
    T0 checks and before the T1 read: a writer acting while the store is read."""
    result = {"status": None, "segments": 0, "records": 0, "head": None,
              "snapshots_verified": [], "baseline": None, "baseline_checked": False,
              "problems": [], "observations": [], "unledgered": [], "torn": None}
    try:
        token0, segments = _version(root)
    except (OSError, ledger.IntegrityFailure) as exc:
        result["problems"].append("ledger: %s" % exc)
        result["status"] = PROBLEMS
        return result
    rows, torn, problems = ledger.parse(segments)
    problems = list(problems) + verify.record_problems(rows)
    ledger_damaged = bool(problems)
    result["segments"], result["records"] = len(segments), len(rows)
    if rows:
        last = rows[-1]
        result["head"] = (last["record_core"]["sequence"], last["record_hash"])
    if torn is not None:
        result["torn"] = {"segment": torn["segment"], "bytes": len(torn["tail"])}

    bound = [r["record_core"] for r in rows
             if r["record_core"].get("event") == ledger.EVENT_SNAPSHOT_COMMITTED]
    names = set(r.get("snapshot_id") for r in bound)
    for record in bound:
        found = _bound_snapshot(root, record)
        if found:
            problems.extend(found)
        else:
            result["snapshots_verified"].append(record.get("snapshot_id"))

    for name in _listdir(os.path.join(root, "snapshots")):
        if name.startswith("SDS-") and name not in names:
            notes = verify.verify_snapshot(os.path.join(root, "snapshots", name))
            result["unledgered"].append({"snapshot_id": name, "notes": notes})
    if len(result["unledgered"]) > 1:
        result["observations"].append(
            "%s: %d snapshot directories without a ledger record; the next isedraf audit "
            "refuses to run until this is resolved (SNAP-018)"
            % (STORE_DISCONTINUITY, len(result["unledgered"])))
    staging = _listdir(os.path.join(root, "tmp"))
    if staging:
        result["observations"].append("staging present under tmp/ (%d entries): a run may be "
                                      "in progress, or one was interrupted" % len(staging))

    # BASE-008 and D-127: the baseline in force, without requiring baselines/current - an
    # approval paused or interrupted between its ledger record and the pointer is not damage.
    # A ledger that does not verify is already a problem; the baseline is then not judged
    # (revision.verify reads the ledger itself and would only repeat the ledger's failure).
    try:
        if ledger_damaged:
            raise ledger.IntegrityFailure("not checked: the ledger does not verify")
        in_force, info = revision.verify(root, store_class, _loader(root, bound),
                                         require_pointer=False) or (None, None)
    except ledger.IntegrityFailure as exc:
        result["observations"].append("baseline: %s" % (exc,))
    except (revision.IntegrityFailure, OSError) as exc:
        problems.append("baseline: %s" % (exc,))
    else:
        # Only here was the baseline question answered: none in force is a finding of absence,
        # while a skipped or failed check leaves it "not verified" (owner review 2026-11-28).
        result["baseline_checked"] = True
        if in_force is not None:
            result["baseline"] = in_force.get("revision_id")
            if revision.store_state(root)[2] is None:
                result["observations"].append(
                    "baseline %s: approval not completed (baselines/current absent); "
                    "isedraf baseline approve completes it (D-127)" % result["baseline"])
        elif info and info.get("unledgered_revision"):
            result["observations"].append(
                "baselines/%s.json observed without a matching ledger record"
                % info["unledgered_revision"])

    if between is not None:
        between()
    try:
        token1 = _version(root)[0]
    except (OSError, ledger.IntegrityFailure):
        token1 = None
    result["problems"] = problems
    if token1 != token0:
        result["status"] = UNDECIDED_CHANGED       # nothing from this pass is reported as damage
    elif problems:
        result["status"] = PROBLEMS                # stable view: 64, even beside a torn tail
    elif torn is not None:
        result["status"] = UNDECIDED_INCOMPLETE
    else:
        result["status"] = VERIFIED
    return result
