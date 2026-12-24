# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Re-verify committed evidence from the bytes on disk.
# Implements: NORM-038, SNAP-020, SNAP-021, SNAP-022, SNAP-023, STORE-024, BASE-007
#
# Recomputes every hash from the stored preimages rather than trusting any rendered
# value. It is deliberately NOT the golden-vector verifier: that one certifies the
# corpus, this one checks a live store, and neither is allowed to become the other.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""Store verification: manifest hashes, state hashes and the ledger chain."""
import os

from . import canonical, ledger, snapshot as snapshot_mod, stateroot, strictjson
from .supervisor import contracts

# AUTH-017. Recognised here only to refuse it out of place; coverage.MODES admits it
# when an operation is IMPLEMENTED (AUTH-007), and nothing here produces it.
SUPERVISOR_ACQUISITION = "SUPERVISOR_FIXED_OPERATION"


def _reserialize(obj):
    return canonical.canonical_bytes(obj)


def verify_snapshot(snapshot_dir):
    """Returns a list of problems; empty means the snapshot verifies."""
    problems = []
    mpath = os.path.join(snapshot_dir, "manifest.json")
    try:
        with open(mpath, "rb") as fh:
            raw = fh.read()
        envelope = strictjson.loads(raw)
    except (OSError, ValueError) as exc:
        return ["%s: unreadable manifest: %s" % (snapshot_dir, exc)]
    if _reserialize(envelope) != raw:
        problems.append("%s: manifest.json is not canonical_bytes of its object"
                        % snapshot_dir)
    core = envelope.get("manifest_core")
    core_canonical = _reserialize(core)
    expected = canonical.rendered(
        canonical.hash_frame(canonical.DOMAIN_SNAPSHOT_MANIFEST, core_canonical))
    if envelope.get("manifest_hash") != expected:
        problems.append("%s: manifest_hash does not match its preimage" % snapshot_dir)
    if core.get("state_root") not in stateroot.STATE_ROOT_CLASSES:
        # STORE-026: one literal of a closed vocabulary; anything else names no class.
        problems.append("%s: state_root %r is not an artifact class (STORE-026)"
                        % (snapshot_dir, core.get("state_root")))

    section = core["sections"]["host_identity"]
    state_path = os.path.join(snapshot_dir, "state", "host_identity.json")
    if section["collection_status"] == "COLLECTED":
        if not os.path.exists(state_path):
            problems.append("%s: COLLECTED without state/host_identity.json (SNAP-021)"
                            % snapshot_dir)
        else:
            with open(state_path, "rb") as fh:
                state_raw = fh.read()
            state_hash = canonical.rendered(
                canonical.hash_frame(canonical.DOMAIN_STATE, state_raw))
            if section["state_hash"] != state_hash:
                problems.append("%s: state_hash does not match state/host_identity.json"
                                % snapshot_dir)
            try:
                host_id = strictjson.loads(state_raw).get("host_id")
            except ValueError as exc:
                # NORM-034: refused as a problem, never a traceback (it used to raise).
                problems.append("%s: state/host_identity.json is not readable JSON: %s"
                                % (snapshot_dir, exc))
            else:
                # SNAP-023: the manifest host_id is byte-identical to the state object's.
                if core.get("host_id") != host_id:
                    problems.append("%s: SNAP-023 manifest host_id != state host_id"
                                    % snapshot_dir)
    else:
        if os.path.exists(state_path):
            problems.append("%s: state written although status is %s (SNAP-022)"
                            % (snapshot_dir, section["collection_status"]))
        if core.get("host_id") is not None:
            problems.append("%s: SNAP-023 host_id is not null for a %s section"
                            % (snapshot_dir, section["collection_status"]))
    if "host_id" not in core:
        problems.append("%s: SNAP-023 manifest_core has no host_id key" % snapshot_dir)
    problems.extend(_auxiliary(snapshot_dir, core))
    problems.extend(_authority(snapshot_dir, core))
    return problems


def _authority(snapshot_dir, core):
    """AUTH-017 and AUTH-018 (D-124). Refused, never repaired.

    The run mode, when recorded, is one of the two values and pairs with the class. Every
    source in the bound Evidence Limits Manifest then agrees with it: a supervisor
    acquisition only in a FULL_AUDIT run and only under the exact identifier of an
    operation this version has IMPLEMENTED; anything else carries a null operation_id.
    A snapshot without run_mode (GA 0.1.x, W1-A) is "not recorded", which is never
    FULL_AUDIT.
    """
    out = []
    # D-136: exactly the IMPORTED class carries import provenance, with exactly its fields.
    imported = core.get("state_root") == stateroot.IMPORTED
    provenance = core.get(snapshot_mod.IMPORT_PROVENANCE)
    if imported != (snapshot_mod.IMPORT_PROVENANCE in core):
        out.append("%s: D-136 import provenance and state_root %r do not go together"
                   % (snapshot_dir, core.get("state_root")))
    elif imported and (not isinstance(provenance, dict) or
                       sorted(provenance) != sorted(snapshot_mod.IMPORT_PROVENANCE_FIELDS)
                       or provenance.get("evidence_origin") != stateroot.IMPORTED):
        out.append("%s: D-136 the import provenance does not have exactly its fields"
                   % snapshot_dir)
    run_mode = core.get("run_mode")
    if imported and run_mode is None:
        out.append("%s: D-136 an IMPORTED run records its run mode" % snapshot_dir)
    if "run_mode" in core:
        if run_mode not in stateroot.RUN_MODES:
            out.append("%s: AUTH-018 run_mode %r is not a run mode" % (snapshot_dir, run_mode))
        elif run_mode != stateroot.RUN_MODE_OF_CLASS.get(core.get("state_root")):
            out.append("%s: AUTH-018 run_mode %s cannot pair with state_root %r"
                       % (snapshot_dir, run_mode, core.get("state_root")))
    if "coverage/evidence_limits.json" not in (core.get("auxiliary_artifacts") or {}):
        return out
    try:
        with open(os.path.join(snapshot_dir, "coverage", "evidence_limits.json"), "rb") as fh:
            limits = strictjson.loads(fh.read())
        sources = list(limits.get("sources", []))
    except (OSError, ValueError, AttributeError, TypeError):
        return out + ["%s: AUTH-017 the bound evidence limits cannot be read" % snapshot_dir]
    for entry in sources:
        mode = entry.get("acquisition_mode") if isinstance(entry, dict) else None
        oid = entry.get("operation_id") if isinstance(entry, dict) else None
        where = "%s: AUTH-017 source %s/%s" % (
            snapshot_dir, entry.get("domain") if isinstance(entry, dict) else "?",
            entry.get("source") if isinstance(entry, dict) else "?")
        if mode == SUPERVISOR_ACQUISITION:
            if run_mode != stateroot.FULL_AUDIT:
                out.append("%s was acquired by the supervisor outside a FULL_AUDIT run" % where)
            # D-135: the isolated probe's operations have their own contract table.
            if contracts.enabled(oid) is None and oid not in contracts.probe_enabled():
                out.append("%s names %r, which is not an IMPLEMENTED operation" % (where, oid))
        elif oid is not None:
            out.append("%s carries operation_id %r without a supervisor acquisition"
                       % (where, oid))
    return out


def _auxiliary(snapshot_dir, core):
    """D-115. Every declared auxiliary artifact is OPENED and checked.

    Before this, `method/host_identity.json` sat in every bundle and nothing read it back:
    manifest_core carried the collector and parser versions but no digest of the file, so
    the bytes could be replaced and the snapshot would still verify. R1.5-P added a second
    artifact of the same class - the Evidence Limits Manifest, which decides
    absence_claim_allowed - and made the gap worth closing rather than recording.

    Both directions are checked. A declared artifact that is missing, modified or
    substituted fails; and an artifact the schema REQUIRES which is present in the bundle
    but absent from the declaration also fails, so binding cannot be evaded by removing
    the entry as well as changing the file.
    """
    out = []
    declared = core.get("auxiliary_artifacts")
    if declared is None:
        return ["%s: D-115 manifest_core has no auxiliary_artifacts key" % snapshot_dir]
    seen = set()
    for path, digest in sorted(declared.items()):
        if path not in snapshot_mod.AUXILIARY_ARTIFACTS:
            out.append("%s: D-115 auxiliary path %r is not in the authoritative set"
                       % (snapshot_dir, path))
            continue
        seen.add(path)
        full = os.path.join(snapshot_dir, path)
        try:
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError:
            out.append("%s: D-115 bound auxiliary artifact %s is missing or unreadable"
                       % (snapshot_dir, path))
            continue
        if digest != snapshot_mod.auxiliary_digest(data):
            out.append("%s: D-115 auxiliary artifact %s does not match its binding"
                       % (snapshot_dir, path))
    for path in snapshot_mod.AUXILIARY_ARTIFACTS:
        if path in seen:
            continue
        present = os.path.exists(os.path.join(snapshot_dir, path))
        if present:
            out.append("%s: D-115 auxiliary artifact %s is in the bundle and is not "
                       "bound by manifest_core" % (snapshot_dir, path))
        elif path in snapshot_mod.REQUIRED_AUXILIARY:
            out.append("%s: D-115 required auxiliary artifact %s is absent"
                       % (snapshot_dir, path))
    # D-133 point 4: required by contract, per run. A run written by a version that writes
    # method/runtime.json must bind it; an older run without it verifies and reads "not
    # recorded". Removing the file AND its binding after the commit already breaks
    # manifest_hash against the ledger; this catches a writer that never produced it.
    runtime = snapshot_mod.RUNTIME_ARTIFACT
    if (runtime not in seen and snapshot_mod.runtime_required(core.get("engine_version"))
            and not os.path.exists(os.path.join(snapshot_dir, runtime))):
        out.append("%s: D-115 auxiliary artifact %s is required for a run written by ISEDRAF "
                   "%s and is not bound" % (snapshot_dir, runtime, core.get("engine_version")))
    # v0.7.x (owner decision 2026-12-01, D-115 extended): an AUDIT run - one that binds the
    # audit sections - written from the version that first writes sections/time.json must bind
    # it. An identity run binds no section and is not concerned; an older audit run verifies
    # without it and reads "not recorded".
    time_section = snapshot_mod.TIME_SECTION
    audit_run = any(p.startswith("sections/") for p in seen)
    if (audit_run and time_section not in seen
            and snapshot_mod.time_section_required(core.get("engine_version"))
            and not os.path.exists(os.path.join(snapshot_dir, time_section))):
        out.append("%s: D-115 auxiliary artifact %s is required for an audit run written by "
                   "ISEDRAF %s and is not bound"
                   % (snapshot_dir, time_section, core.get("engine_version")))
    # v0.8 (owner GO 2026-12-20; D-115 extension pending): the audit subsystem section, on the
    # same terms as the time section, from the first version that writes it.
    auditsys_section = snapshot_mod.AUDITSYS_SECTION
    if (audit_run and auditsys_section not in seen
            and snapshot_mod.auditsys_section_required(core.get("engine_version"))
            and not os.path.exists(os.path.join(snapshot_dir, auditsys_section))):
        out.append("%s: D-115 auxiliary artifact %s is required for an audit run written by "
                   "ISEDRAF %s and is not bound"
                   % (snapshot_dir, auditsys_section, core.get("engine_version")))
    return out


def verify_ledger(root):
    """STORE-024: sequence strictly increments, previous_record_hash links, hashes hold."""
    # STORE-010, STORE-016 (v0.5): every segment, in order; hashes, canonical form and the chain
    # are checked by ledger.parse; a torn tail not yet recovered is reported, never read.
    try:
        rows, torn, problems = ledger.parse(ledger.read_segments(root))
    except (OSError, ledger.IntegrityFailure) as exc:
        return ["ledger: %s" % exc]
    if torn is not None:
        problems.append("%s: %s ends in an incomplete record (%d bytes) that is not yet "
                        "recovered; the next audit or approval recovers it (STORE-016)"
                        % (ledger.TORN_TAIL, torn["segment"], len(torn["tail"])))
    return problems + record_problems(rows)


def record_problems(rows):
    """D-127, STORE-026: each verified record has its class and exactly its event's fields.
    Shared by verify_ledger and `isedraf verify` (storecheck), which parses the bytes itself."""
    problems = []
    for index, row in enumerate(rows, start=1):
        core = row["record_core"]
        if core.get("state_root") not in stateroot.STATE_ROOT_CLASSES:
            problems.append("ledger record %d: state_root %r is not an artifact class "
                            "(STORE-026)" % (index, core.get("state_root")))
        # D-127: two event types, each with exactly its own fields. A record of an unknown
        # event, or with a field missing or added, is refused rather than read loosely.
        fields = ledger.FIELDS.get(core.get("event"))
        if fields is None:
            problems.append("ledger record %d: event %r is not a ledger event this version "
                            "writes" % (index, core.get("event")))
        elif set(core) != fields:
            problems.append("ledger record %d: the %s record does not have exactly its "
                            "fields" % (index, core.get("event")))
    return problems


def verify_store(root, set_aside=()):
    """Every snapshot, plus the chain. Returns a list of problems.

    `set_aside` (AUTH-032): snapshots the caller found unusable, names as such and does not use;
    their problems are not problems of the run it reports."""
    problems = list(verify_ledger(root))
    snapshots = os.path.join(root, "snapshots")
    if os.path.isdir(snapshots):
        for name in sorted(os.listdir(snapshots)):
            if name.startswith("SDS-") and name not in set_aside:
                problems.extend(verify_snapshot(os.path.join(snapshots, name)))
    return problems
