# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Decide what a run may be exported as, render it in memory, then write it.
# Implements: D-136, BASE-003, BASE-009, OUT-012, OUT-022, STORE-001, STORE-002
#
# Two kinds. RESTRICTED is the full report, and for a run that may be evidence also the committed
# files themselves, byte for byte. SANITIZED is the report with pseudonyms. Each is written under
# the store it came from, exports/EXP-*, and nowhere else; ISEDRAF never sends it anywhere.
#
# A run is evidence outside its store only when it is complete, privileged, and neither DEV nor
# IMPORTED (BASE-003). Every other run is exported as a report package that says so first.
#
# Everything that can refuse does so before the first byte is written.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Export packages."""
import hashlib
import json
import os

from .. import ENGINE_VERSION, ids, ledger, report, stateroot, strictjson, verify
from ..status import COLLECTED, completeness_status
from . import sanitize

RESTRICTED, SANITIZED = "RESTRICTED", "SANITIZED"
KINDS = (RESTRICTED, SANITIZED)
EVIDENCE = "EVIDENCE"
NOT_EVIDENCE = "REPORT PACKAGE - NOT EVIDENCE"
EXPORTS_DIRECTORY = "exports"

RUN_NOT_FOUND = "RUN_NOT_FOUND"
EVIDENCE_DOES_NOT_VERIFY = "EVIDENCE_DOES_NOT_VERIFY"
KIND_UNKNOWN = "KIND_UNKNOWN"
REASONS = (KIND_UNKNOWN, RUN_NOT_FOUND, EVIDENCE_DOES_NOT_VERIFY, sanitize.SCAN_UNAVAILABLE,
           sanitize.SCAN_HIT)

STATEMENTS = {
    RESTRICTED: ("Restricted handling: this package holds the full report, with account names, "
                 "addresses and paths of the host. Give it only to people who may see them.",),
    SANITIZED: ("Host, account, address and other personal values are replaced by pseudonyms. One "
                "value has one pseudonym in this package; the list of them is not kept.",
                "Statuses, results, counts and times are those of the original report.",
                "It cannot be checked against the hashes of the snapshot, and it cannot be "
                "imported or compared.",
                "The configuration it describes can still let a reader who knows the host "
                "recognise it."),
}


class ExportRefused(Exception):
    """Nothing was written. reason is one of REASONS."""

    def __init__(self, reason, detail):
        Exception.__init__(self, "%s: %s" % (reason, detail))
        self.reason, self.detail = reason, detail


def eligibility(core, sections):
    """The reasons this run is not evidence outside its store; none means it is (BASE-003)."""
    reasons = []
    store = core.get("state_root")
    if store == stateroot.IMPORTED:
        reasons.append("IMPORTED: another host's own statement, imported and not collected here")
    elif store == stateroot.DEV:
        reasons.append("DEV: development evidence")
    elif store != stateroot.SYSTEM_PRODUCTION or core.get("run_mode") != stateroot.FULL_AUDIT:
        reasons.append("UNPRIVILEGED: the run was not a Full Audit")
    missing = sorted(name for name, s in sections.items()
                     if completeness_status(name, s) != COLLECTED)
    if missing:
        reasons.append("INCOMPLETE: not completely collected: %s" % ", ".join(missing))
    return reasons


def described(kind, core, sections):
    """The facts of an export of one run. A sanitized copy is never evidence: its values are not the
    recorded ones, so nothing in it can be checked against them."""
    reasons = list(eligibility(core, sections))
    if kind == SANITIZED:
        reasons.append("SANITIZED: values were replaced, so this copy cannot be verified; what is "
                       "said of verification is about the original report")
    return {"kind": kind, "label": NOT_EVIDENCE if reasons else EVIDENCE, "reasons": reasons,
            "statements": list(STATEMENTS[kind]), "replaced": None}


def compared_sections(root, model):
    """The sections of the run a report is compared with, or None. Their names must be known before
    the report is sanitized: an account that is gone stands in the changes only."""
    before = ((model.get("run_comparison") or {}).get("from") or {}).get("snapshot_id")
    if before is None:
        return None
    committed = report.committed_run(root, before)
    if committed is None:
        raise ExportRefused(EVIDENCE_DOES_NOT_VERIFY, "the run it is compared with cannot be read")
    return committed["sections"]


def sanitized(root, model, sections, facts, packs=()):
    """(model, {format: text}) of the sanitized report, or ExportRefused; sets facts["replaced"]."""
    try:
        model, rendered, facts["replaced"] = sanitize.sanitize(
            model, sections, compared_sections(root, model), packs)
    except sanitize.SanitizeRefused as exc:
        raise ExportRefused(exc.reason, exc.detail)
    return model, rendered


def _run(root, snapshot_id):
    """(manifest core, committed run) of a ledgered and verified run."""
    try:
        names = [r["snapshot_id"] for r in ledger.snapshot_records(root)]
    except (OSError, ValueError) as exc:
        raise ExportRefused(EVIDENCE_DOES_NOT_VERIFY, "the ledger cannot be read (%s)"
                            % type(exc).__name__)
    if snapshot_id not in names:
        raise ExportRefused(RUN_NOT_FOUND, "the store has no committed run %s" % snapshot_id)
    if verify.verify_store(root):
        raise ExportRefused(EVIDENCE_DOES_NOT_VERIFY, "the store does not verify; run isedraf "
                            "verify")
    committed = report.committed_run(root, snapshot_id)
    if committed is None:
        raise ExportRefused(RUN_NOT_FOUND, "%s holds no audit sections, so there is no report of "
                            "it" % snapshot_id)
    with open(os.path.join(root, "snapshots", snapshot_id, "manifest.json"), "rb") as fh:
        core = strictjson.loads(fh.read(), expect=None)["manifest_core"]
    return core, committed


def _copies(root, snapshot_id):
    """{package path: bytes} of the committed snapshot and its ledger record, unchanged."""
    out, base = {}, os.path.join(root, "snapshots", snapshot_id)
    for folder, folders, names in os.walk(base):
        folders.sort()
        for name in sorted(names):
            path = os.path.join(folder, name)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as fh:
                out["snapshot/" + os.path.relpath(path, base)] = fh.read()
    for row in ledger.read_records(root):
        core = row["record_core"]
        if (core.get("event") == ledger.EVENT_SNAPSHOT_COMMITTED
                and core.get("snapshot_id") == snapshot_id):
            out["ledger-record.json"] = (json.dumps(row, sort_keys=True) + "\n").encode("ascii")
    return out


def prepare(root, snapshot_id, kind, assessment=None):
    """({file name: bytes}, package facts) of an export, entirely in memory."""
    if kind not in KINDS:
        raise ExportRefused(KIND_UNKNOWN, "an export is restricted or sanitized")
    core, committed = _run(root, snapshot_id)
    facts = described(kind, core, committed["sections"])
    reasons = facts["reasons"]
    model = report.build(root, committed["sections"]["inventory"]["evidence"],
                         assessment=assessment, audit_sections=committed["sections"],
                         audit_digests=committed["digests"],
                         coverage_manifest=committed.get("evidence_limits"),
                         snapshot_id=snapshot_id)
    model["export"] = dict(facts)
    files = {}
    if kind == SANITIZED:
        model, rendered = sanitized(root, model, committed["sections"], facts)
    else:
        model["report_identity"] = {"content_digest": report.content_digest(model)}
        rendered = sanitize.renderings(model)
        if not reasons:
            files.update(_copies(root, snapshot_id))
    for name, text in rendered.items():
        files["report." + name] = text.encode("utf-8", "surrogateescape")
    lines = ["%s (%s)" % (facts["label"], kind)] + reasons + [""] + facts["statements"]
    files["README.txt"] = ("\n".join(lines) + "\n").encode("ascii")
    manifest = {"schema_version": 1, "engine_version": ENGINE_VERSION,
                "snapshot_id": snapshot_id, "package": facts,
                "files": [{"path": name, "bytes": len(files[name]),
                           "sha256": hashlib.sha256(files[name]).hexdigest()}
                          for name in sorted(files)]}
    files["PACKAGE_MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True)
                                      + "\n").encode("ascii")
    return files, facts


def export(root, snapshot_id, kind, assessment=None):
    """Write one package; returns (its directory, its facts)."""
    files, facts = prepare(root, snapshot_id, kind, assessment)
    created = ids.now_utc()
    name = "EXP" + ids.new_id("RPT", created)[len("RPT"):]
    previous = os.umask(0o077)
    try:
        with stateroot.RunLock(root):
            staging = os.path.join(root, "tmp", name)
            final = os.path.join(root, EXPORTS_DIRECTORY, name)
            os.makedirs(os.path.dirname(final), mode=0o700, exist_ok=True)
            os.mkdir(staging, 0o700)
            for path in sorted(files):
                target = os.path.join(staging, path)
                os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                stateroot.write_file(target, files[path])
            for folder, _folders, _names in os.walk(staging):
                stateroot.fsync_dir(folder)
            os.rename(staging, final)
            stateroot.fsync_dir(os.path.dirname(final))
    finally:
        os.umask(previous)
    return final, facts
