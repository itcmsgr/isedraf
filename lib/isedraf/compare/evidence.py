# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Verified, read-only access to the committed runs and evaluations of one store.
# Implements: SNAP-013, STORE-024, D-115, NORM-034
#
# Identifiers come from the verified ledger, never from a directory listing, and a run is used only
# when its manifest carries the hash its ledger record binds. Everything is opened by name below
# the store the caller resolved; nothing is written, repaired or recovered.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Readers of committed runs for the comparison and the history."""
import os

from .. import canonical, ids, ledger, snapshot, strictjson, verify
from ..evaluate import record as evaluation_record

FILES_NOT_PRESENT = "FILES_NOT_PRESENT"
DOES_NOT_VERIFY = "DOES_NOT_VERIFY"
NO_AUDIT_SECTIONS = "NO_AUDIT_SECTIONS"


class Unusable(Exception):
    """One run cannot be used. args = (token, detail)."""

    def __init__(self, token, detail):
        Exception.__init__(self, token, detail)
        self.token, self.detail = token, detail

    def __str__(self):
        return "%s: %s" % (self.token, self.detail)


def records(root):
    """The committed runs in ledger order. Raises ledger.IntegrityFailure or OSError."""
    return [r for r in ledger.snapshot_records(root) if ids.ID_RE.match(r["snapshot_id"] or "")]


def _directory(root, snapshot_id):
    return os.path.join(root, "snapshots", snapshot_id)


def _read(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise Unusable(DOES_NOT_VERIFY, "%s cannot be read (%s)"
                       % (os.path.basename(path), type(exc).__name__))


def header(root, record):
    """manifest_core of a run whose manifest carries the hash its ledger record binds."""
    base = _directory(root, record["snapshot_id"])
    if not os.path.isdir(base):
        raise Unusable(FILES_NOT_PRESENT, "the ledger names the run and its files are not here")
    try:
        core = strictjson.loads(_read(os.path.join(base, "manifest.json")))["manifest_core"]
        found = canonical.rendered(canonical.hash_frame(
            canonical.DOMAIN_SNAPSHOT_MANIFEST, canonical.canonical_bytes(core)))
    except (ValueError, KeyError, TypeError, canonical.CanonicalError):
        raise Unusable(DOES_NOT_VERIFY, "the manifest is not readable")
    if found != record["manifest_hash"] or core.get("snapshot_id") != record["snapshot_id"]:
        raise Unusable(DOES_NOT_VERIFY, "the manifest is not the one the ledger binds")
    return core


def is_audit_run(core):
    return any(path.startswith("sections/") for path in core.get("auxiliary_artifacts") or {})


def sections(root, core):
    """{area: section object} of one run, each file checked against the run's manifest."""
    out = {}
    for path, digest in sorted((core.get("auxiliary_artifacts") or {}).items()):
        if not path.startswith("sections/"):
            continue
        name = path[len("sections/"):-len(".json")]
        if name not in snapshot.SECTION_NAMES:
            raise Unusable(DOES_NOT_VERIFY, "the run binds an unknown section")
        data = _read(os.path.join(_directory(root, core["snapshot_id"]), path))
        if snapshot.auxiliary_digest(data) != digest:
            raise Unusable(DOES_NOT_VERIFY, "%s is not the file the manifest binds" % path)
        try:
            out[name] = strictjson.loads(data)
        except ValueError:
            raise Unusable(DOES_NOT_VERIFY, "%s is not readable JSON" % path)
    return out


def run(root, record):
    """(core, sections) of one run that verifies completely. Raises Unusable."""
    core = header(root, record)
    try:
        problems = verify.verify_snapshot(_directory(root, record["snapshot_id"]))
    except (KeyError, TypeError, AttributeError, OSError) as exc:
        # A file of another shape than its schema: the run does not verify, and that is all.
        raise Unusable(DOES_NOT_VERIFY, "the run could not be verified (%s)" % type(exc).__name__)
    if problems:
        raise Unusable(DOES_NOT_VERIFY, "the run does not verify (%d problem%s)"
                       % (len(problems), "" if len(problems) == 1 else "s"))
    if not is_audit_run(core):
        raise Unusable(NO_AUDIT_SECTIONS, "the run holds the host identity only")
    return core, sections(root, core)


# --- evaluations -------------------------------------------------------------------------------------

def evaluations(root):
    """{snapshot_id: [manifest]} of the stored evaluations whose manifest can be read. A manifest
    here only says which evaluation to open; `results` verifies the one that is used."""
    base, out = os.path.join(root, "evaluations"), {}
    try:
        names = sorted(n for n in os.listdir(base) if evaluation_record.EVL_RE.match(n))
    except OSError:
        return out
    for name in names:
        try:
            manifest = strictjson.loads(_read(os.path.join(base, name, "manifest.json")))
        except (Unusable, ValueError):
            continue
        if isinstance(manifest, dict) and manifest.get("evaluation_id") == name:
            out.setdefault(manifest.get("snapshot_id"), []).append(manifest)
    return out


def _digest_of(manifest):
    catalog = manifest.get("catalog")
    return catalog.get("digest") if isinstance(catalog, dict) else None


def choose(manifests, like=None):
    """One evaluation of a run, the same one every time: made with the criteria and engine of
    `like` when there is one, then by the newest engine, then the last identifier."""
    def rank(m):
        return (bool(like) and _digest_of(m) == _digest_of(like),
                bool(like) and m.get("engine_version") == like.get("engine_version"),
                snapshot.version_key(m.get("engine_version")) or (), m["evaluation_id"])
    return max(manifests, key=rank) if manifests else None


def results(root, manifest, manifest_hash):
    """{criterion_id: result row} of one stored evaluation, or None when it does not verify or
    was made of another manifest."""
    loaded = evaluation_record.load(root, manifest["evaluation_id"])
    if loaded is None or loaded[2]:
        return None
    try:
        if loaded[0]["snapshot"]["manifest_hash"] != manifest_hash:
            return None
        return dict((r["criterion_id"], r) for r in loaded[1]["results.json"]["results"])
    except (KeyError, TypeError):
        return None
