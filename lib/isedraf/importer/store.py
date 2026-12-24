# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Commit a validated bundle as one IMPORTED run, and load committed imports.
# Implements: D-136, D-50, SNAP-014, STORE-016, STORE-022, STORE-026
#
# One store per collected host, imports/<host> under the importing user's own store, with the
# same layout, lock, commit order and ledger as every other store. Its class is IMPORTED and
# its run mode OFFLINE_COLLECTION, so no surface can show it as a run of this machine, and the
# baseline refuses it. The bundle itself is not kept: its digest is in the provenance.
#
# The bundle is validated before the store is touched. A bundle refused afterwards (the same
# bundle again, or items that contradict each other on disk) leaves no trace of this import.
# `created_at` is the time of the import, on this machine's clock. The times of the collection are
# the other host's claim and are named so in the provenance.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""The IMPORTED store."""
import os
import shutil
import signal

from .. import ENGINE_VERSION, ledger, snapshot, space, stateroot, strictjson, verify
from ..evaluate import run as evaluate_run
from . import bundle as bundles
from . import replay

SECONDS = 120                       # one deadline for reading, validating and replaying
MAX_TRANSFERRED_BY = 120
UNIDENTIFIED = "unidentified-"
HOST_ID_DERIVATION = "DERIVED_ON_THE_COLLECTED_HOST"


class ImportFailed(Exception):
    """The import could not be committed for a reason that is not the bundle's."""


class _Deadline(object):
    """A hard stop. The flag is read again afterwards, because a collector that turns any
    exception into its own ERROR would otherwise hide that the time ran out."""

    def __init__(self, seconds):
        self.seconds, self.passed = seconds, False

    def _stop(self, _number, _frame):
        self.passed = True
        self.check()

    def check(self):
        if self.passed:
            raise bundles.BundleRefused(bundles.TIME_EXCEEDED, "the import took more than %d "
                                        "seconds" % self.seconds)

    def __enter__(self):
        self.previous = signal.signal(signal.SIGALRM, self._stop)
        signal.alarm(self.seconds)
        return self

    def __exit__(self, *exc):
        signal.alarm(0)
        signal.signal(signal.SIGALRM, self.previous)
        return False


def imports_directory(user_root):
    return os.path.join(user_root, stateroot.IMPORTS_DIRECTORY)


def host_root(user_root, bundle):
    """The store of the host this bundle came from. Without a host identifier two bundles
    cannot be said to be of one host, so each gets its own store."""
    host = bundle.header["host_id"]
    name = (host[len("sha256:"):] if host is not None
            else UNIDENTIFIED + bundle.digest[len("sha256:"):])
    return os.path.join(imports_directory(user_root), name)


def check_transferred_by(text):
    """A name the importer states, or None. It is shown, never interpreted."""
    if text is None:
        return None
    if not text.strip() or len(text) > MAX_TRANSFERRED_BY or not text.isprintable():
        raise ImportFailed("who transferred the bundle must be 1 to %d printable characters"
                           % MAX_TRANSFERRED_BY)
    return text.strip()


def provenance(bundle, imported_at, transferred_by=None):
    header = bundle.header
    return {
        "schema_version": snapshot.IMPORT_PROVENANCE_SCHEMA,
        "evidence_origin": stateroot.IMPORTED,
        "collection_method": header["collection_method"],
        "collector_version": header["collector_version"],
        "collector_script": header["collector_script"],
        "register_version": header["register_version"],
        "register_digest": header["register_digest"],
        "bundle_digest": bundle.digest,
        "bundle_run_id": header["run_id"],
        "host_id_derivation": HOST_ID_DERIVATION,
        "collected_as_root": header["collected_as_root"],
        "collection_started_claimed": header["started"],
        "collection_finished_claimed": header["finished"],
        "imported_at": imported_at,
        "transferred_by": transferred_by,
    }


def _manifest(root, snapshot_id):
    with open(os.path.join(root, "snapshots", snapshot_id, "manifest.json"), "rb") as fh:
        return strictjson.loads(fh.read(), expect=None)["manifest_core"]


def _same_run(root, bundle):
    """The committed import of this same collection, or None."""
    for record in ledger.snapshot_records(root):
        origin = _manifest(root, record["snapshot_id"])[snapshot.IMPORT_PROVENANCE]
        if (origin["bundle_digest"] == bundle.digest
                or origin["bundle_run_id"] == bundle.header["run_id"]):
            return record["snapshot_id"]
    return None


def _forget(user_root, root, existed):
    """Remove the empty store a refused first import prepared, and only that."""
    if existed or ledger.snapshot_records(root):
        return
    shutil.rmtree(root)
    for path in (imports_directory(user_root), user_root):
        try:
            os.rmdir(path)
        except OSError:
            return                      # something else lives there; it stays


def import_bundle(path, user_root, state_root_class, transferred_by=None, seconds=SECONDS):
    """Validate, replay and commit. Returns (root, snapshot_id, bundle, sections, status).

    Raises bundles.BundleRefused, ImportFailed, or the store errors every commit has."""
    stateroot.check_unprivileged()
    if state_root_class != stateroot.USER_PRODUCTION:
        # PRIV-004: whatever a development root holds is marked DEV, and one run cannot
        # carry two classes.
        raise ImportFailed("a bundle is imported into your own evidence store only, not into "
                           "a development state root; unset %s" % stateroot.ENV_STATE_ROOT)
    who = check_transferred_by(transferred_by)
    with _Deadline(seconds):
        bundle = bundles.load(path)
    stateroot.check_user_root(user_root, os.geteuid())
    root = host_root(user_root, bundle)
    for directory in (imports_directory(user_root), root):
        stateroot.check_user_root(directory, os.geteuid())
    existing = root
    while not os.path.exists(existing) and os.path.dirname(existing) != existing:
        existing = os.path.dirname(existing)
    suitable, reason = stateroot.storage_suitability(existing)
    if not suitable:
        raise stateroot.StateRootError(reason)
    space.preflight(root)
    existed = os.path.isdir(root)
    previous = os.umask(0o077)
    try:
        for directory in (user_root, imports_directory(user_root)):
            os.makedirs(directory, mode=0o700, exist_ok=True)
    finally:
        os.umask(previous)
    stateroot.prepare(root)
    try:
        with stateroot.RunLock(root):
            return _commit(root, bundle, who, seconds)
    except bundles.BundleRefused:
        _forget(user_root, root, existed)
        raise


def _commit(root, bundle, who, seconds):
    created_at, snapshot_id, run_id, event_id = snapshot.new_ids()
    ledger.recover(root, stateroot.IMPORTED, created_at, event_id)
    if ledger.unledgered_snapshots(root)[1:]:
        raise ImportFailed("STORE_DISCONTINUITY: this import store holds snapshots that are not "
                           "in its ledger (SNAP-018)")
    known = _same_run(root, bundle)
    if known is not None:
        raise bundles.BundleRefused(bundles.ALREADY_IMPORTED, "this collection is already "
                                    "imported as %s" % known)
    with _Deadline(seconds) as deadline:
        sections, status, limits = replay.collect(bundle, os.path.join(root, "tmp"))
        deadline.check()
    created_at, snapshot_id, run_id, event_id = snapshot.new_ids()
    built = snapshot.build(
        replay.host_identity(bundle), snapshot_id, run_id, created_at, stateroot.IMPORTED,
        ENGINE_VERSION, coverage_manifest=limits, sections=sections,
        run_mode=stateroot.RUN_MODE_OF_CLASS[stateroot.IMPORTED],
        runtime=snapshot.runtime_object(), provenance=provenance(bundle, created_at, who))
    snapshot.commit(root, built, snapshot_id)
    core, _canonical, record_hash = ledger.build_record(
        root, snapshot_id, built["manifest_hash"], event_id, created_at, stateroot.IMPORTED)
    ledger.append(root, core, record_hash)
    problems = verify.verify_store(root)
    if problems:
        raise ImportFailed("the committed import failed verification: %s" % "; ".join(problems))
    return root, snapshot_id, bundle, sections, status


def imported_runs(user_root):
    """Every committed import, oldest first per host: its store and its manifest facts."""
    base = imports_directory(user_root)
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    out = []
    for name in names:
        root = os.path.join(base, name)
        if os.path.islink(root) or not os.path.isdir(root):
            continue
        for record in ledger.snapshot_records(root):
            core = _manifest(root, record["snapshot_id"])
            out.append({"root": root, "snapshot_id": record["snapshot_id"],
                        "host_id": core.get("host_id"),
                        "provenance": core[snapshot.IMPORT_PROVENANCE]})
    return out


def find(user_root, snapshot_id):
    """The store that holds this imported run. There is no "latest": the user names it."""
    for run in imported_runs(user_root):
        if run["snapshot_id"] == snapshot_id:
            return run["root"]
    raise ImportFailed("there is no imported run %s" % snapshot_id)


def load(user_root, snapshot_id):
    """(manifest core, manifest hash, section data) of one imported run, verified.

    This is what an explicit comparison of two imported runs calls, once for each run the
    user named: lib/isedraf/compare owns the comparison and takes exactly this. Nothing here
    chooses a run, and nothing compares."""
    root = find(user_root, snapshot_id)
    core, manifest_hash, data = evaluate_run.verified_run(root, snapshot_id)
    if core.get("state_root") != stateroot.IMPORTED:
        raise ImportFailed("%s is not an imported run" % snapshot_id)
    return core, manifest_hash, data


def evaluate(user_root, snapshot_id):
    """Evaluate one imported run with the native criteria and commit the evaluation."""
    root = find(user_root, snapshot_id)
    with stateroot.RunLock(root):
        evl_id, raw, results = evaluate_run.build(root, stateroot.IMPORTED, ENGINE_VERSION,
                                                  snapshot_id=snapshot_id)
        evaluate_run.commit(root, evl_id, raw)
    return evl_id, results
