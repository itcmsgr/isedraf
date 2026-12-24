# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The report launcher inside the read-only report unit: read, frame, hand off.
# Implements: AUTH-032, AUTH-022, AUTH-021, AUTH-023, D-50, D-128, D-140, D-142
#
# `sudo isedraf report` (AUTH-032). The store is read-only in this unit (ProtectSystem=
# strict, no ReadWritePaths=). This launcher, root with the AUTH-028 set, does only this:
#
#   1. checks the fixed store as AUTH-022 states it, never touching it (67 on a deviation)
#   2. takes the whole-run lock on a read-only descriptor, so it never reads mid-promotion (66)
#   3. reads the ledger, bounded, and takes the snapshot of its last record (D-50)
#   4. reads that snapshot's declared files exactly as promotion reads a staged snapshot:
#      declared names only, no links, regular 0600 single-link files within the bound
#   5. does the same for the earlier snapshots of the same host, store class and run mode that the
#      ledger binds (D-140), newest first and at most EARLIER_CARRIED: the one it is compared with
#      and those of its history. They are chosen here from ISEDRAF's own metadata. The operator can
#      name one of them, by its identifier and never by a path, to be compared with instead;
#      without an earlier one, or when it cannot be read, the report is made all the same, and
#      with one that was named and is not such a run no report is made
#   6. frames the bytes and starts the renderer reduced as the engine is, the frame on its
#      stdin; the renderer verifies and renders, and its exit code is the run's
#
# It parses only ISEDRAF's own integrity metadata - the ledger, and the manifests of snapshots
# and evaluations - and never host evidence. Nothing comes back from the renderer but the report
# on stdout, so nothing the reduced side says can choose what is read.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="launcher (root inside the read-only report unit)"
# meta:mutates="none"
# meta:binaries="setpriv,python3"
# =============================================================================
"""AUTH-032 report launcher: the root side reads and frames; the reduced side renders."""
import fcntl
import os
import re
import signal
import stat
import subprocess
import sys

from isedraf import canonical, ids, ledger, snapshot, stateroot, strictjson, summary
from isedraf.evaluate import record as evaluation_record
from isedraf.exitcodes import RUN_IN_PROGRESS, STATE_ROOT_UNUSABLE, USAGE_OR_ENGINE
from isedraf.launcher import engine, reportforms, store
from isedraf.supervisor import frame

FORMATS, FRAMEWORK_FORMATS = reportforms.FORMATS, reportforms.FRAMEWORK_FORMATS
LEDGER_BOUND = 64 * 1024 * 1024
FRAME_LIMIT = 160 * 1024 * 1024
# STORE-010, STORE-016 (v0.5): a frame carries every ledger segment, at most this many.
LEDGER_SEGMENTS_IN_FRAME = 64
FRAME_ITEMS = LEDGER_SEGMENTS_IN_FRAME + len(store.BUNDLE_FILES)
# AUTH-032 as extended by D-126: plus the committed evaluation's four artifacts, if any.
# D-140: and the same of each earlier run.
EVALUATION_ITEMS = 1 + len(evaluation_record.ARTIFACTS)
EARLIER_EXAMINED = 20           # AUTH-032: manifests of earlier snapshots read to find those runs
EARLIER_CARRIED = 20
REPORT_FRAME_ITEMS = (FRAME_ITEMS + EVALUATION_ITEMS
                      + EARLIER_CARRIED * (len(store.BUNDLE_FILES) + EVALUATION_ITEMS))
HISTORY_BOUND = 64 * 1024 * 1024        # bytes of the earlier runs that are only in the history
# D-128: the baseline state - the revision artifact, the pointer, and the approved snapshot
# when it is not the latest run.
BASELINE_NAMES = ("baselines/BL-000001.json", "baselines/current")
BASELINE_BOUND = 1024 * 1024
BASELINE_FRAME_ITEMS = FRAME_ITEMS + len(store.BUNDLE_FILES) + len(BASELINE_NAMES)
SNAPSHOT_COMMITTED = "snapshot_committed"
BASELINE_APPROVED = "baseline_approved"
LEDGER_NAME = stateroot.LEDGER_SEGMENT
NO_REPORT = "No report was rendered; nothing was written."
RENDER_ENTRY = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.renderer import main; "
                "sys.exit(main(sys.argv[1:]))" % engine.INSTALL_ROOT)
INTERRUPTED = 128 + signal.SIGTERM
STOP_SIGNALS = (signal.SIGUSR2, signal.SIGTERM)


class Refused(Exception):
    """The store holds something AUTH-032 does not read; no report is rendered."""


class NoCommittedRun(Exception):
    """The store holds no committed Full Audit run."""


def render_argv(fmt, since=None, sanitized=False):
    """The renderer's command: the engine reduction, a fixed entry and the admitted form."""
    return list(engine.ARGV[:9]) + ["-IB", "-c", RENDER_ENTRY] + reportforms.words(fmt, since, sanitized)


def feed(proc, data):
    """Hand one frame to the reduced child and ALWAYS close the pipe.

    A child that refuses early (bad frame, ENGINE_NOT_REDUCED) closes its end: the write
    then raises BrokenPipeError, and closing our buffered end can raise it again while
    flushing. Both are expected and the child's exit code says why; leaving the pipe open
    instead leaked a descriptor (ResourceWarning in the route tests, 2026-11-05).
    """
    try:
        proc.stdin.write(data)
    except OSError:
        pass        # the child ended early; its exit code says why
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass


def _read(path, bound, uid, gid, mode):
    """A no-follow read of one regular, single-link file of the stated owner (and group,
    unless None - promotion checks only the uid of engine-written files) and mode."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != mode
                or st.st_uid != uid or (gid is not None and st.st_gid != gid)):
            raise Refused("%s is not a %04o single-link regular file owned by uid %d"
                          % (path, mode, uid))
        if st.st_size > bound:
            raise Refused("%s exceeds %d bytes" % (path, bound))
        data = bytearray()
        while len(data) <= bound:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > bound:
            raise Refused("%s exceeds %d bytes" % (path, bound))
        meta = {"mode": st.st_mode, "uid": st.st_uid, "gid": st.st_gid, "size": len(data)}
        return bytes(data), meta
    finally:
        os.close(fd)


def _directory(path, uid, gid=None):
    st = os.lstat(path)
    if (not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode)
            or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != uid
            or (gid is not None and st.st_gid != gid)):
        raise Refused("%s is not a 0700 directory owned by uid %d" % (path, uid))


def check_store(root):
    """AUTH-022, checked and never touched. Raises store.Unusable (67) or NoCommittedRun."""
    store.check_root(root)
    for name in ("snapshots", "ledger"):
        if store._conforms(os.path.join(root, name), True, 0o700,
                           store.OWNER_UID, store.OWNER_GID) is None:
            raise NoCommittedRun("%s has no %s/" % (root, name))
    if store._conforms(os.path.join(root, stateroot.LOCK_NAME), False, 0o600,
                       store.OWNER_UID, store.OWNER_GID) is None:
        raise NoCommittedRun("%s has no lock file" % root)


LEDGER_ITEM_RE = re.compile(r"^ledger/(segment-[0-9]{6}\.jsonl)\Z")


def ledger_items(root):
    """Every ledger segment as frame items, bounded and no-follow (STORE-010). Under the lock."""
    _directory(os.path.join(root, ledger.LEDGER_DIRECTORY), store.OWNER_UID, store.OWNER_GID)
    names = ledger.segment_names(root)
    if len(names) > LEDGER_SEGMENTS_IN_FRAME:
        raise Refused("the ledger has %d segments, more than %d" % (len(names),
                                                                 LEDGER_SEGMENTS_IN_FRAME))
    items = []
    for name in names:
        data, meta = _read(os.path.join(root, ledger.LEDGER_DIRECTORY, name), LEDGER_BOUND,
                           store.OWNER_UID, store.OWNER_GID, 0o600)
        items.append(frame.item(frame.ENTRY, ("ledger/" + name).encode("ascii"),
                                frame.READ_OK, meta, data))
    return items


def verified_cores(named):
    """record_core of every verified record, from {item name or segment name: bytes} or frame
    items: ISEDRAF's own integrity metadata only. A torn tail is refused here - the read-only
    routes never recover; the next Full Audit does (STORE-016)."""
    if isinstance(named, list):
        named = dict((i["name"].decode("ascii"), i["content"]) for i in named)
    segments = {}
    for name, data in named.items():
        match = LEDGER_ITEM_RE.match(name)
        if match:
            segments[match.group(1)] = data
        elif ledger.SEGMENT_RE.match(name):
            segments[name] = data
    rows, torn, problems = ledger.parse(segments)
    if problems:
        raise Refused("; ".join(problems))
    if torn is not None:
        raise Refused("%s: %s ends in an incomplete record, not yet recovered; the next "
                      "sudo isedraf audit recovers it (STORE-016)" % (ledger.TORN_TAIL,
                                                                    torn["segment"]))
    return [r["record_core"] for r in rows]


def _snapshot_id(core, what):
    sid = core.get("snapshot_id")
    if not isinstance(sid, str) or not ids.ID_RE.match(sid) or not sid.startswith("SDS-"):
        raise Refused("the %s names no snapshot identifier" % what)
    return sid


def latest_snapshot(cores):
    """(snapshot_id, manifest_hash) of the last snapshot_committed record - the latest run.

    D-128: since v0.4 the ledger also carries baseline_approved records, which name the
    snapshot they approve, not a run; "the last record" is no longer "the latest run".
    """
    runs = [c for c in cores if c.get("event") == SNAPSHOT_COMMITTED]
    if not runs:
        raise NoCommittedRun("the ledger records no committed run")
    return _snapshot_id(runs[-1], "last snapshot record"), runs[-1].get("manifest_hash")


def baseline_record(cores):
    """The baseline_approved record in force, or None. More than one is refused."""
    found = [c for c in cores if c.get("event") == BASELINE_APPROVED]
    if len(found) > 1:
        raise Refused("the ledger records %d baseline approvals" % len(found))
    return found[0] if found else None


def acquire(root, engine_uid):
    """The ledger and the latest committed snapshot, as frame items. Under the lock."""
    if not ledger.segment_names(root):
        raise NoCommittedRun("the ledger is empty")
    items = ledger_items(root)
    cores = verified_cores(items)
    if not cores:
        raise NoCommittedRun("the ledger is empty")
    sid, _hash = latest_snapshot(cores)
    return items + snapshot_items(root, sid, engine_uid)


def snapshot_items(root, sid, engine_uid):
    """One committed snapshot's declared files, as frame items. Under the lock."""
    items = []
    base = os.path.join(root, "snapshots", sid)
    _directory(base, store.OWNER_UID, store.OWNER_GID)
    for name in sorted(os.listdir(base)):
        if name in store.BUNDLE_DIRECTORIES:
            _directory(os.path.join(base, name), engine_uid)
            children = [name + "/" + c for c in sorted(os.listdir(os.path.join(base, name)))]
        elif name in store.BUNDLE_FILES:
            children = [name]
        else:
            raise Refused("undeclared entry %s in snapshot %s" % (name, sid))
        for rel in children:
            if rel not in store.BUNDLE_FILES:
                raise Refused("undeclared file %s in snapshot %s" % (rel, sid))
            bound = store.MANIFEST_BOUND if rel == "manifest.json" else store.FILE_BOUND
            data, meta = _read(os.path.join(base, rel), bound, engine_uid, None, 0o600)
            items.append(frame.item(frame.ENTRY, ("snapshots/%s/%s" % (sid, rel)).encode("ascii"),
                                    frame.READ_OK, meta, data))
    return items


def baseline_state(root):
    """(artifact bytes or None, pointer bytes or None): the system store's baselines/.

    Root-owned 0600 files in a root-owned 0700 directory (AUTH-022 as amended by D-128),
    read no-follow and bounded; anything else is refused (67), never repaired.
    """
    directory = os.path.join(root, "baselines")
    if store._conforms(directory, True, 0o700, store.OWNER_UID, store.OWNER_GID) is None:
        return None, None
    out = []
    for name in BASELINE_NAMES:
        path = os.path.join(root, name)
        if store._conforms(path, False, 0o600, store.OWNER_UID, store.OWNER_GID) is None:
            out.append(None)
            continue
        data, _meta = _read(path, BASELINE_BOUND, store.OWNER_UID, store.OWNER_GID, 0o600)
        out.append(data)
    return out[0], out[1]


def acquire_baseline(root, items, engine_uid):
    """D-128: add the baseline state to an evidence frame. Under the lock.

    The revision artifact and the pointer when present, and the approved snapshot's files
    when it is not the latest run. Which snapshot that is comes from the ledger record,
    never from the reduced side or the caller.
    """
    cores = verified_cores(items)
    latest, _hash = latest_snapshot(cores)
    record = baseline_record(cores)
    artifact, pointer = baseline_state(root)
    for name, data in zip(BASELINE_NAMES, (artifact, pointer)):
        if data is not None:
            items.append(frame.item(frame.ENTRY, name.encode("ascii"), frame.READ_OK,
                                    {"mode": 0o100600, "uid": store.OWNER_UID,
                                     "gid": store.OWNER_GID, "size": len(data)}, data))
    if record is not None:
        approved = _snapshot_id(record, "baseline record")
        if approved != latest:
            items.extend(snapshot_items(root, approved, engine_uid))
    return items


def acquire_evaluation(root, items):
    """AUTH-032 as extended by D-126: the committed evaluation of the reported snapshot.

    Its identity is computed here, from the ledger, the snapshot's manifest header, the
    installed engine version and the installed catalog (EVAL-006); nothing from the reduced
    side names it. Absent is not an error: the report then says the run is not evaluated.
    """
    from isedraf.launcher import evalunit
    try:
        sid, _key, evl_id = evalunit.expected_identity(items, evalunit.read_catalog())
    except evalunit.Refused as exc:
        raise Refused(str(exc))
    if not os.path.lexists(os.path.join(root, "evaluations", evl_id)):
        return []
    return evaluation_items(root, evl_id)


def evaluation_items(root, evl_id):
    """One committed evaluation's four artifacts, as frame items. Under the lock."""
    from isedraf.launcher import evalunit
    base = os.path.join(root, "evaluations", evl_id)
    _directory(os.path.join(root, "evaluations"), store.OWNER_UID, store.OWNER_GID)
    _directory(base, store.OWNER_UID, store.OWNER_GID)
    names = sorted(os.listdir(base))
    if names != sorted(evalunit.ARTIFACTS):
        raise Refused("evaluation %s does not hold exactly its four artifacts" % evl_id)
    out = []
    for name in names:
        data, meta = _read(os.path.join(base, name), evalunit.ARTIFACT_BOUND, store.OWNER_UID,
                           store.OWNER_GID, 0o600)
        out.append(frame.item(frame.ENTRY, ("evaluations/%s/%s" % (evl_id, name)).encode("ascii"),
                              frame.READ_OK, meta, data))
    return out


NOT_ELIGIBLE = "RUN_NOT_ELIGIBLE"
# What makes an earlier run comparable, as its manifest states it (AUTH-032, D-140).
SAME_RUN_KIND = ("host_id", "state_root", "run_mode")


def _manifest_core(data):
    """(manifest_core, the hash its bytes give) of one manifest. Raises Refused."""
    try:
        core = strictjson.loads(data, expect=None)["manifest_core"]
        found = canonical.rendered(canonical.hash_frame(
            canonical.DOMAIN_SNAPSHOT_MANIFEST, canonical.canonical_bytes(core)))
    except (ValueError, KeyError, TypeError, canonical.CanonicalError):
        raise Refused("a snapshot manifest is not readable")
    if not isinstance(core, dict):
        raise Refused("a snapshot manifest is not readable")
    return core, found


def _size(items):
    return sum(len(i["name"]) + len(i["content"]) + 64 for i in items)


def acquire_earlier(root, items, engine_uid, since=None):
    """D-140: the previous comparable run and its newest evaluation, then those before it for the
    history, as a list of frame items per run, newest first. Under the lock.

    The ledger gives the order and the hash each manifest must have; nothing of the reduced side
    selects. The first match is the one the report is compared with: when its files cannot be read,
    no older run takes its place. Never an error: the reported run is rendered without it, and the
    report says that no earlier run was carried.

    `since` names the run to compare with instead; it comes first. When it is not an earlier run of
    the same kind that the ledger binds, or cannot be read, that is Refused."""
    runs = [c for c in verified_cores(items) if c.get("event") == SNAPSHOT_COMMITTED]
    reported = runs[-1].get("snapshot_id")
    by_name = dict((i["name"].decode("ascii"), i["content"]) for i in items)
    try:
        core, _hash = _manifest_core(by_name["snapshots/%s/manifest.json" % reported])
    except (KeyError, Refused):
        return []                       # the renderer refuses the reported run, and says why
    kind = [core.get(name) for name in SAME_RUN_KIND]
    if not all(isinstance(value, str) for value in kind):
        return []                       # a run that does not say which host it describes
    out, size = [], 0
    named = [r for r in runs[:-1] if r.get("snapshot_id") == since] if since else []
    if since and not named:
        raise Refused("%s: %s is not an earlier committed run of this store; sudo isedraf list "
                      "--all names them" % (NOT_ELIGIBLE, since))
    for record in named + [r for r in reversed(runs[:-1][-EARLIER_EXAMINED:]) if r not in named]:
        if len(out) == EARLIER_CARRIED:
            break
        asked = since is not None and not out       # the named run is the first one looked at
        try:
            sid = _snapshot_id(record, "earlier snapshot record")
            base = os.path.join(root, "snapshots", sid)
            _directory(base, store.OWNER_UID, store.OWNER_GID)
            data, _meta = _read(os.path.join(base, "manifest.json"), store.MANIFEST_BOUND,
                                engine_uid, None, 0o600)
            earlier, found = _manifest_core(data)
        except (Refused, OSError):
            if asked:
                raise Refused("%s: %s cannot be read" % (NOT_ELIGIBLE, since))
            continue
        if (sid == reported or found != record.get("manifest_hash")
                or [earlier.get(name) for name in SAME_RUN_KIND] != kind):
            if asked:
                raise Refused("%s: %s is not a run of the same host, store and run mode that the "
                              "ledger binds" % (NOT_ELIGIBLE, since))
            continue
        try:
            carried = snapshot_items(root, sid, engine_uid)
        except (Refused, OSError):
            if asked:
                raise Refused("%s: %s cannot be read" % (NOT_ELIGIBLE, since))
            if not out:
                return []
            continue
        carried += _newest_evaluation(root, sid, earlier, found)
        if out:
            size += _size(carried)
            if size > HISTORY_BOUND:
                break
        out.append(carried)
    return out


def _newest_evaluation(root, sid, core, manifest_hash):
    """The newest conforming evaluation of one snapshot, or []: of the newest engine, then the one
    made with a baseline in force, then the last identifier. An evaluation records no time of its
    own; its identifier starts with the creation time of its snapshot (EVAL-006)."""
    created_at, best = core.get("created_at"), None
    if not isinstance(created_at, str) or not ids.TS_RE.match(created_at):
        return []
    prefix = "EVL-%s-" % created_at.replace("-", "").replace(":", "")
    try:
        names = sorted(os.listdir(os.path.join(root, "evaluations")))
    except OSError:
        return []
    for name in names:
        if not name.startswith(prefix) or not evaluation_record.EVL_RE.match(name):
            continue
        try:
            found = evaluation_items(root, name)
            manifest = strictjson.loads(dict((i["name"], i["content"]) for i in found)[
                ("evaluations/%s/manifest.json" % name).encode("ascii")], expect=None)
            if (manifest["evaluation_id"] != name or manifest["snapshot_id"] != sid
                    or manifest["snapshot"]["manifest_hash"] != manifest_hash):
                continue
            rank = (snapshot.version_key(manifest["engine_version"]) or (),
                    manifest.get("baseline_revision") is not None, name)
        except (Refused, OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
        if best is None or rank > best[0]:
            best = (rank, found)
    return best[1] if best else []


class _ReadOnlyLock(object):
    """The whole-run lock on a read-only descriptor: never created, never written."""

    def __init__(self, root):
        self._path = os.path.join(root, stateroot.LOCK_NAME)
        self._fd = None

    def __enter__(self):
        self._fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self._fd)
            self._fd = None
            raise stateroot.RunInProgress("another ISEDRAF run holds the lock")
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        return False


def _frame(items, earlier, since):
    """The frame, or None beyond its bound: the reported run first, then the one it is compared
    with, then the history. A run that was asked for is never left out in silence."""
    for part in (earlier, earlier[:1], [] if since is None else None):
        if part is not None:
            data = frame.encode(items + [i for run_items in part for i in run_items])
            if len(data) <= FRAME_LIMIT:
                return data
    return None


def run(fmt, root=None, err=None, engine_uid=None, since=None, sanitized=False):
    err = sys.stderr if err is None else err
    root = root or store.ROOT
    try:
        argv = render_argv(fmt, since, sanitized)
    except ValueError:
        err.write("isedraf: the report launcher was given no report format\n")
        return USAGE_OR_ENGINE
    try:
        check_store(root)
        with _ReadOnlyLock(root):
            uid = engine_uid if engine_uid is not None else _engine_uid()
            items = acquire(root, uid)
            items += acquire_evaluation(root, items)
            earlier = acquire_earlier(root, items, uid, since)
    # v0.5 H8, P3: 80 columns; reason tokens, identifiers and paths whole.
    except store.Unusable as exc:
        err.write(summary.refusal("STATE_ROOT_UNUSABLE: %s" % exc, NO_REPORT))
        return STATE_ROOT_UNUSABLE
    except stateroot.RunInProgress as exc:
        err.write(summary.refusal("RUN_IN_PROGRESS: %s" % exc, NO_REPORT,
                                  "wait for the other ISEDRAF run to finish, then run sudo "
                                  "isedraf report again"))
        return RUN_IN_PROGRESS
    except NoCommittedRun as exc:
        err.write(summary.refusal("no committed Full Audit run (%s); a report renders committed "
                                  "evidence and never collects" % exc, NO_REPORT,
                                  "sudo isedraf audit"))
        return USAGE_OR_ENGINE
    except (Refused, OSError, frame.FrameError) as exc:
        err.write(summary.refusal("REPORT_REFUSED: %s" % exc, NO_REPORT,
                                  "sudo isedraf audit (it recovers the ledger first)"
                                  if ledger.TORN_TAIL in str(exc) else None))
        return USAGE_OR_ENGINE
    data = _frame(items, earlier, since)
    if data is None:
        err.write("isedraf: REPORT_REFUSED: the evidence exceeds %d bytes; no report was "
                  "rendered.\n" % FRAME_LIMIT)
        return USAGE_OR_ENGINE
    proc = subprocess.Popen(argv, cwd="/", env=dict(engine.ENVIRONMENT),
                            stdin=subprocess.PIPE, close_fds=True, shell=False)
    feed(proc, data)
    return proc.wait()


def _engine_uid():
    from isedraf.launcher import unit
    return unit.engine_uid()


_stop = []


def main(argv):
    for signum in STOP_SIGNALS:
        signal.signal(signum, lambda s, _f: _stop.append(s))
    form = reportforms.read(argv[1:])
    if form is None or not ids.ID_RE.match(argv[0] or "") or not argv[0].startswith("RUN-"):
        sys.stderr.write("isedraf: the report launcher takes a run identifier and a format\n")
        return USAGE_OR_ENGINE
    code = run(form[0], since=form[1], sanitized=form[2])
    signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    return INTERRUPTED if _stop else code
