# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The isolated audit-control probe: its constant unit, its run, and its hand-over.
# Implements: D-135, D-137, D-26, AUTH-006, AUTH-014, AUTH-015, AUTH-028, PRIV-012, PRIV-021
#
# The outer entry calls before() once, before the main unit starts, and discard() after it
# ended. For each admitted query (contracts.PROBE_CONTRACTS with status IMPLEMENTED: the
# audit status and the loaded rules) one transient unit runs one command and ends with it:
#
#   systemd-run <constant properties> setpriv <constant reduction> /usr/sbin/auditctl -s | -l
#
# No Python, shell or ISEDRAF code runs inside that unit, so nothing but setpriv and auditctl
# ever holds the audit-control capability. The unit's bounding set is that one capability,
# no-new-privileges is set, and the ambient and inheritable sets are empty. setpriv is not
# given --bounding-set: reducing a bounding set needs a capability the unit does not have, and
# systemd has already set it. The process stays uid 0, because an ambient set would be needed
# to keep a capability under another uid, and D-135 requires that set to be empty.
#
# Hand-over. The outer entry reads the output from its own pipes and writes it, as AUTH-015
# results, into ONE new file directly under /run, named by the run id. /run is root's and no
# other account can write it; it is opened with O_DIRECTORY and O_NOFOLLOW, checked on that
# descriptor (owner, mode, no ACL) and used only through it. The file is created exclusively,
# 0600. The main unit's launcher opens it the same way, checks owner, type, mode, links and
# size on the descriptor it then reads, and answers the engine's two requests from it over the
# existing supervisor channel. Nothing privileged writes in the staging, which the engine's
# account can write; the main unit's command and properties do not change; systemd-run keeps
# stdin /dev/null (AUTH-020); no rule reaches a command line, an environment or the journal.
# A path that fails a check is refused, never repaired (D-137 item 3).
#
# Every failure becomes a FAILED or TRUNCATED result with a token, or no file at all, which the
# receiver turns into one. None changes how the main audit runs or ends. A stop signal from the
# operator during the probe stops the probe, and the audit is then not started.
#
# Limits stated rather than hidden: an outer entry killed by SIGKILL leaves the file (root,
# 0600) in /run until the next boot, and a probe unit until its RuntimeMaxSec. Variables that
# an administrator adds with DefaultEnvironment= reach the unit; the fixed ones win.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="launcher (root, before the sandbox; the receiver runs in the Full Audit unit)"
# meta:mutates="one root-only file under /run, removed when the run ends"
# meta:binaries="systemd-run,systemctl,setpriv,auditctl"
# =============================================================================
"""The audit-control probe: constant units, bounded raw output, one root-only file."""
import errno
import os
import signal
import stat
import subprocess

from isedraf import ids
from isedraf.launcher import outer
from isedraf.supervisor import contracts, perform, protocol

SETPRIV = "/usr/bin/setpriv"
REDUCTION = (SETPRIV, "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs")
# systemd's own limit, longer than each contract's timeout: it ends a probe whose outer entry
# was killed. The outer entry applies the contract's timeout itself.
RUNTIME_MAX_SECONDS = 20
PROPERTIES = (
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "CapabilityBoundingSet=CAP_AUDIT_CONTROL",
    "AmbientCapabilities=",
    "NoNewPrivileges=yes",
    "SystemCallFilter=~@mount @module @reboot @swap @raw-io @clock @cpu-emulation @obsolete",
    "RestrictAddressFamilies=AF_NETLINK",
    "IPAddressDeny=any",
    "WorkingDirectory=/",
    # What the service manager would add to the two fixed variables.
    "UnsetEnvironment=LANG LANGUAGE HOME USER LOGNAME SHELL INVOCATION_ID JOURNAL_STREAM "
    "SYSTEMD_EXEC_PID MEMORY_PRESSURE_WATCH MEMORY_PRESSURE_WRITE",
    "UMask=0077",
    "RuntimeMaxSec=%d" % RUNTIME_MAX_SECONDS,
    "TimeoutStopSec=5",
    "KillSignal=SIGUSR2",       # IQ-063: a SIGTERM death would be reported as exit 0
)
# One unit name per query. outer.PROBE_PREFIXES admits exactly these.
PREFIXES = {"read_audit_kernel_status_v1": "isedraf-audit-control-status-",
            "read_audit_kernel_rules_v1": "isedraf-audit-control-rules-"}

RUN_DIRECTORY = "/run"
HANDOVER_PREFIX = "isedraf-audit-control-"
# The owner of /run and of the file. Tests replace these constants; no runtime path does.
OWNER_UID = 0
STOP_ATTEMPTS = 3
STOP_WAIT_SECONDS = 5


class Refused(Exception):
    """D-137 item 3: the hand-over path is not what it must be; nothing was changed."""


def unit_argv(operation_id, run_id):
    """The whole command of one probe unit. Only the run id varies, and it is never a path."""
    if operation_id not in PREFIXES:
        raise ValueError("not an audit-control query: %r" % (operation_id,))
    _check_run_id(run_id)
    contract = contracts.PROBE_CONTRACTS[operation_id]
    return (outer._systemd_run(PREFIXES[operation_id], run_id, PROPERTIES)
            + list(REDUCTION) + [contract["fixed_executable"]] + list(contract["fixed_argv"]))


def _check_run_id(run_id):
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))


def _stop(operation_id, run_id, proc):
    """Ask systemd to stop this probe's unit, then give systemd-run a moment to report it."""
    for _ in range(STOP_ATTEMPTS):
        if outer.stop_unit(run_id, PREFIXES[operation_id]):
            break
        if _ended(proc, 0.2):
            return
    _ended(proc, STOP_WAIT_SECONDS)


def _ended(proc, seconds):
    try:
        proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        return False
    return True


def _failed(operation_id, token):
    return protocol.result(operation_id, protocol.FAILED, stderr=token)


def query(operation_id, run_id, interrupted=None):
    """The AUTH-015 result of one query. Never raises for what the host does."""
    contract = contracts.PROBE_CONTRACTS[operation_id]
    refused = perform.untrusted_executable(contract["fixed_executable"])
    if refused is not None:
        return _failed(operation_id, refused)
    if perform.untrusted_executable(SETPRIV) is not None:
        return _failed(operation_id, b"SETPRIV_UNUSABLE")
    try:
        ended, out, err, code = perform.run_bounded(
            unit_argv(operation_id, run_id), contract["output_bound_bytes"],
            contract["timeout_seconds"], interrupted=interrupted,
            stop=lambda proc: _stop(operation_id, run_id, proc), new_session=True)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return _failed(operation_id, b"PROBE_NOT_STARTED " + errno.errorcode.get(
            getattr(exc, "errno", None), type(exc).__name__).encode("ascii"))
    if ended == perform.TIMED_OUT:
        return _failed(operation_id, b"TIMEOUT")
    if ended == perform.INTERRUPTED:
        return _failed(operation_id, b"INTERRUPTED")
    return perform.executable_result(operation_id, ended, out, err, code)


def before(run_id):
    """Run each admitted query once and hand the results over.

    Returns the signal number when the operator stopped the audit meanwhile, else None."""
    received, previous = [], {}

    def note(signum, _frame):
        received.append(signum)
    try:
        for signum in outer.STOP_SIGNALS:
            previous[signum] = signal.signal(signum, note)
        results = []
        for operation_id in contracts.probe_enabled():
            if received:
                break
            results.append(query(operation_id, run_id, lambda: bool(received)))
        if results and not received:
            deliver(run_id, results)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return received[0] if received else None


# --- the hand-over file ----------------------------------------------------------------------

def _open_parent():
    """/run on a descriptor that was checked, or Refused. The caller closes it."""
    fd = os.open(RUN_DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != OWNER_UID or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise Refused("HANDOVER_PARENT_UNSAFE")
        if _has_acl(fd):
            raise Refused("HANDOVER_PARENT_HAS_ACL")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _has_acl(fd):
    try:
        names = os.listxattr(fd)
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.ENOSYS):
            return False            # a filesystem without extended attributes has no ACL
        raise
    return any(name.startswith("system.posix_acl_") for name in names)


def _bound():
    """The largest file deliver() can write: every probe contract at its bounds, encoded."""
    return sum((c["output_bound_bytes"] + protocol.STDERR_LIMIT) * 4 // 3 + 4096
               for c in contracts.PROBE_CONTRACTS.values())


def _conforms(fd):
    st = os.fstat(fd)
    return (stat.S_ISREG(st.st_mode) and st.st_uid == OWNER_UID and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= _bound())


def deliver(run_id, results):
    """Write the results into the run's new file. True when it is complete, else False and
    no file: the receiver then records that nothing was handed over."""
    _check_run_id(run_id)
    name = HANDOVER_PREFIX + run_id
    try:
        parent = _open_parent()
    except (OSError, Refused):
        return False
    try:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC, 0o600, dir_fd=parent)
        except OSError:
            return False            # not created by this run: never written, never removed
        try:
            try:
                os.fchmod(fd, 0o600)            # created by this run; the umask cannot matter
                view = memoryview(b"".join(protocol.encode_response(r) for r in results))
                while view:
                    view = view[os.write(fd, view):]
                complete = _conforms(fd)
            finally:
                os.close(fd)
        except OSError:
            complete = False
        if not complete:
            _unlink(name, parent)
        return complete
    finally:
        os.close(parent)


def _unlink(name, parent):
    try:
        os.unlink(name, dir_fd=parent)
    except OSError:
        pass


def discard(run_id):
    """Remove the run's file after the main unit ended. Absent is fine."""
    _check_run_id(run_id)
    try:
        parent = _open_parent()
    except (OSError, Refused):
        return
    try:
        _unlink(HANDOVER_PREFIX + run_id, parent)
    finally:
        os.close(parent)


def _read(run_id):
    """The file's bytes, read from the one descriptor that was checked."""
    parent = _open_parent()
    try:
        fd = os.open(HANDOVER_PREFIX + run_id, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        if not _conforms(fd):
            raise Refused("HANDOVER_UNSAFE")
        data, limit = bytearray(), _bound()
        while len(data) <= limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                return bytes(data)
            data.extend(chunk)
        raise Refused("HANDOVER_UNSAFE")
    finally:
        os.close(fd)


def _decode(data, admitted):
    """{identifier: AUTH-015 result} for exactly the admitted queries, in order. Strict."""
    held, at, head = {}, 0, protocol.HEADER.size
    for operation_id in admitted:
        if at + head > len(data):
            raise protocol.ProtocolError("the hand-over ends early")
        (size,) = protocol.HEADER.unpack(data[at:at + head])
        body = data[at + head:at + head + size]
        if len(body) != size:
            raise protocol.ProtocolError("a length runs past the end of the hand-over")
        held[operation_id] = protocol.decode_response(body, operation_id)
        at += head + size
    if at != len(data):
        raise protocol.ProtocolError("trailing bytes in the hand-over")
    return held


def receive(run_id):
    """In the main unit: what the supervisor answers for the admitted queries. With none
    admitted nothing is opened. A hand-over that is absent or not exact is a failed result."""
    admitted = contracts.probe_enabled()
    if not admitted:
        return {}
    try:
        return _decode(_read(run_id), admitted)
    except FileNotFoundError:
        token = b"HANDOVER_MISSING"
    except Refused as exc:
        token = str(exc).encode("ascii")
    except OSError as exc:
        token = b"HANDOVER_UNREADABLE " + errno.errorcode.get(exc.errno,
                                                              "OSERROR").encode("ascii")
    except protocol.ProtocolError:
        token = b"HANDOVER_INVALID"
    return dict((operation_id, _failed(operation_id, token)) for operation_id in admitted)


def held_first(held):
    """What answers the engine: a held result by its identifier, else the supervisor."""
    def answer(operation_id):
        if operation_id in held:
            return held[operation_id]
        return perform.perform(operation_id)
    return answer
