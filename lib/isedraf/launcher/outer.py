# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The outer entry under root: answer help, refuse all but the four routes, run systemd-run.
# Implements: D-128, D-129, AUTH-034, AUTH-019, AUTH-020, AUTH-026, AUTH-027, PRIV-006, PRIV-008, EXEC-010, OUT-003
#
# D-129 (AUTH-019 as amended for v0.5): before anything else is checked, the help forms and
# the version are answered from the installed command definitions (isedraf.commands.answer,
# the same function the user route calls) and written to stdout or stderr. That answer reads
# no evidence, opens no store, starts no unit and runs no program; exit 0, or 64 for
# `help <unknown>`. Every other invocation goes on to admission exactly as before.
#
# bin/isedraf reaches this module, and only this module, when it runs as root or under sudo
# (AUTH-019). It is minimal and touches nothing: it never opens, creates, checks or repairs
# the state root (AUTH-026, PRIV-008), takes no option beyond the help forms, and passes no
# operator environment on. It refuses with exit 70 every invocation that is not admitted, a
# host without systemd or outside the supported platforms (FULL_AUDIT_UNSUPPORTED, PRIV-006),
# and a host without the isedraf account (ENGINE_IDENTITY_MISSING). It refuses an install root
# that is not root-owned and closed to others (ENGINE_UNSAFE_INSTALL, EXEC-010). Then it
# runs systemd-run, whose properties are the constants below: the exit code of the run is the
# exit code of systemd-run (OUT-003).
#
# IQ-062: the outer entry owns the transport. systemd-run gets stdin /dev/null and stdout and
# stderr on pipes created here, never the caller's descriptors: on AlmaLinux 9 a regular-file
# stdout or stderr handed to `systemd-run --pipe` made PID 1 drop the request and stop
# answering D-Bus. The bytes are copied to the caller's stdout and stderr, whatever they are.
# If the caller's side cannot take them (a reader that closed early, a full disk), the rest
# is drained and discarded, the run is never interrupted, one line says so on stderr, and
# the exit code is unchanged.
#
# IQ-063: an interrupted audit is never committed afterwards. systemd-run runs in its own
# session, so a terminal's signals reach only the outer entry. On SIGTERM, SIGHUP or SIGINT
# the outer entry asks systemd to stop this run's unit - the fixed `systemctl kill` of the
# unit named by the run id, with SIGUSR2, retried until it is delivered - and keeps relaying
# until systemd-run reports the unit's end. The in-unit launcher discards staging and exits
# 143 (INTERRUPTED) when it was stopped before the commit; the caller then gets 128 + the
# signal and is told nothing was committed. A run that had already committed its snapshot
# ends with its own code (0 or 2): the caller gets that code and is told the snapshot is
# complete. Any other end after a stop is 128 + the signal with no claim either way.
# (Measured on systemd 252: a unit whose main process dies of SIGTERM is reported as exit 0,
# which is why the stop is SIGUSR2 - also the unit's KillSignal=, so a `systemctl stop` or the
# RuntimeMaxSec timeout behaves the same: unhandled, it ends as 255, never as an audit code.)
#
# Progress (isedraf.progress): for audit, evaluate and report the outer entry names its own steps
# on the caller's stderr when that is a terminal, and ends with one result line; the unit's
# bytes are copied as before, except the audit unit's own step markers, which are taken out and
# shown as text (D-141 part C). The same steps go to one private log in the system store's logs/,
# the only entry of the store this program writes (D-141 part D, AUTH-026).
#
# D-135: before the audit unit, the outer entry runs the audit-control probe's own units
# (isedraf.launcher.probe) for the queries that are admitted, and removes the one root-only
# file under /run that hands their output over. These are the kernel's audit status and
# its loaded rules. The audit unit's command and properties are the same either way.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="launcher (root, before the sandbox; touches nothing)"
# meta:mutates="none"
# meta:binaries="systemd-run,systemctl,getent"
# =============================================================================
"""Full Audit outer entry: refusals, then systemd-run with constant properties, relayed."""
import errno
import os
import select
import signal
import stat
import subprocess
import sys

from isedraf import commands, ids, progress, runlog, stateroot, summary
from isedraf.exitcodes import INCOMPLETE, OK, PRIVILEGE_REFUSED, USAGE_OR_ENGINE
from isedraf.launcher import reportforms
from isedraf.supervisor import contracts

SYSTEMD_RUN = "/usr/bin/systemd-run"
SYSTEMCTL = "/usr/bin/systemctl"
GETENT = "/usr/bin/getent"
PYTHON = "/usr/bin/python3"
SYSTEMD_RUNTIME = "/run/systemd/system"
OS_RELEASE = "/etc/os-release"
INSTALL_ROOT = "/usr/lib"
PACKAGE = "/usr/lib/isedraf"
ENGINE_ACCOUNT = "isedraf"
EXEC_ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

# AUTH-019: the supported platforms, by os-release ID and the major part of VERSION_ID.
SUPPORTED = {("debian", "12"), ("ubuntu", "24.04"), ("rocky", "9"), ("almalinux", "9")}

# AUTH-019 as amended for v0.5 (register item H2): one command per line. bin/isedraf prints
# the same lines when the installed package is missing; the command gate holds them equal.
REFUSAL = ("Under sudo or root, ISEDRAF runs only:\n"
           "  sudo isedraf audit              Full Audit\n"
           "  sudo isedraf report             its report (also --json, --html or --csv)\n"
           "  sudo isedraf report --html --framework all   with the framework packs\n"
           "  sudo isedraf report --csv --framework all    their items as one table\n"
           "  sudo isedraf report --json --framework all   as JSON, for a workbook\n"
           "  sudo isedraf report --since SDS-ID   compared with that earlier run\n"
           "  sudo isedraf report --html --sanitized   names replaced (also --json)\n"
           "  sudo isedraf evaluate           its evaluation\n"
           "  sudo isedraf baseline approve   its baseline\n"
           "  sudo isedraf list               what the system store holds (also --all)\n"
           "Nothing was collected or written. Run every other ISEDRAF command as your\n"
           "normal user. Help: sudo isedraf help\n"
           "To export a Full Audit report privately, as your user:\n"
           "  (umask 077; set -o noclobber; sudo isedraf report > ~/isedraf-report.md)")
NOTHING_RUN = "Nothing was run, collected or written."
# H9 (register; SCOPE-071 unchanged): a non-root account entered through sudo (for example
# `sudo -iu alice`) has SUDO_USER set and is refused like root; this says why and what works.
SUDO_SESSION = ("this session was started through sudo for a non-root account\n"
                "(SUDO_USER is set), and ISEDRAF treats such a session as privileged\n"
                "(SCOPE-071). Log in as that account directly - for example\n"
                "su - <account> - and run isedraf there.")
# AUTH-032: the read-only report route - the invocations it admits and the format each names.
# D-65: `--framework` takes only the literal `all`. D-140: `--since` takes one run identifier, which
# the unit looks up in the ledger. No other text of the operator reaches the unit.
REPORT_INVOCATIONS, REPORT_FORMS = reportforms.INVOCATIONS, reportforms.FORMS
# AUTH-033: the evaluation route - exactly one invocation, no argument (D-126).
EVALUATE_INVOCATION = ("evaluate",)
# AUTH-034: the baseline route - exactly one invocation, no snapshot argument (D-128).
BASELINE_INVOCATION = ("baseline", "approve")
# AUTH-035: the read-only listing route (D-129 point 12) - the invocations and their scope.
LIST_INVOCATIONS = {("list",): "newest", ("list", "--all"): "all"}

# AUTH-020, AUTH-026, AUTH-027, EXEC-001, EXEC-002, PRIV-007, PRIV-009: constants of the
# package. The bounding set is the measured candidate set (AUTH-027); the ambient set is
# explicit and empty; there is no StateDirectory=; a missing root is ignored by systemd
# ("-") and refused by the launcher with 67 inside the unit.
CAPABILITY_BOUNDING_SET = "CAP_DAC_READ_SEARCH CAP_SETGID CAP_SETPCAP CAP_SETUID"
RUNTIME_MAX_SECONDS = 900
PROPERTIES = (
    "ProtectSystem=strict",
    "ProtectHome=read-only",
    "ReadWritePaths=-/var/lib/isedraf",
    "PrivateTmp=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "CapabilityBoundingSet=" + CAPABILITY_BOUNDING_SET,
    "AmbientCapabilities=",
    "SystemCallFilter=~@mount @module @reboot @swap @raw-io @clock @cpu-emulation @obsolete",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
    "IPAddressDeny=any",
    "UMask=0077",
    "RuntimeMaxSec=%d" % RUNTIME_MAX_SECONDS,
    # IQ-063: every stop of the unit - systemctl stop, the RuntimeMaxSec timeout, the outer
    # entry's kill - uses SIGUSR2. systemd counts a SIGTERM death as a clean exit and
    # systemd-run then reports 0 (measured, systemd 252): a run stopped before its Python
    # could install a handler read as a complete audit.
    "KillSignal=SIGUSR2",
)
UNIT_ENTRY = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.unit import main; "
              "sys.exit(main(sys.argv[1:]))" % INSTALL_ROOT)
REPORT_ENTRY = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.reportunit import "
                "main; sys.exit(main(sys.argv[1:]))" % INSTALL_ROOT)
EVALUATE_ENTRY = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.evalunit import "
                  "main; sys.exit(main(sys.argv[1:]))" % INSTALL_ROOT)
BASELINE_ENTRY = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.baselineunit import "
                  "main; sys.exit(main(sys.argv[1:]))" % INSTALL_ROOT)
LIST_ENTRY = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.listunit import "
              "main; sys.exit(main(sys.argv[1:]))" % INSTALL_ROOT)
# AUTH-032: the audit unit's constant properties without write access to the store, which
# ProtectSystem=strict then leaves read-only.
REPORT_PROPERTIES = tuple(p for p in PROPERTIES if not p.startswith("ReadWritePaths="))


def unit_argv(run_id):
    """The whole systemd-run command. Only the run id varies, and it is never a path."""
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))
    return _systemd_run("isedraf-audit-", run_id, PROPERTIES) + [PYTHON, "-IB", "-c",
                                                                  UNIT_ENTRY, run_id]


def report_unit_argv(run_id, fmt, since=None, sanitized=False):
    """AUTH-032: the read-only report unit. Only the run id and the words of the form vary."""
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))
    form = reportforms.words(fmt, since, sanitized)
    return _systemd_run("isedraf-report-", run_id, REPORT_PROPERTIES) + [
        PYTHON, "-IB", "-c", REPORT_ENTRY, run_id] + form


def evaluate_unit_argv(run_id):
    """AUTH-033: the evaluation unit - the audit unit's properties. Only the run id varies."""
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))
    return _systemd_run("isedraf-evaluate-", run_id, PROPERTIES) + [
        PYTHON, "-IB", "-c", EVALUATE_ENTRY, run_id]


def baseline_unit_argv(run_id):
    """AUTH-034: the baseline unit - the audit unit's properties. Only the run id varies."""
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))
    return _systemd_run("isedraf-baseline-", run_id, PROPERTIES) + [
        PYTHON, "-IB", "-c", BASELINE_ENTRY, run_id]


def list_unit_argv(run_id, scope):
    """AUTH-035: the read-only list unit, with the report unit's properties (the store is
    read-only). Only the run id and the scope vary."""
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))
    if scope not in LIST_INVOCATIONS.values():
        raise ValueError("not a listing scope: %r" % (scope,))
    return _systemd_run("isedraf-list-", run_id, REPORT_PROPERTIES) + [
        PYTHON, "-IB", "-c", LIST_ENTRY, run_id, scope]


# Every route's unit name prefix. The stop admits exactly these (v0.7 self-audit F-3: it once
# admitted only three of the five, so an interrupted evaluate or baseline approve crashed).
UNIT_PREFIXES = ("isedraf-audit-", "isedraf-report-", "isedraf-evaluate-", "isedraf-baseline-",
                 "isedraf-list-")
# D-135: the audit-control probe's units (isedraf.launcher.probe). Not a route: the outer
# entry starts them before the audit unit, and only for an admitted query.
PROBE_PREFIXES = ("isedraf-audit-control-status-", "isedraf-audit-control-rules-")


def _systemd_run(prefix, run_id, properties):
    if prefix not in UNIT_PREFIXES + PROBE_PREFIXES:
        raise ValueError("not an ISEDRAF unit prefix: %r" % (prefix,))
    argv = [SYSTEMD_RUN, "--wait", "--pipe", "--quiet", "--collect", "--unit=" + prefix + run_id]
    for prop in properties:
        argv += ["--property", prop]
    for key, value in sorted(EXEC_ENVIRONMENT.items()):
        argv += ["--setenv", "%s=%s" % (key, value)]
    return argv


def platform(os_release_text):
    """(ID, major VERSION_ID) from os-release, read for these two keys only."""
    values = {}
    for line in os_release_text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            values[key] = value.strip().strip("\"'")
    version = values.get("VERSION_ID", "")
    if values.get("ID") in ("rocky", "almalinux"):
        version = version.split(".")[0]
    return values.get("ID", ""), version


def unsafe_install(package=PACKAGE):
    """EXEC-010: the package directory and every parent root-owned, not group/world-writable."""
    here = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    if here != package:
        return "the running package is %s, not %s" % (here, package)
    path = package
    while True:
        st = os.lstat(path)
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or \
                stat.S_ISLNK(st.st_mode):
            return "%s is not root-owned and closed to group and others" % path
        if path == "/":
            return None
        path = os.path.dirname(path)


# IQ-062: the relay. Chunk and poll interval bound memory and latency; after systemd-run
# exits, a pipe still open is drained for at most RELAY_DRAIN_POLLS idle polls.
RELAY_CHUNK = 65536
RELAY_POLL_MS = 100
RELAY_DRAIN_POLLS = 50
# IQ-063: the signals that stop the audit, and the in-unit launcher's "stopped before the
# commit" exit status (the same value as a SIGTERM death, 128 + 15).
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
INTERRUPTED = 128 + signal.SIGTERM
COMMITTED = (OK, INCOMPLETE)


def stop_argv(run_id, prefix="isedraf-audit-"):
    """The fixed stop of one run's unit. Only the run id varies, and it is never a path."""
    if not ids.ID_RE.match(run_id or "") or not run_id.startswith("RUN-"):
        raise ValueError("not a run identifier: %r" % (run_id,))
    if prefix not in UNIT_PREFIXES + PROBE_PREFIXES:
        raise ValueError("not an ISEDRAF unit prefix: %r" % (prefix,))
    return [SYSTEMCTL, "kill", "--kill-whom=all", "--signal=SIGUSR2",
            "%s%s.service" % (prefix, run_id)]


def stop_unit(run_id, prefix="isedraf-audit-"):
    """True when systemd accepted the stop of this run's unit."""
    try:
        done = subprocess.run(stop_argv(run_id, prefix), stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              env=dict(EXEC_ENVIRONMENT), timeout=10, shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def relay(argv, env, out_fd, err_fd, stop=None):
    """Run argv with stdin /dev/null and stdout and stderr on pipes owned here; copy them to
    out_fd and err_fd; return the exit status (OUT-003). On a STOP_SIGNALS signal, `stop`
    is called with the process until it returns True, and the result follows IQ-063."""
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, close_fds=True, shell=False,
                            start_new_session=True)
    received, stopped, previous = [], [], {}

    def note(signum, _frame):
        if not received:
            received.append(signum)

    def tick():
        progress.tick()
        if received and not stopped and stop is not None and proc.poll() is None:
            if stop(proc):
                stopped.append(True)
    try:
        for signum in STOP_SIGNALS:
            previous[signum] = signal.signal(signum, note)
        failed = _copy(proc, {proc.stdout.fileno(): out_fd, proc.stderr.fileno(): err_fd},
                       tick, progress.filters(proc.stdout.fileno(), proc.stderr.fileno()))
        code = proc.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
        proc.stdout.close()
        proc.stderr.close()
    for dest, reason in sorted(failed.items()):
        if err_fd not in failed:
            _write_all(err_fd, ("isedraf: the output for descriptor %d could not be written "
                                "(%s); the run was not interrupted and its exit code is "
                                "unchanged.\n" % (dest, reason)).encode())
    code = code if code >= 0 else 128 - code
    if not received:
        return code
    name = signal.Signals(received[0]).name
    if code in COMMITTED:
        _write_all(err_fd, ("isedraf: %s arrived after the snapshot was committed; the committed "
                            "snapshot is complete and the exit code is the audit's.\n"
                            % name).encode())
        return code
    progress.interrupted(received[0], False if code == INTERRUPTED else None)
    if code == INTERRUPTED:
        _write_all(err_fd, ("isedraf: interrupted by %s; the audit was stopped and nothing was "
                            "committed.\n" % name).encode())
    else:
        _write_all(err_fd, ("isedraf: interrupted by %s; the audit ended with status %d.\n"
                            % (name, code)).encode())
    return 128 + received[0]


def _copy(proc, routes, tick=None, filters=None):
    """Copy each source pipe to its destination until every pipe ends. A destination that
    fails is recorded and its bytes are discarded from then on, so the source never blocks.
    `tick` runs between polls. `filters` (progress.filters) sees a source's bytes first and
    returns the ones to pass on; it gets b"" once, at the end of that source."""
    failed, filters = {}, filters or {}
    poller = select.poll()
    for src in routes:
        poller.register(src, select.POLLIN)
    open_fds = dict(routes)
    idle = 0
    while open_fds:
        if tick is not None:
            tick()
        events = poller.poll(RELAY_POLL_MS)
        if not events:
            if proc.poll() is not None:
                idle += 1
                if idle >= RELAY_DRAIN_POLLS:
                    break
            continue
        idle = 0
        for src, _mask in events:
            chunk = os.read(src, RELAY_CHUNK)
            dest = open_fds[src]
            if not chunk:
                poller.unregister(src)
                del open_fds[src]
            if src in filters:
                chunk = filters[src](chunk)
            if not chunk:
                continue
            if dest not in failed:
                reason = _write_all(dest, chunk)
                if reason:
                    failed[dest] = reason
    for src, dest in open_fds.items():      # a source given up on: what a filter still holds
        if src in filters and dest not in failed:
            _write_all(dest, filters[src](b""))
    return failed


def _write_all(fd, data):
    """Write all of data to fd; return None, or the errno name of the failure."""
    view = memoryview(data)
    while view:
        try:
            view = view[os.write(fd, view):]
        except BlockingIOError:
            select.select([], [fd], [], RELAY_POLL_MS / 1000.0)
        except OSError as exc:
            return errno.errorcode.get(exc.errno, "OSError")
    return None


def refuse(code, text, err):
    err.write("isedraf: %s\n" % text)
    return code


def answer_help(argv, out_fd=1, err_fd=2):
    """D-129 (AUTH-019 as amended for v0.5): the help forms and the version, answered from
    the installed command definitions before any other check. Returns the exit code, or None
    when argv is not a help form. Nothing is read but the definitions; nothing is started."""
    helped = commands.answer(argv)
    if helped is None:
        return None
    code, text, problem = helped
    _write_all(out_fd, text.encode("utf-8"))
    _write_all(err_fd, problem.encode("utf-8"))
    return code


def _audit(run_id):
    """The Full Audit unit; before it, the audit-control probe when a query of it is admitted
    (D-135). No outcome of the probe changes how the audit unit runs or what it returns."""
    def audit():
        progress.begin(progress.unit_step("audit"))
        return relay(unit_argv(run_id), dict(EXEC_ENVIRONMENT), 1, 2,
                     stop=lambda _proc: stop_unit(run_id))
    if not contracts.probe_enabled():
        return audit()
    progress.begin("probe")
    from isedraf.launcher import probe      # it uses this module's systemd-run and stop
    try:
        received = probe.before(run_id)
        if received is not None:
            progress.interrupted(received, False)
            _write_all(2, ("isedraf: interrupted by %s; the audit was stopped before it started "
                           "and nothing was committed.\n" % signal.Signals(received).name).encode())
            return 128 + received
        return audit()
    finally:
        probe.discard(run_id)


def main(argv, err=None):
    err = sys.stderr if err is None else err
    helped = answer_help(argv)
    if helped is not None:
        return helped
    if os.geteuid() != 0:
        refuse(PRIVILEGE_REFUSED, SUDO_SESSION, err)
        return refuse(PRIVILEGE_REFUSED, REFUSAL, err)
    if (list(argv) != ["audit"] and reportforms.admitted(argv) is None
                             and tuple(argv) not in LIST_INVOCATIONS
                             and tuple(argv) not in (EVALUATE_INVOCATION, BASELINE_INVOCATION)):
        return refuse(PRIVILEGE_REFUSED, REFUSAL, err)
    _follow(argv[0])
    code = None
    try:
        code = _admitted(argv, err)
        return code
    except KeyboardInterrupt:
        progress.interrupted(signal.SIGINT)
        raise
    finally:
        progress.finish(code)


def _follow(operation):
    """Start the progress of an admitted audit, evaluate or report; the other routes have none.
    No option decides it: it is shown when the caller's stderr is a terminal."""
    if operation in progress.OPERATIONS:
        progress.start(operation, progress.root_plan(operation, bool(contracts.probe_enabled())),
                       command="sudo isedraf " + operation, relayed=True,
                       screen=2 if os.isatty(2) else None,
                       opener=runlog.system_opener
                       if runlog.admitted(stateroot.SYSTEM_PRODUCTION) else None)


def _admitted(argv, err):
    """An invocation main admitted: the host's checks, then its unit."""
    progress.begin("host")
    problem = unsafe_install()
    if problem:
        err.write(summary.explained("ENGINE_UNSAFE_INSTALL", problem, NOTHING_RUN))
        return USAGE_OR_ENGINE
    try:
        with open(OS_RELEASE) as fh:
            release = platform(fh.read())
    except OSError:
        release = ("", "")
    if (not os.path.isdir(SYSTEMD_RUNTIME) or not os.access(SYSTEMD_RUN, os.X_OK)
            or release not in SUPPORTED):
        err.write(summary.explained("FULL_AUDIT_UNSUPPORTED", "Full Audit needs systemd on "
                                    "Debian 12, Ubuntu 24.04, Rocky 9 or AlmaLinux 9 (PRIV-006)",
                                    NOTHING_RUN))
        return PRIVILEGE_REFUSED
    found = subprocess.run([GETENT, "passwd", ENGINE_ACCOUNT], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env=dict(EXEC_ENVIRONMENT), timeout=10, shell=False)
    if found.returncode != 0:
        err.write(summary.explained("ENGINE_IDENTITY_MISSING", "the isedraf account the "
                                    "package declares does not exist (AUTH-012)", NOTHING_RUN))
        return PRIVILEGE_REFUSED
    run_id = ids.new_id("RUN", ids.now_utc())
    if list(argv) != ["audit"]:
        progress.begin("unit")
    form = reportforms.admitted(argv)
    if form is not None:
        return relay(report_unit_argv(run_id, *form),
                     dict(EXEC_ENVIRONMENT), 1, 2,
                     stop=lambda _proc: stop_unit(run_id, "isedraf-report-"))
    if tuple(argv) in LIST_INVOCATIONS:
        return relay(list_unit_argv(run_id, LIST_INVOCATIONS[tuple(argv)]),
                     dict(EXEC_ENVIRONMENT), 1, 2,
                     stop=lambda _proc: stop_unit(run_id, "isedraf-list-"))
    if tuple(argv) == BASELINE_INVOCATION:
        return relay(baseline_unit_argv(run_id), dict(EXEC_ENVIRONMENT), 1, 2,
                     stop=lambda _proc: stop_unit(run_id, "isedraf-baseline-"))
    if tuple(argv) == EVALUATE_INVOCATION:
        return relay(evaluate_unit_argv(run_id), dict(EXEC_ENVIRONMENT), 1, 2,
                     stop=lambda _proc: stop_unit(run_id, "isedraf-evaluate-"))
    return _audit(run_id)
