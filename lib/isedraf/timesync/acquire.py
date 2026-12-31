# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Collect what the host reported about its clock at collection, read-only and local.
# Implements: REC-001, REC-002, REC-005, SCOPE-022, IQ-054
#
# Design: docs/development/V0_7X_TIME_SYNCHRONIZATION_DESIGN.md (owner decisions 2026-12-01).
# No network probe and nothing installed: timedatectl reads the kernel's flag through timedated
# (F3, declared), `timedatectl timesync-status` asks timesyncd over D-Bus, and chronyc asks
# chronyd over its local command interface. Every helper is optional, found on the fixed path,
# and run through hostio.run (argv list, no shell, clean environment, timeout, bounded output,
# stdin closed). A helper that is present and fails is a recorded limitation, never a silent
# COLLECTED (IQ-054 fix 1). Inside the Full Audit sandbox on an SELinux-enforcing host, chronyc
# is not executed when it is labelled to enter its own domain (IQ-054 fix 2, owner decision B).
#
# meta:type="collector"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="timedatectl,chronyc (both optional, detected)"
# =============================================================================
"""Time synchronization acquisition."""
import fnmatch
import os
import stat

from .. import hostio, textbytes
from ..inventory import collectors as inventory_collectors
from ..shared import text as prose
from ..status import COLLECTED, NOT_TESTED, PARTIAL
from . import sources

CHRONY_CONFIGS = ("etc/chrony.conf", "etc/chrony/chrony.conf")
TIMESYNCD_CONFIG = "etc/systemd/timesyncd.conf"
TIMESYNCD_DROPINS = ("etc/systemd/timesyncd.conf.d", "run/systemd/timesyncd.conf.d",
                     "usr/lib/systemd/timesyncd.conf.d")
FLAG_FILE = "run/systemd/timesync/synchronized"
CHRONY_RUNTIME = "run/chrony"
# The processes of the chrony service, by the kernel's own list. Any account can start a process
# named chronyd; only the service manager puts one here. (The second directory: cgroup version 1.)
CHRONY_UNITS = ("chronyd.service", "chrony.service")
SERVICE_GROUPS = ("sys/fs/cgroup/system.slice", "sys/fs/cgroup/systemd/system.slice")
TIMESYNCD_RUNTIME = "run/systemd/timesync"
SHOW_QUERY = ("timedatectl", "show")
STATUS_QUERY = ("timedatectl", "timesync-status")
TRACKING_QUERY = ("chronyc", "-n", "tracking")
SOURCES_QUERY = ("chronyc", "-n", "sources")
OTHER_TOOLS = ("ntpq", "ntpd")
CONFIG_LIMIT = 65536

READ, NOT_RUN, FAILED, NOT_EXECUTED = "READ", "NOT_RUN", "FAILED", "NOT_EXECUTED"


def _path(root, rel):
    return os.path.join(root, rel)


def _regular(path):
    """True for a regular file reached without following a link."""
    try:
        return stat.S_ISREG(os.lstat(hostio.os_path(path)).st_mode)
    except OSError:
        return False


def _read(path):
    outcome = hostio.read_file(path, limit=CONFIG_LIMIT)
    return outcome.value if outcome.ok else None


def _query(runner, argv, live, sandboxed=False):
    """(status, text, reason) of one helper. In the Full Audit sandbox a chronyc that fails is
    explained by the sandbox, not by the time service."""
    if not live:
        return NOT_RUN, None, "not the live host"
    if hostio.which(argv[0]) is None:
        return NOT_RUN, None, "%s is not installed" % argv[0]
    outcome = runner(argv)
    if outcome.ok:
        return READ, outcome.value, None
    if sandboxed and argv[0] == "chronyc":
        return FAILED, None, "HELPER_FAILED: %s did not complete; %s" % (
            " ".join(argv), inventory_collectors.CHRONYC_SANDBOX_REASON)
    return FAILED, None, ("HELPER_FAILED: %s did not complete; possible causes include the "
                          "service not running or a mandatory access control denial"
                          % " ".join(argv))


def _mechanism(root, live):
    """(name, found_by): runtime evidence first, then the installed executable."""
    found = []
    chronyc = hostio.which("chronyc") if live else None
    if chronyc:
        found.append("executable %s" % chronyc)
    if os.path.isdir(_path(root, CHRONY_RUNTIME)):
        found.append("runtime directory /run/chrony")
    if os.path.isdir(_path(root, TIMESYNCD_RUNTIME)):
        found.append("runtime directory /run/systemd/timesync")
    if os.path.isdir(_path(root, CHRONY_RUNTIME)):
        return sources.CHRONY, found
    if os.path.isdir(_path(root, TIMESYNCD_RUNTIME)):
        return sources.TIMESYNCD, found
    if chronyc:
        return sources.CHRONY, found + ["no runtime directory: chronyd not observed running"]
    if live and any(hostio.which(tool) for tool in OTHER_TOOLS):
        return sources.OTHER, found + ["ntpd tools present (not supported by this section)"]
    return sources.NONE, found


def _chrony_mac_blocked(sandboxed):
    """IQ-054 fix 2: known from runtime state before anything runs."""
    chronyc = hostio.which("chronyc")
    if not (chronyc and sandboxed and inventory_collectors.selinux_enforcing()):
        return None
    label = inventory_collectors.selinux_label(chronyc)
    if inventory_collectors._label_type(label) in inventory_collectors.NNP_TRANSITION_LABELS:
        return ("MAC_DOMAIN_TRANSITION_UNAVAILABLE: SELinux is enforcing and %s is labelled to "
                "enter its own domain, which the Full Audit engine's no-new-privileges forbids; "
                "chronyc was not executed, so the time source, stratum and offset were not "
                "observed on this route." % chronyc)
    return None


def _chrony_flag(root, live, rtcsync):
    """What decides whether the kernel's flag is chronyd's own statement. World-readable files
    only: no helper, no socket and no privilege."""
    out = {"service_unit": None, "service_running": None, "controls_clock": None,
           "rtcsync_at": rtcsync[0] if rtcsync else None}
    if not live or hostio.recorded() is not None:
        return out
    for group in SERVICE_GROUPS:
        for unit in CHRONY_UNITS:
            pids = [p for p in textbytes.lines(_read(_path(root, "%s/%s/cgroup.procs"
                                                           % (group, unit))) or "")
                    if textbytes.number(p)]
            if pids:
                views = [sources.controls_the_clock(_read(_path(root, "proc/%s/cmdline" % p)))
                         for p in pids]
                out.update(service_unit=unit, service_running=True, controls_clock=(
                    False if False in views else True if True in views else None))
                return out
    out["service_running"] = False if os.path.isdir(_path(root, SERVICE_GROUPS[0])) else None
    return out


def _expand(root, directory, patterns):
    """Regular files in one directory matching the patterns, never following links."""
    full = _path(root, directory.lstrip("/"))
    try:
        if not stat.S_ISDIR(os.lstat(hostio.os_path(full)).st_mode):
            return None
        names = sorted(hostio.list_names(full))
    except OSError:
        return None
    return [os.path.join(directory, n) for n in names
            if any(fnmatch.fnmatch(n, p) for p in patterns)]


def _declared_chrony(root, rtcsync):
    files, declared, unresolved = [], [], []

    def one(rel, follow):
        text = _read(_path(root, rel.lstrip("/"))) if _regular(_path(root, rel.lstrip("/"))) else None
        files.append({"path": "/" + rel.lstrip("/"), "read": text is not None})
        if text is None:
            return
        line = sources.chrony_rtcsync(text)
        if line is not None:
            rtcsync.append("/%s:%d" % (rel.lstrip("/"), line))
        for number, directive, argument in sources.parse_chrony_conf(text):
            where = "/%s:%d" % (rel.lstrip("/"), number)
            if directive in sources.CHRONY_SOURCE_DIRECTIVES:
                declared.append({"directive": directive, "value": argument, "at": where})
                continue
            declared.append({"directive": directive, "value": argument, "at": where})
            if not follow:
                unresolved.append({"directive": directive, "target": argument, "at": where,
                                   "reason": "nested: followed one level only"})
                continue
            targets = textbytes.words(argument)
            for target in targets:
                if directive == "include":
                    directory, pattern = os.path.split(target)
                    found = _expand(root, directory, [pattern])
                elif directive == "confdir":
                    found = _expand(root, target, ["*.conf"])
                else:                                       # sourcedir: *.sources
                    found = _expand(root, target, ["*.sources"])
                if found is None:
                    unresolved.append({"directive": directive, "target": target, "at": where,
                                       "reason": "directory absent or not readable"})
                    continue
                for path in found:
                    if _regular(_path(root, path.lstrip("/"))):
                        one(path, follow=False)
                    else:
                        unresolved.append({"directive": directive, "target": path, "at": where,
                                           "reason": "not a regular file"})

    for rel in CHRONY_CONFIGS:
        if os.path.lexists(_path(root, rel)):
            one(rel, follow=True)
    return files, declared, unresolved


def _declared_timesyncd(root):
    files, declared = [], []
    paths = [TIMESYNCD_CONFIG]
    for directory in TIMESYNCD_DROPINS:
        found = _expand(root, "/" + directory, ["*.conf"])
        paths.extend(p.lstrip("/") for p in (found or []))
    for rel in paths:
        full = _path(root, rel)
        if not os.path.lexists(hostio.os_path(full)):
            continue
        text = _read(full) if _regular(full) else None
        files.append({"path": "/" + rel, "read": text is not None})
        for number, key, value in sources.parse_timesyncd_conf(text or ""):
            declared.append({"directive": key, "value": value, "at": "/%s:%d" % (rel, number)})
    return files, declared, []


def _uptime(root):
    text = _read(_path(root, "proc/uptime"))
    try:
        return int(float(text.split()[0])) if text else None
    except (ValueError, IndexError):
        return None


def collect(root="/", sandboxed=False, runner=None, live=None):
    """The `time` section evidence: a JSON-ready dict."""
    runner = runner or hostio.run
    if live is None:
        # D-136: imported evidence answers the queries from its record; nothing runs here.
        live = root == "/" or hostio.recorded() is not None
    queries, limitations = {}, []

    mechanism, found_by = _mechanism(root, live)

    status, text, reason = _query(runner, list(SHOW_QUERY), live)
    queries["timedatectl show"] = {"status": status, "reason": reason}
    kernel = {"ntp_enabled": None, "synchronized": None, "malformed": []}
    if status == READ:
        props, kernel["malformed"] = sources.parse_key_value(text)
        kernel.update(sources.kernel_view(props))
    elif reason:
        limitations.append(reason)

    chrony = chrony_sources = timesyncd = flag_file = None
    if mechanism == sources.CHRONY:
        blocked = _chrony_mac_blocked(sandboxed) if live else None
        for argv, key in ((list(TRACKING_QUERY), "tracking"), (list(SOURCES_QUERY), "sources")):
            label = " ".join(argv)
            if blocked:
                queries[label] = {"status": NOT_EXECUTED, "reason": blocked}
                continue
            status, text, reason = _query(runner, argv, live, sandboxed)
            queries[label] = {"status": status, "reason": reason}
            if status != READ:
                limitations.append(reason)
            elif key == "tracking":
                chrony = sources.parse_chronyc_tracking(text)
            else:
                rows, malformed = sources.parse_chronyc_sources(text)
                chrony_sources = {"sources": rows, "malformed": malformed,
                                  "selected": [r["name"] for r in rows if r["state"] == "*"]}
        if blocked:
            limitations.append(blocked)
    elif mechanism == sources.TIMESYNCD:
        status, text, reason = _query(runner, list(STATUS_QUERY), live)
        queries["timedatectl timesync-status"] = {"status": status, "reason": reason}
        if status == READ:
            timesyncd = sources.parse_timesync_status(text)
        elif reason:
            limitations.append(reason)
        flag_file = os.path.exists(_path(root, FLAG_FILE))

    chrony_flag = None
    if mechanism == sources.CHRONY:
        rtcsync = []
        files, declared, unresolved = _declared_chrony(root, rtcsync)
        chrony_flag = _chrony_flag(root, live, rtcsync)
    elif mechanism == sources.TIMESYNCD:
        files, declared, unresolved = _declared_timesyncd(root)
    else:
        files, declared, unresolved = [], [], []

    says = sources.mechanism_synchronized(
        mechanism, chrony=chrony,
        sources=None if chrony_sources is None else chrony_sources["sources"],
        timesyncd=timesyncd, flag_file=flag_file)
    the_answer, explanation = sources.answer(kernel["synchronized"], says,
                                             mechanism if mechanism != sources.NONE
                                             else "no known mechanism", chrony_flag)

    read_any = any(q["status"] == READ for q in queries.values())
    if not read_any:
        collection_status = NOT_TESTED
    elif limitations or unresolved:
        collection_status = PARTIAL
    else:
        collection_status = COLLECTED
    reasons = list(limitations)
    if unresolved:
        reasons.append("UNRESOLVED_CONFIGURATION: %d include or drop-in target(s) not resolved"
                       % len(unresolved))
    return {
        "collection_status": collection_status,
        "reason": prose.join(reasons),
        "answer": the_answer,
        "answer_explanation": explanation,
        "mechanism": {"name": mechanism, "found_by": found_by},
        "kernel": kernel,
        "chrony": None if mechanism != sources.CHRONY else
        {"tracking": chrony, "sources": chrony_sources, "kernel_flag": chrony_flag},
        "timesyncd": None if mechanism != sources.TIMESYNCD else
        {"status": timesyncd, "synchronized_flag_file": flag_file},
        "declared": {"files": files, "sources": declared, "unresolved": unresolved},
        "queries": queries,
        "uptime_seconds": _uptime(root),
        "offset_convention": "offset_ns = local - reference, integer nanoseconds",
    }
