# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Read the declared audit configuration as files, read-only, as the current identity.
# Implements: REC-002, REC-003, SCOPE-022, SCOPE-045, PRIV-021, D-34, D-135, AUTH-017, AUTH-024
#
# Observation only. One program is executed, on the live host: the service manager's fixed
# read-only query for the state of auditd.service. The audit control tool and the rule compiler
# are never executed here, and no audit-control authority is held or requested; what the kernel
# holds arrives as text acquired elsewhere (D-135), or is NOT_TESTED. Files are
# read at fixed paths under the collection root through hostio (bounded, refusal and absence
# reported apart); a linked or non-regular entry is recorded and never followed. A source
# that could not be read is NOT_TESTED or ERROR with its reason, never "no rules" (REC-003):
# /etc/audit is commonly readable by root only, so an unprivileged run usually records
# PERMISSION_DENIED here. A refusal where the file mode would allow this identity, on a host
# with an enforcing MAC, is recorded as a possible MAC denial (PRIV-021).
#
# Full Audit (D-135): given the supervisor channel, and only for an operation whose contract is
# IMPLEMENTED, read_audit_declared_config_v1 returns the declared files and listings in one
# frame, and the two audit-control queries return the text their isolated probe acquired before
# this run. Every rule below is applied to that frame exactly as to files read here. While an
# operation is PLANNED it is never requested, and this section is what it is without it.
#
# meta:type="collector"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="systemctl"
# =============================================================================
"""Audit subsystem acquisition: the DECLARED level."""
import errno
import hashlib
import os
import stat

from .. import coverage, hostio
from ..inventory import collectors as inventory_collectors
from ..shared import text as prose
from ..status import COLLECTED, ERROR, NOT_TESTED, PARTIAL
from ..supervisor import contracts, frame, protocol
from . import answers, journal, kernel as kernel_text, logwindow, model, observe, sources

AUDIT_DIR = "etc/audit"
DAEMON_CONF = "etc/audit/auditd.conf"
COMPOSITE = "etc/audit/audit.rules"
RULES_DIR = "etc/audit/rules.d"
PLUGINS_DIR = "etc/audit/plugins.d"
# Presence only, never executed: whether the audit userspace appears installed.
EXECUTABLES = ("usr/sbin/auditd", "sbin/auditd", "usr/sbin/auditctl", "sbin/auditctl",
               "usr/sbin/augenrules", "sbin/augenrules")
APPARMOR_ENABLED = "/sys/module/apparmor/parameters/enabled"

FILE_LIMIT = 1024 * 1024            # per file
TOTAL_LIMIT = 4 * 1024 * 1024       # all declared files together
ENTRY_LIMIT = 1024                  # names in one directory

SERVICE = "auditd.service"
SERVICE_QUERY = ["systemctl", "show", SERVICE, "--no-pager",
                 "--property=LoadState,ActiveState,SubState,UnitFileState"]

CONFIG_OPERATION = "read_audit_declared_config_v1"
STATUS_OPERATION = "read_audit_kernel_status_v1"
RULES_OPERATION = "read_audit_kernel_rules_v1"
KERNEL_OPERATIONS = (("status", STATUS_OPERATION, "-s"), ("rules", RULES_OPERATION, "-l"))
FRAME_ITEMS = 4 + ENTRY_LIMIT
STDERR_EXCERPT = 240
# What the audit-control tool prints when the kernel refused it, and when nothing answered.
_REFUSED = ("operation not permitted", "permission denied", "must be root")
_UNAVAILABLE = ("connection refused", "protocol not supported")
# How the two programs in front of the tool begin a message: the tool itself never ran.
_NOT_THE_TOOL = ("setpriv:", "failed to ")

COMPOSITE_SET = "composite"
RULES_D_SET = "rules.d"

MAC_HINT = ("POSSIBLE_MAC_DENIAL: %s was refused although its file mode allows this identity, "
            "and a mandatory access control is enforcing; it was not read. A read-only check "
            "as root: ausearch -m AVC -ts recent.")

_STATUS_TO_OUTCOME = {
    model.SOURCE_COLLECTED: coverage.READ_OK,
    model.SOURCE_NOT_PRESENT: coverage.NOT_FOUND,
    model.SOURCE_PERMISSION_DENIED: coverage.PERMISSION_DENIED,
    model.SOURCE_POSSIBLE_MAC_DENIAL: coverage.PERMISSION_DENIED,
    model.SOURCE_NOT_REGULAR: coverage.NOT_SUPPORTED,
    model.SOURCE_TRUNCATED: coverage.TRUNCATED,
    model.SOURCE_ERROR: coverage.IO_ERROR,
    model.SOURCE_NOT_PREDICTED: coverage.NOT_SUPPORTED,
    model.SOURCE_NOT_ACQUIRED: coverage.NOT_SUPPORTED,
}


def mac_enforcing():
    """True when SELinux is enforcing or AppArmor is enabled on the live host."""
    if inventory_collectors.selinux_enforcing():
        return True
    outcome = hostio.read_file(APPARMOR_ENABLED, limit=16)
    return outcome.ok and outcome.value.strip() == "Y"


def _dac_allows(st, directory):
    """Whether the mode bits alone let this process read (and, for a directory, search)."""
    if os.geteuid() == 0:
        return True
    need = (stat.S_IRUSR | stat.S_IXUSR) if directory else stat.S_IRUSR
    if st.st_uid == os.geteuid():
        bits = st.st_mode & stat.S_IRWXU
    elif st.st_gid == os.getegid() or st.st_gid in os.getgroups():
        bits = (st.st_mode & stat.S_IRWXG) << 3
    else:
        bits = (st.st_mode & stat.S_IRWXO) << 6
    return bits & need == need


def _shown(rel):
    """A path as recorded: an undecodable byte in a name is written as \\xNN (NORM-035)."""
    return sources.printable(rel)


class _Context(object):
    def __init__(self, root, mac, surface=None):
        self.root = root
        self.mac = mac
        self.surface = surface          # the supervisor's answer, or None: read here
        self.total = 0

    def full(self, rel):
        return os.path.join(self.root, rel)

    def refused(self, rel, directory):
        """(status, reason) for a refusal: a possible MAC denial or a permission denial."""
        try:
            st = os.lstat(hostio.os_path(self.full(rel)))
        except OSError:
            st = None
        if st is not None and _dac_allows(st, directory) and self.mac():
            return model.SOURCE_POSSIBLE_MAC_DENIAL, MAC_HINT % ("/" + _shown(rel))
        return model.SOURCE_PERMISSION_DENIED, (
            "PERMISSION_DENIED: /%s is not readable by the identity this audit ran as; it was "
            "not read, so nothing is concluded about what it declares." % _shown(rel))


def _entry(rel, role, status, reason, load_position=None, sha256=None, size=None):
    return {"path": "/" + _shown(rel), "role": role, "status": status, "reason": reason,
            "access_outcome": _STATUS_TO_OUTCOME[status], "load_position": load_position,
            "sha256": sha256, "size": size}


class _Surface(object):
    """The declared tree as read_audit_declared_config_v1 returned it, or its failure.

    It answers _read and _list with the same statuses and the same words about the same facts;
    nothing under /etc/audit is opened by the engine then."""

    def __init__(self, tree=None, failure=None):
        self.failure = failure              # (source status, reason) when there is no tree
        self.items, self.listed = {}, {}
        if tree is None:
            return
        for item in tree["files"] + [tree["listing"], tree["names_listing"]]:
            self.items[hostio.name_text(item["name"])[1:]] = item
        for item in tree["entries"]:
            self.items["%s/%s" % (RULES_DIR, hostio.name_text(item["name"]))] = item
        self.listed = {RULES_DIR: [hostio.name_text(e["name"]) for e in tree["entries"]],
                       PLUGINS_DIR: [hostio.name_text(n) for n in tree["names"]]}

    def status(self, ctx, rel, directory):
        """(source status, reason) of one fixed target."""
        if self.failure is not None:
            return self.failure
        item, shown = self.items.get(rel), "/" + _shown(rel)
        outcome = frame.NOT_FOUND if item is None else item["acquisition_outcome"]
        if outcome == frame.READ_OK:
            return model.SOURCE_COLLECTED, None
        if outcome == frame.NOT_FOUND:
            return model.SOURCE_NOT_PRESENT, None
        if outcome == frame.PERMISSION_DENIED:
            if ctx.mac():
                return model.SOURCE_POSSIBLE_MAC_DENIAL, (
                    "POSSIBLE_MAC_DENIAL: %s was refused to the supervisor, and a mandatory "
                    "access control is enforcing; it was not read. A read-only check as root: "
                    "ausearch -m AVC -ts recent." % shown)
            return model.SOURCE_PERMISSION_DENIED, (
                "PERMISSION_DENIED: %s was refused to the supervisor; it was not read, so "
                "nothing is concluded about what it declares." % shown)
        if outcome == frame.SYMLINK:
            return model.SOURCE_NOT_REGULAR, (
                "SYMLINK_NOT_FOLLOWED: %s, or the directory that holds it, is a symbolic link; "
                "ISEDRAF does not follow it, so what it declares was not read." % shown)
        if outcome == frame.NON_REGULAR:
            return model.SOURCE_NOT_REGULAR, (
                "NOT_A_DIRECTORY: %s is not a directory; it was not listed." % shown
                if directory else
                "NOT_REGULAR_FILE: %s is not a regular file and was not read." % shown)
        if outcome == frame.TRUNCATED:
            return model.SOURCE_TRUNCATED, (
                "OUTPUT_TRUNCATED: %s is larger than %d bytes; nothing of it is used."
                % (shown, FILE_LIMIT))
        return model.SOURCE_ERROR, "IO_ERROR: %s could not be read." % shown

    def read(self, ctx, rel, role, load_position):
        status, reason = self.status(ctx, rel, False)
        if status != model.SOURCE_COLLECTED:
            return _entry(rel, role, status, reason, load_position), None
        data = self.items[rel]["content"]
        return (_entry(rel, role, status, None, load_position,
                       "sha256:" + hashlib.sha256(data).hexdigest(), len(data)),
                data.decode("utf-8", "surrogateescape"))

    def names(self, ctx, rel):
        status, reason = self.status(ctx, rel, True)
        return status, reason, (sorted(self.listed[rel])
                                if status == model.SOURCE_COLLECTED else None)


def _excerpt(data):
    """A bounded, printable rendering of a tool's or the supervisor's stderr (SCOPE-022)."""
    text = (data or b"").decode("ascii", "replace")
    text = " ".join("".join(c if " " <= c <= "~" else " " for c in text).split())
    return text[:STDERR_EXCERPT] + ("..." if len(text) > STDERR_EXCERPT else "")


def _acquire_surface(channel):
    """The declared tree through the supervisor, or None when the engine reads it itself:
    on the standard route, and while the operation is not admitted."""
    if channel is None or contracts.enabled(CONFIG_OPERATION) is None:
        return None
    try:
        res = channel.request(CONFIG_OPERATION)
    except (protocol.ProtocolError, OSError) as exc:
        return _Surface(failure=(model.SOURCE_ERROR, (
            "SUPERVISOR_CHANNEL_FAILED: %s could not be requested from the supervisor (%s)."
            % (CONFIG_OPERATION, type(exc).__name__))))
    if res["status"] == protocol.REFUSED:
        return _Surface(failure=(model.SOURCE_NOT_ACQUIRED, (
            "SUPERVISOR_REFUSED: %s was refused by the supervisor; no declared audit "
            "configuration was observed." % CONFIG_OPERATION)))
    if res["status"] == protocol.TRUNCATED:
        return _Surface(failure=(model.SOURCE_NOT_ACQUIRED, (
            "BOUND_EXCEEDED: the declared audit configuration exceeds the bounds of %s; "
            "nothing of it is used." % CONFIG_OPERATION)))
    if res["status"] != protocol.COMPLETED:
        return _Surface(failure=(model.SOURCE_ERROR, "SUPERVISOR_FAILED: %s did not complete "
                                 "(%s)." % (CONFIG_OPERATION, _excerpt(res["stderr_bytes"])
                                            or "no detail")))
    try:
        items = frame.decode(res["bytes"], TOTAL_LIMIT, FRAME_ITEMS)
        return _Surface(frame.check_directory(
            items, [("/" + rel).encode("ascii") for rel in (DAEMON_CONF, COMPOSITE)],
            ("/" + RULES_DIR).encode("ascii"), ("/" + PLUGINS_DIR).encode("ascii")))
    except frame.FrameError as exc:
        return _Surface(failure=(model.SOURCE_ERROR, (
            "SUPERVISOR_FRAME_INVALID: %s returned a frame that is not what its contract "
            "allows (%s)." % (CONFIG_OPERATION, exc))))


def _query_failure(res, tool, mac):
    """(status, access outcome, reason) of an audit-control query that gave no output."""
    token, exit_code = res["stderr_bytes"] or b"", res["status_metadata"]["exit_code"]
    if res["status"] == protocol.REFUSED:
        return NOT_TESTED, coverage.NOT_SUPPORTED, (
            "SUPERVISOR_REFUSED: the query `%s` was refused by the supervisor (%s); nothing "
            "was attempted." % (tool, _excerpt(token) or "no detail"))
    if res["status"] == protocol.TRUNCATED:
        return ERROR, coverage.TRUNCATED, (
            "OUTPUT_TRUNCATED: `%s` printed more than the operation's bound; nothing of its "
            "output is used." % tool)
    if exit_code is not None:
        text = _excerpt(token)
        if text.lower().startswith(_NOT_THE_TOOL):
            return ERROR, coverage.IO_ERROR, (
                "PROBE_FAILED: `%s` was not run, the probe ended with status %d before it "
                "(stderr: %s)." % (tool, exit_code, text))
        said = " `%s` exited with status %d (stderr: %s)." % (tool, exit_code, text or "empty")
        if any(words in text.lower() for words in _REFUSED):
            if mac():
                return NOT_TESTED, coverage.PERMISSION_DENIED, (
                    "POSSIBLE_MAC_DENIAL: the audit-control query was refused, and a mandatory "
                    "access control is enforcing;" + said)
            return NOT_TESTED, coverage.PERMISSION_DENIED, (
                "CAPABILITY_DENIED: the kernel refused the audit-control query;" + said)
        if any(words in text.lower() for words in _UNAVAILABLE):
            return NOT_TESTED, coverage.NOT_SUPPORTED, (
                "KERNEL_INTERFACE_UNAVAILABLE: the kernel's audit interface did not answer;"
                + said)
        return ERROR, coverage.IO_ERROR, "TOOL_FAILED:" + said
    if token == b"ENOENT":
        return NOT_TESTED, coverage.NOT_FOUND, (
            "TOOL_ABSENT: %s is not present; the query was not run." % contracts.AUDITCTL)
    if token in (b"NOT_REGULAR", b"UNTRUSTED_EXECUTABLE"):
        return NOT_TESTED, coverage.NOT_SUPPORTED, (
            "UNTRUSTED_EXECUTABLE: %s was not run (%s)."
            % (contracts.AUDITCTL, token.decode("ascii")))
    return ERROR, coverage.IO_ERROR, (
        "PROBE_FAILED: `%s` gave no result (%s); nothing is concluded about what the kernel "
        "holds." % (tool, _excerpt(token) or "no detail"))


def _acquire_kernel(channel, mac):
    """(the `kernel` input of collect() or None, {name: (operation, access outcome)}) from the
    audit-control queries that are admitted. A query that is not admitted is not requested."""
    given, how = {}, {}
    for name, operation_id, option in KERNEL_OPERATIONS:
        if channel is None or operation_id not in contracts.probe_enabled():
            continue
        text, tool = None, "auditctl " + option
        try:
            res = channel.request(operation_id)
        except (protocol.ProtocolError, OSError) as exc:
            status, outcome, reason = ERROR, coverage.IO_ERROR, (
                "SUPERVISOR_CHANNEL_FAILED: %s could not be requested from the supervisor (%s)."
                % (operation_id, type(exc).__name__))
        else:
            if res["status"] == protocol.COMPLETED:
                status, outcome, reason = COLLECTED, coverage.READ_OK, None
                text = res["bytes"].decode("utf-8", "surrogateescape")
            else:
                status, outcome, reason = _query_failure(res, tool, mac)
        given[name] = {"status": status, "reason": reason, "text": text}
        how[name] = (operation_id, outcome)
    return given or None, how


def _read(ctx, rel, role, load_position=None):
    """(file entry, text or None) for one declared file; links and specials are not read."""
    if ctx.surface is not None:
        return ctx.surface.read(ctx, rel, role, load_position)
    full = ctx.full(rel)
    try:
        st = os.lstat(hostio.os_path(full))
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return _entry(rel, role, model.SOURCE_NOT_PRESENT, None, load_position), None
        if exc.errno in (errno.EACCES, errno.EPERM):
            status, reason = ctx.refused(os.path.dirname(rel), True)
            return _entry(rel, role, status, reason, load_position), None
        return _entry(rel, role, model.SOURCE_ERROR,
                      "IO_ERROR: /%s could not be examined (%s)."
                      % (_shown(rel), errno.errorcode.get(exc.errno, "error")),
                      load_position), None
    if stat.S_ISLNK(st.st_mode):
        return _entry(rel, role, model.SOURCE_NOT_REGULAR,
                      "SYMLINK_NOT_FOLLOWED: /%s is a symbolic link; ISEDRAF does not follow "
                      "it, so what it declares was not read." % _shown(rel), load_position), None
    if not stat.S_ISREG(st.st_mode):
        return _entry(rel, role, model.SOURCE_NOT_REGULAR,
                      "NOT_REGULAR_FILE: /%s is not a regular file and was not read." % _shown(rel),
                      load_position), None
    if ctx.total + min(st.st_size, FILE_LIMIT) > TOTAL_LIMIT:
        return _entry(rel, role, model.SOURCE_TRUNCATED,
                      "BOUND_EXCEEDED: reading /%s would pass the %d-byte bound for all "
                      "declared files; it was not read." % (_shown(rel), TOTAL_LIMIT),
                      load_position), None
    outcome = hostio.read_file_lossless(full, limit=FILE_LIMIT)
    if not outcome.ok:
        if outcome.detail == hostio.NOT_FOUND:
            return _entry(rel, role, model.SOURCE_NOT_PRESENT, None, load_position), None
        if outcome.detail == hostio.PERMISSION_DENIED:
            status, reason = ctx.refused(rel, False)
            return _entry(rel, role, status, reason, load_position), None
        if outcome.detail == hostio.TRUNCATED:
            return _entry(rel, role, model.SOURCE_TRUNCATED,
                          "OUTPUT_TRUNCATED: /%s is larger than %d bytes; nothing of it is "
                          "used." % (_shown(rel), FILE_LIMIT), load_position), None
        return _entry(rel, role, model.SOURCE_ERROR,
                      "IO_ERROR: /%s could not be read." % _shown(rel), load_position), None
    data = outcome.value.encode("utf-8", "surrogateescape")
    ctx.total += len(data)
    return (_entry(rel, role, model.SOURCE_COLLECTED, None, load_position,
                   "sha256:" + hashlib.sha256(data).hexdigest(), len(data)),
            outcome.value)


def _list(ctx, rel):
    """(status, reason, names or None) for one directory, never following a link."""
    if ctx.surface is not None:
        return ctx.surface.names(ctx, rel)
    full = ctx.full(rel)
    try:
        st = os.lstat(hostio.os_path(full))
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return model.SOURCE_NOT_PRESENT, None, None
        if exc.errno in (errno.EACCES, errno.EPERM):
            status, reason = ctx.refused(os.path.dirname(rel), True)
            return status, reason, None
        return model.SOURCE_ERROR, "IO_ERROR: /%s could not be examined." % _shown(rel), None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return (model.SOURCE_NOT_REGULAR, "NOT_A_DIRECTORY: /%s is not a directory (a link is "
                "not followed); it was not listed." % _shown(rel), None)
    try:
        names = hostio.list_names(full)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            status, reason = ctx.refused(rel, True)
            return status, reason, None
        return model.SOURCE_ERROR, "IO_ERROR: /%s could not be listed." % _shown(rel), None
    if len(names) > ENTRY_LIMIT:
        return (model.SOURCE_TRUNCATED, "BOUND_EXCEEDED: /%s holds %d names, more than the "
                "bound of %d; it was not used." % (_shown(rel), len(names), ENTRY_LIMIT), None)
    return model.SOURCE_COLLECTED, None, sorted(names)


def _examine(ctx, rel):
    """(status, reason) of a directory that is looked at and not listed: Full Audit's operation
    lists only what is below it, and whether it exists is visible to the engine itself."""
    try:
        st = os.lstat(hostio.os_path(ctx.full(rel)))
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return model.SOURCE_NOT_PRESENT, None
        return model.SOURCE_ERROR, "IO_ERROR: /%s could not be examined." % _shown(rel)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return (model.SOURCE_NOT_REGULAR, "NOT_A_DIRECTORY: /%s is not a directory (a link is "
                "not followed)." % _shown(rel))
    return model.SOURCE_COLLECTED, None


def _rule_records(set_name, rel, text, start):
    out = []
    for offset, (number, record) in enumerate(sources.parse_rules_text(text)):
        record = dict(record)
        record.update({"set": set_name, "file": "/" + _shown(rel), "position": start + offset,
                       "line": number})
        out.append(record)
    return out


def _coverage(entry, operation, operation_id=None):
    status = entry["status"]
    if status == model.SOURCE_COLLECTED:
        level, universe = COLLECTED, coverage.UNIVERSE_COMPLETE
    elif status == model.SOURCE_NOT_PRESENT:
        level, universe = NOT_TESTED, coverage.UNIVERSE_COMPLETE
    elif status == model.SOURCE_TRUNCATED:
        level, universe = PARTIAL, coverage.UNIVERSE_INCOMPLETE
    elif status == model.SOURCE_ERROR:
        level, universe = ERROR, coverage.UNIVERSE_INCOMPLETE
    else:
        level, universe = NOT_TESTED, coverage.UNIVERSE_INCOMPLETE
    reason = entry["reason"]
    if status == model.SOURCE_NOT_PRESENT:
        reason = "SOURCE_ABSENT: %s does not exist." % entry["path"]
    return coverage.source("auditsys", entry["path"], level, entry["access_outcome"],
                           operation, reason=reason, universe=universe,
                           operation_id=operation_id)


def _level(status, reason):
    return {"collection_status": status, "reason": reason}


_RANK = (COLLECTED, PARTIAL, NOT_TESTED, ERROR)


def _join(reasons):
    """Several reasons as one text, ended once: "first; second." (never "none.; LEVEL_...")."""
    return prose.join_sentence(reasons)


def _declared_status(entries):
    """SCOPE-022 for the DECLARED level from its sources; absence is a fact, not a failure."""
    examined = [e for e in entries if e["status"] != model.SOURCE_NOT_PRESENT]
    failed = [e for e in examined if e["status"] != model.SOURCE_COLLECTED]
    if any(e["status"] == model.SOURCE_ERROR for e in failed):
        status = ERROR
    elif not failed:
        status = COLLECTED
    elif len(failed) == len(examined):
        status = NOT_TESTED
    else:
        status = PARTIAL
    reasons = []
    for e in failed:
        if e["reason"] and e["reason"] not in reasons:
            reasons.append(e["reason"])
    return status, _join(reasons)


def _not_asked(name):
    """Why one kernel query was not made: what this version admits, and on which route."""
    admitted = contracts.probe_enabled()
    if not admitted:
        return model.LEVEL_REASONS[model.ACTIVE]
    operation_id = dict((n, oid) for n, oid, _option in KERNEL_OPERATIONS)[name]
    return (model.KERNEL_NEEDS_FULL_AUDIT if operation_id in admitted
            else model.KERNEL_QUERY_NOT_ADMITTED)


def _kernel(given):
    """(sources, settings, counters, other names, loaded rules) from the text acquired by the
    audit-control queries: {"status": {"status", "reason", "text"}, "rules": the same}."""
    found, settings, counters, other, loaded = {}, [], None, [], []
    for name in ("status", "rules"):
        one = (given or {}).get(name) or {"status": NOT_TESTED, "text": None,
                                          "reason": _not_asked(name)}
        status, reason = one["status"], one["reason"]
        if status == COLLECTED:
            try:
                if name == "status":
                    values, counters, other = kernel_text.parse_status(one["text"])
                    settings = [values]
                else:
                    loaded = kernel_text.parse_loaded(one["text"])
            except ValueError as exc:
                status, reason = ERROR, "UNPARSEABLE_OUTPUT: %s." % exc
        found[name] = {"status": status, "reason": reason}
    return found, settings, counters, other, loaded


def _service(live, runner):
    """(status, reason, [state]) of the audit daemon's service."""
    if not live:
        return NOT_TESTED, model.LEVEL_REASONS[model.HEALTH], []
    outcome = runner(SERVICE_QUERY)
    if not outcome.ok:
        if outcome.reason == NOT_TESTED:
            return NOT_TESTED, "TOOL_ABSENT: systemctl is not installed.", []
        return ERROR, ("TOOL_FAILED: the service manager did not answer the query for %s."
                       % SERVICE), []
    try:
        return COLLECTED, None, [kernel_text.parse_service(outcome.value)]
    except ValueError as exc:
        return ERROR, "UNPARSEABLE_OUTPUT: %s." % exc, []


def _loaded_comparison(rule_sets, source, loaded):
    """DERIVED: the rule file loaded at boot against the loaded rules."""
    empty = {"result": kernel_text.NOT_TESTED, "against": None, "basis": None,
             "declared_only": [], "loaded_only": [], "order_differs": False}
    if source["status"] != COLLECTED:
        return dict(empty, basis="the loaded rules were not read")
    present = [(name, records, readable) for name, records, readable, there in rule_sets if there]
    if not rule_sets:
        return dict(empty, basis="no declared rule source was read")
    # The compiled file is what the boot loads; the directory stands in when there is none.
    name, records, readable = present[0] if present else (None, [], True)
    if not readable:
        return dict(empty, against=name, basis="the declared rules were not read")
    return dict(kernel_text.compare(records, loaded), against=name)


def collect(root="/", sandboxed=False, mac=None, kernel=None, runner=None, channel=None):
    """The `auditsys` section evidence: a JSON-ready dict. Never raises for host state.

    `channel` is the Full Audit supervisor channel, given only by the reduced engine. With it,
    each D-135 operation that is admitted is requested once: in this version the declared
    configuration and the log window, so a root-only /etc/audit is read in a Full Audit and
    PERMISSION_DENIED in a Standard Audit. The audit status and the loaded rules come from the
    audit-control probe, which only a Full Audit starts.
    `sandboxed` (the same engine) changes nothing here. `kernel` is the text of the two
    audit-control queries when the caller has it already. `mac` and `runner` are injectable
    for fixtures."""
    imported = hostio.recorded() is not None        # D-136: answers come from the record
    live = root in ("", "/") or runner is not None or imported
    mac = mac if mac is not None else (
        mac_enforcing if live and not imported else (lambda: False))
    ctx = _Context(root or "/", mac, _acquire_surface(channel))
    acquired_by = CONFIG_OPERATION if ctx.surface is not None else None
    queried = {}
    if kernel is None:
        kernel, queried = _acquire_kernel(channel, mac)
    files, rules, coverage_records = [], [], []
    rule_sets = []
    userspace = {"executables": [{"path": "/" + rel,
                                  "present": os.path.lexists(ctx.full(rel))}
                                 for rel in EXECUTABLES]}

    if ctx.surface is None:
        dir_status, dir_reason, _names = _list(ctx, AUDIT_DIR)
    else:
        dir_status, dir_reason = _examine(ctx, AUDIT_DIR)
    dir_entry = _entry(AUDIT_DIR, "configuration_directory", dir_status, dir_reason)
    coverage_records.append(_coverage(dir_entry, coverage.OP_DIRECTORY_LIST
                                      if ctx.surface is None else coverage.OP_FILE_METADATA))

    load = {"rule": "names ending in .rules, hidden names excluded, ordered as GNU ls -v "
                    "orders versions (EXTERNAL INFORMATION about the rule compiler; it is "
                    "never run)",
            "files": [], "ignored": [], "differs_from_byte_order": False,
            "status": None}
    daemon_settings, daemon_malformed, unrecognized = [], [], []
    plugins = {"status": None, "reason": None, "names": []}
    daemon_status = model.SOURCE_NOT_PRESENT
    configured = (True, None, None)

    if dir_status == model.SOURCE_NOT_PRESENT:
        installed = any(e["present"] for e in userspace["executables"])
        reason = ("AUDIT_CONFIGURATION_ABSENT: /etc/audit does not exist, so there is no "
                  "declared audit configuration to read; audit userspace executables at the "
                  "fixed paths: %s." % ("present" if installed else "none"))
        declared = _level(NOT_TESTED, reason)
        configured = (False, "/etc/audit does not exist", reason)
        load["status"] = model.SOURCE_NOT_PRESENT
        plugins["status"] = model.SOURCE_NOT_PRESENT
    else:
        entry, text = _read(ctx, DAEMON_CONF, "daemon_configuration")
        files.append(entry)
        coverage_records.append(_coverage(entry, coverage.OP_FILE_READ, acquired_by))
        daemon_status = entry["status"]
        if text is not None:
            settings, daemon_malformed = sources.parse_daemon_conf(text)
            for s in settings:
                if s["recognized"]:
                    daemon_settings.append({"key": s["key"], "value": s["value"],
                                            "occurrence": s["occurrence"], "line": s["line"],
                                            "recognized": True})
                elif s["key"] not in unrecognized:
                    unrecognized.append(s["key"])
            daemon_malformed = [dict(m, file="/" + DAEMON_CONF) for m in daemon_malformed]

        entry, text = _read(ctx, COMPOSITE, "compiled_rules")
        files.append(entry)
        coverage_records.append(_coverage(entry, coverage.OP_FILE_READ, acquired_by))
        composite = []
        if text is not None:
            composite = _rule_records(COMPOSITE_SET, COMPOSITE, text, 0)
            rules.extend(composite)
        rule_sets.append((COMPOSITE_SET, composite, entry["status"] == model.SOURCE_COLLECTED,
                          entry["status"] != model.SOURCE_NOT_PRESENT))

        status, reason, names = _list(ctx, RULES_DIR)
        listing = _entry(RULES_DIR, "rules_directory", status, reason)
        coverage_records.append(_coverage(listing, coverage.OP_DIRECTORY_LIST, acquired_by))
        load["status"] = status
        directory_rules, readable = [], status in (model.SOURCE_COLLECTED,
                                                   model.SOURCE_NOT_PRESENT)
        if status != model.SOURCE_COLLECTED and status != model.SOURCE_NOT_PRESENT:
            files.append(listing)
        if names is not None:
            included, ignored = sources.load_order(names)
            load["files"] = ["/%s/%s" % (RULES_DIR, _shown(n)) for n in included]
            load["ignored"] = [{"name": _shown(n), "reason": why} for n, why in ignored]
            load["differs_from_byte_order"] = included != sorted(included)
            for name, why in ignored:
                if why == sources.UNPREDICTABLE_NAME:
                    entry = _entry("%s/%s" % (RULES_DIR, name), "rules_directory_member",
                                   model.SOURCE_NOT_PREDICTED, why)
                    files.append(entry)
                    coverage_records.append(_coverage(entry, coverage.OP_FILE_READ,
                                                      acquired_by))
                    readable = False
            for position, name in enumerate(included):
                rel = "%s/%s" % (RULES_DIR, name)
                entry, text = _read(ctx, rel, "rules_directory_member", position)
                files.append(entry)
                coverage_records.append(_coverage(entry, coverage.OP_FILE_READ, acquired_by))
                if text is None:
                    readable = False
                    continue
                found = _rule_records(RULES_D_SET, rel, text, len(directory_rules))
                directory_rules.extend(found)
            rules.extend(directory_rules)
        rule_sets.append((RULES_D_SET, directory_rules, readable,
                          bool(load["files"]) or not readable))

        p_status, p_reason, p_names = _list(ctx, PLUGINS_DIR)
        plugins = {"status": p_status, "reason": p_reason,
                   "names": [_shown(n) for n in (p_names or []) if n.endswith(".conf")]}
        # Inventory context only (names, never contents); it does not decide the level.
        coverage_records.append(_coverage(_entry(PLUGINS_DIR, "plugins_directory", p_status,
                                                 p_reason), coverage.OP_DIRECTORY_LIST,
                                          acquired_by))

        # A directory that was only looked at says nothing about what it declares.
        looked_at = ctx.surface is not None and dir_status == model.SOURCE_COLLECTED
        examined = ([] if looked_at else [dir_entry]) + [f for f in files]
        if status not in (model.SOURCE_COLLECTED, model.SOURCE_NOT_PRESENT):
            examined.append(listing)
        d_status, d_reason = _declared_status(examined)
        if d_status == COLLECTED and dir_status != model.SOURCE_COLLECTED:
            d_status = PARTIAL
        declared = _level(d_status, d_reason)
        if all(e["status"] == model.SOURCE_NOT_PRESENT for e in files) and \
                dir_status != model.SOURCE_COLLECTED:
            # The directory exists but nothing in it could be examined: nothing is concluded.
            configured = (False, "the contents of /etc/audit were not examined", d_reason)
            declared = _level(NOT_TESTED, d_reason)

    composite_records = [r for r in rules if r["set"] == COMPOSITE_SET]
    directory_records = [r for r in rules if r["set"] == RULES_D_SET]
    consistency = _consistency(rule_sets, composite_records, directory_records,
                               examined=configured[0])

    kernel_sources, settings, counters, other, loaded = _kernel(kernel)
    for name in sorted(queried):
        operation_id, outcome = queried[name]
        found = kernel_sources[name]
        found["operation_id"] = operation_id        # D-135 item 4: what the report discloses
        coverage_records.append(coverage.source(
            "auditsys", "kernel audit " + name, found["status"], outcome,
            coverage.OP_KERNEL_INTERFACE, reason=found["reason"],
            universe=(coverage.UNIVERSE_COMPLETE if found["status"] == COLLECTED
                      else coverage.UNIVERSE_INCOMPLETE), operation_id=operation_id))
    service_status, service_reason, service = _service(live, runner or hostio.run)
    window = observe.log_window(channel, mac, daemon_settings,
                                daemon_status == model.SOURCE_COLLECTED)
    space = observe.free_space(live, ctx.full(observe.LOG_DIRECTORY))
    own = _Context(ctx.root, mac)           # the journal's files are read by the engine itself
    journal_state = observe.journal_state(
        own.full, lambda rel: _status_and_text(_read(own, rel, "journal_configuration")),
        lambda rel: _list(own, rel)[::2])
    levels = {model.DECLARED: declared,
              model.ACTIVE: _active_level(kernel_sources),
              model.OBSERVED: _level(window["collection_status"], window["reason"]),
              model.HEALTH: _level(*observe.health_level(
                  service, (service_status, service_reason), counters, space, window))}
    if window["asked"]:
        coverage_records.append(coverage.source(
            "auditsys", "audit log window", window["collection_status"],
            window["access_outcome"], coverage.OP_FILE_READ, reason=window["reason"],
            universe=coverage.UNIVERSE_INCOMPLETE, operation_id=observe.LOG_OPERATION))
    coverage_records.append(coverage.source(
        "auditsys", "journal configuration", journal_state["collection_status"],
        coverage.READ_OK if journal_state["collection_status"] == COLLECTED
        else coverage.IO_ERROR, coverage.OP_FILE_READ, reason=journal_state["reason"],
        universe=(coverage.UNIVERSE_COMPLETE if journal_state["collection_status"] == COLLECTED
                  else coverage.UNIVERSE_INCOMPLETE)))
    coverage_records.append(coverage.source(
        "auditsys", "service state of " + SERVICE, service_status,
        coverage.READ_OK if service else (coverage.NOT_SUPPORTED if service_status == NOT_TESTED
                                          else coverage.IO_ERROR),
        coverage.OP_SERVICE_QUERY, reason=service_reason,
        universe=(coverage.UNIVERSE_COMPLETE if service else coverage.UNIVERSE_INCOMPLETE)))
    for level, operation in ((model.ACTIVE, coverage.OP_KERNEL_INTERFACE),
                             (model.OBSERVED, coverage.OP_FILE_READ),
                             (model.HEALTH, coverage.OP_SERVICE_QUERY)):
        status = levels[level]["collection_status"]
        coverage_records.append(coverage.source(
            "auditsys", "%s level" % level.upper(), status,
            {COLLECTED: coverage.READ_OK, PARTIAL: coverage.READ_OK,
             ERROR: coverage.IO_ERROR}.get(status, coverage.NOT_SUPPORTED),
            operation, reason=levels[level]["reason"],
            universe=(coverage.UNIVERSE_COMPLETE if status == COLLECTED
                      else coverage.UNIVERSE_INCOMPLETE)))

    # AU-L1: the section's status is the worst of its four levels.
    section_status = max((levels[l]["collection_status"] for l in model.LEVELS),
                         key=_RANK.index)
    reasons = []
    if declared["collection_status"] != COLLECTED and declared["reason"]:
        reasons.append(declared["reason"])
    short = [level.upper() for level in model.LEVELS[1:]
             if levels[level]["collection_status"] != COLLECTED]
    if short:
        reasons.append("LEVEL_NOT_COLLECTED: not every level of the audit subsystem was fully "
                       "collected: %s; the declared configuration is at level %s."
                       % (", ".join("%s %s" % (name, levels[name.lower()]["collection_status"])
                                    for name in short), declared["collection_status"]))
    elif declared["collection_status"] != COLLECTED:
        reasons.append(prose.DECLARED_SHORT % declared["collection_status"])
    return {
        "collection_status": section_status,
        "reason": _join(reasons),
        "scope": model.SCOPE,
        "limitation": ((model.LIMITATION_WITH_KERNEL
                        if COLLECTED in [k["status"] for k in kernel_sources.values()]
                        else model.LIMITATION)
                       + (" " + model.WINDOW_LIMITATION if window["content"] else "")),
        "levels": levels,
        "userspace": userspace,
        "files": files,
        "load_order": load,
        "daemon_settings": daemon_settings,
        "daemon_unrecognized_keys": sorted(unrecognized),
        "daemon_malformed": daemon_malformed,
        "rules": rules,
        "declared_settings": {COMPOSITE_SET: sources.declared_settings(composite_records),
                              RULES_D_SET: sources.declared_settings(directory_records)},
        "composite_consistency": consistency,
        "kernel_sources": kernel_sources,
        "kernel_settings": settings,
        "kernel_counters": counters,
        "kernel_other_names": other,
        "loaded_rules": loaded,
        "loaded_comparison": _loaded_comparison(rule_sets, kernel_sources["rules"], loaded),
        "service": service,
        "log_window": window,
        "log_space": space,
        "journal": journal_state,
        "plugins": plugins,
        "answer_scope": answers.ANSWER_SCOPE,
        "answers": answers.derive(configured, rule_sets, (daemon_status, daemon_settings)),
        "method_tables": {"rule_normalization_table": sources.RULE_NORMALIZATION_TABLE,
                          "conf_key_table": sources.CONF_KEY_TABLE,
                          "load_order_rule": sources.LOAD_ORDER_RULE,
                          "status_format_table": kernel_text.STATUS_FORMAT_TABLE,
                          "loaded_rule_table": kernel_text.LOADED_RULE_TABLE,
                          "event_class_table": logwindow.EVENT_CLASS_TABLE,
                          "journal_table": journal.JOURNAL_TABLE},
        "coverage": coverage_records,
    }


def _status_and_text(found):
    return found[0]["status"], found[1]


def _active_level(kernel_sources):
    """The ACTIVE level from its two sources: complete only when both were read."""
    statuses = [kernel_sources[name]["status"] for name in ("status", "rules")]
    reasons = []
    for name in ("status", "rules"):
        reason = kernel_sources[name]["reason"]
        if reason and reason not in reasons:
            reasons.append(reason)
    if statuses[0] == statuses[1]:
        return _level(statuses[0], _join(reasons) if reasons else None)
    status = PARTIAL if COLLECTED in statuses else ERROR
    return _level(status, _join(reasons))


def _consistency(rule_sets, composite, directory, examined=True):
    """DERIVED: does the compiled rule file match ISEDRAF's reconstruction of the directory?

    NOT_APPLICABLE only from evidence that a side declares no rules; when the configuration
    was not examined at all (no /etc/audit, or its contents not examined), nothing was read
    and the comparison is NOT_TESTED."""
    if not examined or not rule_sets:
        return {"result": "NOT_TESTED", "basis": "no declared rule source was read, so the "
                "compiled rule file and the rules directory were not compared",
                "differences": None}
    state = dict((name, (readable, present)) for name, _r, readable, present in rule_sets)
    basis = ("ISEDRAF's own reconstruction of the rule compiler's output from the rules "
             "directory, compared line by line with the compiled rule file; the compiler "
             "was not run.")
    c_readable, c_present = state.get(COMPOSITE_SET, (False, False))
    d_readable, d_present = state.get(RULES_D_SET, (False, False))
    if not (c_present or d_present):
        return {"result": "NOT_APPLICABLE", "basis": "neither the compiled rule file nor the "
                "rules directory declares rules", "differences": None}
    if not (c_present and d_present):
        return {"result": "NOT_APPLICABLE", "basis": "only one of the compiled rule file and "
                "the rules directory declares rules", "differences": None}
    if not (c_readable and d_readable):
        return {"result": "NOT_ESTABLISHED", "basis": "a declared rule source was not read",
                "differences": None}
    if any(r["parse_status"] != sources.NORMALIZED for r in composite + directory):
        return {"result": "NOT_ESTABLISHED", "basis": "a declared line could not be parsed "
                "and is never counted as equal", "differences": None}
    expected = sources.compiled_sequence(directory)
    actual = [r["normalized"] for r in composite]
    if expected == actual:
        return {"result": "SAME", "basis": basis, "differences": 0}
    differing = sum(1 for a, b in zip(expected, actual) if a != b) + abs(
        len(expected) - len(actual))
    return {"result": "DIFFERS", "basis": basis, "differences": differing}
