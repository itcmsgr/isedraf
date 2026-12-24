# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Acquisition for the OBSERVED and OPERATIONAL HEALTH levels: the audit log window
#          through the supervisor, free space, and the journal configuration.
# Implements: D-135, D-76, EVID-030, EVID-032, EVID-033, SCOPE-022
#
# The log is read only by read_audit_log_window_v1 and only when that operation is admitted;
# the engine never opens anything under /var/log/audit. The Standard Audit never asks for it.
# The returned bytes are parsed in memory by logwindow.py and dropped; what is returned here
# holds counts, times, sizes and closed words. Free space comes from the directory itself,
# opened without following a link and without permission to read it.
#
# meta:type="collector"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Audit log window, free space and journal state."""
import errno
import os
import stat

from .. import coverage, hostio
from ..status import COLLECTED, ERROR, NOT_TESTED, PARTIAL
from ..supervisor import contracts, frame, protocol
from . import journal, logwindow, model

LOG_OPERATION = "read_audit_log_window_v1"
LOG_DIRECTORY = "var/log/audit"
LOG_FILE = "/var/log/audit/audit.log"

FIXED_TARGET, ELSEWHERE, NOT_KNOWN = "FIXED_TARGET", "ELSEWHERE", "NOT_KNOWN"
_COMPRESSED = (b".gz", b".xz", b".bz2", b".zst", b".lz4")


def _window(status, reason, outcome, asked=False, **more):
    out = {"collection_status": status, "reason": reason, "asked": asked,
           "access_outcome": outcome, "location": NOT_KNOWN, "directory": "/" + LOG_DIRECTORY,
           "bounds": None, "file_count": None, "other_names": None, "compressed_names": None,
           "files_beyond_bound": None, "gaps": [], "content": None}
    out.update(more)
    return out


def _location(settings, configuration_read):
    """Whether the daemon configuration places the log where the fixed operation looks."""
    if not configuration_read:
        return NOT_KNOWN
    given = [s["value"] for s in settings if s["key"] == "log_file"]
    return FIXED_TARGET if not given or given[-1] == LOG_FILE else ELSEWHERE


def _bounds(contract):
    return {"max_files": contract["max_files"], "tail_bytes_all_files":
            contract["tail_bound_bytes"], "head_bytes_per_file": contract["head_bound_bytes"],
            "max_lines": logwindow.LINES_LIMIT, "read_seconds": contract["timeout_seconds"],
            "parse_seconds": logwindow.SECONDS_LIMIT}


_FAILED = {frame.PERMISSION_DENIED: "PERMISSION_DENIED: %s was refused to the supervisor",
           frame.NOT_FOUND: "SOURCE_ABSENT: %s does not exist",
           frame.SYMLINK: "SYMLINK_NOT_FOLLOWED: %s is a symbolic link",
           frame.NON_REGULAR: "NOT_REGULAR_FILE: %s has another type than expected",
           frame.TRUNCATED: "OUTPUT_TRUNCATED: %s passed its bound",
           frame.IO_ERROR: "IO_ERROR: %s could not be read, or changed while it was read"}
_ACCESS = {frame.PERMISSION_DENIED: coverage.PERMISSION_DENIED,
           frame.NOT_FOUND: coverage.NOT_FOUND, frame.SYMLINK: coverage.NOT_SUPPORTED,
           frame.NON_REGULAR: coverage.NOT_SUPPORTED, frame.TRUNCATED: coverage.TRUNCATED,
           frame.IO_ERROR: coverage.IO_ERROR}


def _why(outcome, what, mac):
    if outcome == frame.PERMISSION_DENIED and mac():
        return ("POSSIBLE_MAC_DENIAL: %s was refused to the supervisor, and a mandatory access "
                "control is enforcing" % what)
    return _FAILED[outcome] % what


def _request(channel, contract):
    """(checked window, None) or (None, (status, access outcome, reason))."""
    try:
        res = channel.request(LOG_OPERATION)
    except (protocol.ProtocolError, OSError) as exc:
        return None, (ERROR, coverage.IO_ERROR, "SUPERVISOR_CHANNEL_FAILED: %s could not be "
                      "requested from the supervisor (%s)." % (LOG_OPERATION,
                                                               type(exc).__name__))
    if res["status"] == protocol.REFUSED:
        return None, (NOT_TESTED, coverage.NOT_SUPPORTED, "SUPERVISOR_REFUSED: %s was refused "
                      "by the supervisor; nothing was read." % LOG_OPERATION)
    if res["status"] == protocol.TRUNCATED:
        return None, (NOT_TESTED, coverage.TRUNCATED, "BOUND_EXCEEDED: the audit log directory "
                      "or the window exceeds the bounds of %s; nothing of it is used."
                      % LOG_OPERATION)
    if res["status"] != protocol.COMPLETED:
        token = res["stderr_bytes"]
        # One token of the supervisor's own; never text from the host.
        word = token.decode("ascii") if token in (b"TIMEOUT", b"CHANGED_DURING_READ") \
            else "no detail"
        return None, (ERROR, coverage.IO_ERROR,
                      "SUPERVISOR_FAILED: %s did not complete (%s)." % (LOG_OPERATION, word))
    try:
        items = frame.decode(res["bytes"], contract["output_bound_bytes"],
                             1 + 2 * contract["max_files"])
        return frame.check_window(items, contract["directory"].encode("ascii"),
                                  contract["base_name"].encode("ascii"), contract["max_files"],
                                  contract["tail_bound_bytes"], contract["head_bound_bytes"]), None
    except frame.FrameError as exc:
        # The exception text may quote a name from the frame: only its type is used.
        return None, (ERROR, coverage.IO_ERROR, "SUPERVISOR_FRAME_INVALID: %s returned a frame "
                      "that is not what its contract allows (%s)." % (LOG_OPERATION,
                                                                       type(exc).__name__))


def _elapsed():
    """Seconds on the monotonic clock of os.times: `time` is not a runtime import (D-84)."""
    return os.times()[4]


def log_window(channel, mac, settings, configuration_read, clock=_elapsed):
    """The OBSERVED level: what one bounded window of the local audit log holds."""
    contract = contracts.enabled(LOG_OPERATION)
    location = _location(settings, configuration_read)
    if contract is None or channel is None:
        reason = (model.LEVEL_REASONS[model.OBSERVED] if contract is None
                  else model.LOG_NEEDS_FULL_AUDIT)
        return _window(NOT_TESTED, reason, coverage.NOT_SUPPORTED, location=location)
    found, failure = _request(channel, contract)
    common = {"asked": True, "location": location, "bounds": _bounds(contract)}
    if failure is not None:
        return _window(failure[0], failure[2], failure[1], **common)
    outcome = found["listing"]["acquisition_outcome"]
    if outcome != frame.READ_OK:
        return _window(ERROR if outcome == frame.IO_ERROR else NOT_TESTED,
                       _why(outcome, "/" + LOG_DIRECTORY, mac) + "; no window was read.",
                       _ACCESS[outcome], **common)
    others = len(found["names"]) - len(found["files"]) - found["left_out"]
    packed = sum(1 for name in found["names"] if name.startswith(b"audit.log")
                 and name.endswith(_COMPRESSED))
    common.update(file_count=len(found["files"]) + found["left_out"], other_names=others,
                  compressed_names=packed, files_beyond_bound=found["left_out"])
    if not found["files"]:
        return _window(NOT_TESTED, "SOURCE_ABSENT: /%s holds no audit.log and no numbered log "
                       "file; no window was read." % LOG_DIRECTORY, coverage.NOT_FOUND, **common)
    try:
        content = logwindow.read(found["files"], clock)
    except Exception as exc:  # pylint: disable=broad-except
        # Whatever failed, its text could quote a record: only the type is said.
        return _window(ERROR, "PARSER_FAILED: the audit log window could not be parsed (%s); "
                       "nothing of it is used." % type(exc).__name__, coverage.READ_OK, **common)
    gaps, read = [], 0
    for one in content["files"]:
        if one["outcome"] == frame.READ_OK:
            read += 1
            continue
        gaps.append(_why(one["outcome"], "log file %d, counted from the newest,"
                         % (one["position"] + 1), mac) + ".")
    if packed:
        gaps.append("ROTATED_FORMAT_NOT_READ: %d compressed log file(s) are not read." % packed)
    if found["left_out"]:
        gaps.append("BOUND_EXCEEDED: %d older log file(s) are beyond the bound of %d files."
                    % (found["left_out"], contract["max_files"]))
    if content["stopped_by"]:
        gaps.append("BOUND_EXCEEDED: parsing stopped at its bound (%s); older records of the "
                    "window were not counted." % content["stopped_by"].lower())
    if content["malformed_lines"] > content["records"]:
        gaps.append("FORMAT_NOT_RECOGNIZED: most lines are not in the known record format.")
    if location == ELSEWHERE:
        gaps.append("LOG_LOCATION_NOT_FIXED_TARGET: the daemon configuration names another log "
                    "file, which is not read; the window may hold old records only.")
    if not read:
        failed = content["files"][0]["outcome"]
        return _window(ERROR if failed == frame.IO_ERROR else NOT_TESTED, " ".join(gaps),
                       _ACCESS[failed], gaps=gaps, **common)
    return _window(PARTIAL if gaps else COLLECTED, " ".join(gaps) or None, coverage.READ_OK,
                   gaps=gaps, content=content, **common)


def free_space(live, path):
    """The free space of the file system that holds the log directory."""
    out = {"status": NOT_TESTED, "reason": None, "total_bytes": None, "available_bytes": None}
    if not live:
        return dict(out, reason="NOT_LIVE_HOST: free space is measured on the live host only.")
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            found = os.fstatvfs(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return dict(out, reason="SOURCE_ABSENT: /%s is not a directory on this host."
                        % LOG_DIRECTORY)
        if exc.errno in (errno.EACCES, errno.EPERM):
            return dict(out, reason="PERMISSION_DENIED: /%s could not be reached."
                        % LOG_DIRECTORY)
        return dict(out, status=ERROR, reason="IO_ERROR: the file system of /%s could not be "
                    "examined." % LOG_DIRECTORY)
    return dict(out, status=COLLECTED, total_bytes=found.f_frsize * found.f_blocks,
                available_bytes=found.f_frsize * found.f_bavail)


def _directory(path):
    """True, False or None (not known): whether a directory exists. Nothing in it is looked at.
    os.path.lexists would answer False for a path that may not be examined."""
    recorded = hostio.recorded()
    try:
        if recorded is not None:            # where a recorded link leads was not recorded
            found = recorded.lstat(path)
            if found is not None and stat.S_ISLNK(found["mode"]):
                return None
        return stat.S_ISDIR(os.stat(hostio.os_path(path)).st_mode)
    except OSError as exc:
        return False if exc.errno in (errno.ENOENT, errno.ENOTDIR) else None


def journal_state(full, read, listing):
    """The journal's storage settings. `read(rel)` -> (source status, text or None) and
    `listing(rel)` -> (source status, names or None) are the section's own readers."""
    readable, declared, malformed, used = True, [], 0, 0
    names = {}
    for directory in journal.DIRECTORIES:
        status, found = listing("%s/%s" % (directory, journal.DROP_INS))
        names[directory] = found
        readable = readable and status in (model.SOURCE_COLLECTED, model.SOURCE_NOT_PRESENT)
    paths = []
    for directory in journal.DIRECTORIES:
        rel = "%s/%s" % (directory, journal.MAIN)
        try:
            os.lstat(hostio.os_path(full(rel)))
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                continue
            # Not known whether it exists: the reader says so, and no later file replaces it.
        paths.append(rel)
        break
    paths += ["%s/%s/%s" % (directory, journal.DROP_INS, name)
              for directory, name in journal.drop_in_order(names)]
    for rel in paths:
        try:
            masked = os.readlink(hostio.os_path(full(rel))) == b"/dev/null"
        except OSError:
            masked = False
        if masked:
            continue
        status, text = read(rel)
        if status != model.SOURCE_COLLECTED:
            readable = False
            continue
        found, bad = journal.parse(text)
        declared += found
        malformed += bad
        used += 1
    settings = journal.effective(declared) if readable else {}
    kept, basis = journal.persistence(settings, readable,
                                      _directory(full(journal.PERSISTENT_DIRECTORY)))
    return {"collection_status": COLLECTED if readable else PARTIAL,
            "reason": None if readable else "SOURCE_NOT_READ: a journal configuration file or "
            "directory could not be read, so its settings are not established.",
            "files_read": used, "malformed_lines": malformed, "settings": settings,
            "persistence": kept, "basis": basis}


def health_level(service, service_level, counters, space, window):
    """(status, reason) of the OPERATIONAL HEALTH level from its four measured parts."""
    content = window["content"]
    parts = (("the audit daemon's service state", bool(service)),
             ("the kernel's loss and backlog counters", counters is not None),
             ("the free space of the log file system", space["status"] == COLLECTED),
             ("the oldest record kept", bool(content) and content["oldest_ms"] is not None
              and window["collection_status"] == COLLECTED))
    missing = [name for name, there in parts if not there]
    if not missing:
        return COLLECTED, None
    if len(missing) == len(parts):
        return service_level
    return PARTIAL, "LEVEL_PARTIAL: not collected: %s." % ", ".join(missing)
