# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Pure reading of a bounded window of the local audit log: counts per event class and
#          times. Record text is examined in memory and never returned.
# Implements: D-135, EVID-030, EVID-031, EVID-032, AUTH-006
#
# Input is what frame.check_window returned: for each log file its tail and, where the tail
# does not reach the first byte, its head. Output holds counts, times, sizes and closed words
# only: no account, command, path, address, key, node name or record text, and no unknown
# record type by name. An error of this module names nothing that was read.
#
# A window is never the whole log. A class without a record in it is NOT_OBSERVED, which says
# nothing about what is recorded outside the window.
#
# EXTERNAL INFORMATION (the audit record format, event classes, system call numbers):
# EVENT_CLASS_TABLE is the version of that table. Classes overlap on purpose: a login over SSH
# is an authentication and an SSH record.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Bounded audit log window: event classes, counts and times."""
import re

from ..supervisor import frame

EVENT_CLASS_TABLE = "1"

LINE_LIMIT = 16384                  # bytes of one line that are looked at
LINES_LIMIT = 200000                # lines of one window
SECONDS_LIMIT = 20                  # for the whole window
CLOCK_EVERY = 1024

AUTHENTICATION = "AUTHENTICATION"
SSH_SESSION = "SSH_SESSION"
PRIVILEGE_USE = "PRIVILEGE_USE"
ACCOUNT_CHANGE = "ACCOUNT_CHANGE"
AUDIT_CONFIG_CHANGE = "AUDIT_CONFIG_CHANGE"
TIME_CHANGE = "TIME_CHANGE"
MODULE_LOADING = "MODULE_LOADING"
DAEMON_STATE = "DAEMON_STATE"
DAEMON_ERROR = "DAEMON_ERROR"
CLASSES = (AUTHENTICATION, SSH_SESSION, PRIVILEGE_USE, ACCOUNT_CHANGE, AUDIT_CONFIG_CHANGE,
           TIME_CHANGE, MODULE_LOADING, DAEMON_STATE, DAEMON_ERROR)

OBSERVED, NOT_OBSERVED = "OBSERVED", "NOT_OBSERVED"

# Record types that alone decide a class.
BY_TYPE = {
    AUTHENTICATION: ("USER_AUTH", "USER_LOGIN", "GRP_AUTH"),
    PRIVILEGE_USE: ("USER_CMD",),
    ACCOUNT_CHANGE: ("ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_MGMT", "GRP_MGMT",
                     "USER_CHAUTHTOK", "GRP_CHAUTHTOK", "ACCT_LOCK", "ACCT_UNLOCK"),
    AUDIT_CONFIG_CHANGE: ("CONFIG_CHANGE", "DAEMON_CONFIG"),
    TIME_CHANGE: ("TIME_INJOFFSET", "TIME_ADJNTPVAL"),
    MODULE_LOADING: ("KERN_MODULE",),
    DAEMON_STATE: ("DAEMON_START", "DAEMON_END", "DAEMON_RESUME", "DAEMON_ROTATE",
                   "DAEMON_ACCEPT", "DAEMON_CLOSE"),
    DAEMON_ERROR: ("DAEMON_ERR", "DAEMON_ABORT"),
}
# Record types that decide a class together with the program that wrote them.
SESSION_TYPES = ("USER_AUTH", "USER_LOGIN", "USER_LOGOUT", "USER_START", "USER_END",
                 "CRYPTO_SESSION", "CRYPTO_KEY_USER")
SSH_PROGRAMS = (b"sshd", b"sshd-session", b"sshd-auth")
PRIVILEGE_PROGRAMS = (b"sudo", b"sudo-rs", b"su", b"su-rs", b"pkexec", b"runuser",
                      b"polkit-agent-helper-1")
# (arch, number) of the calls that set the clock, load or unload a module. A call that may
# only ask (adjtimex, clock_adjtime) is not counted as a change.
_SET_TIME, _LOAD, _UNLOAD = "set_time", "load", "unload"
SYSCALL_NUMBERS = {
    (b"c000003e", 164): _SET_TIME, (b"c000003e", 227): _SET_TIME,
    (b"c000003e", 175): _LOAD, (b"c000003e", 313): _LOAD, (b"c000003e", 176): _UNLOAD,
    (b"40000003", 25): _SET_TIME, (b"40000003", 79): _SET_TIME, (b"40000003", 264): _SET_TIME,
    (b"40000003", 404): _SET_TIME, (b"40000003", 128): _LOAD, (b"40000003", 350): _LOAD,
    (b"40000003", 129): _UNLOAD,
    (b"c00000b7", 170): _SET_TIME, (b"c00000b7", 112): _SET_TIME,
    (b"c00000b7", 105): _LOAD, (b"c00000b7", 273): _LOAD, (b"c00000b7", 106): _UNLOAD,
}
# The same by name, from the part the daemon adds to an enriched record.
SYSCALL_NAMES = {b"settimeofday": _SET_TIME, b"clock_settime": _SET_TIME,
                 b"clock_settime64": _SET_TIME, b"stime": _SET_TIME, b"init_module": _LOAD,
                 b"finit_module": _LOAD, b"delete_module": _UNLOAD}

_HEADER = re.compile(rb"^(?:node=(\S{1,255}) )?type=([A-Z][A-Z0-9_]{0,63}|UNKNOWN\[[0-9]{1,10}\]) "
                     rb"msg=audit\(([0-9]{1,11})\.([0-9]{3}):([0-9]{1,20})\):")
_PROGRAM = re.compile(rb"[ ']exe=\"([^\"]*)\"")
_CALL = re.compile(rb" arch=([0-9a-f]{8}) syscall=([0-9]{1,5})(?: |$)")
_ENRICHED = b"\x1d"
_CALL_NAME = re.compile(rb"(?:^| )SYSCALL=([a-z0-9_]{1,40})(?: |$)")
_TYPES = {}
for _class, _names in BY_TYPE.items():
    for _name in _names:
        _TYPES.setdefault(_name.encode("ascii"), []).append(_class)
_SESSION = tuple(name.encode("ascii") for name in SESSION_TYPES)


def mode_class(mode):
    """Who besides the owner the mode bits admit: a closed word, never the mode of a path."""
    if mode & 0o022:
        return "WRITABLE_BEYOND_OWNER"
    if mode & 0o007:
        return "ACCESSIBLE_TO_OTHERS"
    return "ACCESSIBLE_TO_GROUP" if mode & 0o070 else "OWNER_ONLY"


def _call(body, enriched):
    match = _CALL.search(body)
    if match:
        found = SYSCALL_NUMBERS.get((match.group(1), int(match.group(2))))
        if found:
            return found
    match = _CALL_NAME.search(enriched)
    return SYSCALL_NAMES.get(match.group(1)) if match else None


def _classes(kind, body, enriched):
    """(the classes of one record, True when it is a module being unloaded)."""
    found = list(_TYPES.get(kind, ()))
    if kind in _SESSION:
        match = _PROGRAM.search(body)
        program = match.group(1).rsplit(b"/", 1)[-1] if match else b""
        if program in SSH_PROGRAMS:
            found.append(SSH_SESSION)
        elif program in PRIVILEGE_PROGRAMS:
            found.append(PRIVILEGE_USE)
    elif kind == b"SYSCALL":
        call = _call(body, enriched)
        if call == _UNLOAD:
            return found, True
        if call is not None:
            found.append(TIME_CHANGE if call == _SET_TIME else MODULE_LOADING)
    return found, False


class _Reader(object):
    def __init__(self, clock, lines_limit, seconds_limit):
        self.clock, self.lines_limit = clock, lines_limit
        self.deadline = clock() + seconds_limit
        self.lines = self.records = self.unclassified = 0
        self.malformed = self.truncated = self.overlong = self.undecodable = 0
        self.seen = dict((name, {}) for name in CLASSES)    # class -> {event: records}
        self.unloads, self.nodes = set(), set()
        self.stopped = None

    def line(self, line):
        """The time of one record in milliseconds, or None when the line is not a record."""
        if len(line) > LINE_LIMIT:
            self.overlong += 1
            line = line[:LINE_LIMIT]
        match = _HEADER.match(line)
        if match is None:
            self.malformed += 1
            return None
        try:
            line.decode("utf-8")
        except UnicodeDecodeError:
            self.undecodable += 1
        node, kind = match.group(1), match.group(2)
        when = int(match.group(3)) * 1000 + int(match.group(4))
        self.records += 1
        if node is not None:
            self.nodes.add(node)
        body, _mark, enriched = line[match.end():].partition(_ENRICHED)
        classes, unloads = _classes(kind, body, enriched)
        event = (when, int(match.group(5)), node)
        if unloads:
            self.unloads.add(event)
        for name in classes:
            self.seen[name][event] = self.seen[name].get(event, 0) + 1
        if not classes:
            self.unclassified += 1
        return when

    def part(self, data, from_start, to_end):
        """(oldest, newest) time of one part of a file. A line cut by the edge of the window
        is left out; a last line of the log without its newline is counted as truncated."""
        lines = data.split(b"\n")
        last = lines.pop()
        if not from_start and (lines or last):
            if lines:
                lines.pop(0)
            else:
                last = b""
        if last and to_end:
            self.truncated += 1
        oldest = newest = None
        for line in lines:
            if not line:
                continue
            if self.lines >= self.lines_limit:
                self.stopped = "LINES"
                break
            if self.lines % CLOCK_EVERY == 0 and self.clock() > self.deadline:
                self.stopped = "TIME"
                break
            self.lines += 1
            when = self.line(line)
            if when is not None:
                oldest = when if oldest is None else min(oldest, when)
                newest = when if newest is None else max(newest, when)
        return oldest, newest

    def classes(self):
        # A module record of an unloading call is not a loading.
        for event in self.unloads:
            self.seen[MODULE_LOADING].pop(event, None)
        out = []
        for name in CLASSES:
            events = self.seen[name]
            times = [event[0] for event in events]
            out.append({"event_class": name, "status": OBSERVED if events else NOT_OBSERVED,
                        "records": sum(events.values()), "events": len(events),
                        "oldest_ms": min(times) if times else None,
                        "newest_ms": max(times) if times else None})
        return out


def _span(pairs):
    old = [a for a, _b in pairs if a is not None]
    new = [b for _a, b in pairs if b is not None]
    return (min(old) if old else None), (max(new) if new else None)


def read(files, clock, lines_limit=LINES_LIMIT, seconds_limit=SECONDS_LIMIT):
    """The counts and times of one window. `files` is frame.check_window()["files"], newest
    first; `clock` is a monotonic clock. Times are milliseconds since the epoch."""
    reader = _Reader(clock, lines_limit, seconds_limit)
    out, spans = [], []
    for position, one in enumerate(files):
        tail, head = one["tail"], one["head"]
        meta, outcome = tail["lstat"], tail["acquisition_outcome"]
        entry = {"position": position, "outcome": outcome,
                 "size": meta["size"] if meta else None,
                 "mode_class": mode_class(meta["mode"]) if meta else None,
                 "examined_bytes": 0, "extent": "NONE", "oldest_ms": None, "newest_ms": None}
        out.append(entry)
        if outcome != frame.READ_OK:
            continue
        size = meta["size"]
        got_tail = len(tail["content"])
        got_head = len(head["content"]) if head else 0
        if got_tail + got_head == size:
            # Together they are the file: one text, so no line is lost at the seam.
            parts = [((head["content"] if head else b"") + tail["content"], True, True)]
            entry["extent"] = "WHOLE"
        else:
            parts = [(tail["content"], False, True)] if got_tail else []
            if got_head:
                parts.append((head["content"], True, False))
            entry["extent"] = ("HEAD_AND_TAIL" if got_tail and got_head
                               else "TAIL" if got_tail else "HEAD")
        found = []
        for data, from_start, to_end in parts:
            if reader.stopped:
                break
            found.append(reader.part(data, from_start, to_end))
        if reader.stopped:
            entry["extent"] = "STOPPED"
        entry["examined_bytes"] = got_tail + got_head
        entry["oldest_ms"], entry["newest_ms"] = _span(found)
        spans.extend(found)
    oldest, newest = _span(spans)
    return {"files": out, "event_classes": reader.classes(), "lines": reader.lines,
            "records": reader.records, "unclassified_records": reader.unclassified,
            "malformed_lines": reader.malformed, "truncated_last_lines": reader.truncated,
            "overlong_lines": reader.overlong, "undecodable_lines": reader.undecodable,
            "node_count": len(reader.nodes), "stopped_by": reader.stopped,
            "oldest_ms": oldest, "newest_ms": newest}
