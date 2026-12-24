# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Pure question: do these audit rules record this kind of event?
# Implements: D-76, D-135, REC-003, C-4
#
# Input is a list of rule records (auditsys/sources.py), declared or loaded. The answer is one
# word and the reasons that narrow it. A rule form this module cannot weigh gives
# NOT_ESTABLISHED, never "no". EXTERNAL INFORMATION: filter lists, exclusions and the calls
# named here; RECORDING_RULE_TABLE is the version.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Audit rules against kinds of events."""
import re

from .. import textbytes

RECORDING_RULE_TABLE = "1"

RECORDS = "RECORDS"                         # every form of the call that is asked for
RECORDS_IN_PART = "RECORDS_IN_PART"
NO_RULE_NEEDED = "NO_RULE_NEEDED"
NOT_CONFIGURED = "NOT_CONFIGURED"
NOT_ESTABLISHED = "NOT_ESTABLISHED"
NOT_TESTED = "NOT_TESTED"
STATES = (RECORDS, RECORDS_IN_PART, NO_RULE_NEEDED, NOT_CONFIGURED, NOT_ESTABLISHED, NOT_TESTED)

_FIELD = re.compile(r"^([A-Za-z0-9_]+)(!=|<=|>=|&=|=|<|>|&)(.*)$")
_ARCH = {"b64": 64, "x86_64": 64, "aarch64": 64, "b32": 32, "i386": 32, "i686": 32, "arm": 32}
# A rule bound to a file or program path says nothing about the calls asked for here.
_PATHS = ("path", "dir", "exe")
# clock_settime for the real-time clock only: the clock this question is about.
_REAL_TIME = (("clock_settime", "a0=0x0"), ("clock_settime", "a0=0"))


def _split(fields):
    out = []
    for text in fields or ():
        match = _FIELD.match(text)
        out.append(match.groups() if match else (None, None, text))
    return out


def _calls(record):
    return set(name for given in record.get("syscalls") or () for name in given.split(","))


def _excluded(records, types):
    """(types never recorded, types excluded under conditions, True when one rule is unclear)."""
    whole, partly, unclear = set(), set(), False
    for record in records:
        if record.get("operation") == "DELETE":
            unclear = unclear or bool(record.get("list") in ("exclude", "user"))
            continue
        if record.get("list") == "exclude":
            fields = _split(record.get("fields"))
            named = [v for n, op, v in fields if n == "msgtype" and op == "="]
            others = [f for f in fields if f[0] not in ("msgtype", "key")]
            if any(n is None or (n == "msgtype" and op != "=") for n, op, _v in fields):
                unclear = True
            elif len(named) > 1:
                continue                                    # no record has two types
            elif named and named[0] not in types:
                unclear = unclear or textbytes.digits(named[0])
            else:
                (partly if others or not fields else whole).update(named or types)
        elif record.get("list") == "user" and record.get("action") == "never":
            hit = set(t for t in types if t != "CONFIG_CHANGE" and t != "SYSCALL"
                      and not t.startswith("DAEMON_"))
            fields = [f for f in _split(record.get("fields")) if f[0] != "key"]
            (partly if fields else whole).update(hit)
    return whole, partly, unclear


def _usable(records):
    return [r for r in records if r.get("kind") == "RULE" and r.get("parse_status") == "NORMALIZED"]


def _after_reset(records):
    """The records after the last "delete all rules" line: earlier ones do not stay loaded."""
    start = 0
    for i, record in enumerate(records):
        if record.get("control") == "delete_all_rules":
            start = i + 1
    return records[start:]


def written_by_programs(records, types):
    """For records that need no rule: only an exclusion can stop them."""
    records = _after_reset(records)
    whole, partly, unclear = _excluded(_usable(records), types)
    if any(r.get("parse_status") != "NORMALIZED" for r in records):
        unclear = True
    if set(types) <= whole:
        return NOT_CONFIGURED, ["a rule excludes every record type of this kind"]
    if unclear:
        return NOT_ESTABLISHED, ["a rule that may exclude these records could not be weighed"]
    if whole or partly:
        return RECORDS_IN_PART, ["rules exclude some of these records"]
    return NO_RULE_NEEDED, []


def by_system_call(records, calls):
    """For records that need a rule on the system calls `calls`."""
    records = _after_reset(records)
    usable = _usable(records)
    unclear = any(r.get("parse_status") != "NORMALIZED" for r in records)
    notes, covered, partly = [], {64: set(), 32: set()}, False
    whole, some, odd = _excluded(usable, ("SYSCALL",))
    if whole:
        return NOT_CONFIGURED, ["a rule excludes the records of all system calls"]
    unclear = unclear or odd
    for record in usable:
        if record.get("operation") == "DELETE":
            unclear = True
            continue
        fields = [f for f in _split(record.get("fields")) if f[0] != "key"]
        if record.get("list") == "task" and record.get("action") == "never" and not fields:
            return NOT_CONFIGURED, ["a rule turns off system call records for every process"]
        if record.get("list") not in ("exit", "entry"):
            continue
        named = _calls(record)
        hit = set(calls) if not named or "all" in named else named & set(calls)
        if not hit or any(name in _PATHS for name, _op, _v in fields):
            unclear = unclear or any(textbytes.digits(name) for name in named)
            continue
        arches = [_ARCH.get(v) for n, op, v in fields if n == "arch" and op == "="]
        if None in arches:
            unclear = True
            continue
        narrow = [f for f in fields if f[0] != "arch"]
        if record.get("action") == "never":
            unclear = True
            continue
        for call in hit:
            if [f for f in narrow if (call, "".join(str(x) for x in f)) not in _REAL_TIME]:
                partly = True
            else:
                for width in arches or [64]:
                    covered[width].add(call)
    everything = set(calls)
    if covered[64] or covered[32] or partly:
        if unclear:
            return NOT_ESTABLISHED, ["a rule that may prevent these records could not be "
                                     "weighed"]
        if covered[64] >= everything and covered[32] >= everything and not some:
            return RECORDS, []
        if partly:
            notes.append("a rule is limited by a condition, such as a user or a program")
        for width in (64, 32):
            missing = everything - covered[width]
            if missing and not partly:
                notes.append("no rule for %d-bit calls of: %s" % (width,
                                                                  ", ".join(sorted(missing))))
        if some:
            notes.append("rules exclude some of these records")
        return RECORDS_IN_PART, notes
    if unclear:
        return NOT_ESTABLISHED, ["a rule could not be weighed"]
    return NOT_CONFIGURED, ["no rule asks for these records"]
