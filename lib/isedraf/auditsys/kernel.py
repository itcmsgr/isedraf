# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Read what the kernel and the service manager reported about auditing - pure functions.
# Implements: REC-003, SCOPE-022, SCOPE-045, D-34, D-135
#
# Text in, data out: the output of the two fixed audit-control queries (status and loaded
# rules) and of one service query, already acquired by someone else. Nothing here runs a
# program or holds authority. An output this table does not know is refused with a reason,
# never read as "no rules" or as a zero.
#
# The kernel lists rules in its own form: grouped by filter list, prepended rules first, a key
# as a field, an unset login identity as -1. Declared and loaded rules are therefore compared
# in one canonical form, per filter list and in order (C-4). A difference that could be only a
# different spelling of one rule is NOT_ESTABLISHED, never a difference. The form was measured
# with auditctl 3.1.2 on 2026-12-22.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Audit subsystem: kernel status, loaded rules and daemon service, from their text."""
import re

from .. import textbytes
from . import sources

STATUS_FORMAT_TABLE = "1"
LOADED_RULE_TABLE = "1"

SAME = "SAME"
DIFFERS = "DIFFERS"
NOT_ESTABLISHED = "NOT_ESTABLISHED"
NOT_TESTED = "NOT_TESTED"
NO_RULES = "NO_RULES"
RESULTS = (SAME, DIFFERS, NOT_ESTABLISHED, NOT_TESTED, NO_RULES)

SETTINGS = ("enabled", "failure", "backlog_limit", "rate_limit", "backlog_wait_time",
            "loginuid_immutable")
COUNTERS = ("lost", "backlog", "backlog_wait_time_actual", "pid")
REQUIRED = ("enabled", "failure", "lost", "pid")
_RANGE = {"enabled": (0, 1, 2), "failure": (0, 1, 2), "loginuid_immutable": (0, 1)}
_STATUS_LINE = re.compile(r"^([a-z_]+) ([0-9]+)(?: (?:un)?locked)?$")

SERVICE_KEYS = (("LoadState", "load_state"), ("ActiveState", "active_state"),
                ("SubState", "sub_state"), ("UnitFileState", "unit_file_state"))


def parse_status(text):
    """({setting: int}, {counter: int}, [other names]) or ValueError for an unknown layout."""
    found, other = {}, []
    for line in textbytes.lines(text):
        if not line.strip(textbytes.SPACES):
            continue
        match = _STATUS_LINE.match(line.rstrip(textbytes.SPACES))
        if match is None:
            raise ValueError("a line of the status output is not a name and a number")
        name, value = match.group(1), int(match.group(2))
        if name in found or name in other:
            raise ValueError("%s is reported twice" % name)
        if name not in SETTINGS + COUNTERS:
            other.append(name)
            continue
        if name in _RANGE and value not in _RANGE[name]:
            raise ValueError("%s %d is not a known value" % (name, value))
        found[name] = value
    missing = [name for name in REQUIRED if name not in found]
    if missing:
        raise ValueError("the status output does not report %s" % ", ".join(missing))
    return (dict((k, found.get(k)) for k in SETTINGS),
            dict((k, found.get(k)) for k in COUNTERS), sorted(other))


def parse_loaded(text):
    """The loaded rules in the kernel's order, or ValueError. An empty output is not "no rules"."""
    lines = [line for line in textbytes.lines(text) if line.strip(textbytes.SPACES)]
    if not lines:
        raise ValueError("the rule listing is empty; the tool says so when no rule is loaded")
    if [line.strip(textbytes.SPACES) for line in lines] == ["No rules"]:
        return []
    out = []
    for position, line in enumerate(lines):
        record = sources.parse_rule_line(line)
        if record["kind"] not in (sources.RULE, sources.WATCH) and \
                record["parse_status"] == sources.NORMALIZED:
            raise ValueError("the rule listing holds a line that is not a rule")
        out.append(dict(record, position=position))
    return out


def parse_service(text):
    """The daemon's service state from the service manager's KEY=value lines, or ValueError."""
    found = {}
    for line in textbytes.lines(text):
        key, sep, value = line.partition("=")
        if sep and key not in found:
            found[key] = value.strip(textbytes.SPACES)
    if not found.get("LoadState") or not found.get("ActiveState"):
        raise ValueError("the service query did not report LoadState and ActiveState")
    return dict((name, found.get(key) or None) for key, name in SERVICE_KEYS)


# --- one canonical form for a declared and a loaded rule --------------------------------------

_FIELD = re.compile(r"^([A-Za-z0-9_]+)(!=|<=|>=|&=|=|<|>|&)(.*)$")
_IDENTITY = ("auid", "loginuid", "uid", "euid", "suid", "fsuid", "gid", "egid", "sgid", "fsgid",
             "obj_uid", "obj_gid", "sessionid")
_UNSET = ("unset", "4294967295", "-1")
_NUMBER = re.compile(r"^[0-9]+$")
_PERMISSION_ORDER = "rwxa"


def _permissions(value):
    return "".join(c for c in _PERMISSION_ORDER if c in value)


def _path(value):
    return value.rstrip("/") or "/"


def _field(text):
    """(canonical text, certain) of one field. certain: this spelling has no other form here."""
    if text.startswith("compare:"):
        return text, True
    match = _FIELD.match(text)
    if match is None:
        return text, False
    name, operator, value = match.groups()
    if name == "loginuid":
        name = "auid"
    certain = False
    if name in _IDENTITY:
        value = "-1" if value in _UNSET else value
        certain = value == "-1" or bool(_NUMBER.match(value))
    elif name in ("pid", "ppid"):
        certain = bool(_NUMBER.match(value))
    elif name in ("a0", "a1", "a2", "a3"):
        try:
            value, certain = "0x%x" % int(value.encode("ascii"), 0), True
        except ValueError:
            certain = False
    elif name == "arch":
        certain = value in ("b32", "b64")
    elif name == "perm":
        value, certain = _permissions(value), True
    elif name in ("path", "dir"):
        value, certain = _path(value), value.startswith("/")
    elif name == "exe":
        certain = value.startswith("/")
    elif name == "msgtype":
        certain = bool(re.match(r"^[A-Z][A-Z0-9_]*$", value))
    elif name == "exit":
        certain = bool(re.match(r"^-E[A-Z0-9]+$", value))
    elif name == "success":
        certain = value in ("0", "1")
    return name + operator + value, certain


def canonical(record):
    """(filter list, comparable tuple, certain) for one rule or watch record."""
    keys = tuple(record["keys"])
    if record["kind"] == sources.WATCH:
        return ("exit", ("WATCH", _path(record["watch_path"] or ""),
                         _permissions(record["permissions"] or _PERMISSION_ORDER), keys), True)
    fields, certain = [], True
    for text in record["fields"]:
        if text.startswith("key="):
            continue
        value, sure = _field(text)
        fields.append(value)
        certain = certain and sure
    calls = set()
    for text in record["syscalls"]:
        calls.update(c for c in text.split(",") if c)
    if any(_NUMBER.match(c) for c in calls):
        certain = False
    if record["list"] == "exit" and not calls:
        calls = set(["all"])
    named = dict(f.split("=", 1) for f in fields if f.startswith(("path=", "dir=", "perm=")))
    if record["list"] == "exit" and record["action"] == "always" and calls == set(["all"]) and \
            len(fields) == 2 and "perm" in named and len(named) == 2:
        # The kernel's listing shows such a rule as a watch.
        return ("exit", ("WATCH", named.get("path") or named.get("dir"), named["perm"], keys),
                certain)
    return (record["list"], ("RULE", record["action"], tuple(sorted(calls)), tuple(fields), keys),
            certain)


def _declared_order(records):
    """{filter list: [(comparable, certain, record)]} as loading the file from the top leaves it,
    or ValueError when the file holds a step this view does not reproduce."""
    lists = {}
    for record in records:
        if record["parse_status"] != sources.NORMALIZED:
            raise ValueError("a declared line could not be parsed")
        if record["kind"] == sources.CONTROL:
            if record["control"] == "delete_all_rules":
                lists = {}
            elif record["control"] == "delete_rules_with_key":
                raise ValueError("the declared rules delete rules by key")
            continue
        if record["operation"] in ("DELETE", "DELETE_WATCH"):
            raise ValueError("the declared rules delete a rule")
        which, value, certain = canonical(record)
        held = lists.setdefault(which, [])
        if any(value == other[0] for other in held):
            continue                         # the kernel refuses a rule it already holds
        held.insert(0 if record["operation"] == "PREPEND" else len(held),
                    (value, certain, record))
    return lists


def compare(declared, loaded):
    """DERIVED: the declared rules of one file against the loaded ones.

    {"result", "basis", "declared_only", "loaded_only", "order_differs"}; the two lists hold the
    normalized text of the rules found on one side only."""
    out = {"result": NOT_ESTABLISHED, "basis": None, "declared_only": [], "loaded_only": [],
           "order_differs": False}
    try:
        want = _declared_order(declared)
    except ValueError as exc:
        return dict(out, basis="%s, so the loaded result is not predicted" % exc)
    have = {}
    for record in loaded:
        if record["parse_status"] != sources.NORMALIZED:
            return dict(out, basis="a loaded rule could not be parsed")
        which, value, certain = canonical(record)
        have.setdefault(which, []).append((value, certain, record))
    if not any(want.values()) and not any(have.values()):
        return dict(out, result=NO_RULES, basis="no rule is declared and none is loaded")
    unsure = False
    for which in sorted(set(want) | set(have)):
        a, b = want.get(which, []), have.get(which, [])
        in_a, in_b = set(x[0] for x in a), set(x[0] for x in b)
        only_a, only_b = [x for x in a if x[0] not in in_b], [x for x in b if x[0] not in in_a]
        out["declared_only"].extend(x[2]["normalized"] for x in only_a)
        out["loaded_only"].extend(x[2]["normalized"] for x in only_b)
        # One rule spelled two ways leaves one entry on each side. Only then is it unsure.
        if only_a and only_b and not all(x[1] for x in only_a + only_b):
            unsure = True
        if not only_a and not only_b and [x[0] for x in a] != [x[0] for x in b]:
            out["order_differs"] = True
    if unsure:
        return dict(out, basis="a rule that did not match uses a form that can be written in more "
                    "than one way")
    if out["declared_only"] or out["loaded_only"] or out["order_differs"]:
        return dict(out, result=DIFFERS, basis="compared per filter list, in order, in one "
                    "canonical form")
    return dict(out, result=SAME, basis="compared per filter list, in order, in one canonical form")
