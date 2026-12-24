# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Pure parsers for the declared audit configuration: daemon settings and rule lines.
# Implements: REC-002, REC-003, SCOPE-045, D-34
#
# No I/O: text in, records out. Rule normalization keeps meaning (owner correction C-4): rule
# order, never/exclude rules, field order, action and list and keys are all kept; only
# whitespace and spellings that are documented to be the same rule are made one form:
#
#   - runs of blanks between tokens become one space;
#   - a short option with its argument attached (`-Fpath=/x`) is split (`-F path=/x`), and a
#     long option written `--opt=value` is written `--opt value` (getopt reads both the same);
#   - the action/list pair of -a, -A and -d is written action first (`always,exit`), because
#     the loader's syntax accepts the pair in either order.
#
# Nothing else is rewritten. A line this module cannot read with certainty is kept verbatim
# with a parse status - MALFORMED (the syntax is not one this table knows) or UNNORMALIZED
# (a quote, a carriage return or an undecodable byte, where a rewrite could change meaning) -
# and is never dropped and never counted as equal to anything.
#
# meta:type="parser"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Declared audit configuration: pure parsing."""
import re

from .. import textbytes

# Method tables (contract section 6.3). A change to either table bumps its version here and the
# section's parser version in audit.PARSER_VERSIONS, so a changed reading is a method change
# and never drift.
RULE_NORMALIZATION_TABLE = "1"
CONF_KEY_TABLE = "1"
LOAD_ORDER_RULE = "1"

NORMALIZED = "NORMALIZED"
UNNORMALIZED = "UNNORMALIZED"
MALFORMED = "MALFORMED"

# Rule kinds.
RULE = "RULE"                       # -a / -A / -d: a syscall, task, user, exclude ... rule
WATCH = "WATCH"                     # -w / -W: a file or directory watch
CONTROL = "CONTROL"                 # a setting of the subsystem, not a filter rule
UNKNOWN = "UNKNOWN"                 # a line this table cannot classify (always MALFORMED)

ACTIONS = ("always", "never")
LISTS = ("task", "entry", "exit", "user", "exclude", "filesystem", "io_uring")
OPERATIONS = {"-a": "APPEND", "-A": "PREPEND", "-d": "DELETE",
              "-w": "WATCH", "-W": "DELETE_WATCH"}

# Short options that take an argument, and those that do not.
_WITH_ARGUMENT = ("-a", "-A", "-d", "-w", "-W", "-p", "-k", "-F", "-S", "-C",
                  "-b", "-f", "-e", "-r", "-R", "-m")
_FLAGS = ("-D", "-c", "-i", "-l", "-s", "-v", "-h", "-q", "-t")
_LONG_WITH_ARGUMENT = ("--backlog_wait_time", "--signal")
_LONG_FLAGS = ("--loginuid-immutable", "--reset-lost", "--reset_backlog_wait_time_actual")

# Control options: what the subsystem does, recorded as DECLARED settings (never ACTIVE).
CONTROLS = {
    "-D": "delete_all_rules", "-b": "backlog_limit", "-f": "failure_mode",
    "-e": "enabled", "-r": "rate_limit", "--backlog_wait_time": "backlog_wait_time",
    "--loginuid-immutable": "loginuid_immutable", "-c": "continue_on_error",
    "-i": "ignore_errors", "--reset-lost": "reset_lost",
    "--reset_backlog_wait_time_actual": "reset_backlog_wait_time_actual",
}
_NUMERIC_CONTROLS = ("-b", "-f", "-e", "-r", "--backlog_wait_time")
_RANGED = {"-e": (0, 1, 2), "-f": (0, 1, 2)}

# A field comparison: name, operator, value. Longest operators first.
_FIELD = re.compile(r"^([A-Za-z0-9_]+)(!=|<=|>=|&=|=|<|>|&)(.*)$")
_PERMISSIONS = re.compile(r"^[rwxa]+$")
_NUMBER = re.compile(r"^[0-9]+$")
_UINT32_MAX = 4294967295

# --- daemon configuration (key = value) ----------------------------------------------------
# The settings that decide where records go and what happens when space or the disk runs out.
# Their values are STATE. Any other key is recorded by name only (its value can carry an
# address, an account or a node name, and it does not decide this section's questions).
DAEMON_KEYS = (
    "log_file", "log_format", "log_group", "write_logs", "flush", "freq", "num_logs",
    "max_log_file", "max_log_file_action", "space_left", "space_left_action",
    "admin_space_left", "admin_space_left_action", "disk_full_action", "disk_error_action",
    "local_events", "name_format", "overflow_action", "q_depth", "priority_boost",
    "max_restarts", "plugin_dir", "end_of_event_timeout",
)


def has_undecodable(text):
    """True when the text carries bytes that were not UTF-8 (surrogateescape)."""
    return any(u"\udc80" <= ch <= u"\udcff" for ch in text)


def printable(text):
    """The text with every undecodable byte written as \\xNN: deterministic, JSON-safe."""
    if not has_undecodable(text):
        return text
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def _lines(text):
    """(number, line) for each line, without its newline; a CR stays in the line."""
    return [(n, line) for n, line in enumerate(text.split("\n"), 1)]


def _comment_or_blank(line):
    stripped = line.strip(" \t")
    return not stripped or stripped.startswith("#")


def parse_daemon_conf(text):
    """([setting], [malformed]) from the daemon configuration text.

    setting = {"line", "key", "value", "recognized", "occurrence"}; the value is None for
    an unrecognized key (name only). malformed = {"line", "text", "note"}. Order is file order;
    a repeated key is kept every time with its occurrence number, and nothing is defaulted.
    """
    settings, malformed, seen = [], [], {}
    for number, line in _lines(text):
        if _comment_or_blank(line):
            continue
        if has_undecodable(line) or "\r" in line:
            malformed.append({"line": number, "text": printable(line),
                              "note": "undecodable byte or carriage return"})
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(" \t"), value.strip(" \t")
        if not sep or not key or not re.match(r"^[A-Za-z0-9_]+$", key):
            malformed.append({"line": number, "text": line,
                              "note": "not a key = value line"})
            continue
        seen[key] = seen.get(key, 0) + 1
        recognized = key in DAEMON_KEYS
        settings.append({"line": number, "key": key,
                         "value": value if recognized else None,
                         "recognized": recognized, "occurrence": seen[key]})
    return settings, malformed


# --- rule lines ------------------------------------------------------------------------------

def _split_option(token):
    """(option, attached argument or None) for one token that starts with '-'."""
    if token.startswith("--"):
        name, sep, value = token.partition("=")
        return name, (value if sep else None)
    if len(token) > 2 and token[:2] in _WITH_ARGUMENT:
        return token[:2], token[2:]
    return token, None


def _tokens(words):
    """[(option, argument or None)] or raises ValueError with a note."""
    out, i = [], 0
    while i < len(words):
        word = words[i]
        if not word.startswith("-") or word in ("-", "--"):
            raise ValueError("unexpected word %r where an option was expected" % word)
        option, attached = _split_option(word)
        if option in _WITH_ARGUMENT or option in _LONG_WITH_ARGUMENT:
            if attached is not None:
                if attached == "":
                    raise ValueError("option %s has an empty argument" % option)
                out.append((option, attached))
            elif i + 1 < len(words):
                out.append((option, words[i + 1]))
                i += 1
            else:
                raise ValueError("option %s has no argument" % option)
        elif option in _FLAGS or option in _LONG_FLAGS:
            if attached is not None:
                raise ValueError("option %s takes no argument" % option)
            out.append((option, None))
        else:
            raise ValueError("unknown option %s" % option)
        i += 1
    return out


def _empty_rule():
    return {"kind": UNKNOWN, "operation": None, "action": None, "list": None,
            "fields": [], "syscalls": [], "keys": [], "watch_path": None,
            "permissions": None, "control": None, "value": None, "exclusion": False}


def _kept(record, raw, status, note):
    record.update({"parse_status": status, "parse_note": note,
                   "normalized": printable(raw), "raw": printable(raw)})
    return record


def parse_rule_line(line):
    """One non-blank, non-comment rule line -> a record.

    Keys: kind, operation, action, list, fields, syscalls, keys, watch_path, permissions,
    control, value, exclusion, parse_status, parse_note, normalized, raw. `normalized` is the
    canonical text for a NORMALIZED line and the verbatim line otherwise.
    """
    record = _empty_rule()
    if has_undecodable(line):
        return _kept(record, line, UNNORMALIZED, "undecodable byte")
    if "\r" in line:
        return _kept(record, line, UNNORMALIZED, "carriage return")
    if '"' in line or "'" in line:
        return _kept(record, line, UNNORMALIZED, "quote character: the loader's own "
                     "splitting is not reproduced")
    words = textbytes.words(line)
    try:
        tokens = _tokens(words)
    except ValueError as exc:
        return _kept(record, line, MALFORMED, str(exc))
    if not tokens:
        return _kept(record, line, MALFORMED, "no option")
    first, argument = tokens[0]
    canonical = []
    try:
        if first in ("-a", "-A", "-d"):
            record["kind"], record["operation"] = RULE, OPERATIONS[first]
            parts = (argument or "").split(",")
            if len(parts) != 2:
                raise ValueError("%s needs action,list" % first)
            if parts[0] in ACTIONS and parts[1] in LISTS:
                action, which = parts
            elif parts[1] in ACTIONS and parts[0] in LISTS:
                which, action = parts
            else:
                raise ValueError("%s %s is not an action and a list" % (first, argument))
            record["action"], record["list"] = action, which
            # An added rule that suppresses records; deleting such a rule is not one.
            record["exclusion"] = first != "-d" and (action == "never" or which == "exclude")
            canonical.append("%s %s,%s" % (first, action, which))
            rest = tokens[1:]
            allowed = ("-F", "-S", "-k", "-C")
        elif first in ("-w", "-W"):
            record["kind"], record["operation"] = WATCH, OPERATIONS[first]
            record["watch_path"] = argument
            canonical.append("%s %s" % (first, argument))
            rest = tokens[1:]
            allowed = ("-p", "-k")
        elif first in CONTROLS:
            record["kind"], record["control"] = CONTROL, CONTROLS[first]
            if first in _NUMERIC_CONTROLS:
                if not _NUMBER.match(argument or ""):
                    raise ValueError("%s needs a number" % first)
                value = int(argument)
                if value > _UINT32_MAX:
                    raise ValueError("%s %s is larger than the loader accepts" % (first,
                                                                                argument))
                if first in _RANGED and value not in _RANGED[first]:
                    raise ValueError("%s %s is outside %s" % (first, argument, _RANGED[first]))
                record["value"] = value
                canonical.append("%s %s" % (first, argument))
            else:
                record["value"] = True
                canonical.append(first)
            rest = tokens[1:]
            # -D may name a key: only the rules with that key are deleted.
            allowed = ("-k",) if first == "-D" else ()
        else:
            raise ValueError("%s is not a rule, watch or control option" % first)
        for option, value in rest:
            if option not in allowed:
                raise ValueError("option %s is not valid after %s" % (option, first))
            if option == "-F":
                match = _FIELD.match(value)
                if match is None or not match.group(3):
                    raise ValueError("field %r has no operator or value" % value)
                record["fields"].append(value)
                if match.group(1) == "key" and match.group(2) == "=":
                    record["keys"].append(match.group(3))
            elif option == "-S":
                record["syscalls"].append(value)
            elif option == "-k":
                record["keys"].append(value)
            elif option == "-C":
                record["fields"].append("compare:" + value)
            elif option == "-p":
                if not _PERMISSIONS.match(value):
                    raise ValueError("permissions %r are not a subset of rwxa" % value)
                record["permissions"] = value
            canonical.append("%s %s" % (option, value))
    except ValueError as exc:
        return _kept(_empty_rule(), line, MALFORMED, str(exc))
    if record["kind"] == CONTROL and first == "-D" and record["keys"]:
        record["control"] = "delete_rules_with_key"
    record.update({"parse_status": NORMALIZED, "parse_note": None,
                   "normalized": " ".join(canonical), "raw": line})
    return record


def parse_rules_text(text):
    """[(line number, record)] for every rule line of one rules file, in file order."""
    return [(number, parse_rule_line(line)) for number, line in _lines(text)
            if not _comment_or_blank(line)]


# --- load order -----------------------------------------------------------------------------
# EXTERNAL INFORMATION, read on Rocky Linux 9.7 (2026-12-20; other distributions to verify): the
# rule compiler lists the rules directory with `ls -1v` and keeps the names ending in ".rules".
# `ls` without -a skips names that start with a dot, and -v orders names as versions (GNU
# filevercmp). The rules are then concatenated in that order, comment and empty lines dropped;
# the last bare -D, the last -b and the last -f go first, the last -e goes last, and every other
# line keeps its place. That compiler also drops one trailing carriage return; this table does
# not assume it (a line with one stays UNNORMALIZED), because it is not verified elsewhere.

def _order(ch):
    if textbytes.digits(ch):
        return 0
    if ch.isalpha() and ord(ch) < 128:
        return ord(ch)
    if ch == "~":
        return -1
    return ord(ch) + 256


def _verrevcmp(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not textbytes.digits(a[i])) or \
                (j < len(b) and not textbytes.digits(b[j])):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and j < len(b) and textbytes.digits(a[i] + b[j]):
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and textbytes.digits(a[i]):
            return 1
        if j < len(b) and textbytes.digits(b[j]):
            return -1
        if first_diff:
            return first_diff
    return 0


def _suffix_start(name):
    """Where the file suffix (\\.[A-Za-z~][A-Za-z0-9~]*)*$ begins, or len(name)."""
    match, read_alpha = None, False
    for index, ch in enumerate(name):
        if read_alpha:
            read_alpha = False
            if not (ch.isalpha() and ord(ch) < 128) and ch != "~":
                match = None
        elif ch == ".":
            read_alpha = True
            if match is None:
                match = index
        elif not (ch.isalnum() and ord(ch) < 128) and ch != "~":
            match = None
    return len(name) if match is None else match


def filevercmp(a, b):
    """Negative, zero or positive, as GNU `ls -v` orders two non-hidden names."""
    if a == b:
        return 0
    a_end, b_end = _suffix_start(a), _suffix_start(b)
    if a_end == b_end and a[:a_end] == b[:b_end]:
        result = _verrevcmp(a, b)
    else:
        result = _verrevcmp(a[:a_end], b[:b_end])
    if result:
        return result
    return (a > b) - (a < b)


def _sorted_versions(names):
    """Insertion sort by filevercmp: the list is bounded and no key function is needed."""
    out = []
    for name in names:
        index = len(out)
        while index > 0 and filevercmp(out[index - 1], name) > 0:
            index -= 1
        out.insert(index, name)
    return out


def load_order(names):
    """(included, ignored) for the names in the rules directory.

    included: names in load order. ignored: [(name, reason)], sorted by name.
    """
    included, ignored = [], []
    for name in names:
        if name.startswith("."):
            ignored.append((name, "hidden name: not listed by the rule compiler"))
        elif not name.endswith(".rules"):
            ignored.append((name, "name does not end in .rules"))
        elif unpredictable(name):
            ignored.append((name, UNPREDICTABLE_NAME))
        else:
            included.append(name)
    return _sorted_versions(included), sorted(ignored)


# The compiler iterates over an unquoted command substitution, so a name with a blank or a
# pattern character is split or expanded, and what it then reads is not predicted here.
UNPREDICTABLE_NAME = ("UNPREDICTABLE_NAME: the rule compiler lists names unquoted, so this name "
                      "would be split or expanded; what it loads from it is not predicted")


def unpredictable(name):
    return any(ch in textbytes.SPACES + "*?[" for ch in name)


# --- derived views --------------------------------------------------------------------------

def declared_settings(records):
    """The last value of every control in the sequence, in the sequence's own order.

    DERIVED from the declared records; a NORMALIZED control only. Absent controls are absent.
    """
    out = {}
    for record in records:
        if record.get("kind") == CONTROL and record.get("parse_status") == NORMALIZED:
            out[record["control"]] = record["value"]
    return out


def compiled_sequence(records):
    """The normalized lines the rule compiler would write from the rules directory, in order.

    ISEDRAF's own reconstruction (EXTERNAL INFORMATION about the compiler, see above): it is
    a DERIVED view and the compiler is never run.
    """
    first = {"-D": None, "-b": None, "-f": None}
    last_e, rest = None, []
    for record in records:
        text = record.get("normalized") or ""
        head = text.split(" ", 1)[0]
        if record.get("kind") == CONTROL and record.get("parse_status") == NORMALIZED:
            if head == "-D" and record.get("control") == "delete_all_rules":
                first["-D"] = text
                continue
            if head in ("-b", "-f"):
                first[head] = text
                continue
            if head == "-e":
                last_e = text
                continue
        rest.append(text)
    out = [first[k] for k in ("-D", "-b", "-f") if first[k] is not None] + rest
    if last_e is not None:
        out.append(last_e)
    return out
