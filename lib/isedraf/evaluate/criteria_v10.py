# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Native criteria on the audit trail, sudo files, package sources and DNS (v0.10).
# Implements: D-111, D-125, D-135, EVAL-001, EVAL-004
#
# Nothing here reads the host: every function takes one committed section and answers from it.
# The contract is the one of evaluate/criteria.py. How much a host has to record is a matter of
# policy, so a gap gives MANUAL_REVIEW. FAIL is kept for what defeats a protection as recorded. A rule
# this version cannot read gives NOT_EVALUATED: it could be the one that decides.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Native criteria introduced in 0.10.0: blind spots of the audit trail, sources, names."""
import fnmatch

from ..status import COLLECTED
from . import criteria as base
from . import criteria_v09 as v09

NE = base.NE
MalformedEvidence = base.MalformedEvidence
LOG_007, LOG_008, LOG_009, LOG_010, LOG_011, LOG_012 = ("ISE-LOG-%03d" % n for n in range(7, 13))

P_LOADED = "/evidence/loaded_rules"
P_LOGINUID = base.P_ASETTINGS + "/<i>/loginuid_immutable"
P_RATE = base.P_ASETTINGS + "/<i>/rate_limit"
RULE_POINTERS = base._audit_pointers(base.P_ARULES, P_LOADED)
LOG_009_POINTERS = base._audit_pointers(base.P_ASTATUS, P_LOGINUID)
P_DECLARED = "/evidence/levels/declared/collection_status"
P_RULES = "/evidence/rules"
LOG_012_POINTERS = base._audit_pointers(P_DECLARED, P_RULES)
LOG_010_POINTERS = base._audit_pointers(base.P_ASTATUS, P_RATE, base.P_ARULES, P_LOADED)

ARCHITECTURES = ("b64", "b32")
KNOWN_ARCHITECTURES = ("arch=b64", "arch=b32")
EXECUTION_CALLS = ("execve", "execveat")
YES, PARTLY, NO = "YES", "PARTLY", "NO"
# (path, whether everything below it counts). Each one decides who may log in, who may act as
# root, or what the audit subsystem records.
SENSITIVE = (("/etc/passwd", False), ("/etc/group", False), ("/etc/shadow", False),
             ("/etc/gshadow", False), ("/etc/sudoers", False), ("/etc/sudoers.d", True),
             ("/etc/ssh/sshd_config", False), ("/etc/pam.d", True), ("/etc/audit", True))
RULES_NOTE = ("The rules the kernel held at the time of the run. Programs such as sudo and sshd write "
              "audit records of their own without any rule.")


def _rules(section, digests):
    """(rules, None, evidence) or (None, the NOT_EVALUATED result, evidence)."""
    gap, evidence = base._audit_source(section, digests, base.P_ARULES, "LOADED_RULES_",
                                       "the rules loaded in the kernel were not collected")
    if gap:
        return None, (NE, gap[0], gap[1] + ". " + RULES_NOTE, [], evidence), evidence
    rules = base.resolve(section, P_LOADED)
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise MalformedEvidence("the loaded audit rules are not a list of rules")
    evidence = evidence + [base._pointer(base.ARTIFACT_AUDITSYS, P_LOADED, digests)]
    unread = [r for r in rules if r.get("parse_status") != "NORMALIZED" or any(
        f.startswith("arch") and f not in KNOWN_ARCHITECTURES for f in r.get("fields") or [])]
    if unread:
        return None, (NE, "LOADED_RULE_NOT_READ", "%d loaded rule(s) have a form this version does not "
                      "read, and one of them could decide the answer. " % len(unread) + RULES_NOTE,
                      [], evidence), evidence
    for r in rules:
        if r.get("kind") not in ("RULE", "WATCH") or not all(
                isinstance(r.get(k), list) for k in ("fields", "syscalls")):
            raise MalformedEvidence("a loaded audit rule is not one its model defines")
    return rules, None, evidence


def _conditions(rule):
    """What limits a rule beside its architecture and its key."""
    return [f for f in rule["fields"] if not f.startswith(("arch=", "key="))]


def _permissions(rule):
    """The kinds of access a rule is for; one that names none is for all four."""
    named = [f[len("perm="):] for f in rule["fields"] if f.startswith("perm=")]
    return rule.get("permissions") or (named[-1] if named else "rwxa")


def _calls(rule):
    named = set(c for text in rule["syscalls"] for c in text.split(",") if c)
    return named or set(["all"])


def _architectures(rule):
    """The architectures a rule is for. A rule that names calls and no architecture is for the
    native one only; ISEDRAF supports 64-bit hosts."""
    given = [f[len("arch="):] for f in rule["fields"] if f.startswith("arch=")]
    if given:
        return tuple(a for a in ARCHITECTURES if a in given)
    return ARCHITECTURES if rule["kind"] == "WATCH" or _calls(rule) == set(["all"]) else ("b64",)


def _kernel_side(rules):
    """The rules that make the kernel itself write a record of a call or of a file."""
    return [r for r in rules if r["kind"] == "WATCH"
            or (r.get("action") == "always" and r.get("list") in ("exit", "io_uring"))]


def _suppressing(rules):
    return [r for r in rules if r.get("exclusion")]


def _defeated(rules):
    """Whether one rule stops the kernel from following the calls of every new process, so that
    no watch and no call rule can produce a record for it."""
    return any(r["kind"] == "RULE" and r.get("list") == "task" and r.get("action") == "never"
               and not r["syscalls"] and not _conditions(r) for r in rules)


def _texts(rules):
    return [r.get("normalized") for r in rules]


def ise_log_007(section, record, digests):
    rules, gap, evidence = _rules(section, digests)
    if gap:
        return gap
    recording = _kernel_side(rules)
    seen = [{"loaded_rules": len(rules), "recording_rules": len(recording)}]
    if not rules:
        return ("MANUAL_REVIEW", "NO_RULES_LOADED", "the kernel holds no audit rule: changes to files "
                "and calls of programs leave no audit record. Whether this host needs such records is "
                "a decision. " + RULES_NOTE, seen, evidence)
    if not recording:
        return ("MANUAL_REVIEW", "NO_RECORDING_RULE", "the kernel holds %d audit rule(s), and none of "
                "them records a file or a call. " % len(rules) + RULES_NOTE, seen, evidence)
    if _defeated(rules):
        return ("MANUAL_REVIEW", "RECORDING_RULES_DEFEATED", "the kernel holds %d recording rule(s), "
                "and the rule never,task keeps them from having an effect on new processes. "
                % len(recording) + RULES_NOTE, seen, evidence)
    return ("PASS", "RECORDING_RULES_LOADED", "the kernel holds %d rule(s) that record a file or a "
            "call. What they cover is not judged here. " % len(recording) + RULES_NOTE, seen, evidence)


def ise_log_008(section, record, digests):
    rules, gap, evidence = _rules(section, digests)
    if gap:
        return gap
    found = dict(((a, c), NO) for a in ARCHITECTURES for c in EXECUTION_CALLS)
    numbers = False
    for r in ([] if _defeated(rules) else _kernel_side(rules)):
        if (r["kind"] == "RULE" and r.get("list") != "exit") or "x" not in _permissions(r):
            continue
        calls = _calls(r)
        numbers = numbers or any(c.isdigit() for c in calls)
        for key in found:
            if key[0] in _architectures(r) and ("all" in calls or key[1] in calls):
                if r["kind"] == "RULE" and not _conditions(r):
                    found[key] = YES
                elif found[key] == NO:
                    found[key] = PARTLY
    hidden = _suppressing(rules)
    seen = [{"architecture": a, "call": c, "recorded": found[(a, c)]}
            for a in ARCHITECTURES for c in EXECUTION_CALLS]
    seen.append({"suppressing_rules": _texts(hidden)})
    words = set(found.values())
    if words == set([YES]) and not hidden:
        return ("PASS", "EXECUTION_RECORDED", "the loaded rules record every start of a program, for "
                "64-bit and 32-bit programs, without a condition. " + RULES_NOTE, seen, evidence)
    if numbers and words != set([YES]):
        return (NE, "CALL_NOT_NAMED", "a loaded rule names a call by number, and this version does not "
                "translate it. " + RULES_NOTE, seen, evidence)
    if words == set([NO]):
        return ("MANUAL_REVIEW", "EXECUTION_NOT_RECORDED", "no loaded rule records the start of a "
                "program. The absence of such records does not show that nothing ran; sudo records "
                "that a command was asked for, not that it ran. " + RULES_NOTE, seen, evidence)
    return ("MANUAL_REVIEW", "EXECUTION_PARTLY_RECORDED", "the loaded rules record the start of some "
            "programs only: an architecture or a call is missing, a rule has conditions, or another "
            "rule suppresses records. " + RULES_NOTE, seen, evidence)


def ise_log_009(section, record, digests):
    gap, evidence = base._audit_kernel(section, digests)
    if gap:
        return (NE, gap[0], gap[1] + ". " + base.AUDIT_NOTE, [], evidence)
    where = P_LOGINUID.replace("<i>", "0")
    value = base.resolve(section, where)
    evidence.append(base._pointer(base.ARTIFACT_AUDITSYS, where, digests))
    seen = [{"loginuid_immutable": value}]
    if value is None:
        return (NE, "LOGIN_IDENTITY_LOCK_NOT_REPORTED", "the audit tool of this host does not report "
                "whether the login identity is locked. " + base.AUDIT_NOTE, seen, evidence)
    if base._audit_number(section, where, (0, 1)) == 1:
        return ("PASS", "LOGIN_IDENTITY_LOCKED", "the login identity of a process cannot be changed "
                "once it is set. " + base.AUDIT_NOTE, seen, evidence)
    return ("MANUAL_REVIEW", "LOGIN_IDENTITY_NOT_LOCKED", "a process with the needed privilege can "
            "change the login identity that later audit records name. Some container and login "
            "services need that, so it is a decision. " + base.AUDIT_NOTE, seen, evidence)


def ise_log_010(section, record, digests):
    gap, evidence = base._audit_kernel(section, digests)
    if gap:
        return (NE, gap[0], gap[1] + ". " + base.AUDIT_NOTE, [], evidence)
    where = P_RATE.replace("<i>", "0")
    rate = base.resolve(section, where)
    if rate is not None:
        base._audit_number(section, where)
    evidence.append(base._pointer(base.ARTIFACT_AUDITSYS, where, digests))
    rules, gap, more = _rules(section, digests)
    evidence += [e for e in more if e not in evidence]
    if gap:
        return gap[:4] + (evidence,)
    hidden = _suppressing(rules)
    seen = [{"rate_limit": rate, "suppressing_rules": _texts(hidden)}]
    if _defeated(rules) and _kernel_side(rules):
        return ("FAIL", "RECORDING_RULES_DEFEATED", "the rule never,task stops the kernel from "
                "following new processes, so the %d recording rule(s) it also holds have no effect on "
                "them. " % len(_kernel_side(rules)) + RULES_NOTE, seen, evidence)
    if hidden or rate:
        return ("MANUAL_REVIEW", "RECORDS_SUPPRESSED", "%d loaded rule(s) keep records from being "
                "written%s. Whether each of them is intended needs a person. " % (
                    len(hidden), ", and the kernel drops records above %d in a second" % rate
                    if rate else "") + RULES_NOTE, seen, evidence)
    if rate is None:
        return (NE, "RATE_LIMIT_NOT_REPORTED", "no loaded rule suppresses records, and the audit tool "
                "of this host does not report the rate limit. " + RULES_NOTE, seen, evidence)
    return ("PASS", "NOTHING_SUPPRESSED", "no loaded rule suppresses records and no rate limit is set. "
            + RULES_NOTE, seen, evidence)


def _covers(rule, path, below):
    """YES, PARTLY or NO: whether a rule records every change of `path`, seen alone."""
    conditions, calls = _conditions(rule), _calls(rule)
    if rule["kind"] == "WATCH":
        exact = above = (rule.get("watch_path") or "").rstrip("/") or "/"
        conditions = []
    else:
        named = dict(f.split("=", 1) for f in conditions if f.startswith(("path=", "dir=")))
        exact = None if below else named.get("path")
        above = (named["dir"].rstrip("/") or "/") if "dir" in named else None
        conditions = [f for f in conditions if not f.startswith(("path=", "dir=", "perm="))]
        if exact is None and above is None:
            return NO
    inside = above is not None and (path == above or path.startswith(above.rstrip("/") + "/"))
    if path != exact and not inside:
        return NO
    wanted = set("wa") & set(_permissions(rule))
    if not wanted:
        return NO
    whole = wanted == set("wa") and not conditions and calls == set(["all"])
    return YES if whole else PARTLY


def ise_log_011(section, record, digests):
    rules, gap, evidence = _rules(section, digests)
    if gap:
        return gap
    hidden, seen = _suppressing(rules), []
    recording = [] if _defeated(rules) else [
        r for r in _kernel_side(rules) if r["kind"] == "WATCH" or r.get("list") == "exit"]
    for path, below in SENSITIVE:
        answers = [(_covers(r, path, below), r) for r in recording]
        whole = set(a for word, r in answers if word == YES for a in _architectures(r))
        state = NO
        if whole == set(ARCHITECTURES):
            state = YES
        elif any(word != NO for word, _r in answers):
            state = PARTLY
        seen.append({"path": path, "changes_recorded": state})
    words = set(s["changes_recorded"] for s in seen)
    counts = "%d of %d" % (len([s for s in seen if s["changes_recorded"] == YES]), len(SENSITIVE))
    seen.append({"suppressing_rules": _texts(hidden)})
    if words == set([YES]) and not hidden:
        return ("PASS", "CHANGES_RECORDED", "the loaded rules record changes to all %d files and "
                "directories this criterion names. A record says that a file changed, not what changed "
                "in it. " % len(SENSITIVE) + RULES_NOTE, seen, evidence)
    if words == set([NO]):
        return ("MANUAL_REVIEW", "CHANGES_NOT_RECORDED", "no loaded rule records a change to the "
                "account, sudo, SSH, PAM or audit files. A new account made by editing a file would "
                "leave no audit record. " + RULES_NOTE, seen, evidence)
    return ("MANUAL_REVIEW", "CHANGES_PARTLY_RECORDED", "the loaded rules record every change for %s "
            "of the files and directories this criterion names%s. " % (
                counts, ", and other rules suppress records" if hidden else "") + RULES_NOTE,
            seen, evidence)


# --- ISE-LOG-012: the same rule declared twice -------------------------------------------

DECLARED_NOTE = "The declared rules on disk only; the kernel's own rules are other criteria."


def _same(rule):
    """What the kernel compares: the rule without the choice of the first or the last place."""
    words = (rule.get("normalized") or "").split(" ", 1)
    return " ".join(["-a" if words[0] == "-A" else words[0]] + words[1:])


def ise_log_012(section, record, digests):
    gap, evidence = base._audit_section(section, digests)
    if gap and gap[0] != "LEVEL_NOT_RECORDED":           # the declared level is what is read here
        return (NE, gap[0], gap[1] + ". " + DECLARED_NOTE, [], evidence)
    status, rules = base.resolve(section, P_DECLARED), base.resolve(section, P_RULES)
    if status not in base.STATUSES or not isinstance(rules, list) or not all(
            isinstance(r, dict) for r in rules):
        raise MalformedEvidence("the declared audit rules are not ones their model defines")
    evidence += [base._pointer(base.ARTIFACT_AUDITSYS, p, digests) for p in (P_DECLARED, P_RULES)]
    # The files of the rules directory are the source; the compiled file repeats them.
    chosen = [r for r in rules if r.get("set") == "rules.d"] or rules
    first, seen, added = {}, [], 0
    for r in chosen:
        if r.get("control") == "delete_all_rules" and r.get("set") != "rules.d":
            first = {}
        if r.get("operation") not in ("APPEND", "PREPEND", "WATCH"):
            continue
        added += 1
        at = "%s:%s" % (r.get("file"), r.get("line"))
        if _same(r) in first:
            seen.append({"rule": r.get("normalized"), "first": first[_same(r)], "again": at})
        else:
            first[_same(r)] = at
    ignored = any(r.get("control") in ("ignore_errors", "continue_on_error") for r in chosen)
    if seen:
        return ("MANUAL_REVIEW", "DUPLICATE_RULES", "%d declared audit rule(s) repeat an earlier one. "
                "The kernel refuses a rule it already holds, and %s. " % (
                    len(seen), "the declared rules tell the loader to go on, so such an error is easily "
                    "overlooked" if ignored else "the loader can stop there and leave the rules after it "
                    "out") + DECLARED_NOTE, seen, evidence)
    if status != COLLECTED:
        return (NE, "DECLARED_RULES_" + status, "the declared audit rules are %s, so a repeated rule "
                "could be missing from what was read. " % status + DECLARED_NOTE, [], evidence)
    if any(r.get("parse_status") != "NORMALIZED" for r in chosen):
        return (NE, "DECLARED_RULE_NOT_READ", "a declared line has a form this version does not read. "
                + DECLARED_NOTE, [], evidence)
    if not added:
        return ("NOT_APPLICABLE", "NO_RULES_DECLARED", "no audit rule is declared on disk. "
                + DECLARED_NOTE, [], evidence)
    return ("PASS", "NO_DUPLICATE_RULES", "none of the %d declared audit rules repeats another one word "
            "for word. " % added + DECLARED_NOTE, [], evidence)


# --- what the audit daemon does with its space, and whether the journal is kept -------------------
LOG_013, LOG_014, LOG_015, PRIV_005 = "ISE-LOG-013", "ISE-LOG-014", "ISE-LOG-015", "ISE-PRIV-005"
SPACE_KEYS = ("space_left_action", "admin_space_left_action", "disk_error_action")
OLD_KEYS = ("max_log_file_action", "num_logs")
P_JOURNAL = "/evidence/journal"
LOG_015_POINTERS = base._audit_pointers(P_JOURNAL)
STAYS_QUIET = ("IGNORE",)
TELLS_OR_ACTS = ("SYSLOG", "EMAIL", "EXEC", "ROTATE", "SUSPEND", "SINGLE", "HALT")
DAEMON_NOTE = "The declared settings only; whether the running daemon uses them is not evaluated."


def _daemon(section, digests, keys):
    """({key: value or None}, None, evidence) or (None, (code, words), evidence)."""
    gap, evidence = base._audit_section(section, digests)
    if gap and gap[0] != "LEVEL_NOT_RECORDED":          # the declared level is what is read here
        return None, (gap[0], gap[1]), evidence
    files, settings = (base.resolve(section, p) for p in (v09.P_AFILES, v09.P_ADAEMON))
    broken = base.resolve(section, v09.P_AMALFORMED)
    if not all(isinstance(x, list) for x in (files, settings, broken)) or not all(
            isinstance(x, dict) for x in files + settings):
        raise MalformedEvidence("the audit files or settings are not lists of objects")
    ours = [(i, f) for i, f in enumerate(files) if f.get("path") == v09.DAEMON_FILE]
    if len(ours) != 1:
        return None, ("DAEMON_CONFIGURATION_NOT_READ", "%s was not read" % v09.DAEMON_FILE), evidence
    (at, entry), = ours
    evidence += [base._pointer(base.ARTIFACT_AUDITSYS, "%s/%d/%s" % (v09.P_AFILES, at, f), digests)
                 for f in ("path", "status")]
    evidence.append(base._pointer(base.ARTIFACT_AUDITSYS, v09.P_AMALFORMED, digests))
    if entry.get("status") != COLLECTED:
        return None, ("DAEMON_CONFIGURATION_" + str(entry.get("status")), "%s is %s"
                      % (v09.DAEMON_FILE, entry.get("status"))), evidence
    if broken:
        return None, ("DAEMON_CONFIGURATION_MALFORMED", "a line of %s could not be read"
                      % v09.DAEMON_FILE), evidence
    found = {}
    for key in keys:
        mine = [(i, s) for i, s in enumerate(settings) if s.get("key") == key]
        for i, _s in mine:
            evidence += [base._pointer(base.ARTIFACT_AUDITSYS, "%s/%d/%s" % (v09.P_ADAEMON, i, f),
                                       digests) for f in ("key", "value")]
        if len(mine) > 1:
            return None, ("SETTING_DECLARED_TWICE", "%s declares %s more than once"
                          % (v09.DAEMON_FILE, key)), evidence
        found[key] = str(mine[0][1].get("value") or "") if mine else None
    return found, None, evidence


def _action(value):
    return (value or "").split()[0].upper() if (value or "").split() else None


def ise_log_013(section, record, digests):
    found, gap, evidence = _daemon(section, digests, SPACE_KEYS)
    if gap:
        return (NE, gap[0], gap[1] + ". " + DAEMON_NOTE, [], evidence)
    seen = [dict((k, found[k] if found[k] is not None else "not set") for k in SPACE_KEYS)]
    actions = dict((k, _action(v)) for k, v in found.items())
    quiet = [k for k in SPACE_KEYS if actions[k] in STAYS_QUIET]
    if quiet:
        return ("FAIL", "WARNING_IGNORED", "%s set to ignore: the daemon does nothing when the log "
                "disk runs low or fails, and records can be lost before anyone knows. "
                % " and ".join(quiet) + DAEMON_NOTE, seen, evidence)
    unknown = [k for k in SPACE_KEYS if actions[k] is not None and actions[k] not in TELLS_OR_ACTS]
    if unknown:
        return (NE, "ACTION_NOT_KNOWN", "%s has a value this criterion does not know. "
                % " and ".join(unknown) + DAEMON_NOTE, seen, evidence)
    unset = [k for k in SPACE_KEYS if actions[k] is None]
    if unset:
        return ("MANUAL_REVIEW", "ACTION_NOT_SET", "%s not set, so the default of the installed "
                "version applies; the evidence does not hold it. " % " and ".join(unset)
                + DAEMON_NOTE, seen, evidence)
    return ("PASS", "WARNING_OR_ACTION_SET", "the daemon reports or acts when the log disk is getting "
            "full, is almost full, or fails. " + DAEMON_NOTE, seen, evidence)


def ise_log_014(section, record, digests):
    found, gap, evidence = _daemon(section, digests, OLD_KEYS)
    if gap:
        return (NE, gap[0], gap[1] + ". " + DAEMON_NOTE, [], evidence)
    seen = [dict((k, found[k] if found[k] is not None else "not set") for k in OLD_KEYS)]
    action, kept = _action(found["max_log_file_action"]), found["num_logs"]
    if action is None:
        return ("MANUAL_REVIEW", "ACTION_NOT_SET", "max_log_file_action is not set, so the default of "
                "the installed version applies; the evidence does not hold it. " + DAEMON_NOTE, seen,
                evidence)
    if action == "KEEP_LOGS":
        return ("PASS", "OLD_LOGS_KEPT", "a full log file is closed and kept; the daemon deletes no "
                "record. The disk has to be watched. " + DAEMON_NOTE, seen, evidence)
    if action == "ROTATE":
        if kept is not None and not kept.isdigit():
            return (NE, "NUMBER_NOT_READ", "num_logs is not a number. " + DAEMON_NOTE, seen, evidence)
        if kept is not None and int(kept) < 2:
            return ("MANUAL_REVIEW", "ROTATION_HAS_NO_EFFECT", "max_log_file_action is rotate and "
                    "num_logs is below 2, so the daemon does not rotate and one file grows. "
                    + DAEMON_NOTE, seen, evidence)
        return ("MANUAL_REVIEW", "OLDEST_LOGS_DELETED", "the daemon keeps %s log files and then deletes "
                "the oldest. Whether that covers the time this host has to keep records, or they are "
                "copied elsewhere first, needs a person. "
                % (kept if kept is not None else "a default number of") + DAEMON_NOTE, seen, evidence)
    if action in ("IGNORE", "SYSLOG", "SUSPEND"):
        return ("MANUAL_REVIEW", "SIZE_LIMIT_NOT_USED_TO_ROTATE", "max_log_file_action is %s: at the "
                "size limit the daemon %s. " % (action.lower(), "stops writing records"
                                                if action == "SUSPEND" else "goes on in the same file")
                + DAEMON_NOTE, seen, evidence)
    return (NE, "ACTION_NOT_KNOWN", "max_log_file_action has a value this criterion does not know. "
            + DAEMON_NOTE, seen, evidence)


def ise_log_015(section, record, digests):
    note = "From the journal's configuration and its directory; no journal entry was read."
    gap, evidence = base._audit_section(section, digests)
    if gap and gap[0] != "LEVEL_NOT_RECORDED":
        return (NE, gap[0], gap[1] + ". " + note, [], evidence)
    journal = section["evidence"].get("journal")
    if journal is None:
        return (NE, "JOURNAL_NOT_RECORDED", "this run did not collect the journal's configuration. "
                + note, [], evidence)
    if not isinstance(journal, dict) or journal.get("persistence") not in (
            "PERSISTENT", "VOLATILE", "NOT_STORED", "NOT_ESTABLISHED"):
        raise MalformedEvidence("the journal's persistence is not one its model defines")
    evidence = evidence + [base._pointer(base.ARTIFACT_AUDITSYS, P_JOURNAL, digests)]
    word, basis = journal["persistence"], str(journal.get("basis"))
    seen = [{"persistence": word}]                # the basis is in the reason
    if word == "PERSISTENT":
        return ("PASS", "JOURNAL_KEPT", "the system journal is kept over a restart (%s). " % basis
                + note, seen, evidence)
    if word == "NOT_ESTABLISHED":
        return (NE, "JOURNAL_PERSISTENCE_NOT_ESTABLISHED", basis + ". " + note, seen, evidence)
    return ("MANUAL_REVIEW", "JOURNAL_LOST_AT_RESTART" if word == "VOLATILE" else "JOURNAL_NOT_STORED",
            "%s. A log daemon may keep the same messages in files; whether one does is not evaluated. "
            % basis + note, seen, evidence)


# --- who can change the sudo policy -----------------------------------------------------------------
P_SUDO_FILES = "/evidence/provenance/files"
PRIV_005_POINTERS = base._SUDO_COMMON + ((base.ARTIFACT_SUDO, P_SUDO_FILES),)
FILE_NOTE = "Owner and mode of each file read; access lists and the directories above are not evaluated."


def _writers(uid, gid, mode_octal):
    """Who other than root may change a file, in words; [] when nobody."""
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (uid, gid)):
        raise MalformedEvidence("a file has no numeric owner or group")
    try:
        mode = int(mode_octal, 8)
    except (TypeError, ValueError):
        raise MalformedEvidence("a file has no octal mode")
    return (["owner uid %d" % uid] if uid != 0 else []) \
        + (["group gid %d" % gid] if mode & 0o020 and gid != 0 else []) \
        + (["every user"] if mode & 0o002 else [])


def ise_priv_005(section, record, digests):
    records, gap, evidence = base._sudo_policy(section, digests)
    if gap:
        return (NE, gap[0], gap[1] + ". " + FILE_NOTE, [], evidence)
    files = section["evidence"]["provenance"].get("files")
    if files is None:
        return (NE, "FILE_METADATA_NOT_RECORDED", "this run holds no owner and mode of the policy files. "
                + FILE_NOTE, [], evidence)
    if not isinstance(files, list) or not all(isinstance(f, dict) for f in files):
        raise MalformedEvidence("the sudo policy files are not a list of objects")
    evidence = evidence + [base._pointer(base.ARTIFACT_SUDO, P_SUDO_FILES, digests)]
    unseen = [f for f in files if f.get("exists") is not True or f.get("is_symlink")]
    seen = []
    for f in files:
        if f not in unseen:
            who = _writers(f.get("uid"), f.get("gid"), f.get("mode_octal"))
            if who:
                seen.append({"file": f.get("requested_path"), "mode": f.get("mode_octal"),
                             "changed_by": ", ".join(who)})
    if seen:
        return ("FAIL", "POLICY_FILE_NOT_PROTECTED", "%d sudo policy file(s) can be changed by an "
                "account other than root, and whoever changes one can become root. " % len(seen)
                + FILE_NOTE, seen, evidence)
    if unseen or not files:
        return (NE, "FILE_METADATA_INCOMPLETE", "the owner and mode of %d policy file(s) were not "
                "observed. " % (len(unseen) or 1) + FILE_NOTE, [], evidence)
    return ("PASS", "POLICY_FILES_PROTECTED", "only root can change the %d sudo policy file(s) that were "
            "read. " % len(files) + FILE_NOTE, [], evidence)


# --- where software comes from, and who answers for a name -----------------------------------------
SW_001, NET_001, NET_002 = "ISE-SW-001", "ISE-NET-001", "ISE-NET-002"
ARTIFACT_INVENTORY = "sections/inventory.json"
P_SUB = "/evidence/subdomains"
P_OS, P_SOFTWARE, P_DNS = P_SUB + "/platform/data/id", P_SUB + "/software", P_SUB + "/dns"


def _inventory_pointers(*pointers):
    return (("manifest.json", "/manifest_core/auxiliary_artifacts/sections~1inventory.json"),) + tuple(
        (ARTIFACT_INVENTORY, p) for p in pointers)


SW_001_POINTERS = _inventory_pointers(P_OS, P_SOFTWARE + "/collection_status",
                                      P_SOFTWARE + "/data/sources")
NET_001_POINTERS = _inventory_pointers(P_DNS + "/data/servers", P_DNS + "/data/resolver",
                                       P_DNS + "/data/settings")
NET_002_POINTERS = _inventory_pointers(P_DNS + "/data/files")
# The hosts each distribution publishes its own packages from. A pattern names one host or a
# country's mirror of it, never a whole domain: some domains also carry personal repositories.
DISTRIBUTION_HOSTS = {
    "debian": ("deb.debian.org", "security.debian.org", "ftp.debian.org", "ftp.*.debian.org"),
    "ubuntu": ("archive.ubuntu.com", "*.archive.ubuntu.com", "security.ubuntu.com",
               "ports.ubuntu.com", "old-releases.ubuntu.com", "esm.ubuntu.com"),
    "rocky": ("mirrors.rockylinux.org", "dl.rockylinux.org"),
    "almalinux": ("mirrors.almalinux.org", "repo.almalinux.org", "vault.almalinux.org"),
    "centos": ("mirrors.centos.org", "mirrorlist.centos.org", "mirror.centos.org",
               "vault.centos.org", "mirror.stream.centos.org"),
    "fedora": ("mirrors.fedoraproject.org", "dl.fedoraproject.org"),
    "rhel": ("cdn.redhat.com",),
}
SOURCE_NOTE = ("The configured sources only. A name match does not show who answered, and packages "
               "installed by hand or from a source removed since then are not judged.")
DNS_NOTE = ("The settings of this host only; no name was asked for. Whether an answer was false cannot "
            "be seen from them.")


def _inventory(section, digests, name):
    """(subdomain, None, evidence) or (None, (code, words), evidence)."""
    status, evidence = v09._envelope(section, "inventory", ARTIFACT_INVENTORY, digests)
    if section.get("evidence") is None:
        return None, ("SECTION_" + status, "the inventory section is %s and holds no evidence"
                      % status), evidence
    sub = base.resolve(section, P_SUB).get(name)
    if sub is None:
        return None, ("NOT_IN_RUN", "this run was made by a version that did not collect it; a new "
                      "audit is needed"), evidence
    if not isinstance(sub, dict) or not isinstance(sub.get("data"), dict):
        raise MalformedEvidence("the inventory has no data for %s" % name)
    return sub, None, evidence


def ise_sw_001(section, record, digests):
    sub, gap, evidence = _inventory(section, digests, "software")
    if gap:
        return (NE, gap[0], gap[1] + ". " + SOURCE_NOTE, [], evidence)
    sources = sub["data"].get("sources")
    evidence = evidence + [base._pointer(ARTIFACT_INVENTORY, P_SOFTWARE + "/collection_status", digests)]
    if sources is None:
        return (NE, "SOURCES_NOT_READ", "the package sources were not read completely: %s. "
                % (sub.get("reason") or "no reason recorded") + SOURCE_NOTE, [], evidence)
    if not isinstance(sources, list) or not all(isinstance(s, dict) and isinstance(
            s.get("addresses"), list) for s in sources):
        raise MalformedEvidence("the package sources are not a list of sources")
    host_os = (base.resolve(section, P_SUB).get("platform") or {}).get("data", {}).get("id")
    evidence += [base._pointer(ARTIFACT_INVENTORY, p, digests)
                 for p in (P_OS, P_SOFTWARE + "/data/sources")]
    used = [s for s in sources if s.get("enabled") and s.get("kind") != "deb-src"]
    if not used:
        return ("NOT_APPLICABLE", "NO_SOURCE_IN_USE", "no package source is switched on. " + SOURCE_NOTE,
                [], evidence)
    own = DISTRIBUTION_HOSTS.get(host_os)
    if own is None:
        return ("MANUAL_REVIEW", "DISTRIBUTION_HOSTS_NOT_KNOWN", "this version holds no list of the "
                "package hosts of %s, so its %d source(s) need a person. " % (host_os, len(used))
                + SOURCE_NOTE, _shown(used), evidence)
    other = [s for s in used if not s["addresses"] or not all(
        a.get("host") and any(fnmatch.fnmatchcase(a["host"], p) for p in own) for a in s["addresses"])]
    if other:
        return ("MANUAL_REVIEW", "OTHER_SOURCE_IN_USE", "%d of %d package source(s) in use are not a "
                "known host of the distribution. A company mirror or a supplier's own source is normal "
                "when someone here chose it. " % (len(other), len(used)) + SOURCE_NOTE, _shown(other),
                evidence)
    return ("PASS", "DISTRIBUTION_SOURCES_ONLY", "all %d package source(s) in use are known hosts of the "
            "distribution. " % len(used) + SOURCE_NOTE, [], evidence)


def _shown(sources):
    return [{"source": s.get("name"), "file": s.get("file"),
             "address": ", ".join(str(a.get("url")) for a in s["addresses"]) or "none"} for s in sources]


def ise_net_001(section, record, digests):
    sub, gap, evidence = _inventory(section, digests, "dns")
    if gap or "resolver" not in sub["data"]:
        code, words = gap or ("NOT_IN_RUN", "this run was made by a version that did not collect it; a "
                              "new audit is needed")
        return (NE, code, words + ". " + DNS_NOTE, [], evidence)
    data = sub["data"]
    resolver, settings = data["resolver"], data.get("settings")
    if resolver not in (None, "SYSTEMD_RESOLVED", "LOCAL", "REMOTE") or not isinstance(settings, list):
        raise MalformedEvidence("the resolver or its settings are not ones the model defines")
    evidence = evidence + [base._pointer(ARTIFACT_INVENTORY, P_DNS + "/data/" + f, digests)
                           for f in ("servers", "resolver", "settings")]
    servers = ", ".join(data.get("servers") or [])
    if resolver is None:
        return (NE, "NO_DNS_SERVER_READ", "no DNS server was read. " + DNS_NOTE, [], evidence)
    if resolver == "LOCAL":
        return ("MANUAL_REVIEW", "LOCAL_RESOLVER_NOT_READ", "a DNS program on this host answers; whether "
                "it checks DNSSEC is in its own configuration, which is not read. " + DNS_NOTE,
                [{"dns_servers": servers}], evidence)
    if resolver == "REMOTE":
        return ("FAIL", "ANSWERS_NOT_CHECKED", "programs ask the DNS server directly and nothing on this "
                "host checks the answer. The server may check DNSSEC, but its answer can be changed on "
                "the way. " + DNS_NOTE, [{"dns_servers": servers, "dnssec": "not checked here"}], evidence)
    found = [s for s in settings if s.get("setting") == "dnssec"]
    seen = [{"dns_servers": servers}] + [{"scope": s.get("scope"), "dnssec": s.get("value")}
                                         for s in found]
    values = set(str(s.get("value")).split("/")[0].split()[0].lower() for s in found if s.get("value"))
    if not values:
        return (NE, "DNSSEC_SETTING_NOT_READ", "the local resolver gave no answer about DNSSEC. "
                + DNS_NOTE, seen, evidence)
    if values - set(("yes", "no", "allow-downgrade")):
        return (NE, "DNSSEC_SETTING_NOT_KNOWN", "the DNSSEC setting has a value this version does not "
                "know. " + DNS_NOTE, seen, evidence)
    if "no" in values:
        return ("FAIL", "DNSSEC_OFF", "the local resolver does not check DNSSEC%s, so a false answer is "
                "used like a true one. " % ("" if values == set(("no",)) else " on every link")
                + DNS_NOTE, seen, evidence)
    if "allow-downgrade" in values:
        return ("MANUAL_REVIEW", "DNSSEC_CAN_BE_SWITCHED_OFF", "DNSSEC is checked only while the server "
                "supports it; someone on the way can make it look as if it did not. " + DNS_NOTE, seen,
                evidence)
    return ("PASS", "DNSSEC_CHECKED", "the local resolver checks DNSSEC on every link. Names of a domain "
            "that is not signed stay unchecked. " + DNS_NOTE, seen, evidence)


def ise_net_002(section, record, digests):
    note = "Owner and mode only; programs that run as root, such as a network manager, can change them."
    sub, gap, evidence = _inventory(section, digests, "dns")
    files = None if gap else sub["data"].get("files")
    if gap or files is None:
        code, words = gap or ("FILES_NOT_IN_RUN", "this run holds no owner and mode of these files")
        return (NE, code, words + ". " + note, [], evidence)
    if not isinstance(files, list) or not all(isinstance(f, dict) for f in files):
        raise MalformedEvidence("the name files are not a list of objects")
    evidence = evidence + [base._pointer(ARTIFACT_INVENTORY, P_DNS + "/data/files", digests)]
    seen, there = [], [f for f in files if f.get("exists")]
    for f in there:
        where = f.get("leads_to") or f.get("path")
        who = _writers(f.get("uid"), f.get("gid"), f.get("mode_octal"))
        if str(where).startswith("/run/systemd/resolve/"):       # written by the resolver's account
            who = [w for w in who if not w.startswith("owner")]
        if who:
            seen.append({"file": where, "mode": f.get("mode_octal"), "changed_by": ", ".join(who)})
    if seen:
        return ("FAIL", "NAME_FILE_NOT_PROTECTED", "%d file(s) that decide where a name leads can be "
                "changed by an account other than root. " % len(seen) + note, seen, evidence)
    if len(there) != len(files):
        return (NE, "NAME_FILE_NOT_OBSERVED", "%d of the %d files were not there or not observed. "
                % (len(files) - len(there), len(files)) + note, [], evidence)
    return ("PASS", "NAME_FILES_PROTECTED", "only root, or the resolver's own account for the file it "
            "writes, can change the %d files that decide where a name leads. " % len(files) + note, [],
            evidence)


_AUDIT = (base.ARTIFACT_AUDITSYS,)
EVALUATORS = {
    LOG_007: (ise_log_007, RULE_POINTERS, _AUDIT),
    LOG_008: (ise_log_008, RULE_POINTERS, _AUDIT),
    LOG_009: (ise_log_009, LOG_009_POINTERS, _AUDIT),
    LOG_010: (ise_log_010, LOG_010_POINTERS, _AUDIT),
    LOG_011: (ise_log_011, RULE_POINTERS, _AUDIT),
    LOG_012: (ise_log_012, LOG_012_POINTERS, _AUDIT),
    LOG_013: (ise_log_013, v09.LOG_006_POINTERS, _AUDIT),
    LOG_014: (ise_log_014, v09.LOG_006_POINTERS, _AUDIT),
    LOG_015: (ise_log_015, LOG_015_POINTERS, _AUDIT),
    PRIV_005: (ise_priv_005, PRIV_005_POINTERS, (base.ARTIFACT_SUDO,)),
    SW_001: (ise_sw_001, SW_001_POINTERS, (ARTIFACT_INVENTORY,)),
    NET_001: (ise_net_001, NET_001_POINTERS, (ARTIFACT_INVENTORY,)),
    NET_002: (ise_net_002, NET_002_POINTERS, (ARTIFACT_INVENTORY,)),
}
SCOPE_DIMENSION = dict((c, "active") for c in (LOG_007, LOG_008, LOG_009, LOG_010, LOG_011, NET_001))
