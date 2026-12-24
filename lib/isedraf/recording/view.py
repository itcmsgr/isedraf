# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The recording view of one committed run: for each kind of event the source, what the
#          configuration establishes, what was observed, persistence, limits and one answer.
# Implements: D-76, D-135, REC-001, REC-003, REC-005, EVID-030, EVID-031, EVID-032
#
# Pure: the evidence of the `auditsys` and `time` sections in, one JSON-ready block out. The
# answer comes from one closed vocabulary (ANSWERS) in which what the configuration records,
# what was observed, what was not observed in the window, what is not configured and what was
# not tested are different words. It is not an evaluation result and says nothing about
# whether a host should record something.
#
# Many records need no audit rule: login, sudo and account programs write them through the
# audit system themselves. No loaded rule therefore never means that nothing is recorded.
# Whether a record reached another system is never claimed.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The recording view: one block per run."""
import datetime

from ..auditsys import journal as journal_state, logwindow
from ..status import COLLECTED, ERROR, NOT_TESTED, PARTIAL
from ..timesync import sources as timesync
from . import rules

SCOPE = ("What this host records about security-relevant events, from one committed run. The "
         "answers say what the configuration establishes and what was seen; they are not "
         "results and set no requirement.")
NO_SECTION = ("AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so "
              "nothing about what this host records is established.")

OBSERVED = "OBSERVED"
NOT_OBSERVED_IN_WINDOW = "NOT_OBSERVED_IN_WINDOW"
CONFIGURED = "CONFIGURED"
CONFIGURED_IN_PART = "CONFIGURED_IN_PART"
NOT_CONFIGURED = rules.NOT_CONFIGURED
NOT_ESTABLISHED = rules.NOT_ESTABLISHED
REPORTED_SYNCHRONIZED = timesync.REPORTED_SYNCHRONIZED
REPORTED_NOT_SYNCHRONIZED = timesync.REPORTED_NOT_SYNCHRONIZED
ANSWERS = (OBSERVED, NOT_OBSERVED_IN_WINDOW, CONFIGURED, CONFIGURED_IN_PART, NOT_CONFIGURED,
           NOT_ESTABLISHED, NOT_TESTED, REPORTED_SYNCHRONIZED, REPORTED_NOT_SYNCHRONIZED)
ANSWER_WORDS = {
    OBSERVED: "observed in the log window",
    NOT_OBSERVED_IN_WINDOW: "not observed in the log window",
    CONFIGURED: "the configuration records it",
    CONFIGURED_IN_PART: "the configuration records it in part",
    NOT_CONFIGURED: "not configured",
    NOT_ESTABLISHED: "not established",
    NOT_TESTED: "not tested",
    REPORTED_SYNCHRONIZED: "reported synchronized",
    REPORTED_NOT_SYNCHRONIZED: "reported not synchronized",
}

ACTIVE, KERNEL_DISABLED, NO_DAEMON = "ACTIVE", "KERNEL_DISABLED", "NO_DAEMON"

LEVEL_REASON = "audit_sections.auditsys.levels.observed.reason"

JOURNAL_PERSISTENCE, TIME_QUALITY = "JOURNAL_PERSISTENCE", "TIME_SYNCHRONIZATION"

_PROGRAM = "programs"                       # user-space programs write it without a rule
_KERNEL = "kernel"                          # the kernel writes it without a rule
_CALLS = "calls"                            # it needs a rule on system calls
_DIRECT_EDIT = ("a file that is edited directly leaves such a record only when a rule watches "
                "the file")
_CLASSES = (
    (logwindow.AUTHENTICATION, "Authentication", _PROGRAM,
     ("USER_AUTH", "USER_LOGIN", "GRP_AUTH"),
     "login programs, through the audit system; no audit rule is needed", None),
    (logwindow.SSH_SESSION, "SSH sessions", _PROGRAM,
     logwindow.SESSION_TYPES,
     "the SSH server, through the audit system; no audit rule is needed", None),
    (logwindow.PRIVILEGE_USE, "sudo and other use of privilege", _PROGRAM,
     ("USER_CMD", "USER_AUTH", "USER_START", "USER_END"),
     "sudo, su and similar programs, through the audit system; no audit rule is needed",
     "programs with a set-user-ID bit that write no record themselves need a rule"),
    (logwindow.ACCOUNT_CHANGE, "Account and group changes", _PROGRAM,
     logwindow.BY_TYPE[logwindow.ACCOUNT_CHANGE],
     "account tools, through the audit system; no audit rule is needed", _DIRECT_EDIT),
    (logwindow.AUDIT_CONFIG_CHANGE, "Audit configuration changes", _KERNEL,
     ("CONFIG_CHANGE", "DAEMON_CONFIG"),
     "the kernel and the audit daemon; no audit rule is needed", _DIRECT_EDIT),
    (logwindow.TIME_CHANGE, "Clock changes", _CALLS,
     ("adjtimex", "clock_settime", "settimeofday"),
     "the kernel, only for the system calls an audit rule names",
     "a gradual correction by a time service is not counted in the window"),
    (logwindow.MODULE_LOADING, "Kernel module loading", _CALLS,
     ("finit_module", "init_module"),
     "the kernel, only for the system calls an audit rule names", None),
)


def utc(milliseconds):
    if milliseconds is None:
        return None
    try:
        moment = datetime.datetime(1970, 1, 1) + datetime.timedelta(milliseconds=milliseconds)
    except OverflowError:
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _evidence(section):
    return (section or {}).get("evidence") or {}


def _declared_rules(evidence):
    """(records, True when they were read) of what the next load would install."""
    status = (evidence.get("levels") or {}).get("declared") or {}
    composite = [f for f in evidence.get("files") or [] if f.get("role") == "compiled_rules"]
    everything = evidence.get("rules") or []
    if composite and composite[0].get("status") == COLLECTED:
        return [r for r in everything if r.get("set") == "composite"], True
    if status.get("collection_status") != COLLECTED:
        return [], False
    return [r for r in everything if r.get("set") == "rules.d"], True


def _active(evidence):
    """(word, basis): is the kernel auditing, and does a daemon receive the records?"""
    source = (evidence.get("kernel_sources") or {}).get("status") or {}
    settings, counters = evidence.get("kernel_settings") or [], evidence.get("kernel_counters")
    if source.get("status") != COLLECTED or not settings or counters is None:
        return NOT_TESTED, "the kernel's audit status was not read"
    if settings[0].get("enabled") == 0:
        return KERNEL_DISABLED, "auditing is turned off in the kernel"
    if not counters.get("pid"):
        return NO_DAEMON, "the kernel is auditing and no audit daemon receives the records"
    return ACTIVE, "the kernel is auditing and an audit daemon receives the records"


def _last(settings, key):
    found = [s["value"] for s in settings or [] if s.get("key") == key]
    return found[-1] if found else None


def _local_log(evidence):
    """True, False or None: whether the daemon is declared to write the log on this host."""
    conf = [f for f in evidence.get("files") or [] if f.get("role") == "daemon_configuration"]
    if not conf or conf[0].get("status") != COLLECTED:
        return None
    settings = evidence.get("daemon_settings")
    written = (_last(settings, "write_logs") or "yes").lower()
    if (_last(settings, "log_format") or "").upper() == "NOLOG" or written == "no":
        return False
    return True if written == "yes" else None


def _evaluate(kind, names, records, readable):
    if not readable:
        return rules.NOT_TESTED, ["these rules were not read"]
    if kind == _CALLS:
        return rules.by_system_call(records, names)
    return rules.written_by_programs(records, names)


def _configured(kind, loaded, active):
    """What the running configuration establishes, from the loaded rules and the kernel."""
    if active == KERNEL_DISABLED:
        return NOT_CONFIGURED
    if loaded == NOT_CONFIGURED:
        return NOT_CONFIGURED
    if NOT_TESTED in (loaded, active):
        return NOT_TESTED
    if active == NO_DAEMON or loaded == NOT_ESTABLISHED:
        return NOT_ESTABLISHED
    return rules.RECORDS if kind == _KERNEL and loaded == rules.NO_RULE_NEEDED else loaded


def _answer(kind, configured, observed, usable, local_log):
    if observed["status"] == OBSERVED:
        return OBSERVED
    if configured == NOT_CONFIGURED:
        return NOT_CONFIGURED
    if usable:
        return NOT_OBSERVED_IN_WINDOW
    if configured == NOT_TESTED:
        return NOT_TESTED
    # That a program was built to write its records is not visible in any configuration.
    if kind == _PROGRAM or local_log is not True:
        return NOT_ESTABLISHED
    return {rules.RECORDS: CONFIGURED,
            rules.RECORDS_IN_PART: CONFIGURED_IN_PART}.get(configured, NOT_ESTABLISHED)


def _retention(evidence, window):
    settings = evidence.get("daemon_settings") or []
    known = _local_log(evidence)
    files, size = _last(settings, "num_logs"), _last(settings, "max_log_file")
    action = _last(settings, "max_log_file_action")
    if known is None:
        text = "how the local log is kept is not known: its configuration was not read"
    elif known is False:
        text = "the audit daemon is declared not to write a local log"
    else:
        text = "local log, %s files of %s MB, when full: %s" % (
            files or "a default number of", size or "a default number of",
            (action or "the default action").lower())
    return {"local_log": {True: "WRITTEN", False: "NOT_WRITTEN", None: NOT_TESTED}[known],
            "num_logs": files, "max_log_file_mb": size, "max_log_file_action": action,
            "oldest_record": window["oldest_record"], "text": text}


def _window(evidence):
    found = evidence.get("log_window") or {}
    content = found.get("content") or {}
    files = content.get("files") or []
    whole = bool(files) and all(f["extent"] == "WHOLE" for f in files) and \
        found.get("collection_status") == COLLECTED
    level = (evidence.get("levels") or {}).get("observed") or {}
    return {
        "collection_status": found.get("collection_status") or NOT_TESTED,
        # The level's own reason has one owner; it is referred to, never copied.
        "reason_ref": LEVEL_REASON if level.get("reason") else None,
        "oldest_record": utc(content.get("oldest_ms")),
        "newest_record": utc(content.get("newest_ms")),
        "files": found.get("file_count"),
        "files_read": sum(1 for f in files if f["extent"] != "NONE") if files else None,
        "log_bytes": sum(f["size"] or 0 for f in files) if files else None,
        "examined_bytes": sum(f["examined_bytes"] for f in files) if files else None,
        "whole_log": whole if files else None,
        "file_access": sorted(set(f["mode_class"] for f in files if f["mode_class"])),
        "records": content.get("records"),
        "malformed_lines": content.get("malformed_lines"),
        "truncated_last_lines": content.get("truncated_last_lines"),
        "senders": content.get("node_count"),
        "gaps": len(found.get("gaps") or []),
        "location": found.get("location") or "NOT_KNOWN",
    }


def _observed(evidence, name):
    content = (evidence.get("log_window") or {}).get("content")
    if not content:
        return {"status": NOT_TESTED, "events": None, "records": None, "oldest": None,
                "newest": None}
    for one in content["event_classes"]:
        if one["event_class"] == name:
            seen = one["status"] == logwindow.OBSERVED
            return {"status": OBSERVED if seen else NOT_OBSERVED_IN_WINDOW,
                    "events": one["events"], "records": one["records"],
                    "oldest": utc(one["oldest_ms"]), "newest": utc(one["newest_ms"])}
    return {"status": NOT_TESTED, "events": None, "records": None, "oldest": None,
            "newest": None}


def _clock(section):
    answer = _evidence(section).get("answer")
    known = (REPORTED_SYNCHRONIZED, REPORTED_NOT_SYNCHRONIZED, timesync.NOT_ESTABLISHED)
    return answer if answer in known else NOT_TESTED


def _limits(kind, extra, notes, window, observed, clock):
    out = list(notes)
    if extra:
        out.append(extra)
    if kind == _PROGRAM:
        out.append("whether these programs were built to write audit records is not established")
    if window["records"] is not None:
        if observed["status"] == OBSERVED:
            out.append("failed attempts count as events too")
        elif window["gaps"] or window["malformed_lines"]:
            out.append("parts of the log could not be read, so the event may be in them")
        if (window["senders"] or 0) > 1:
            out.append("the log holds records of more than one sending host")
        if clock != REPORTED_SYNCHRONIZED:
            out.append("CLOCK_UNSYNCHRONIZED: the order of record times is limited, because the "
                       "clock was not reported synchronized")
    return out


def _event_class(entry, evidence, layers, window, clock):
    name, title, kind, names, source, extra = entry
    declared, _why = _evaluate(kind, names, *layers["declared"])
    loaded, notes = _evaluate(kind, names, *layers["loaded"])
    active, basis = layers["active"]
    configured = _configured(kind, loaded, active)
    observed = _observed(evidence, name)
    usable = window["records"] is not None and window["location"] != "ELSEWHERE" and \
        window["records"] > 0
    answer = _answer(kind, configured, observed, usable, layers["local_log"])
    return {"event_class": name, "title": title, "source": source,
            "configuration": {"declared": declared, "loaded": loaded, "active": active,
                              "active_basis": basis, "running": configured},
            "observed": observed, "persistence": layers["retention"]["text"],
            "limits": _limits(kind, extra, notes if layers["loaded"][1] else [], window,
                              observed, clock),
            "answer": answer, "answer_text": ANSWER_WORDS[answer]}


def _quality(name, title, source, answer, persistence, limits):
    return {"event_class": name, "title": title, "source": source, "configuration": None,
            "observed": None, "persistence": persistence, "limits": limits, "answer": answer,
            "answer_text": ANSWER_WORDS[answer]}


def _journal(evidence):
    state = evidence.get("journal") or {}
    kept, basis = state.get("persistence"), state.get("basis")
    answer = {journal_state.PERSISTENT: CONFIGURED, journal_state.VOLATILE: NOT_CONFIGURED,
              journal_state.NOT_STORED: NOT_CONFIGURED,
              journal_state.NOT_ESTABLISHED: NOT_ESTABLISHED}.get(kept, NOT_TESTED)
    return _quality(JOURNAL_PERSISTENCE, "Journal kept across a restart",
                    "the journal configuration and the directory /var/log/journal", answer,
                    basis or "the journal configuration was not read",
                    ["the journal itself was not read",
                     "a changed setting applies only after the journal service restarts"])


def _health(evidence, window, retention):
    """Operational health: each part with its own state; a part that was not read says so."""
    service, counters = evidence.get("service") or [], evidence.get("kernel_counters")
    space = evidence.get("log_space") or {}
    limit = (evidence.get("kernel_settings") or [{}])[0].get("backlog_limit") \
        if evidence.get("kernel_settings") else None

    def part(name, title, status, text):
        return {"item": name, "title": title, "status": status, "text": text}
    out = [part("daemon", "Audit daemon", COLLECTED if service else NOT_TESTED,
                "%s, %s" % (service[0]["active_state"], service[0]["sub_state"])
                if service else "the service state was not read")]
    out.append(part("lost", "Records lost", COLLECTED if counters else NOT_TESTED,
                    "%d since the start or the last reset of the counter" % counters["lost"]
                    if counters else "the kernel's audit status was not read"))
    waiting = (counters or {}).get("backlog")
    out.append(part("backlog", "Records waiting", NOT_TESTED if waiting is None else COLLECTED,
                    "the kernel's audit status was not read" if waiting is None
                    else "%d%s" % (waiting, "" if limit is None else " of at most %d" % limit)))
    out.append(part("retention", "Rotation and retention",
                    NOT_TESTED if retention["local_log"] == NOT_TESTED else COLLECTED,
                    retention["text"]))
    out.append(part("free_space", "Free space for the log", space.get("status") or NOT_TESTED,
                    "%d MiB of %d MiB" % (space["available_bytes"] // 1048576,
                                          space["total_bytes"] // 1048576)
                    if space.get("status") == COLLECTED
                    else (space.get("reason") or "not measured")))
    oldest = window["oldest_record"]
    out.append(part("oldest_record", "Oldest record found", window["collection_status"]
                    if oldest else NOT_TESTED, oldest or "no record time was read"))
    return out


def derive(sections):
    """The recording block of one run. `sections` is {name: section} as committed."""
    section = (sections or {}).get("auditsys")
    time_section = (sections or {}).get("time")
    evidence = _evidence(section)
    window = _window(evidence)
    retention = _retention(evidence, window)
    clock = _clock(time_section)
    loaded_read = ((evidence.get("kernel_sources") or {}).get("rules") or {}).get("status")
    layers = {"declared": _declared_rules(evidence),
              "loaded": (evidence.get("loaded_rules") or [], loaded_read == COLLECTED),
              "active": _active(evidence), "local_log": _local_log(evidence),
              "retention": retention}
    classes = [_event_class(entry, evidence, layers, window, clock) for entry in _CLASSES]
    classes.append(_journal(evidence))
    classes.append(_quality(TIME_QUALITY, "Clock synchronization",
                            "the time service and the kernel, asked once", clock,
                            "one reading at the time of the audit",
                            ["a later loss of synchronization is not seen"]))
    statuses = [(evidence.get("levels") or {}).get(level, {}).get("collection_status")
                for level in ("declared", "active", "observed", "health")]
    if section is None:
        status, reason = NOT_TESTED, NO_SECTION
    elif all(s == COLLECTED for s in statuses):
        status, reason = COLLECTED, None
    else:
        status = ERROR if all(s == ERROR for s in statuses) else PARTIAL
        reason = "NOT_ALL_COLLECTED: not every source of this view was read; see each answer."
    return {"collection_status": status, "reason": reason, "scope": SCOPE, "window": window,
            "retention": retention, "classes": classes,
            "health": _health(evidence, window, retention),
            "forwarding": "NOT_ASSESSED: whether records reach another system was not checked.",
            "protection": ("A local log can be changed by whoever controls the root account of "
                           "this host.")}
