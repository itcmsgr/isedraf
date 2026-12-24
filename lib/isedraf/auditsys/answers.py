# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The configuration questions the DECLARED level can answer, as DERIVED facts.
# Implements: REC-003, D-34, D-79
#
# Owner correction C-1: configuration facts are established by configuration alone and need no
# observed event. Each answer here is labelled DECLARED: it says what the files declare for the
# next load, never what is loaded and never that anything is recorded. No recording question
# is answered at this level. Precedence (contract 4.1): NOT_TESTED when a needed source was not
# read, UNKNOWN when what was read cannot be classified or two declared sources disagree; only
# then YES or NO. Answers are facts, not results: a criterion evaluates them later (D-79).
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""DECLARED-level answers of the audit subsystem section."""
from . import model, sources

ANSWER_SCOPE = ("DECLARED: what the audit configuration files on disk declare for the next "
                "load or start. Not what the kernel holds and not whether anything is recorded.")

IMMUTABLE = "AUDIT_DECLARED_IMMUTABLE"
FAILURE_MODE = "AUDIT_DECLARED_FAILURE_MODE"
BACKLOG_LIMIT = "AUDIT_DECLARED_BACKLOG_LIMIT"
LOGINUID_IMMUTABLE = "AUDIT_DECLARED_LOGINUID_IMMUTABLE"
EXCLUSIONS = "AUDIT_DECLARED_EXCLUSION_RULES"
LOCAL_LOG = "AUDIT_DECLARED_LOCAL_LOG_WRITING"

QUESTIONS = {
    IMMUTABLE: "Does the declared rule set lock the audit configuration until reboot (-e 2)?",
    FAILURE_MODE: "Does the declared rule set set the kernel failure mode (-f)?",
    BACKLOG_LIMIT: "Does the declared rule set set the kernel backlog limit (-b)?",
    LOGINUID_IMMUTABLE: "Does the declared rule set make the login identity immutable?",
    EXCLUSIONS: "Does the declared rule set contain rules that suppress records "
                "(never action or exclude list)?",
    LOCAL_LOG: "Does the declared daemon configuration write a local log?",
}


def _answer(question, answer, basis, value=None, reason=None):
    if answer not in model.ANSWERS:
        raise ValueError("not an answer: %r" % (answer,))
    return {"id": question, "question": QUESTIONS[question], "level": "DECLARED",
            "answer": answer, "value": value, "basis": basis, "reason": reason}


def _rule_sets(rule_sets):
    """The declared rule sets that exist, with their state: [(name, records, readable)]."""
    return [(name, records, readable) for name, records, readable, present in rule_sets
            if present]


def _control_answer(question, control, rule_sets, configured, yes_when=None):
    """One answer from a control's final declared value across every present rule set."""
    if not configured[0]:
        return _answer(question, model.ANSWER_NOT_TESTED, configured[1],
                       reason=configured[2])
    present = _rule_sets(rule_sets)
    unread = [name for name, _records, readable in present if not readable]
    if unread:
        return _answer(question, model.ANSWER_NOT_TESTED,
                       "rule set(s) not read: %s" % ", ".join(unread),
                       reason="DECLARED_SOURCE_NOT_READ: a declared rule source was not read")
    if not present:
        return _answer(question, model.ANSWER_NO, "no rule file is present", value=None)
    values = {}
    for name, records, _readable in present:
        unparsed = [r for r in records if r.get("parse_status") != sources.NORMALIZED]
        if unparsed:
            return _answer(question, model.ANSWER_UNKNOWN,
                           "%d line(s) of %s could not be parsed" % (len(unparsed), name),
                           reason="UNPARSED_DECLARED_LINES: the declared value cannot be "
                                  "established while a line is unread")
        values[name] = sources.declared_settings(records).get(control)
    distinct = sorted(set(repr(v) for v in values.values()))
    if len(distinct) > 1:
        return _answer(question, model.ANSWER_UNKNOWN,
                       "the declared rule sets disagree: %s" % ", ".join(
                           "%s=%s" % (k, values[k]) for k in sorted(values)),
                       reason="DECLARED_SETS_DISAGREE: the compiled rule file and the rules "
                              "directory declare different values")
    value = list(values.values())[0]
    where = " and ".join(sorted(values))
    if yes_when is not None:
        yes = yes_when(value)
    else:
        yes = value is not None
    return _answer(question, model.ANSWER_YES if yes else model.ANSWER_NO,
                   "final declared value in %s: %s" % (where, "not declared" if value is None
                                                        else value), value=value)


def _exclusions(rule_sets, configured):
    if not configured[0]:
        return _answer(EXCLUSIONS, model.ANSWER_NOT_TESTED, configured[1],
                       reason=configured[2])
    present = _rule_sets(rule_sets)
    unread = [name for name, _records, readable in present if not readable]
    found = [r for _name, records, _readable in present for r in records
             if r.get("exclusion")]
    unparsed = [r for _name, records, _readable in present for r in records
                if r.get("parse_status") != sources.NORMALIZED]
    if found:
        # A suppressing rule that was read is declared whatever else was not read.
        return _answer(EXCLUSIONS, model.ANSWER_YES,
                       "%d declared rule(s) with a never action or the exclude list"
                       % len(found), value=len(found))
    if unread:
        return _answer(EXCLUSIONS, model.ANSWER_NOT_TESTED,
                       "rule set(s) not read: %s" % ", ".join(unread),
                       reason="DECLARED_SOURCE_NOT_READ: a declared rule source was not read")
    if unparsed:
        return _answer(EXCLUSIONS, model.ANSWER_UNKNOWN,
                       "%d declared line(s) could not be parsed" % len(unparsed),
                       reason="UNPARSED_DECLARED_LINES: an unread line may be such a rule")
    return _answer(EXCLUSIONS, model.ANSWER_NO,
                   "no declared rule has a never action or the exclude list", value=0)


def _local_log(daemon, configured):
    """write_logs and log_format from the daemon configuration; never a silent default."""
    if not configured[0]:
        return _answer(LOCAL_LOG, model.ANSWER_NOT_TESTED, configured[1],
                       reason=configured[2])
    status, settings = daemon
    if status == model.SOURCE_NOT_PRESENT:
        return _answer(LOCAL_LOG, model.ANSWER_UNKNOWN,
                       "the daemon configuration file is not present",
                       reason="DECLARED_SOURCE_ABSENT: the daemon's built-in defaults apply "
                              "and are not established here")
    if status != model.SOURCE_COLLECTED:
        return _answer(LOCAL_LOG, model.ANSWER_NOT_TESTED,
                       "the daemon configuration file was not read (%s)" % status,
                       reason="DECLARED_SOURCE_NOT_READ: the daemon configuration was not read")
    by_key = {}
    for s in settings:
        by_key.setdefault(s["key"], []).append(s["value"])
    for key in ("write_logs", "log_format"):
        if len(by_key.get(key, [])) > 1:
            return _answer(LOCAL_LOG, model.ANSWER_UNKNOWN, "%s is set more than once" % key,
                           reason="DUPLICATE_KEY: which occurrence the daemon uses is not "
                                  "established here")
    write_logs = (by_key.get("write_logs") or [None])[0]
    log_format = (by_key.get("log_format") or [None])[0]
    if (write_logs or "").lower() == "no" or (log_format or "").lower() == "nolog":
        return _answer(LOCAL_LOG, model.ANSWER_NO, "write_logs = %s, log_format = %s"
                       % (write_logs, log_format), value=False)
    if (write_logs or "").lower() == "yes":
        return _answer(LOCAL_LOG, model.ANSWER_YES, "write_logs = %s" % write_logs,
                       value=True)
    if write_logs is None:
        return _answer(LOCAL_LOG, model.ANSWER_UNKNOWN, "write_logs is not set",
                       reason="KEY_ABSENT: the daemon's built-in default applies and is not "
                              "established here")
    return _answer(LOCAL_LOG, model.ANSWER_UNKNOWN, "write_logs = %s is not yes or no"
                   % write_logs, reason="UNRECOGNIZED_VALUE: the value is not classified")


def derive(configured, rule_sets, daemon):
    """The DECLARED answers.

    configured: (True, None, None) when the configuration directory was found and examined,
    else (False, basis, reason). rule_sets: [(name, records, readable, present)].
    daemon: (source status, settings).
    """
    return [
        _control_answer(IMMUTABLE, "enabled", rule_sets, configured,
                        yes_when=lambda v: v == 2),
        _control_answer(FAILURE_MODE, "failure_mode", rule_sets, configured),
        _control_answer(BACKLOG_LIMIT, "backlog_limit", rule_sets, configured),
        _control_answer(LOGINUID_IMMUTABLE, "loginuid_immutable", rule_sets, configured),
        _exclusions(rule_sets, configured),
        _local_log(daemon, configured),
    ]
