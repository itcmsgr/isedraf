# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The audit subsystem section's vocabulary, levels and field classification.
# Implements: SCOPE-045, SCOPE-022, REC-002, D-34
#
# Four levels that are never merged (contract AU-L1, AU-L2): DECLARED (what the files say),
# ACTIVE (what the kernel holds), OBSERVED (what the local log holds) and HEALTH (whether the
# recording path works). This step collects DECLARED only; the other three are recorded as
# NOT_TESTED with their reason, so their absence is never read as "nothing there".
#
# Every field of the section's entity lists carries exactly one class (SCOPE-045). Only STATE
# would enter a state hash; the table is in the shape baseline/projection.py reads, so a later
# baseline profile can track the section without a second classification. This step adds no
# section to any baseline profile.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Audit subsystem section: vocabulary and classification."""
from ..shared.result import DERIVED, OBSERVATION, PROVENANCE, STATE

SCOPE = "DECLARED_AUDIT_CONFIGURATION"

DECLARED, ACTIVE, OBSERVED, HEALTH = "declared", "active", "observed", "health"
LEVELS = (DECLARED, ACTIVE, OBSERVED, HEALTH)

# Per-source collection outcome (task vocabulary; maps onto SCOPE-022 and the coverage axis).
SOURCE_COLLECTED = "COLLECTED"
SOURCE_NOT_PRESENT = "NOT_PRESENT"
SOURCE_PERMISSION_DENIED = "PERMISSION_DENIED"
SOURCE_POSSIBLE_MAC_DENIAL = "POSSIBLE_MAC_DENIAL"
SOURCE_NOT_REGULAR = "NOT_REGULAR"
SOURCE_TRUNCATED = "TRUNCATED"
SOURCE_ERROR = "ERROR"
# A rules directory member whose name the compiler would split or expand: not read, not predicted.
SOURCE_NOT_PREDICTED = "NOT_PREDICTED"
# The supervisor's fixed operation for the declared files was refused or passed its bounds.
SOURCE_NOT_ACQUIRED = "NOT_ACQUIRED"
SOURCE_STATUSES = (SOURCE_COLLECTED, SOURCE_NOT_PRESENT, SOURCE_PERMISSION_DENIED,
                   SOURCE_POSSIBLE_MAC_DENIAL, SOURCE_NOT_REGULAR, SOURCE_TRUNCATED,
                   SOURCE_ERROR, SOURCE_NOT_PREDICTED, SOURCE_NOT_ACQUIRED)

# The answer vocabulary (AU-4, AU-9): a third vocabulary, separate from collection status and
# from evaluation results, prefixed in JSON so it can never be read as either.
ANSWER_YES = "ANSWER_YES"
ANSWER_NO = "ANSWER_NO"
ANSWER_PARTIAL = "ANSWER_PARTIAL"
ANSWER_UNKNOWN = "ANSWER_UNKNOWN"
ANSWER_NOT_TESTED = "ANSWER_NOT_TESTED"
ANSWERS = (ANSWER_YES, ANSWER_NO, ANSWER_PARTIAL, ANSWER_UNKNOWN, ANSWER_NOT_TESTED)

# Why the three levels this step does not collect are NOT_TESTED. Nothing was attempted.
LEVEL_REASONS = {
    ACTIVE: ("LEVEL_NOT_COLLECTED: the rules and status loaded in the kernel need audit-control "
             "authority, which no ISEDRAF route holds in this version; nothing was attempted, "
             "and declared rules are never reported as loaded."),
    OBSERVED: ("LEVEL_NOT_COLLECTED: the local audit log is not read in this version; nothing "
               "was attempted, and no event class is reported as recorded or not recorded."),
    HEALTH: ("LEVEL_NOT_COLLECTED: the audit daemon's service state was not queried, and no "
             "other part of the operational health was measured."),
}
# The same for one kernel query once the audit-control probe may be started (D-135).
KERNEL_NEEDS_FULL_AUDIT = (
    "LEVEL_NOT_COLLECTED: only a Full Audit (sudo isedraf audit) asks the kernel for its audit "
    "status and rules; nothing was attempted, and declared rules are never reported as loaded.")
KERNEL_QUERY_NOT_ADMITTED = (
    "LEVEL_NOT_COLLECTED: this kernel query is not part of this version; nothing was "
    "attempted, and declared rules are never reported as loaded.")
# The same for the log window once its operation is admitted (D-135 item 9).
LOG_NEEDS_FULL_AUDIT = (
    "LEVEL_NOT_COLLECTED: only a Full Audit (sudo isedraf audit) reads the local audit log; "
    "nothing was attempted, and no event class is reported as recorded or not recorded.")
WINDOW_LIMITATION = (
    "The local audit log was read as one bounded window: counts and times only. A kind of event "
    "that is not in the window may still be recorded.")

LIMITATION = (
    "Declared audit configuration only: the daemon configuration and the rule files as they "
    "are on disk, read as files. It says what should apply at the next load or start, not "
    "what the kernel holds, whether records are written, or how long they are kept. The rule "
    "compiler is never run; its load order is ISEDRAF's own reconstruction.")
# D-135 items 4 and 11: the method, said wherever a kernel query was part of the run.
KERNEL_ACQUISITION = (
    "each query is asked at most once, before the audit starts, in its own temporary unit whose "
    "only capability is CAP_AUDIT_CONTROL. That capability permits changes too; the unit runs "
    "one fixed query, auditctl -s for the status or auditctl -l for the rules. The kernel is not "
    "asked again after the audit, so a change during the run is not detected")
LIMITATION_WITH_KERNEL = (
    "Declared audit configuration and one reading of the kernel's audit state. The kernel was "
    "read once, before the audit; a change during the run is not detected. Whether records are "
    "written, or how long they are kept, is not established. The rule compiler is never run; "
    "its load order is ISEDRAF's own reconstruction.")

# --- field classes ----------------------------------------------------------------------------
# Entity lists of the section's evidence and the prefix of their fields in CLASSIFICATION.
LISTS = (("files", "file."), ("daemon_settings", "daemon."), ("rules", "rule."),
         ("kernel_settings", "kernel."), ("loaded_rules", "loaded."), ("service", "service."))

CLASSIFICATION = {
    # files: which declared files exist and in which order they load
    "file.path": STATE, "file.role": STATE, "file.load_position": STATE,
    "file.status": PROVENANCE, "file.reason": PROVENANCE, "file.access_outcome": PROVENANCE,
    # The digest covers comments and blank lines, which carry no rule; a comment edit must
    # not read as a change of state. It stays as evidence of exactly which bytes were read.
    "file.sha256": OBSERVATION, "file.size": OBSERVATION,
    # daemon settings, file order; a repeated key is kept every time
    "daemon.key": STATE, "daemon.value": STATE, "daemon.occurrence": STATE,
    "daemon.recognized": DERIVED, "daemon.line": PROVENANCE,
    # rules: order is meaning (C-4), so position is state and a line number is not
    "rule.set": STATE, "rule.file": STATE, "rule.position": STATE,
    "rule.kind": STATE, "rule.operation": STATE, "rule.normalized": STATE,
    "rule.parse_status": STATE, "rule.action": STATE, "rule.list": STATE,
    "rule.fields": STATE, "rule.syscalls": STATE, "rule.keys": STATE,
    "rule.watch_path": STATE, "rule.permissions": STATE, "rule.control": STATE,
    "rule.value": STATE,
    "rule.exclusion": DERIVED, "rule.parse_note": DERIVED,
    "rule.line": PROVENANCE, "rule.raw": OBSERVATION,
    # what the kernel holds; one entry when its status was read
    "kernel.enabled": STATE, "kernel.failure": STATE, "kernel.backlog_limit": STATE,
    "kernel.rate_limit": STATE, "kernel.backlog_wait_time": STATE,
    "kernel.loginuid_immutable": STATE,
    # the audit daemon's service; one entry when the service manager answered
    "service.load_state": STATE, "service.active_state": STATE, "service.sub_state": STATE,
    "service.unit_file_state": STATE,
}
# A loaded rule has the fields of a declared one, without a set, a file and a line.
CLASSIFICATION.update(("loaded." + key[len("rule."):], value)
                      for key, value in list(CLASSIFICATION.items())
                      if key.startswith("rule.") and key not in ("rule.set", "rule.file",
                                                                 "rule.line"))

# Every other evidence key, with its class. Nothing here is STATE.
OUTSIDE = {
    "collection_status": PROVENANCE, "reason": PROVENANCE, "scope": PROVENANCE,
    "limitation": PROVENANCE, "levels": PROVENANCE, "coverage": PROVENANCE,
    "method_tables": PROVENANCE, "userspace": OBSERVATION, "load_order": DERIVED,
    "daemon_unrecognized_keys": OBSERVATION, "daemon_malformed": OBSERVATION,
    "declared_settings": DERIVED, "composite_consistency": DERIVED,
    # Counters move by themselves: they are never compared (contract section 6.1).
    "kernel_counters": OBSERVATION, "kernel_other_names": OBSERVATION,
    "kernel_sources": PROVENANCE, "loaded_comparison": DERIVED,
    # A window moves with every record: it is never compared (contract section 6.1).
    "log_window": OBSERVATION, "log_space": OBSERVATION, "journal": OBSERVATION,
    "plugins": OBSERVATION, "answers": DERIVED, "answer_scope": PROVENANCE,
}

# The shape baseline/projection.py SECTIONS uses, ready for a later profile version.
PROJECTION = {"table": CLASSIFICATION, "lists": LISTS, "outside": tuple(sorted(OUTSIDE))}
