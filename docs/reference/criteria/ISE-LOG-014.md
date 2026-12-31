<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-014

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-014` does. The record is the only description of the criterion.

```text
ISE-LOG-014  (version 1, EXPERIMENTAL)
Old Audit Logs Kept
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: /etc/audit is
  readable only by root on common distributions; that is necessary, not
  sufficient.

Purpose
  Old Audit Logs Kept: whether the audit daemon deletes its oldest log files.

Why it matters
  A daemon that rotates its logs deletes the oldest file. On a busy host that
  can be a few days, or hours, and an investigation finds nothing older.

Check type      audit operational health
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the configuration of the audit daemon
                was read. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - max_log_file_action
  - num_logs

Dimensions
  declared  /etc/audit/auditd.conf as read in the committed snapshot
  resolved  not evaluated
  active    not evaluated

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - /etc/audit/auditd.conf was COLLECTED
    - every line of it could be read
  Results:
    NOT_EVALUATED  /etc/audit/auditd.conf was not read (every Standard Audit on
                   most hosts), a line of it could not be read, a setting is
                   declared twice, or a value is not known.
    PASS           max_log_file_action is keep_logs.
    MANUAL_REVIEW  the daemon rotates and deletes, does not rotate at all, or
                   the action is not set. How long records are needed is a
                   decision.
  Never produced: FAIL, NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - The declared settings only; whether the running daemon uses them is not
    evaluated.
  - How many days the kept files cover depends on the load and is not computed.
  - Copies on another host or in a backup are not known.
  - keep_logs can fill the disk; that is judged by ISE-LOG-006 and ISE-LOG-013.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/files/<i>/path
      the configuration file read
  - sections/auditsys.json
      /evidence/files/<i>/status
      whether it was read
  - sections/auditsys.json
      /evidence/daemon_malformed
      lines that could not be read
  - sections/auditsys.json
      /evidence/daemon_settings/<i>/key
      the setting name
  - sections/auditsys.json
      /evidence/daemon_settings/<i>/value
      the setting value

Manual verification (read-only)
  Read-only, as root:
  `grep -E '^(max_log_file|max_log_file_action|num_logs)' /etc/audit/auditd.conf`,
  and `ls -l /var/log/audit` for the age of the oldest file.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Decide first how long records are
  needed. Look at the dates of the kept files to see how far back they go
  today.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
