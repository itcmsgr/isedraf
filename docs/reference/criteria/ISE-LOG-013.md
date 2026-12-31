<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-013

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-013` does. The record is the only description of the criterion.

```text
ISE-LOG-013  (version 1, EXPERIMENTAL)
Low Space and Disk Errors Not Ignored
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: /etc/audit is
  readable only by root on common distributions; that is necessary, not
  sufficient.

Purpose
  Low Space and Disk Errors Not Ignored: what the audit daemon is told to do
  when the log disk runs low or fails.

Why it matters
  The daemon can warn before the disk is full. When it is told to ignore the
  warning, records are lost before anyone knows.

Check type      audit operational health
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the configuration of the audit daemon
                was read. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - space_left_action
  - admin_space_left_action
  - disk_error_action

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
    PASS           all three are set, and each one reports or acts.
    FAIL           one of the three is ignore.
    MANUAL_REVIEW  one of the three is not set: the default depends on the
                   installed version.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - The declared settings only; whether the running daemon uses them is not
    evaluated.
  - SYSLOG and EMAIL count as a report; whether someone reads it is not known.
  - The thresholds themselves are not judged.
  - What happens when the disk is full is judged by ISE-LOG-006.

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
  `grep -E '^(space_left_action|admin_space_left_action|disk_error_action)' /etc/audit/auditd.conf`
  prints the three lines.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Decide who receives the warning, and
  check that the message arrives there, before a stronger action is chosen.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
