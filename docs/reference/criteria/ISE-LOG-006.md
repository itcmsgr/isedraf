<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-006

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-006` does. The record is the only description of the criterion.

```text
ISE-LOG-006  (version 1, EXPERIMENTAL)
Audit Log Behaviour When the Disk Is Full
Introduced in ISEDRAF 0.9.0. Needs at least a Full Audit: /etc/audit is
  readable only by root on common distributions; that is necessary, not
  sufficient.

Purpose
  Audit Log Behaviour When the Disk Is Full: what the declared audit daemon
  configuration says happens when the disk that holds the log is full.

Why it matters
  An attacker who fills the disk can stop the audit trail. The setting
  disk_full_action decides whether the host then makes room, stops normal use,
  or carries on without a record.

Check type      audit operational health
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with an audit daemon configuration.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether /etc/audit/auditd.conf was read
  - the value of disk_full_action

Dimensions
  declared  /etc/audit/auditd.conf as read in the committed snapshot
  resolved  not evaluated: the running daemon may still use an older
            configuration
  active    not evaluated: the disk is not filled

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest. The file is usually readable only by
    root.
  Evidence is sufficient when:
    - /etc/audit/auditd.conf was COLLECTED and every line was read
    - disk_full_action is declared exactly once
  Results:
    NOT_EVALUATED  the file was not read, a line of it could not be read, the
                   setting is not declared exactly once, or its value is not
                   known.
    FAIL           the evidence is sufficient and the value is ignore: records
                   are lost and nothing is done.
    PASS           the evidence is sufficient and the value is rotate, single
                   or halt: the daemon makes room by removing the oldest log,
                   or stops normal use of the host.
    MANUAL_REVIEW  the evidence is sufficient and the value is syslog, suspend
                   or exec: records are no longer kept unless a person or a
                   program acts.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - On most hosts only root can read the audit configuration: a Full Audit
    reads it, and a Standard Audit gives NOT_EVALUATED there.
  - The declared setting only; the running daemon may use an older one.
  - Rotation removes the oldest records; how long records are kept is not
    evaluated.
  - The actions for low space and for a disk error are other settings and are
    not evaluated.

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
  Read-only, as root: `grep -i disk_full_action /etc/audit/auditd.conf` prints
  the value. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Choose between keeping the newest
  records (rotate) and stopping the host (single or halt) according to what
  this host is for, and give the log a file system of its own.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
