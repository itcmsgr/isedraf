<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-004

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-004` does. The record is the only description of the criterion.

```text
ISE-LOG-004  (version 1, EXPERIMENTAL)
Audit Daemon Running with a Local Log
Introduced in ISEDRAF 0.8.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Audit Daemon Running with a Local Log: whether a process receives the
  kernel's audit records, the audit daemon's service is active and its
  configuration writes a local log.

Why it matters
  Without a receiving daemon, audit records go at most to the kernel log, where
  they are mixed with other messages and soon overwritten.

Check type      audit operational health
Severity        high (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the kernel audit status was read. This
                criterion never yields NOT_APPLICABLE.

Facts required
  - whether the kernel audit status was collected
  - the process registered to receive audit records
  - the state of the audit daemon's service
  - whether the daemon configuration writes a local log

Dimensions
  declared  the audit configuration files as they are on disk
  resolved  not evaluated
  active    what the kernel reports about auditing at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the kernel audit status was COLLECTED
    - the state of auditd.service was collected
    - the daemon configuration was read and says whether a local log is written
  Results:
    NOT_EVALUATED  the kernel status, the service state or the daemon
                   configuration was not collected or does not establish the
                   fact, and nothing is proven missing. The reason names the
                   gap.
    FAIL           no process receives the records, or the daemon configuration
                   says that no local log is written.
    MANUAL_REVIEW  a process receives the records and the audit daemon's
                   service is not active.
    PASS           the evidence is sufficient, a process receives the records,
                   the service is active and the configuration writes a local
                   log.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - The kernel is asked once, before the audit starts, by a separate temporary
    unit that holds only the audit-control capability and runs one fixed query.
    A change during the run is not detected.
  - The log file itself is not read: a PASS does not show that records arrive
    in it, or how long they are kept.
  - A host that sends its records elsewhere by design and writes no local log
    gives FAIL here.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/kernel_sources/status/status
      whether the kernel audit status was collected
  - sections/auditsys.json
      /evidence/kernel_counters/pid
      the process registered to receive audit records, 0 for none
  - sections/auditsys.json
      /evidence/service/<i>/active_state
      the state of the audit daemon's service
  - sections/auditsys.json
      /evidence/answers/<i>/id
      the declared question
  - sections/auditsys.json
      /evidence/answers/<i>/answer
      whether the daemon configuration writes a local log

Manual verification (read-only)
  Read-only, as root: `auditctl -s` (pid is not 0),
  `systemctl is-active auditd` and the write_logs line of
  /etc/audit/auditd.conf.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. The audit daemon is usually installed
  and enabled from the distribution, with write_logs = yes.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
