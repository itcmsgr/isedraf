<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-001

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-001` does. The record is the only description of the criterion.

```text
ISE-LOG-001  (version 1, EXPERIMENTAL)
Kernel Auditing Enabled
Introduced in ISEDRAF 0.8.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Kernel Auditing Enabled: whether the kernel reports that auditing is on.

Why it matters
  When kernel auditing is off, no audit rule produces a record, whatever the
  configuration files say. An investigation then has no audit trail for that
  period.

Check type      audit subsystem state
Severity        high (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the kernel audit status was read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether the kernel audit status was collected
  - the value enabled

Dimensions
  declared  not evaluated
  resolved  not evaluated
  active    what the kernel reports about auditing at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the kernel audit status was COLLECTED
  Results:
    NOT_EVALUATED  the run holds no kernel audit status (every Standard Audit,
                   a run made before this section existed, a refused or failed
                   query). The reason names the gap.
    PASS           the evidence is sufficient and enabled is 1 or 2. The reason
                   says when 2 locks the configuration until reboot.
    FAIL           the evidence is sufficient and enabled is 0.
  Never produced: NOT_APPLICABLE, MANUAL_REVIEW
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - The kernel is asked once, before the audit starts, by a separate temporary
    unit that holds only the audit-control capability and runs one fixed query.
    A change during the run is not detected.
  - An enabled kernel with no rules and no daemon still passes: rules and the
    daemon are other criteria.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/kernel_sources/status/status
      whether the kernel audit status was collected
  - sections/auditsys.json
      /evidence/kernel_settings/<i>/enabled
      0 off, 1 on, 2 on and locked until reboot

Manual verification (read-only)
  Read-only, as root: `auditctl -s` prints the status; look at the line that
  starts with enabled.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Auditing is usually turned on by
  installing and enabling the audit daemon; a kernel started with audit=0 needs
  a changed boot parameter and a reboot.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
