<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-005

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-005` does. The record is the only description of the criterion.

```text
ISE-LOG-005  (version 1, EXPERIMENTAL)
No Audit Record Loss Indicated
Introduced in ISEDRAF 0.8.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  No Audit Record Loss Indicated: whether the kernel's counter of lost audit
  records is above zero.

Why it matters
  A lost record is an event nobody can reconstruct later. A counter above zero
  shows that the audit trail has at least one gap.

Check type      audit operational health
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the kernel audit status was read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether the kernel audit status was collected
  - the value enabled
  - the value lost

Dimensions
  declared  not evaluated
  resolved  not evaluated
  active    what the kernel reports about auditing at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the kernel audit status was COLLECTED
    - auditing is on, or the counter is above zero
  Results:
    NOT_EVALUATED  the run holds no kernel audit status (every Standard Audit,
                   a run made before this section existed, a refused or failed
                   query). The reason names the gap, or auditing is off and the
                   counter is 0.
    PASS           the evidence is sufficient and lost is 0.
    FAIL           the counter is above zero. The reason gives the number.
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
  - The counter starts at zero at each start of the system and an administrator
    can reset it: 0 does not show that no record was ever lost.
  - A loss after the kernel (in the daemon, on the disk, by rotation) is not
    counted here.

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
  - sections/auditsys.json
      /evidence/kernel_counters/lost
      the kernel's counter of lost audit records

Manual verification (read-only)
  Read-only, as root: `auditctl -s` prints the status; look at the line that
  starts with lost.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Losses usually follow a backlog limit
  that is too small for the rule set, or a slow log disk; find the cause before
  resetting the counter.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
