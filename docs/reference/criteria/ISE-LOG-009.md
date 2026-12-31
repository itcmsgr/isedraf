<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-009

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-009` does. The record is the only description of the criterion.

```text
ISE-LOG-009  (version 1, EXPERIMENTAL)
Login Identity Locked
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Login Identity Locked: whether the kernel lets a process change its login
  identity after it was set.

Why it matters
  The login identity ties a record to the person who logged in, also after a
  change to root. Where it can be changed, a later record can name somebody
  else.

Check type      audit subsystem state
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the kernel audit status was read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether the kernel audit status was collected
  - the value loginuid_immutable

Dimensions
  declared  not evaluated
  resolved  not evaluated
  active    what the kernel reports about auditing at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the kernel audit status was COLLECTED
    - the status reports loginuid_immutable
  Results:
    NOT_EVALUATED  the kernel audit status was not collected, or the audit tool
                   of the host does not report the value.
    PASS           the evidence is sufficient and loginuid_immutable is 1.
    MANUAL_REVIEW  the evidence is sufficient and loginuid_immutable is 0, the
                   usual default. Some container and login services need it.
  Never produced: FAIL, NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - A process needs a privilege to change the identity; whether one does is not
    evaluated.
  - A process without a login, such as a service, has no login identity. That
    is normal and is not evaluated here.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/kernel_sources/status/status
      whether the kernel audit status was collected
  - sections/auditsys.json
      /evidence/kernel_settings/<i>/loginuid_immutable
      0 can be changed, 1 locked

Manual verification (read-only)
  Read-only, as root: `auditctl -s` prints the status; look at the line that
  starts with loginuid_immutable.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Check first whether containers or
  login services on this host set the identity again; a locked identity can
  stop them from working.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
