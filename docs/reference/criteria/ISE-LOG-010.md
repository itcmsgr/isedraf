<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-010

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-010` does. The record is the only description of the criterion.

```text
ISE-LOG-010  (version 1, EXPERIMENTAL)
Audit Records Not Suppressed
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Audit Records Not Suppressed: whether a loaded rule or a rate limit keeps
  audit records from being written.

Why it matters
  A rule that suppresses records is often added to reduce the log and then
  forgotten. What it hides cannot be found later, and the rest of the trail
  does not show the gap.

Check type      audit operational health
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the kernel audit status and the loaded
                rules were read. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - whether the kernel audit status and the loaded rules were collected
  - the rate limit
  - the loaded rules with the action never or the list exclude

Dimensions
  declared  not evaluated
  resolved  not evaluated
  active    what the kernel reports about auditing, and the rules it holds, at
            the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the kernel audit status and the loaded rules were COLLECTED
    - every loaded rule could be read
  Results:
    NOT_EVALUATED  the kernel audit status or the loaded rules were not
                   collected, a loaded rule has a form this version does not
                   read, or nothing suppresses records and the rate limit is
                   not reported.
    PASS           the evidence is sufficient, no loaded rule suppresses
                   records and the rate limit is 0.
    FAIL           the evidence is sufficient and the rule never,task is loaded
                   together with rules that record files or calls: those rules
                   have no effect on new processes.
    MANUAL_REVIEW  the evidence is sufficient and a rule suppresses records or
                   a rate limit is set. An exclusion can be intended.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - How many records a rule suppressed is not known: a suppressed record is not
    counted anywhere.
  - A host with no rule at all passes, because nothing is suppressed; whether
    rules are loaded is another criterion.
  - Filters in the audit daemon or in a log collector are not evaluated.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/kernel_sources/status/status
      whether the kernel audit status was collected
  - sections/auditsys.json
      /evidence/kernel_settings/<i>/rate_limit
      records in a second above which the kernel drops them; 0 for no limit
  - sections/auditsys.json
      /evidence/kernel_sources/rules/status
      whether the loaded rules were collected
  - sections/auditsys.json
      /evidence/loaded_rules
      the rules the kernel holds, in its order

Manual verification (read-only)
  Read-only, as root: `auditctl -l` lists the rules; look for never and
  exclude. `auditctl -s` prints rate_limit.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Find out who added each rule and what
  it was meant to hide. Do not remove one before you know how much log follows.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
