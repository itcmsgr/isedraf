<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-007

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-007` does. The record is the only description of the criterion.

```text
ISE-LOG-007  (version 1, EXPERIMENTAL)
Recording Rules Loaded in the Kernel
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Recording Rules Loaded in the Kernel: whether the kernel holds at least one
  audit rule that records a file or a call.

Why it matters
  Auditing can be on while no rule is loaded. The host then looks audited, and
  a change to a file or a call of a program leaves no audit record.

Check type      audit subsystem state
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the loaded audit rules were read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether the loaded rules were collected
  - the rules the kernel holds

Dimensions
  declared  not evaluated
  resolved  not evaluated
  active    the rules the kernel reports as loaded at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the loaded rules were COLLECTED
    - every loaded rule could be read
  Results:
    NOT_EVALUATED  the loaded rules were not collected (every Standard Audit, a
                   run made before this section existed, a refused or failed
                   query), or one of them has a form this version does not
                   read. A refused query is never read as an empty list.
    PASS           the evidence is sufficient and at least one loaded rule
                   records a file or a call.
    MANUAL_REVIEW  the evidence is sufficient and the kernel holds no rule, no
                   rule that records a file or a call, or the rule never,task
                   that keeps such rules from having an effect. Whether this
                   host needs records is a decision.
  Never produced: FAIL, NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - One recording rule is enough to pass; what the rules cover is judged by
    other criteria.
  - Programs such as sudo and sshd write audit records of their own without any
    rule.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/kernel_sources/rules/status
      whether the loaded rules were collected
  - sections/auditsys.json
      /evidence/loaded_rules
      the rules the kernel holds, in its order

Manual verification (read-only)
  Read-only, as root: `auditctl -l` lists the rules the kernel holds. The
  command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing and proposes no rule set. Decide first
  which events this host has to record, and measure how much log they produce.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
