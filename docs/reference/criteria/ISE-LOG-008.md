<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-008

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-008` does. The record is the only description of the criterion.

```text
ISE-LOG-008  (version 1, EXPERIMENTAL)
Program Starts Recorded by Audit Rules
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Program Starts Recorded by Audit Rules: whether the loaded rules record the
  start of every program, for 64-bit and 32-bit programs.

Why it matters
  Without records of program starts the audit trail cannot answer what ran. A
  reader who does not know that may take the missing records for proof that
  nothing ran.

Check type      audit subsystem state
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the loaded audit rules were read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether the loaded rules were collected
  - the rules for the calls execve and execveat, with their architecture and
    conditions
  - rules that suppress records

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
    - no rule that could decide names a call by number
  Results:
    NOT_EVALUATED  the loaded rules were not collected (every Standard Audit, a
                   run made before this section existed, a refused or failed
                   query), or one of them has a form this version does not
                   read. A refused query is never read as an empty list. Also
                   when a rule names a call by number and the other rules do
                   not decide.
    PASS           the evidence is sufficient, execve and execveat are recorded
                   for both architectures without a condition, and no loaded
                   rule suppresses records.
    MANUAL_REVIEW  the evidence is sufficient and program starts are recorded
                   in part or not at all. Recording all of them can produce a
                   large log, so it is a decision.
  Never produced: FAIL, NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - A rule with a condition, for example on a user, counts as partly recorded
    even when the condition is intended.
  - A host that cannot run 32-bit programs is still shown as partly recorded
    when it has no 32-bit rule.
  - A record of a start says nothing about the exit status of the program.
  - A rule or watch for one program file counts as partly recorded: it covers
    that file only.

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
  Guidance only; ISEDRAF changes nothing. Decide whose programs have to be
  recorded, and test the log volume on a comparable host before a rule is
  loaded.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
