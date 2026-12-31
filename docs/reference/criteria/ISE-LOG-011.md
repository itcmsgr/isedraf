<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-011

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-011` does. The record is the only description of the criterion.

```text
ISE-LOG-011  (version 1, EXPERIMENTAL)
Changes to Security Files Recorded
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Changes to Security Files Recorded: whether the loaded rules record changes
  to the files that decide who may log in, who may act as root and what is
  audited.

Why it matters
  A new account or a new sudo rule can be made by editing one file. Without a
  rule for that file no audit record names the person who did it.

Check type      audit subsystem state
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the loaded audit rules were read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - whether the loaded rules were collected
  - the rules for /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow,
    /etc/sudoers, /etc/sudoers.d, /etc/ssh/sshd_config, /etc/pam.d and
    /etc/audit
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
  Results:
    NOT_EVALUATED  the loaded rules were not collected (every Standard Audit, a
                   run made before this section existed, a refused or failed
                   query), or one of them has a form this version does not
                   read. A refused query is never read as an empty list.
    PASS           the evidence is sufficient, writes and attribute changes of
                   all nine are recorded for both architectures without a
                   condition, and no loaded rule suppresses records.
    MANUAL_REVIEW  the evidence is sufficient and some or all of the nine are
                   not recorded, or are recorded in part only. Another control,
                   such as a file integrity check, may cover them.
  Never produced: FAIL, NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - A record says that a file was changed and by whom, not what was changed in
    it.
  - Other files that matter on this host, such as drop-in directories of the
    SSH daemon, are not in the list.
  - Each rule is judged alone: several rules that only together cover every
    change are shown as partly recorded.
  - A rule for a path that does not exist yet can be listed and still have no
    effect.
  - Whether another product watches these files is not evaluated.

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
  Guidance only; ISEDRAF changes nothing and proposes no rule. Decide which of
  the files need a record on this host and what covers them today.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
