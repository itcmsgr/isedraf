<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-002

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-002` does. The record is the only description of the criterion.

```text
ISE-LOG-002  (version 1, EXPERIMENTAL)
Declared Audit Rules Are Loaded
Introduced in ISEDRAF 0.8.0. Needs at least a Full Audit: a Standard Audit has
  no authority to read the kernel's audit status and rules; that is necessary,
  not sufficient.

Purpose
  Declared Audit Rules Are Loaded: whether the audit rules on disk are the
  rules the kernel holds, in the same order.

Why it matters
  Rules on disk have effect only when they are loaded. A rule that is declared
  and not loaded records nothing, and a loaded rule that is not declared
  disappears at the next start.

Check type      audit subsystem state
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with declared or loaded audit rules.
                NOT_APPLICABLE where there are none on either side.

Facts required
  - whether the loaded rules were collected
  - the comparison of the declared with the loaded rules
  - the comparison of the compiled rule file with the rules directory

Dimensions
  declared  the audit configuration files as they are on disk
  resolved  not evaluated
  active    what the kernel reports about auditing at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the loaded rules were COLLECTED
    - the declared rules were read and every rule could be compared with
      certainty
  Results:
    NOT_EVALUATED  the loaded or the declared rules were not collected, a line
                   could not be parsed, or a rule that did not match could be
                   another spelling of the same rule. The reason names the gap.
    NOT_APPLICABLE no rule is declared and none is loaded.
    FAIL           the evidence is sufficient and a declared rule is not
                   loaded, a loaded rule is not declared, or the order differs.
                   The observations list the rules.
    MANUAL_REVIEW  the loaded rules are those of the compiled rule file, and
                   the rules directory appears to declare others.
    PASS           the evidence is sufficient and the rules are the same in the
                   same order.
  Never produced:
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Kernel state at the time of the run only. It does not show that an event
    was recorded, written or kept.
  - Only a Full Audit asks the kernel. A Standard Audit gives NOT_EVALUATED.
  - The kernel is asked once, before the audit starts, by a separate temporary
    unit that holds only the audit-control capability and runs one fixed query.
    A change during the run is not detected.
  - Rules are compared in one canonical form per filter list. The form was
    measured with auditctl 3.1.2.
  - It does not judge whether the rules are adequate; equal rule sets can still
    leave events unrecorded.
  - Settings such as the backlog limit are not compared.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/kernel_sources/rules/status
      whether the loaded rules were collected
  - sections/auditsys.json
      /evidence/loaded_comparison/result
      the comparison of declared and loaded rules
  - sections/auditsys.json
      /evidence/loaded_comparison/declared_only
      declared rules that are not loaded
  - sections/auditsys.json
      /evidence/loaded_comparison/loaded_only
      loaded rules that are not declared
  - sections/auditsys.json
      /evidence/loaded_comparison/order_differs
      the same rules in another order
  - sections/auditsys.json
      /evidence/composite_consistency/result
      the compiled rule file against the rules directory

Manual verification (read-only)
  Read-only, as root: compare `auditctl -l` with /etc/audit/audit.rules and the
  files in /etc/audit/rules.d.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Declared rules are usually loaded
  with augenrules --load after review; when the configuration is locked, a
  reboot is needed.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
