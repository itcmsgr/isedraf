<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-012

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-012` does. The record is the only description of the criterion.

```text
ISE-LOG-012  (version 1, EXPERIMENTAL)
No Audit Rule Declared Twice
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: /etc/audit is
  readable only by root on common distributions; that is necessary, not
  sufficient.

Purpose
  No Audit Rule Declared Twice: whether the same audit rule is declared more
  than once on disk.

Why it matters
  The kernel refuses a rule it already holds. Depending on its options the
  loader then stops, and the rules after that line are missing, or goes on and
  hides the error.

Check type      audit subsystem state
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with declared audit rules. NOT_APPLICABLE
                where none is declared.

Facts required
  - whether the declared audit rules were read
  - each declared rule with its file and line

Dimensions
  declared  the audit rule files as read in the committed snapshot
  resolved  not evaluated
  active    not evaluated

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - every declared rule file was read
    - every declared line could be read
  Results:
    NOT_EVALUATED  no repeated rule was found and a declared file or line could
                   not be read.
    NOT_APPLICABLE the evidence is sufficient and no audit rule is declared.
    PASS           the evidence is sufficient and no rule repeats another one
                   word for word.
    MANUAL_REVIEW  a rule repeats an earlier one. The observations give both
                   places. A repeated rule that was read is a fact whatever
                   else was not read.
  Never produced: FAIL
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - On most hosts only root can read the audit configuration: a Full Audit
    reads it, and a Standard Audit gives NOT_EVALUATED there.
  - Only the same words count as a repetition. Two spellings of one rule are
    not found.
  - Where the rules directory holds rules, it is the source and the compiled
    file is not compared with itself.
  - Whether the loader reported an error at the last start is not known.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/levels/declared/collection_status
      whether the declared configuration was read
  - sections/auditsys.json
      /evidence/rules
      the declared rules, each with its file and line

Manual verification (read-only)
  Read-only, as root:
  `cat /etc/audit/rules.d/*.rules | grep -v '^#' | sort | uniq -d` prints lines
  that occur more than once.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Keep the rule in the file that owns
  it, and find out which package or person maintains the other file.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
