<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-LOG-015

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-LOG-015` does. The record is the only description of the criterion.

```text
ISE-LOG-015  (version 1, EXPERIMENTAL)
System Journal Kept over a Restart
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: /etc/audit is
  readable only by root on common distributions; that is necessary, not
  sufficient.

Purpose
  System Journal Kept over a Restart: whether the system journal is stored on
  disk.

Why it matters
  A journal that lives in memory is gone after a restart, and a restart is
  often the first thing that happens when something is wrong.

Check type      audit operational health
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the journal configuration was read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - the Storage setting of the journal
  - whether /var/log/journal exists

Dimensions
  declared  the configuration files of the journal, and whether its directory
            exists
  resolved  not evaluated
  active    not evaluated

How it is evaluated
  Input: the committed, verified snapshot only: sections/auditsys.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - every configuration file of the journal could be read
    - whether /var/log/journal exists is known where it decides
  Results:
    NOT_EVALUATED  the audit section holds no journal part, a configuration
                   file could not be read, or the setting and the directory do
                   not agree.
    PASS           the journal is stored on disk.
    MANUAL_REVIEW  the journal is kept in memory only, or not at all. A log
                   daemon may write the same messages to files.
  Never produced: FAIL, NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - No journal entry is read, and how far back the journal goes is not known.
  - Whether a log daemon writes the same messages to files is not evaluated.
  - The size limit of the journal is not judged.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1auditsys.json
      the digest that binds the auditsys section
  - sections/auditsys.json
      /evidence/journal
      the journal's settings, and whether its directory for keeping logs exists

Manual verification (read-only)
  Read-only: `ls -ld /var/log/journal` shows whether the directory exists;
  `journalctl --list-boots` lists the starts the journal still holds.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Check first whether a log daemon
  already keeps these messages, and how much space the journal may use.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
