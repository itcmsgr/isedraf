<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-AUTH-004

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-AUTH-004` does. The record is the only description of the criterion.

```text
ISE-AUTH-004  (version 1, EXPERIMENTAL)
Declared Default File Mode Mask
Introduced in ISEDRAF 0.9.0. Needs at least a Standard Audit: /etc/login.defs
  is world-readable; a Standard Audit collects it; that is necessary, not
  sufficient.

Purpose
  Declared Default File Mode Mask: whether the UMASK declared in
  /etc/login.defs lets new files be created writable by other users.

Why it matters
  The mask removes permissions from every new file. When it leaves write
  permission for everyone, any user of the host can change the files another
  user creates, start files and scripts included.

Check type      login policy
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with /etc/login.defs. Role-independent. This
                criterion never yields NOT_APPLICABLE.

Facts required
  - the collection status of the LOGIN_DEFS source family
  - the UMASK records declared in /etc/login.defs: value, retention and
    malformed flag

Dimensions
  declared  the UMASK value declared in /etc/login.defs as committed
  resolved  not evaluated: shell start files and PAM can set another mask
  active    not evaluated: running processes are not inspected

How it is evaluated
  Input: the committed, verified snapshot only: sections/loginpolicy.json whose
    digest matches the snapshot manifest. A Standard Audit is sufficient.
  Evidence is sufficient when:
    - every provenance source of family LOGIN_DEFS has status COLLECTED
    - exactly one UMASK record exists, retained verbatim, as an octal number
      that starts with 0
  Results:
    NOT_EVALUATED  the evidence is not sufficient: a source not COLLECTED,
                   UMASK not declared exactly once, or a value without the
                   leading 0, which some readers take as decimal.
    FAIL           the evidence is sufficient and the mask leaves write
                   permission for other users.
    MANUAL_REVIEW  the evidence is sufficient and the mask leaves write
                   permission for the group only, which is safe only where each
                   user has a private group.
    PASS           the evidence is sufficient and the mask removes write
                   permission for the group and for other users.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - The declared setting only. Shell start files, PAM and services can set
    another mask.
  - Whether new files can be read by other users is a matter of policy and is
    not judged.
  - Permissions of files that exist already are not evaluated.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1loginpolicy.json
      the digest that binds the loginpolicy section
  - sections/loginpolicy.json
      /evidence/provenance/sources/<i>/family
      the source family
  - sections/loginpolicy.json
      /evidence/provenance/sources/<i>/status
      the collection status of each source
  - sections/loginpolicy.json
      /evidence/records/<i>/family
      the record family
  - sections/loginpolicy.json
      /evidence/records/<i>/key
      the declared key
  - sections/loginpolicy.json
      /evidence/records/<i>/value
      the declared value
  - sections/loginpolicy.json
      /evidence/records/<i>/retention
      whether the value is retained verbatim
  - sections/loginpolicy.json
      /evidence/records/<i>/malformed
      whether the line was read exactly

Manual verification (read-only)
  Read-only: `grep -E '^[[:space:]]*UMASK' /etc/login.defs` prints the declared
  value. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. UMASK is usually set to 022, or to
  027 or 077 where other users must not read new files; check shell start files
  as well.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
