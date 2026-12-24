<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-AUTH-003

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-AUTH-003` does. The record is the only description of the criterion.

```text
ISE-AUTH-003  (version 1, EXPERIMENTAL)
Password Quality Module Declared
Introduced in ISEDRAF 0.9.0. Needs at least a Standard Audit: /etc/pam.d is
  world-readable; a Standard Audit collects it; that is necessary, not
  sufficient.

Purpose
  Password Quality Module Declared: whether the stack that changes a password
  names a module that refuses weak ones.

Why it matters
  People choose passwords that are easy to guess when nothing stops them. A
  quality module checks a new password for length, common words and similarity
  to the old one before it is accepted.

Check type      declared authentication stack
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host that uses PAM. Role-independent. This
                criterion never yields NOT_APPLICABLE.

Facts required
  - the collection status of the pam section
  - the password rules of the PAM service passwd and of every service it
    includes

Dimensions
  declared  the PAM files under /etc/pam.d as read in the committed snapshot
  resolved  not evaluated: the control fields that decide which module runs are
            not applied
  active    not evaluated: no login is attempted

How it is evaluated
  Input: the committed, verified snapshot only: sections/pam.json whose digest
    matches the snapshot manifest. A Standard Audit is sufficient.
  Evidence is sufficient when:
    - the pam section is COLLECTED: every file and every include was read
    - at least one line belongs to the service passwd
  Results:
    NOT_EVALUATED  the pam section is not COLLECTED, or no PAM file for the
                   service passwd was found.
    PASS           the evidence is sufficient and a password rule in the stack
                   names pam_pwquality, pam_passwdqc or pam_cracklib.
    MANUAL_REVIEW  the evidence is sufficient and no password rule in the stack
                   names one of them. The basic checks that pam_unix makes by
                   itself do not count.
  Never produced: NOT_APPLICABLE, FAIL
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - A named module is not shown to work: its limits and its control field are
    not evaluated.
  - Accounts whose passwords are kept in a directory service are checked there,
    which is not observed.
  - Passwords that exist already are not evaluated.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1pam.json
      the digest that binds the pam section
  - sections/pam.json
      /collection_status
      the collection status of the declared PAM configuration
  - sections/pam.json
      /evidence/records/<i>/kind
      RULE marks a module line, EDGE an include
  - sections/pam.json
      /evidence/records/<i>/service
      the PAM service (file) of the line
  - sections/pam.json
      /evidence/records/<i>/type
      the rule type: auth, account, password or session
  - sections/pam.json
      /evidence/records/<i>/module
      the module a rule names
  - sections/pam.json
      /evidence/records/<i>/target_service
      the service an include reads
  - sections/pam.json
      /evidence/records/<i>/source_line
      the line number

Manual verification (read-only)
  Read-only: `grep -rnE 'pam_(pwquality|passwdqc|cracklib)' /etc/pam.d/` lists
  the lines. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Where local passwords are used,
  installing the distribution's password quality package usually adds the
  module to the PAM files.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
