<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-AUTH-002

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-AUTH-002` does. The record is the only description of the criterion.

```text
ISE-AUTH-002  (version 1, EXPERIMENTAL)
Account Lockout Module Declared for SSH Login
Introduced in ISEDRAF 0.9.0. Needs at least a Standard Audit: /etc/pam.d is
  world-readable; a Standard Audit collects it; that is necessary, not
  sufficient.

Purpose
  Account Lockout Module Declared for SSH Login: whether the login stack that
  the SSH daemon uses names a module that locks an account after repeated
  failed logins.

Why it matters
  Without a limit, a password can be guessed for as long as the attacker likes.
  A lockout module counts failures and refuses the account for a time. Lockout
  can also be used to keep people out on purpose, so its absence is a decision
  for a person and not a failure.

Check type      declared authentication stack
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host that uses PAM. Role-independent. This
                criterion never yields NOT_APPLICABLE.

Facts required
  - the collection status of the pam section
  - the auth rules of the PAM service sshd and of every service it includes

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
    - at least one line belongs to the service sshd
  Results:
    NOT_EVALUATED  the pam section is not COLLECTED, or no PAM file for the
                   service sshd was found.
    PASS           the evidence is sufficient and an auth rule in the stack
                   names pam_faillock, pam_tally2 or pam_tally.
    MANUAL_REVIEW  the evidence is sufficient and no auth rule in the stack
                   names one of them.
  Never produced: NOT_APPLICABLE, FAIL
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - A named module is not shown to work: its limits, its place in the stack and
    its other lines are not evaluated.
  - Lockout by another module, by a directory service or by a tool that reads
    the logs is not seen.
  - The SSH daemon uses this stack only when UsePAM is on, which this criterion
    does not read. Key login does not pass through the auth rules.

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
  Read-only: `grep -rnE 'pam_(faillock|tally)' /etc/pam.d/` lists the lines.
  The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Where lockout is wanted, use the
  distribution's own tool to change the PAM files, keep a root session open,
  and choose limits that do not lock out administrators.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
