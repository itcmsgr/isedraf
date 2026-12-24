<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-ACCOUNT-007

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-ACCOUNT-007` does. The record is the only description of the criterion.

```text
ISE-ACCOUNT-007  (version 1, EXPERIMENTAL)
Primary Groups Without a Local Group
Introduced in ISEDRAF 0.9.0. Needs at least a Standard Audit: /etc/passwd and
  /etc/group are world-readable; a Standard Audit collects them; that is
  necessary, not sufficient.

Purpose
  Primary Groups Without a Local Group: whether every local account has a
  primary group number that a local group carries.

Why it matters
  Files an account creates belong to its primary group. When no group has that
  number, the ownership has no name, and the next group that is given the
  number gets access to all those files without anyone deciding so.

Check type      local account identity
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - the collection status of etc/passwd and etc/group
  - for every local account: the primary group number
  - for every local group: its number

Dimensions
  declared  the local passwd and group files as read in the committed snapshot
  resolved  not evaluated: NSS resolution through other services is not
            observed
  active    not evaluated: process credentials are not inspected

How it is evaluated
  Input: the committed, verified snapshot only: sections/accounts.json whose
    digest matches the snapshot manifest. A Standard Audit is sufficient.
  Evidence is sufficient when:
    - sources["etc/passwd"].status and sources["etc/group"].status are
      COLLECTED
    - remote_identity_inclusion.via_compat_directives_in lists neither file
    - every record carries its number and exact name bytes
  Results:
    NOT_EVALUATED  the evidence is not sufficient (above).
    PASS           the evidence is sufficient and every primary group number
                   belongs to a local group.
    MANUAL_REVIEW  the evidence is sufficient and at least one does not.
                   Another identity service may supply the group.
  Never produced: NOT_APPLICABLE, FAIL
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Groups from LDAP, SSSD, NIS or other NSS services are not observed, which
    is why this never gives FAIL.
  - Files that carry the number are not searched for.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1accounts.json
      the digest that binds the accounts section
  - sections/accounts.json
      /evidence/sources/etc~1passwd/status
      passwd collection status
  - sections/accounts.json
      /evidence/sources/etc~1group/status
      group collection status
  - sections/accounts.json
      /evidence/remote_identity_inclusion/via_compat_directives_in
      identity domain widened beyond the files
  - sections/accounts.json
      /evidence/local_accounts/<i>/primary_gid
      the primary group number
  - sections/accounts.json
      /evidence/local_accounts/<i>/name_bytes_hex
      the exact account name
  - sections/accounts.json
      /evidence/local_accounts/<i>/passwd_line
      the line in /etc/passwd

Manual verification (read-only)
  Read-only: `pwck -r` reports accounts whose group does not exist. With -r the
  command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Usually the group is created again
  with its old number, or the account is given another primary group after the
  files with the old number were found and corrected.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
