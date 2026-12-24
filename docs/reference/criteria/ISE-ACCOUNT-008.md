<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-ACCOUNT-008

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-ACCOUNT-008` does. The record is the only description of the criterion.

```text
ISE-ACCOUNT-008  (version 1, EXPERIMENTAL)
Group Members Without a Local Account
Introduced in ISEDRAF 0.9.0. Needs at least a Standard Audit: /etc/passwd and
  /etc/group are world-readable; a Standard Audit collects them; that is
  necessary, not sufficient.

Purpose
  Group Members Without a Local Account: whether every member that a local
  group lists is a local account.

Why it matters
  A name often stays in a group after the account is removed. If a new account
  later gets the same name, it receives the access of that group at once, which
  can include administration rights.

Check type      local account identity
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - the collection status of etc/passwd and etc/group
  - for every local group: the members it lists
  - for every local account: its exact name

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
    PASS           the evidence is sufficient and every listed member is a
                   local account.
    MANUAL_REVIEW  the evidence is sufficient and at least one is not. Another
                   identity service may supply the name.
  Never produced: NOT_APPLICABLE, FAIL
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Accounts from LDAP, SSSD, NIS or other NSS services are not observed, which
    is why this never gives FAIL.
  - /etc/gshadow is not read.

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
      /evidence/local_groups/<i>/explicit_members
      the members the group line lists
  - sections/accounts.json
      /evidence/local_groups/<i>/name_bytes_hex
      the exact group name
  - sections/accounts.json
      /evidence/local_groups/<i>/group_line
      the line in /etc/group

Manual verification (read-only)
  Read-only: `grpck -r` reports group members that do not exist. With -r the
  command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Usually the stale name is taken out
  of the group with the account tools of the distribution, after checking that
  no directory service supplies it.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
