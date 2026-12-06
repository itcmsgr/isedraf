<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-ACCOUNT-003

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-ACCOUNT-003` does. The record is the only description of the criterion.

```text
ISE-ACCOUNT-003  (version 2, EXPERIMENTAL)
Duplicate Local UIDs
Introduced in ISEDRAF 0.3.0. Needs at least a Standard Audit: /etc/passwd is
  world-readable; a Standard Audit collects it; that is necessary, not
  sufficient.

Purpose
  Detect Duplicate Local UIDs: two or more different local account names in
  /etc/passwd, as committed, that share one UID. The conclusion is scoped to
  that file.

Why it matters
  The kernel knows accounts only by UID. Two names with the same UID are the
  same identity to every file, process and log entry, so actions under one
  cannot be told apart from actions under the other.

Check type      local account identity
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - the collection status of etc/passwd, per source, and whether a compat
    INCLUDE widens it
  - for every local passwd record: the exact name bytes, the numeric UID and
    the line
  - for a name repeated on several lines with one UID: the primary GID, home
    directory and shell of each of those lines

Dimensions
  declared  the local passwd file as read in the committed snapshot
  resolved  not evaluated: NSS resolution through other services is not
            observed
  active    not evaluated: running processes are not inspected

How it is evaluated
  Input: the committed, verified snapshot only: sections/accounts.json whose
    digest matches the snapshot manifest. A Standard Audit is sufficient.
  Evidence is sufficient when:
    - sources["etc/passwd"].status is COLLECTED
    - remote_identity_inclusion.via_compat_directives_in does not list
      etc/passwd
    - every local passwd record carries a numeric UID and exact name bytes
  Results:
    NOT_EVALUATED  the evidence is not sufficient (above). A duplicate seen in
                   insufficient evidence is reported as an observation, never
                   as FAIL.
    FAIL           the evidence is sufficient and two or more records with
                   different exact name bytes have the same UID.
    MANUAL_REVIEW  the evidence is sufficient, no two different names share a
                   UID, but one name appears on more than one line with
                   different UIDs: which line the system resolves is a
                   judgement this criterion does not make, so the lines are
                   listed for a person to decide. Repeated lines of one name
                   with the same UID are listed as an observation and do not
                   change the result: the observation names the lines and, for
                   each of primary GID, home and shell whose value differs
                   between them, its value on each line; identical lines keep
                   the short note. Which of the lines the system resolves is
                   not stated.
    PASS           the evidence is sufficient and every UID belongs to exactly
                   one name.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Only /etc/passwd is evaluated. A PASS means that, in /etc/passwd as
    committed, every UID belongs to one name; UIDs from other identity sources
    are not observed.
  - UID 0 shared by root and another name is also reported by ISE-ACCOUNT-001.
  - Only the local account files are evaluated. Identities from other NSS
    services (LDAP and other directory services, SSSD, NIS maps), containers or
    user namespaces are not observed and are not covered.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1accounts.json
      the digest that binds the accounts section
  - sections/accounts.json
      /evidence/sources/etc~1passwd/status
      passwd collection status
  - sections/accounts.json
      /evidence/remote_identity_inclusion/via_compat_directives_in
      identity domain widened beyond the file
  - sections/accounts.json
      /evidence/local_accounts/<i>/uid
      numeric UID of each record
  - sections/accounts.json
      /evidence/local_accounts/<i>/name_bytes_hex
      exact name of each record
  - sections/accounts.json
      /evidence/local_accounts/<i>/passwd_line
      line of each record
  - sections/accounts.json
      /evidence/local_accounts/<i>/primary_gid
      primary GID of a repeated line, cited when it differs between the lines
  - sections/accounts.json
      /evidence/local_accounts/<i>/home
      home directory of a repeated line, cited when it differs between the
      lines
  - sections/accounts.json
      /evidence/local_accounts/<i>/shell
      shell of a repeated line, cited when it differs between the lines

Manual verification (read-only)
  Read-only: `cut -d: -f3 /etc/passwd | sort | uniq -d` lists UIDs that appear
  more than once. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Duplicate UIDs are usually resolved
  by giving each account its own UID, after re-owning the files of the moved
  account; the change affects file ownership and running processes, so it is
  planned.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  debian 12 amd64, Full Audit, build bf0c0a6
    unchanged host after the upgrade from 0.5.0: PASS, ran, not independently
      verified, NEEDS_RECHECK
  ubuntu 24.04 amd64, Full Audit, build bf0c0a6
    unchanged host after the upgrade from 0.5.0: PASS, ran, not independently
      verified, NEEDS_RECHECK
  rocky 9.7 x86_64, Full Audit, build bf0c0a6
    unchanged host after the upgrade from 0.5.0: PASS, ran, not independently
      verified, NEEDS_RECHECK
  almalinux 9.7 x86_64, Full Audit, build bf0c0a6
    unchanged host after the upgrade from 0.5.0: PASS, ran, not independently
      verified, NEEDS_RECHECK
  debian 12 amd64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  ubuntu 24.04 amd64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  rocky 9.7 x86_64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  almalinux 9.7 x86_64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  debian 13 amd64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  ubuntu 26.04 amd64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  ubuntu 22.04 amd64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  almalinux 8.10 x86_64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
  opensuse-leap 15.6 x86_64, Standard Audit, build e18f54c
    unchanged host, tarball run as a normal user: PASS, ran, not independently
      verified
```
