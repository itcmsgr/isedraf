<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-ACCOUNT-006

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-ACCOUNT-006` does. The record is the only description of the criterion.

```text
ISE-ACCOUNT-006  (version 1, EXPERIMENTAL)
Minimum Password Age Above the Maximum
Introduced in ISEDRAF 0.7.1. Needs at least a Full Audit: /etc/shadow is
  collected only by a Full Audit (read_shadow_v1); that is necessary, not
  sufficient.

Purpose
  Detect Minimum Password Age Above the Maximum: local accounts whose
  /etc/shadow minimum password age, as committed, is greater than their maximum
  password age. The conclusion is an observation of those two fields only.

Why it matters
  When the minimum age exceeds the maximum, the password expires before the
  account is allowed to change it, so the user can be left unable to set a new
  password. The contradiction is a configuration error worth knowing about.

Check type      local credential storage
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with local accounts. Role-independent. This
                criterion never yields NOT_APPLICABLE.

Facts required
  - the collection status of etc/passwd and etc/shadow, per source
  - whether a compat INCLUDE directive widens either source
  - for every local account: its shadow relation and, when PRESENT, the minimum
    and maximum password age fields with how each was read (OBSERVED,
    UNSPECIFIED for an empty field, MALFORMED)

Dimensions
  declared  the local passwd and shadow files as read in the committed snapshot
  resolved  not evaluated: the password change policy PAM applies is not
            observed
  active    not evaluated: no password change is attempted

How it is evaluated
  Input: the committed, verified snapshot only: sections/accounts.json whose
    digest matches the snapshot manifest. etc/shadow is collected only by a
    Full Audit (read_shadow_v1); a Standard Audit records it NOT_TESTED.
  Evidence is sufficient when:
    - sources["etc/passwd"].status and sources["etc/shadow"].status are
      COLLECTED
    - remote_identity_inclusion.via_compat_directives_in lists neither
      etc/passwd nor etc/shadow
    - every local account's shadow relation is PRESENT and each of its two age
      fields is established: a non-negative number, an empty field, or -1
    - An empty field (UNSPECIFIED) means no limit (shadow(5)). A literal -1 is
      kept apart from an empty field in the evidence and also means no limit,
      because glibc stores an empty field as -1. An account with either age
      without a limit is counted as without a set limit and is not compared.
    - 99999 is compared as a number. Equal ages are consistent. An observed 0
      stays 0.
  Results:
    FAIL           at least one account has two numeric ages with the minimum
                   greater than the maximum. The result names each such account
                   with both values; other accounts whose ages are not
                   established are listed as observations.
    NOT_EVALUATED  no contradiction was found and the evidence is not
                   sufficient: a required source is not COLLECTED, a compat
                   INCLUDE widens a source, an account has no shadow record or
                   its relation is not established, or an age field is
                   MALFORMED or a negative number other than -1. The reason
                   names the gap.
    PASS           the evidence is sufficient and no account has a minimum age
                   greater than its maximum. The reason gives the number of
                   numeric comparisons and the number of accounts without a set
                   limit.
  Never produced: NOT_APPLICABLE, MANUAL_REVIEW
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - The conclusion concerns the two /etc/shadow fields as committed. Whether a
    password change is refused, and the PAM policy that applies, are not
    tested.
  - Other ageing fields (last change, warning, inactivity, expiry) and the
    defaults in /etc/login.defs are outside this criterion.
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
      /evidence/sources/etc~1shadow/status
      shadow collection status
  - sections/accounts.json
      /evidence/remote_identity_inclusion/via_compat_directives_in
      identity domain widened beyond the files
  - sections/accounts.json
      /evidence/local_accounts/<i>/shadow_record
      shadow relation of each account
  - sections/accounts.json
      /evidence/local_accounts/<i>/shadow/min_days
      minimum password age in days
  - sections/accounts.json
      /evidence/local_accounts/<i>/shadow/min_days_source
      how the minimum age field was read (OBSERVED, UNSPECIFIED, MALFORMED)
  - sections/accounts.json
      /evidence/local_accounts/<i>/shadow/max_days
      maximum password age in days
  - sections/accounts.json
      /evidence/local_accounts/<i>/shadow/max_days_source
      how the maximum age field was read (OBSERVED, UNSPECIFIED, MALFORMED)
  - sections/accounts.json
      /evidence/local_accounts/<i>/name_bytes_hex
      exact name of each account
  - sections/accounts.json
      /evidence/local_accounts/<i>/passwd_line
      line of each account

Manual verification (read-only)
  Read-only, as root:
  `awk -F: '$4 != "" && $5 != "" && $4 != -1 && $5 != -1 && $4+0 > $5+0 {print NR": "$1" min="$4" max="$5}' /etc/shadow`
  lists entries whose minimum age exceeds the maximum. The command changes
  nothing and prints no password material.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. The minimum and maximum ages are
  usually corrected with chage after confirming the account's intended password
  policy.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  debian 12 amd64, Full Audit, build 78e5f5f
    unchanged host: PASS, independently confirmed
    temporary account with minimum 30 and maximum 10: FAIL, independently
      confirmed
  Fixture, tests/test_criteria_d134.py
    minimum 30 above maximum 10 beside an account whose age cannot be read:
      FAIL, by fixture
```
