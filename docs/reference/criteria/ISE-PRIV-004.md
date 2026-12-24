<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-PRIV-004

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-PRIV-004` does. The record is the only description of the criterion.

```text
ISE-PRIV-004  (version 1, EXPERIMENTAL)
Sudo Commands Run in Their Own Terminal
Introduced in ISEDRAF 0.9.0. Needs at least a Full Audit: /etc/sudoers and its
  includes are read only by a Full Audit (read_sudoers_graph_v1); that is
  necessary, not sufficient.

Purpose
  Sudo Commands Run in Their Own Terminal: whether the declared sudo policy
  sets use_pty.

Why it matters
  A program started through sudo can leave a process behind that keeps the
  terminal of the user. That process could type commands into the user's
  session after sudo has ended. With use_pty, the program gets a terminal of
  its own, which ends with it.

Check type      local sudo delegation
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the Full Audit read /etc/sudoers.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - every Defaults setting named use_pty, with its scope, negation, file and
    line

Dimensions
  declared  the local sudo policy files as read in the committed snapshot
  resolved  not evaluated: aliases and the precedence between scope types are
            not resolved
  active    not evaluated: sudo is not run

How it is evaluated
  Input: the committed, verified snapshot only: sections/sudo.json whose digest
    matches the snapshot manifest. The sudo policy is read only by a Full Audit
    (read_sudoers_graph_v1); a Standard Audit records it NOT_TESTED.
  Evidence is sufficient when:
    - the coverage entry for /etc/sudoers with operation_id
      read_sudoers_graph_v1 has status COLLECTED
    - the sudo section is COLLECTED, its include_status is COLLECTED and its
      malformed_count is 0, with no UNSUPPORTED record
  Results:
    NOT_EVALUATED  the declared sudo policy was not read completely (every
                   Standard Audit, an absent /etc/sudoers, an include or a line
                   that could not be read).
    PASS           the evidence is sufficient, use_pty is set only for the
                   whole policy, and the last setting turns it on.
    FAIL           the evidence is sufficient, use_pty is set only for the
                   whole policy, and the last setting is !use_pty.
    MANUAL_REVIEW  the evidence is sufficient and use_pty is not set (the
                   built-in value depends on the version of sudo), is set for
                   part of the policy only, or is set differently in several
                   files.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - The version of sudo, which decides the built-in value, is not used.
  - The order of settings in different files is not established from the
    evidence.
  - Only the local sudo policy files are read; LDAP and SSSD sudo rules are
    not.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1sudo.json
      the digest that binds the sudo section
  - sections/sudo.json
      /collection_status
      the collection status of the declared sudo policy
  - sections/sudo.json
      /evidence/provenance/coverage/<i>/status
      status of the coverage entry for /etc/sudoers read by
      read_sudoers_graph_v1
  - sections/sudo.json
      /evidence/provenance/coverage/<i>/operation_id
      the fixed operation that selects that coverage entry
  - sections/sudo.json
      /evidence/provenance/coverage/<i>/source
      the file of that coverage entry (/etc/sudoers)
  - sections/sudo.json
      /evidence/provenance/coverage/<i>/access_outcome
      why /etc/sudoers was not read, when it was not
  - sections/sudo.json
      /evidence/provenance/include_status
      whether every include was read
  - sections/sudo.json
      /evidence/provenance/malformed_count
      lines that could not be read
  - sections/sudo.json
      /evidence/records/<i>/kind
      DEFAULTS marks a Defaults setting
  - sections/sudo.json
      /evidence/records/<i>/source_path
      the file of the setting
  - sections/sudo.json
      /evidence/records/<i>/source_line
      the line of the setting
  - sections/sudo.json
      /evidence/records/<i>/scope_type
      global, user, run-as, host or command
  - sections/sudo.json
      /evidence/records/<i>/scope
      the scope as written
  - sections/sudo.json
      /evidence/records/<i>/options
      the options with their negation

Manual verification (read-only)
  Read-only, as root: `grep -rn use_pty /etc/sudoers /etc/sudoers.d/` lists the
  settings. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. The usual correction is one line,
  Defaults use_pty, edited with visudo; check first that no unattended job
  depends on the old behaviour.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
