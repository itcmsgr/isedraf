<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-PRIV-003

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-PRIV-003` does. The record is the only description of the criterion.

```text
ISE-PRIV-003  (version 1, EXPERIMENTAL)
Sudo Rules That Grant Everything Except Named Commands
Introduced in ISEDRAF 0.9.0. Needs at least a Full Audit: /etc/sudoers and its
  includes are read only by a Full Audit (read_sudoers_graph_v1); that is
  necessary, not sufficient.

Purpose
  Sudo Rules That Grant Everything Except Named Commands: whether a sudo rule
  grants every command and tries to take some of them away again.

Why it matters
  A rule such as ALL, !/usr/bin/su looks like a limit and is none: the user can
  copy the excluded program to another name, or start it from another program,
  and run it as root. The people who wrote the rule may believe a control
  exists that does not.

Check type      local sudo delegation
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the Full Audit read /etc/sudoers.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - the declared sudo rules: principals and commands with their negation
  - the command aliases and their members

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
    FAIL           the evidence is sufficient and a rule for a principal other
                   than root grants ALL and excludes at least one named command
                   or alias.
    MANUAL_REVIEW  the evidence is sufficient, nothing gives FAIL, and a rule
                   excludes named commands beside a command alias, or a command
                   alias itself holds ALL with an exclusion, or a rule for a
                   principal other than root or a command alias holds only
                   exclusions, so that what it is meant to grant is not stated.
                   Aliases are not resolved.
    PASS           the evidence is sufficient and neither is found.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Whether a principal is a real account, and which rule applies in the end,
    is not resolved.
  - A rule that grants ALL without an exclusion is not reported here;
    ISE-PRIV-001 covers the case without a password.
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
      SPEC marks a user specification
  - sections/sudo.json
      /evidence/records/<i>/source_path
      the file of the declaration
  - sections/sudo.json
      /evidence/records/<i>/source_line
      the line of the declaration
  - sections/sudo.json
      /evidence/records/<i>/principals
      who the rule is for
  - sections/sudo.json
      /evidence/records/<i>/commands
      the commands with their negation
  - sections/sudo.json
      /evidence/records/<i>/alias_type
      CMND marks a command alias
  - sections/sudo.json
      /evidence/records/<i>/members
      the members of an alias with their negation

Manual verification (read-only)
  Read-only, as root:
  `grep -rnE 'ALL[[:space:]]*,.*!' /etc/sudoers /etc/sudoers.d/` lists
  candidate lines. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Such a rule is usually replaced by a
  list of the commands the person needs. Where full access is intended, say so
  with ALL alone and rely on the record of what was run. Edit with visudo.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
