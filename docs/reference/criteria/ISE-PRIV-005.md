<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-PRIV-005

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-PRIV-005` does. The record is the only description of the criterion.

```text
ISE-PRIV-005  (version 1, EXPERIMENTAL)
Sudo Policy Files Changed by Root Only
Introduced in ISEDRAF 0.10.0. Needs at least a Full Audit: /etc/sudoers and its
  includes are read only by a Full Audit (read_sudoers_graph_v1); that is
  necessary, not sufficient.

Purpose
  Sudo Policy Files Changed by Root Only: whether an account other than root
  can change a file of the sudo policy.

Why it matters
  Whoever can write one of these files can give themselves every right on the
  host.

Check type      local sudo delegation
Severity        high (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with a sudo policy that a Full Audit read.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - owner, group and mode of /etc/sudoers and of every included file

Dimensions
  declared  the policy files as observed in the committed snapshot
  resolved  not evaluated
  active    not evaluated

How it is evaluated
  Input: the committed, verified snapshot only: sections/sudo.json whose digest
    matches the snapshot manifest.
  Evidence is sufficient when:
    - the declared policy was COLLECTED with every include
    - owner and mode of every policy file were observed
  Results:
    NOT_EVALUATED  the declared policy was not read completely, or the owner
                   and mode of a file were not observed.
    PASS           every policy file belongs to root, and neither another group
                   nor every user may write to it.
    FAIL           a policy file belongs to another account, or another group
                   or every user may write to it.
  Never produced: NOT_APPLICABLE, MANUAL_REVIEW
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Access lists (ACL) and the directories above the files are not evaluated.
  - Read access for everyone is not judged: it shows the policy, it does not
    change it.
  - sudo itself refuses some of these states; the criterion does not depend on
    that.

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
      /evidence/provenance/files
      each policy file read, with its owner, group and mode

Manual verification (read-only)
  Read-only, as root: `ls -ln /etc/sudoers /etc/sudoers.d/` prints owner, group
  and mode as numbers.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Find out which package or tool set
  the owner or mode, and keep a root console open while sudo policy is changed.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
