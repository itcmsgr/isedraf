<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-SSH-007

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-SSH-007` does. The record is the only description of the criterion.

```text
ISE-SSH-007  (version 1, EXPERIMENTAL)
SSH Login Time Limit
Introduced in ISEDRAF 0.9.0. Needs at least a Full Audit: sshd -T is run only
  by a Full Audit (resolve_sshd_effective_config_v1); that is necessary, not
  sufficient.

Purpose
  SSH Login Time Limit: whether the SSH daemon closes a connection that does
  not log in within a time limit.

Why it matters
  The daemon accepts only a limited number of connections that have not logged
  in yet. Without a time limit, anyone who can reach the port can hold those
  places open and keep administrators out.

Check type      effective daemon configuration
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the Full Audit ran sshd -T.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - the collection status of the resolved dimension: the coverage entry whose
    operation_id is resolve_sshd_effective_config_v1
  - the resolved setting logingracetime and its value

Dimensions
  declared  not evaluated
  resolved  sshd -T without a connection context: the global effective
            configuration
  active    not evaluated: no connection is attempted

How it is evaluated
  Input: the committed, verified snapshot only: sections/ssh.json whose digest
    matches the snapshot manifest. sshd -T is run only by a Full Audit.
  Evidence is sufficient when:
    - the one coverage entry whose operation_id is
      resolve_sshd_effective_config_v1 has status COLLECTED
    - exactly one RESOLVED_SETTING record has keyword logingracetime
  Results:
    NOT_EVALUATED  the resolved dimension is not COLLECTED (every Standard
                   Audit, a refused or failed sshd -T), the setting is not
                   reported exactly once, or its value is not one this
                   criterion knows.
    PASS           the evidence is sufficient and the value is a number above
                   0. How long the limit should be is not judged.
    FAIL           the evidence is sufficient and the value is 0: no limit.
  Never produced: NOT_APPLICABLE, MANUAL_REVIEW
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Global effective configuration only: a value that a Match block sets for
    some users, groups or addresses is not resolved.
  - A PASS states only that a limit exists, not that its length suits the host.
  - Limits set by a firewall or by the service manager are not evaluated.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1ssh.json
      the digest that binds the ssh section
  - sections/ssh.json
      /evidence/provenance/coverage/<i>/status
      status of the coverage entry whose operation_id is
      resolve_sshd_effective_config_v1
  - sections/ssh.json
      /evidence/provenance/coverage/<i>/operation_id
      the fixed operation that selects that coverage entry
  - sections/ssh.json
      /evidence/records/<i>/kind
      RESOLVED_SETTING marks an sshd -T line
  - sections/ssh.json
      /evidence/records/<i>/keyword
      the setting name
  - sections/ssh.json
      /evidence/records/<i>/value
      the setting value

Manual verification (read-only)
  Read-only, as root: `sshd -T | grep -i '^logingracetime'` prints the global
  value. The command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. LoginGraceTime is usually set to
  between 30 and 120 seconds; remove a value of 0 unless it was set on purpose
  to work around a fault, and then update the software.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
