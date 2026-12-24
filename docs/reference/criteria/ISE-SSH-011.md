<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-SSH-011

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-SSH-011` does. The record is the only description of the criterion.

```text
ISE-SSH-011  (version 1, EXPERIMENTAL)
SSH Weak Message Authentication
Introduced in ISEDRAF 0.9.0. Needs at least a Full Audit: sshd -T is run only
  by a Full Audit (resolve_sshd_effective_config_v1); that is necessary, not
  sufficient.

Purpose
  SSH Weak Message Authentication: whether the message authentication
  algorithms the SSH daemon offers include ones built on MD5.

Why it matters
  Message authentication detects a changed packet. MD5 is retired, and offering
  it keeps old clients in use that have other weaknesses. Tags shortened to 96
  bits leave a smaller margin against forgery.

Check type      effective daemon configuration
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host where the Full Audit ran sshd -T.
                Role-independent. This criterion never yields NOT_APPLICABLE.

Facts required
  - the collection status of the resolved dimension: the coverage entry whose
    operation_id is resolve_sshd_effective_config_v1
  - the list of names the resolved setting reports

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
    - exactly one RESOLVED_SETTING record has keyword macs
  Results:
    NOT_EVALUATED  the resolved dimension is not COLLECTED (every Standard
                   Audit, a refused or failed sshd -T), the setting is not
                   reported exactly once, or its value is not one this
                   criterion knows.
    NOT_EVALUATED  the list holds a name this criterion does not know and none
                   that gives FAIL. The name is shown.
    FAIL           the evidence is sufficient and the list holds an algorithm
                   built on MD5.
    MANUAL_REVIEW  the evidence is sufficient, nothing gives FAIL, every name
                   is known, and the list holds a tag shortened to 96 bits or
                   RIPEMD.
    PASS           the evidence is sufficient and every name is a known one
                   outside those two groups.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - Global effective configuration only: a value that a Match block sets for
    some users, groups or addresses is not resolved.
  - The list the daemon offers, not the algorithm a session used.
  - SHA-1 inside HMAC is not reported: the known attacks on SHA-1 do not apply
    to that use.
  - The names known to this criterion are fixed in this version; a newer
    algorithm gives NOT_EVALUATED, never PASS.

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
  Read-only, as root: `sshd -T | grep -i '^macs'` prints the global value. The
  command changes nothing.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. The usual correction is to remove a
  local MACs line, so that the software's own list applies; check old clients
  first.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
