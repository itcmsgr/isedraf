<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-TIME-001

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-TIME-001` does. The record is the only description of the criterion.

```text
ISE-TIME-001  (version 1, EXPERIMENTAL)
Clock Reported Synchronized
Introduced in ISEDRAF 0.9.0. Needs at least a Standard Audit: the kernel's flag
  and the time service's own answer are readable without privilege; that is
  necessary, not sufficient.

Purpose
  Clock Reported Synchronized: whether the kernel and the time service of the
  host reported a synchronized clock at the time of the run.

Why it matters
  Every record of what happened on a host carries its time. When the clock
  drifts, events on several hosts can no longer be put in order, certificates
  can be refused, and an investigation loses its timeline.

Check type      clock synchronization
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - the answer the time section derived from the kernel's flag and the time
    service
  - the time service that was found

Dimensions
  declared  not evaluated: a configured server does not show that the clock
            follows it
  resolved  not evaluated
  active    what the kernel and the time service reported at the time of the
            run

How it is evaluated
  Input: the committed, verified snapshot only: sections/time.json whose digest
    matches the snapshot manifest. No time server is contacted.
  Evidence is sufficient when:
    - the time section holds evidence and its answer is REPORTED_SYNCHRONIZED
      or REPORTED_NOT_SYNCHRONIZED
  Results:
    NOT_EVALUATED  the run holds no time section or no evidence in it, or the
                   answer is NOT_ESTABLISHED: the signals conflict, or only one
                   was read.
    PASS           the answer is REPORTED_SYNCHRONIZED: the kernel and the time
                   service agree, or the time service is a running chronyd with
                   rtcsync, whose own statement the kernel's flag then is.
    FAIL           the answer is REPORTED_NOT_SYNCHRONIZED: one of them
                   reported no synchronization and the other did not contradict
                   it.
  Never produced: NOT_APPLICABLE, MANUAL_REVIEW
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - In a Full Audit on a host that uses chrony, the audit cannot ask the time
    daemon. The kernel's flag then decides, if chronyd is running and its
    configuration has rtcsync; the source and the offset stay unknown. Without
    rtcsync the result is NOT_EVALUATED. A Standard Audit can ask the daemon.
  - What the host reported, not a measurement: the time is not compared with
    another clock.
  - A host that started a moment ago can report no synchronization for a short
    time.
  - A virtual machine whose host sets the clock without telling the kernel is
    reported as not synchronized.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1time.json
      the digest that binds the time section
  - sections/time.json
      /evidence/answer
      whether synchronization was reported
  - sections/time.json
      /evidence/mechanism/name
      the time service found

Manual verification (read-only)
  Read-only: `timedatectl show` prints NTPSynchronized; `chronyc tracking`
  prints the state of chrony. Neither changes anything.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Usually one time service is enabled
  and given servers the host can reach; check the network path to them first.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
