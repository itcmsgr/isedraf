<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.9: comparability decisions for the twelve audit areas

Status: IMPLEMENTED for the comparison of two runs. New baselines use the wider profile of section 7 (D-140).
Implements: SCOPE-045, CMP-020, CMP-021, CMP-030, CMP-031, NORM-037

The same decisions as data: `lib/isedraf/baseline/parts.py`. The comparison: `lib/isedraf/compare/`.

## 1. Rules for every area

An area is compared in parts. A part is one source with its own collection status, so a source that was not read does not hide the sources that were.

- **Compared:** only fields classified as STATE (SCOPE-045). A field without a class makes its part NOT_COMPARABLE; it is never dropped.
- **Requirement:** both runs COLLECTED the part, with the same section schema version. A PARTIAL part is not compared.
- **Never compared:** identifiers, times, digests of files, counters, line numbers and file positions.
- **Pairing:** entities with the same identity key are paired, equal ones first, then the rest in recorded order. An entity left over is ADDED or REMOVED.
- **Order:** where order has meaning, a changed order is one ORDER_CHANGED row. A recorded position is compared as order, not as a value.
- **Completeness:** when two states differ and no row explains it, one ORDER_CHANGED row still says so.
- **Shown values:** a value that looks like a credential is compared and shown as `<not shown>`. The filter is a list of name patterns and can miss an unusual form.

## 2. Reasons for NOT_COMPARABLE

| Reason | Meaning |
| --- | --- |
| `NOT_COLLECTED_IN_BOTH` | neither run collected the part completely |
| `EVIDENCE_GAINED`, `EVIDENCE_LOST` | one run collected it. A coverage change, never a host change |
| `SCHEMA_VERSION_CHANGED` | the section schema differs |
| `METHOD_CHANGED` | the states differ and so does the collector, parser or source context. Interpretation REVIEW_REQUIRED |
| `STATE_NOT_ESTABLISHED` | an unclassified field or a malformed section |
| `AREA_NOT_COMPARABLE` | decided below: the area holds no STATE field |

With a different method and an equal state the part is UNCHANGED, and the changed method is recorded (CMP-021). For two whole runs the reasons are `HOST_MISMATCH`, `HOST_IDENTITY_NOT_COLLECTED`, `DOES_NOT_VERIFY`, `FILES_NOT_PRESENT` and `NO_AUDIT_SECTIONS`.

## 3. Areas that are compared

| Part | Identity key | Compared fields | Order |
| --- | --- | --- | --- |
| `accounts.passwd` | account name | uid, group, home, shell, source | kept: the first of two equal names wins |
| `accounts.groups` | group name | gid, members, source | kept |
| `accounts.shadow` | account name | password state and ageing values, never a hash | kept |
| `hostname.declared`, `hostname.active` | the source | the name | one value |
| `mounts.declared` | mount target | source as written, type, options, dump, pass | only between entries of one target |
| `mounts.active` | mount point | source, root, type, per-mount options | only between mounts on one point |
| `ssh.declared` | kind, scope, match criteria, keyword | keyword, value, criteria | kept: the first value wins |
| `ssh.effective` | keyword | value | kept for a repeated keyword |
| `pam` | service, type, kind, module or included service | control, arguments, include edges | kept: the stack is read in order |
| `sudo` | alias, or principals and host, or defaults scope | members, options, run-as lists, commands | kept: the last match wins |
| `loginpolicy` | key, or limits domain, type and item | value | kept |
| `authorizedkeys` | account and key fingerprint | key type, option names | kept |
| `time.declared` | directive and value | directive, value | kept |
| `auditsys.declared` | file path; daemon key; rule set with watch path, control or rule text | all rule fields, daemon values, file order | kept: the first matching rule wins |
| `auditsys.kernel_settings` | the kernel | enabled, failure mode, limits | one entry |
| `auditsys.loaded_rules` | watch path, control or rule text | all rule fields | kept |
| `auditsys.service` | the audit daemon | load, active, sub and unit file state | one entry |

## 4. Excluded and volatile fields, and normalization

| Area | Excluded, and why | Normalization |
| --- | --- | --- |
| accounts | the comment field is an observation; line numbers are provenance | none |
| hostname | trailing newline and extra lines are observations | none |
| mounts, declared | raw option text and field count repeat other fields; the tag of a source is derived | an omitted dump or pass value is 0 |
| mounts, active | mount numbers, device numbers and peer groups are new at every mount; filesystem options hold sizes and layer paths | automounts and what they mounted, namespace handles, and mounts below session, credential and container directories are left out and counted; a loop device loses its number |
| ssh | source file and line are provenance | none |
| pam | source file, line and include depth are provenance | none |
| sudo | source file and line are provenance | none |
| loginpolicy | the source family is provenance in the frozen table, so a key that moves between families is not a change | none |
| authorizedkeys | comments are not kept; which declaration led to the file is provenance | none |
| time | offset, selected source, stratum, synchronization, uptime and query outcomes change by themselves | none |
| auditsys | file digests change with a comment; lost and backlog counters move by themselves | the kernel's rule text is already normalized by the section |

## 5. Particular requirements and limits

- **accounts:** the shadow file needs a Full Audit. Without it, accounts and groups are still compared.
- **ssh.effective:** Full Audit only.
- **mounts.active:** two runs that read different kinds of mount table have a different method.
- **pam, sudo and audit rules:** the digest of the raw line is STATE in the frozen tables, so a change of spacing alone is reported as a change of that field.
- **authorizedkeys:** compared only where the whole area was COLLECTED. Option values are not kept, so a changed value of a forced command is not seen.
- **time.declared:** the name of the time service is part of the method. Without a configuration file of a supported service the part is NOT_TESTED.
- **auditsys.declared:** the version of the rule normalization table is part of the method.
- A file that does not exist is NOT_TESTED, not an empty state. A file that appears between two runs is therefore evidence gained.

## 6. Areas that are not compared

Only a change of their collection status is reported.

| Part | Reason |
| --- | --- |
| `inventory` | Its fields are observations: sizes, use, uptime, leases, versions. Its own classification is outside SCOPE-045 and states that it never drives a comparison. |
| `nss` | Its frozen table has no STATE field: it says where identities may come from. The accounts themselves are compared. |
| `auditsys.observed` | Log records are events, not state. |

## 7. Approved baselines

A baseline approved under `v0.4-default-1` keeps that profile, its four sections and its meaning. The comparison of two runs never reads or changes a baseline.

New approvals use `v0.9-default-1` (D-140). It requires `pam` too, and tracks `sudo`, `mounts.declared` and `auditsys.declared` when the approved run holds them (BASE-027). Active mounts, kernel rules and time stay outside it: they are not available in every Full Audit.

## 8. The coverage and exclusion matrix

A report holds the matrix as `baseline_coverage`, with one row for each part of sections 3 and 6 and one for the host identity. `lib/isedraf/baseline/coverage.py` makes it from the tables the comparison uses, so a new part or field appears in it. It is shown on the Baseline page and in the workbook. `not_tracked` keeps its narrower meaning: the optional parts that the approved run did not hold.

| `baseline` | Meaning |
| --- | --- |
| `TRACKED` | the baseline compares it |
| `OPTIONAL` | a new approval would track it when the approved run collected it completely; only in a report without a baseline comparison |
| `NOT_HELD_BY_THE_APPROVED_RUN` | optional, and the approved run did not hold it: the parts of `not_tracked` |
| `OUTSIDE_THE_PROFILE` | the profile does not name it. A comparison of two runs covers it |
| `NO_STATE_TO_COMPARE` | section 6 |

Each row names the fields that are compared and those that are left out, by class: an observation changes by itself, a derived field repeats a compared one, and provenance says how a value was read.
