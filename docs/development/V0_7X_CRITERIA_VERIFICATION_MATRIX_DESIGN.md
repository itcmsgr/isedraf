<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.7.x: Where each native criterion has been verified

Status: PLANNING. Written on 2026-12-01 from the owner's rulings of that day (section 2); revised on
2026-12-02 with the owner's decisions on the file name, the source, the gate and `isedraf explain`
(section 11), and the separation of a measurement from its current validity (section 5); revised again
on 2026-12-02 with the owner's four corrections: what the digest signs (section 6), the rules per
status (section 5), a comparable access identifier (section 4) and `explain` on an installed package
(section 8). Nothing here is implemented.

## 1. The question

For every `ISE-*` criterion, a reader must be able to answer three questions:

1. Does the criterion apply to my system, and what does it need? `NATIVE_CRITERIA.csv` and
   `isedraf explain` already answer this (D-130).
2. Where did ISEDRAF take the facts from in this run? The snapshot already answers this: each section
   records its sources, their status and its method (`collector_id`, `collector_version`,
   `parser_version`).
3. Which distribution, version, architecture and route has this criterion actually been verified on,
   with which build, and for which result? **Nothing answers this today.** This design adds it.

The answer to question 3 is never a percentage. It says what was verified, where, and how.

A PASS concerns one host and one run. A verification concerns one build of ISEDRAF on one platform,
and may verify a FAIL or a NOT_EVALUATED as much as a PASS.

## 2. Owner rulings (2026-12-01)

- **Platform key.** `ID` and `VERSION_ID` exactly as `/etc/os-release` gives them on the host, plus the
  architecture and the route. If the host says `12`, the matrix says `12`; if it says `9.7`, the
  verification covers `9.7` only. A major version may be used as a filter in documentation; a
  verification never extends to a version that was not tested.
- **What counts as verified.** `LAB_CONFIRMED` needs an independent reading of the same host state, the
  expected result, the ISEDRAF result, and agreement. The record's `manual_verification` is the starting
  point for the independent reading. A run without an independent reading is `RAN_NOT_VERIFIED`. A
  disagreement stays visible as `MISMATCH`. A verified PASS is never shown as a test of the FAIL path.
- **The build is provenance.** A row always keeps the exact build that was measured. A later release
  may cite it as an earlier verification only while the criterion version, the parser version of every
  section it reads, and the way the source is accessed are all unchanged. A change of launcher,
  privilege or namespace that affects the read makes the row `NEEDS_RECHECK`, even with the same
  `parser_version`. The original measurement is kept.
- **CI.** Each row links, by a stable ID, to a public, de-identified acceptance record. CI checks the
  criterion, the versions, the platform, the route, the scenario, the result and the digest of the
  summary. Raw lab data stays private.
- **Where it is shown.** In the documentation and in `isedraf explain`. If a report ever shows it, only
  as an optional note at display time, naming the matrix version. Snapshots, stored evaluations, hashes
  and baselines never depend on the matrix.

## 3. Files

| File | Answers | Written by |
|---|---|---|
| `docs/reference/NATIVE_CRITERIA.csv` | what each criterion checks (unchanged) | generated from the registry |
| `docs/development/verification/RESULTS.json` (PLANNED) | each verification, de-identified | engineering, from lab runs |
| `docs/reference/NATIVE_CRITERIA_VERIFICATION.csv` (PLANNED) | where and how each criterion was verified | generated from `RESULTS.json` |
| `lib/isedraf/catalog/verification.json` (PLANNED) | what `isedraf explain` reads | generated from `RESULTS.json` |

The CSV is generated and never edited by hand. `RESULTS.json` is the one source, committed with the
acceptance record of the run it came from.

**Name (owner, 2026-12-02).** `NATIVE_CRITERIA_VERIFICATION.csv`. `NATIVE_CRITERIA.csv` says what the
tool supports; the new file says where each result was verified. "Coverage" keeps its present meaning:
acquisition coverage (`lib/isedraf/coverage.py`, SCOPE-022) and the run's coverage in the report.

`RESULTS.json` is the only source of the measurements. The CSV and the "Verified on" part of every
criterion page are generated from it.

## 4. One row

One row is one scenario of one criterion, measured once.

| Column | Example (the first D-134 row) | Notes |
|---|---|---|
| `verification_id` | `VER-0001` | stable; never reused |
| `criterion_id`, `criterion_version` | `ISE-ACCOUNT-006`, `1` | must exist in the registry |
| `distro_id`, `distro_version_id` | `debian`, `12` | exactly as `/etc/os-release` |
| `arch` | `amd64` | as the package manager names it |
| `route` | `FULL_AUDIT` | `STANDARD_AUDIT` or `FULL_AUDIT` |
| `install` | `deb` | `deb`, `rpm` or `tarball` |
| `build_commit`, `package_sha256` | `78e5f5f…`, `456a36cc…` | the installed package's `SOURCE` and digest |
| `sections` | `accounts` collector 1, parser 1 | the method of every section the criterion reads |
| `access` | `engine:/etc/passwd` and `op:read_shadow_v1`, each with its digest | per source read; below |
| `scenario` | `unchanged host` | in ISEDRAF's own words |
| `expected`, `result`, `reason_code` | `PASS`, `PASS`, `NO_MIN_AGE_ABOVE_MAX_AGE` | |
| `independent_check` | `/etc/shadow` ages read with awk | how the independent reading was made |
| `independent_result` | `22 compared, 9 no limit, 0 unresolved` | what it showed, de-identified, never raw output |
| `agreement` | `AGREES` | `AGREES`, `DISAGREES` or empty (section 5) |
| `measured_status` | `LAB_CONFIRMED` | section 5; written once, never changed |
| `acceptance_ref`, `summary_sha256` | `V0_7X_RELEASE_ACCEPTANCE.md#VER-0001`, `…` | section 6 |
| `measured_on` | `2026-12-01` | |

Fixture-only behaviour gets its own row with `install` = `fixture` and `measured_status` `FIXTURE_ONLY`,
so that "this path has only been tested by a fixture" is visible beside the lab rows. Such a row keeps
the build commit, the test file and the exact test (`test_file`, `test_name`); the platform and package
columns are empty.

**The access identifier.** One entry per source the criterion's evaluator reads, each a stable name and
a digest the generator can recompute from the code:

- a read through the supervisor is `op:<operation id>` (for example `op:read_shadow_v1`), and its
  digest is the SHA-256 of the canonical JSON of that operation's contract in
  `lib/isedraf/supervisor/contracts.py`, together with the route;
- a read by the engine itself is `engine:<path>` (for example `engine:/proc/1/mountinfo`), and its
  digest is the SHA-256 of the canonical JSON of the path, the route and the engine's privilege
  reduction (the fixed `setpriv` arguments in `lib/isedraf/launcher/engine.py`).

The digest changes when the operation's contract changes (targets, executable, arguments, bounds,
policies), when the route changes, when the engine's privilege reduction changes, or when the path
changes. A change to how `/etc/shadow` is read therefore changes the access of `ISE-ACCOUNT-006` and
leaves `engine:/proc/1/mountinfo`, and so `ISE-STORAGE-002`, untouched.

## 5. What was measured, and whether it still holds

Two separate fields (owner, 2026-12-02). The first records what the measurement showed; the second
says whether that measurement still covers the current implementation. A reader always sees both: a
row measured as `MISMATCH` whose parser has since changed reads `MISMATCH` and `NEEDS_RECHECK`, never
one in place of the other.

**`measured_status`**, written once in `RESULTS.json` and never changed:

| Value | Meaning |
|---|---|
| `LAB_CONFIRMED` | measured on a lab host; an independent reading of the same state agrees |
| `RAN_NOT_VERIFIED` | measured on a lab host; no independent reading |
| `MISMATCH` | measured; the independent reading disagrees. Kept visible until a new row resolves it |
| `FIXTURE_ONLY` | the behaviour is covered by a fixture and not yet seen on a real host |

Which columns each value requires (the gate enforces it):

| `measured_status` | platform and package | `independent_check`, `independent_result` | `agreement` | `test_file`, `test_name` |
|---|---|---|---|---|
| `LAB_CONFIRMED` | filled | filled | `AGREES` | empty |
| `MISMATCH` | filled | filled | `DISAGREES` | empty |
| `RAN_NOT_VERIFIED` | filled | empty | empty | empty |
| `FIXTURE_ONLY` | empty | empty | empty | filled |

`RESULTS.json` only grows. A new measurement is a new row; a row already committed is never changed or
removed, and the gate compares the file with the previous commit to make sure of it.

**`current_validity`**, computed by the generator, never written:

| Value | Meaning |
|---|---|
| `CURRENT` | the criterion version, the method of every section this criterion reads, and the digest of every access entry are unchanged since the measurement |
| `NEEDS_RECHECK` | one of those has changed |

The recheck follows the criterion's own dependencies only: the artifacts its evaluator declares (the
`needs` of its entry in the evaluator table, the same list `pointers_match` checks) and the access
entries that read them (section 4). A change to the PAM parser does not touch a measurement of `ISE-STORAGE-002`, which
reads `sections/mounts.json` only. A new measurement is a new row; the old row stays.

## 6. Public evidence, private raw data

Each lab run that adds rows adds a section to the release acceptance record, de-identified: no address,
host name or user name of the lab, no raw file content. Per row it gives the `verification_id`, the
platform, the scenario, the expected and actual result, the kind of independent reading and its
outcome, and `summary_sha256`.

`summary_sha256` is the SHA-256 of the canonical JSON (the canonical form ISEDRAF already uses for
evidence) of exactly these fields of the row: `verification_id`, `criterion_id`, `criterion_version`,
`distro_id`, `distro_version_id`, `arch`, `route`, `install`, `build_commit`, `package_sha256`,
`sections`, `access`, `scenario`, `expected`, `result`, `reason_code`, `independent_check`,
`independent_result`, `agreement`, `measured_status`, `test_file`, `test_name`, `acceptance_ref` and
`measured_on`, with an empty field as JSON `null`. It leaves out `summary_sha256` itself and the
computed `current_validity`. The digest therefore covers what the independent reading showed, not
only how it was made: "22 compared, 9 no limit, 0 unresolved" is signed, not just "awk". The private evidence directory keeps the raw logs and their own checksums;
the public record names that directory's checksum file digest, so the raw data can later be shown to
match without being published.

## 7. The gate

A new gate, `check-criteria-verification`, run by `make check`:

1. every row names an admitted criterion and a version that exists, or existed, in the registry;
2. every platform column is filled, except on a `FIXTURE_ONLY` row;
3. each row holds exactly the columns its `measured_status` requires (section 5): `LAB_CONFIRMED`
   needs a real platform, a scenario, an independent reading and result, `AGREES` and a matching
   acceptance entry, all at once;
4. the `acceptance_ref` exists and carries the same `verification_id`, `criterion_id`,
   `criterion_version`, platform, route, scenario, `expected` and `result`, and `summary_sha256`
   matches the row;
5. no committed row was changed or removed;
6. the generated CSV and `lib/isedraf/catalog/verification.json` (PLANNED) are current.

Falsification adds four injections, as the owner asked, each of which the gate must reject: the
distribution version of a row changed (`12` → `13`), the architecture changed (`amd64` → `arm64`), the
result changed (`PASS` → `FAIL`), and a `FIXTURE_ONLY` row relabelled `LAB_CONFIRMED` with nothing else
changed.

## 8. Where the reader sees it

- `isedraf explain ISE-…` ends with a short "Verified on" part, from 0.7.1 (owner, 2026-12-02).
  - **Where the data is.** `explain` reads `lib/isedraf/catalog/verification.json` (PLANNED), installed
    with the code beside the criteria registry, never from the documentation directory. An RPM
    installed with `excludedocs` therefore still has it, as the 0.6 `SOURCE` case showed was needed.
  - **Which matrix.** The file carries `matrix_version`, the SHA-256 of the canonical `RESULTS.json` it
    was generated from, and the commit it was generated at; `explain` prints the first 12 characters.
  - **Within 80 columns.** One heading line per platform and route, then the scenarios beneath it,
    wrapped by the same rule as the rest of `explain` (a status word is never split):

    ```text
    Verified on (matrix 1a2b3c4d5e6f)
      Debian 12 amd64 · Full Audit · build 78e5f5f
        unchanged host: PASS, independently confirmed
        temporary account, min 30 > max 10: FAIL, independently confirmed
      Fixture · test_criteria_d134
        contradiction beside an unresolved account: FAIL
    ```

    `NEEDS_RECHECK` is added after the outcome where it applies.
  - **Two different messages.** A criterion with no row: "No independent verification recorded." A
    file that is missing, unreadable or malformed: "Verification data could not be read (<reason>);
    this says nothing about the criterion." The rest of `explain` is unchanged and so is its exit code.
- The criterion page (`docs/reference/criteria/ISE-….md`) shows the same table.
- The report shows nothing in this design.

## 9. The first rows (D-134, Debian 12 amd64, build 78e5f5f, Full Audit, 2026-12-01)

| ID | Criterion | Scenario | Expected → result | Independent reading | measured_status |
|---|---|---|---|---|---|
| VER-0001 | ISE-ACCOUNT-006 v1 | unchanged host | PASS → PASS (22 compared, 9 no limit) | awk over shadow: 22 / 9 / 0 | LAB_CONFIRMED |
| VER-0002 | ISE-ACCOUNT-006 v1 | temporary account, min 30, max 10 | FAIL → FAIL, names it, 30 / 10 | shadow ages 30 / 10 | LAB_CONFIRMED |
| VER-0003 | ISE-STORAGE-002 v1 | unchanged host, `rw,nosuid,nodev` | PASS → PASS | `/proc/1/mountinfo`, one line | LAB_CONFIRMED |
| VER-0004 | ISE-STORAGE-001 v1 | same mount | PASS → PASS | same line | LAB_CONFIRMED |
| VER-0005 | ISE-STORAGE-002 v1 | `/dev/shm` without `nodev` | FAIL | fixture `test_criteria_d134` | FIXTURE_ONLY |
| VER-0006 | ISE-ACCOUNT-006 v1 | contradiction beside an unresolved account | FAIL + observation | fixture `test_criteria_d134` | FIXTURE_ONLY |

The audit's own exit code (2, incomplete, because other areas were not fully observed) is the
completeness of the whole run. It is recorded in the acceptance record beside these rows, not as a
result of any criterion.

## 10. The fourteen earlier criteria

Rows are added only from committed acceptance records. A result recorded there without an independent
reading becomes `RAN_NOT_VERIFIED`, never `LAB_CONFIRMED`. Where a record shows only that a package
installed, no criterion row is written. The earlier lab runs were made on earlier builds: each such row
is checked against section 5 and is `NEEDS_RECHECK` where a section method changed since (the PAM parser
went to version 2 in 0.6.0, for example).

Turning those rows into `LAB_CONFIRMED` needs new lab runs with independent readings, planned per
platform at the release candidate, within the agreed lab windows.

## 11. Owner decisions (2026-12-02)

1. The file is `NATIVE_CRITERIA_VERIFICATION.csv`.
2. `docs/development/verification/RESULTS.json` (PLANNED) is the only source; every lab row cites a publishable
   acceptance summary by a stable ID, and the digest of the private record allows a later comparison.
3. A fourth falsification injection: `FIXTURE_ONLY` relabelled `LAB_CONFIRMED` must be rejected.
4. "Verified on" appears in `isedraf explain` from 0.7.1, with the scenario and the outcome on one line.
5. A measurement and its current validity are separate fields; a recheck follows only the criterion's
   own dependencies (section 5).

For 0.7.1 the matrix carries the six D-134 rows and whatever the committed acceptance records of the
fourteen earlier criteria prove; the other rows are added at the next release candidates.
