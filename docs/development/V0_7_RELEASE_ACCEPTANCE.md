<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.7 Release acceptance record

Status: IMPLEMENTED, released in 0.7.0 (2026-12-01). A historical record of the v0.7 campaign (D-133), each result with the exact build it ran on.
Every build below is a **development build** (`0.7.0-dev`), named by its source commit; none is a
release, and none of these results replaces the acceptance of the release candidate, which repeats
them on the exact candidate commit. Evidence directories are on the lab side (`isedraf-lab-evidence/`).

## 1. Python 3.6: the Standard Audit on two real 3.6 builds

| Host | Python that ran (from `method/runtime.json`) | Route and install | Build | Result |
|---|---|---|---|---|
| AlmaLinux 8.10, x86_64, VM | CPython 3.6.8, `/usr/libexec/platform-python` (no `/usr/bin/python3` on the host) | RPM, `rpm -Uvh` over 0.5.0-rc1 | `6d411a1` | PASS |
| openSUSE Leap 15.6, x86_64, VM | CPython 3.6.15, `/usr/bin/python3` (preinstalled) | source tarball, unpacked, run as a normal user, nothing installed | `c87fc7b` | PASS |
| openSUSE Leap 15.6, x86_64, VM | CPython 3.6.15 | RPM, `zypper --non-interactive install --allow-unsigned-rpm`: exit 0, one new package, no dependency pulled (`python3` already installed) | `c87fc7b` | PASS |

The same procedure on every row, as a normal user, run twice:

- `isedraf audit` exited 2, `isedraf evaluate` 0, `isedraf report` 2 and `isedraf report --json` 2. The
  2s are incomplete coverage without root, never a verdict.
- Each run wrote `method/runtime.json` naming the interpreter above.
- After the second run, the first run's snapshot was byte-identical, and `isedraf evaluate --snapshot`
  of the first run exited 0.
- The installed `isedraf.verify.verify_store` reported no problem, with every snapshot bound by the
  ledger.

Why the runs are incomplete (exit 2), as the audit reported it:

- **AlmaLinux 8.10:** 7 of 10 areas COLLECTED. `accounts` is PARTIAL (`/etc/shadow` unreadable),
  `sudo` NOT_TESTED, and `authorizedkeys` PARTIAL (`UNRESOLVED_SOURCE_UNIVERSE`).
- **openSUSE Leap 15.6:** 5 of 10 areas COLLECTED. `accounts` and `nss` are PARTIAL; the `nss` gap is a
  `gshadow` line in `/etc/nsswitch.conf` that no class covers. `sudo`, `ssh` and `authorizedkeys` are
  NOT_TESTED.

Not run in this campaign: `sudo isedraf audit` (the documented exit 70) on these two hosts.

## 2. Upgrade from the published 0.6.0 (Debian 12, Full Audit)

Debian 12, x86_64, VM, CPython 3.11.2. Published `isedraf_0.6.0_all.deb` (sha256 `49b2d3b3…`, equal to
the release's `SHA256SUMS`) wrote an isolated system store:

| Step (0.6.0) | Exit |
|---|---|
| Full Audit | 2 |
| evaluation | 0 |
| baseline approval (`BL-000001`) | 0 |
| evaluation against the baseline | 0 |

The DEB built from `c87fc7b` was then installed over it.

- Every 0.6.0 file was byte-identical after the upgrade.
- After a new Full Audit and evaluation, the only 0.6.0 file whose bytes differ is the ledger segment,
  and its two 0.6.0 records are an unchanged prefix (append only).
- The new snapshot binds `method/runtime.json` (CPython 3.11.2). The 0.6.0 snapshot has none, and its
  report reads the interpreter as not recorded.
- The new evaluation compared against `BL-000001` with no new approval: comparison performed, 0
  changes, every section `UNCHANGED`, no method change. The ledger still holds one `baseline_approved`
  record, and `BL-000001.json` is unchanged.
- The report of the 0.6.0 run reads `NO_EVALUATION`, as at the 0.5.0 → 0.6.0 upgrade: evaluations are
  bound to the engine that wrote them, and `sudo isedraf evaluate` writes a new one.

The real store was moved aside with its restore armed first and restored at the end, with its hash
unchanged; the published 0.6.0 package was put back. Evidence `upgrade-060-ga-d12-20261128`.

## 3. The build record at `/usr/share/isedraf/SOURCE`

Packages built from the development commit `3c602a6` (the `isedraf verify` and SOURCE batches, built in a
scratch clone of the build VM).

- **Package contents:** the deb and the rpm ship `/usr/share/isedraf/SOURCE` and
  `/usr/share/doc/isedraf/SOURCE` as two regular files with identical bytes (sha256 `106dd2c8…`),
  naming `3c602a6`.
- **Build:** `packaging/build.sh` completed, with an SBOM for the deb, the rpm and the tarball.
- **openSUSE Leap 15.6** with `rpm.install.excludedocs = yes`: `zypper` exit 0. A normal user read
  `3c602a6` from `/usr/share/isedraf/SOURCE`; the documentation copy was left out as configured; `rpm -V`
  exited 0.

Evidence `20261128T1052Z-source-r2-checks`.

## 4. Rebuild of 0.6.0 from the public tag

On 2026-11-28 the public repository was cloned at tag `v0.6.0` (tag object `a9a54995…`, commit
`9269f22e…`), on a clean Ubuntu 24.04 build VM, and built with that tag's own `packaging/build.sh`.
The tools were GNU tar 1.35, gzip 1.12, dpkg-deb 1.22.6 and rpm 4.18.2. The result was compared with
the assets of the published release (2026-11-24), downloaded from the release. Every one of them matched
the release's `SHA256SUMS`.

The build recorded the same commit, commit time (`2026-11-24T18:56:01Z`) and package versions as the
release, because `SOURCE_DATE_EPOCH` comes from the commit (KGG-016).

| Artifact | Rebuilt vs published | sha256 |
|---|---|---|
| `isedraf_0.6.0_all.deb` | **byte-identical** | `49b2d3b3…` |
| `isedraf-0.6.0.tar.gz` | **byte-identical** | `a61b6077…` |
| `NATIVE_CRITERIA.csv` | **byte-identical** to `docs/reference/NATIVE_CRITERIA.csv` at the tag | `3e2f11c0…` |
| `isedraf-0.6.0-1.noarch.rpm` | **differs**: same contents, different rpm container (below) | published `aec25c52…`, rebuilt `8d3bd884…` |
| the three SBOMs (`*.spdx.json`) | **differ** | |

**The SBOMs.** With keys sorted, the deb and tarball SBOMs differ only in `creationInfo.created`, which
is the time of the build. The rpm SBOM differs also in its namespace and in the artifact checksum,
which name the rpm's digest.

**The rpm.** The published rpm was built on GitHub's `ubuntu-latest` runner with **rpm 6.0.1**, which
writes a **zstd** payload. The rebuild used **rpm 4.18.2**, which writes **gzip**. Unpacked with
`rpm2archive`, the two are the same package:

- the same 123 files, with byte-identical contents;
- the same path, mode, owner, group, size and modification time for every file;
- an identical header file table (146 entries);
- the same name, version, release, architecture, summary, licence, `BUILDTIME` and `BUILDHOST`, and
  identical scriptlets.

Two header fields differ, both written by rpm itself rather than by the spec:

- the `rpmlib()` requirements, which record the payload format;
- rpm 6 also adds `user(isedraf)` and `group(isedraf)` provides, which it generates from the packaged
  `/usr/lib/sysusers.d/isedraf.conf`.

This is the limit KGG-016 already records: an rpm reproduces only for a given rpm major version.

**Attestations.** The public attestation lookup for each digest returned the following.

| Digest | Attestations returned |
|---|---|
| the deb and the tarball (equal to the rebuilt files) | an SPDX SBOM and two build provenance records |
| the published rpm | an SPDX SBOM and two build provenance records |
| the rebuilt rpm (`8d3bd884…`) | none |

This was a lookup, not a cryptographic verification: `gh attestation verify` was not run.

Not done: a rebuild with rpm 6.0.x, which is the only way the rpm could match byte for byte.

Evidence `rebuild-v060-tag-20261128`.

## 5. Standard Audit coverage on nine platforms

Build `e18f54c` (development), from its source tarball (sha256 `a64ed103…`). On each host the tarball
was unpacked and run as the normal user `lab`, with its own empty state directory. Nothing was installed
and the host's packages and existing stores were left as they were. Each row is one stock VM on x86_64,
run on 2026-11-28.

Every row ran section 4 steps 1 to 6 of the design:

1. audit;
2. evaluate;
3. report as Markdown, `--json` and `--html --save`;
4. `isedraf verify` and `verify_store`, the verifier from the tested tarball;
5. a second audit and evaluation;
6. `list`, `help --all`, and `explain` for all 14 criteria.

| Platform | Python recorded by the run | Areas COLLECTED / PARTIAL / NOT_TESTED / ERROR | Criteria PASS / NOT_EVALUATED |
|---|---|---|---|
| Debian 12 | CPython 3.11.2 | 6 / 3 / 1 / 0 | 4 / 10 |
| Ubuntu 24.04 | CPython 3.12.3 | 6 / 3 / 1 / 0 | 4 / 10 |
| Rocky Linux 9.7 | CPython 3.9.23 | 6 / 3 / 1 / 0 | 4 / 10 |
| AlmaLinux 9.7 | CPython 3.9.25 | 6 / 3 / 1 / 0 | 4 / 10 |
| Debian 13 | CPython 3.13.5 | 6 / 2 / 2 / 0 | 3 / 11 |
| Ubuntu 26.04 | CPython 3.14.4 | 6 / 2 / 2 / 0 | 3 / 11 |
| Ubuntu 22.04 | CPython 3.10.12 | 6 / 2 / 2 / 0 | 4 / 10 |
| AlmaLinux 8.10 | CPython 3.6.8 (`platform-python`; no `python3` on `PATH`) | 7 / 2 / 1 / 0 | 4 / 10 |
| openSUSE Leap 15.6 | CPython 3.6.15 | 5 / 2 / 3 / 0 | 4 / 10 |

On every row:

- the audit exited 2 and the evaluation 0; the three report forms exited 2;
- the report's independent verification line read PASS;
- `isedraf verify` exited 0 ("Internal integrity of the store verified"), and `verify_store` reported
  no problem;
- the first run's snapshot was byte-identical after the second run, and the ledger held 2 records;
- `list` and `help --all` exited 0, and `explain` succeeded for all 14 criteria;
- no output contained a traceback.

**Areas.** In every row `accounts` is PARTIAL (`/etc/shadow` unreadable) and `sudo` NOT_TESTED. The
other gaps, as the audit reported them:

- **`ssh`**
  - PARTIAL: one or two `Include` targets unreadable (Debian 12, Ubuntu 24.04, Rocky 9, AlmaLinux 9,
    Debian 13, Ubuntu 26.04, Ubuntu 22.04);
  - COLLECTED on AlmaLinux 8.10;
  - NOT_TESTED on Leap 15.6, where `/etc/ssh/sshd_config` is unreadable to the user.
- **`authorizedkeys`**
  - PARTIAL, `UNRESOLVED_SOURCE_UNIVERSE`, where an `AuthorizedKeysFile` declaration was read;
  - NOT_TESTED, "no AuthorizedKeysFile declaration was observed", on Debian 13, Ubuntu 26.04, Ubuntu
    22.04 and Leap 15.6.
- **`nss`:** PARTIAL on Leap 15.6 only, from a `gshadow` line in `/etc/nsswitch.conf` that no class
  covers.

**Criteria.** The results follow each criterion's declared minimum route (`minimum_run`).

- **Standard Audit criteria:** ISE-ACCOUNT-001, 003 and 005 and ISE-AUTH-001.
  - All four PASS on every row, except ISE-AUTH-001 on Debian 13 and Ubuntu 26.04.
  - There it is NOT_EVALUATED, `PLATFORM_SUPPORT_NOT_EVIDENCED`: `/etc/login.defs` declares
    `ENCRYPT_METHOD YESCRYPT`, whose support the committed evidence does not show, so the criterion
    does not pass it.
- **Full Audit criteria:** ISE-ACCOUNT-002 and 004, ISE-PRIV-001 and 002, ISE-SSH-001 to 005 and
  ISE-STORAGE-001.
  - All ten are NOT_EVALUATED on every row.
  - ISE-STORAGE-001 gives `HOST_NAMESPACE_NOT_ESTABLISHED`; the others give `SOURCE_NOT_TESTED`.
  - None is reported as a pass or a failure.

**What the user sees in `isedraf report`.** The report of build `e18f54c` gave each criterion's reason
in its own row, but it did not sum up why the results were not evaluated. From the candidate build
`b32edca` on, the native criteria section ends with that summary. It is read from the committed
evaluation's results, the run mode and each criterion's declared minimum route, and appears in the
Markdown, the HTML and, as `native_results.not_evaluated`, the JSON (report schema 7).

The Debian 13 Standard Audit, repeated on the same VM with the `b32edca` tarball and again with the
`5d0d6c5` tarball, prints the same lines in the Markdown report and, without the code quotes, in the
HTML report:

```text
- 11 of 14 criteria are NOT_EVALUATED; not evaluated is never a pass or a failure.
- 10 need a Full Audit (`sudo isedraf audit`), which this run was not: ISE-ACCOUNT-002, ISE-ACCOUNT-004, ISE-PRIV-001, ISE-PRIV-002, ISE-SSH-001, ISE-SSH-002, ISE-SSH-003, ISE-SSH-004, ISE-SSH-005, ISE-STORAGE-001.
- 1 not evaluated for the reason in its row: ISE-AUTH-001 (PLATFORM_SUPPORT_NOT_EVIDENCED).
```

`tests/test_report_additions.py` (class `NotEvaluatedSummary`) covers the same split:

- the routes come from the installed registry;
- a Full Audit run attributes nothing to the route;
- a run with nothing NOT_EVALUATED prints nothing.

Evidence `self-audit-b32edca-20261128/ga-d13-report` and `ga-d13-final`.

Not run in this campaign:

- step 7, `sudo isedraf audit` and its exit 70. From an unpackaged tarball, `sudo` on a Full Audit
  platform would start a real Full Audit, so it is left to the installed-package acceptance of the
  release candidate;
- Rocky Linux 10 and AlmaLinux 10;
- Debian 13 on arm64.

Evidence `standard-audit-coverage-e18f54c-20261128`.

## 6. Release candidate 0.7.0-rc1: results (carried over to rc2)

Candidate commit `7adba7d` (2026-12-01). Packages: deb `isedraf_0.7.0~rc1_all.deb` (sha256 `b2c200d7…`),
rpm `isedraf-0.7.0-0.rc1.noarch.rpm` (`e313206c…`), source tarball (`388a40aa…`). Evidence
`rc1-070-7adba7d-20261201`.

**Installed DEB and RPM, upgraded from the published 0.6.0.** Each host was a lab VM with its real
system store moved aside, restored at the end with its hash unchanged, and the candidate left installed.

| Host | Package | Upgrade from 0.6.0 | Units (`systemctl show`) | Run without `runtime.json` | 80-column sweep |
|---|---|---|---|---|---|
| Debian 12 | DEB | PASS | 5 routes, the constants | named by the installed verifier | 123 cases, 0 not OK |
| Ubuntu 24.04 | DEB | PASS | 5 routes, the constants | named | 123 cases, 0 not OK |
| Rocky Linux 9.7, SELinux enforcing | RPM | PASS | 5 routes, the constants | named | 123 cases, 0 not OK |
| AlmaLinux 9.7, SELinux enforcing | RPM | PASS | 5 routes, the constants | named | 123 cases, 0 not OK |

What each column means:

- **Upgrade from 0.6.0.** The published 0.6.0 wrote an isolated system store: Full Audit, evaluation,
  baseline approval, a second Full Audit and evaluation. After the candidate was installed over it:
  - every 0.6.0 file is unchanged, and the 0.6.0 ledger is a byte prefix of the ledger after the run;
  - `sudo isedraf list --all` reads the store;
  - the 0.6.0 run reports `NO_EVALUATION` with its interpreter not recorded;
  - a new Full Audit and evaluation compare with the 0.6.0 baseline, with no method change and no
    change row;
  - the report gives the interpreter and schema 7.
- **Units.** Audit, report, evaluate, baseline approve and list each showed the constant properties.
  Report and list have no write path.
- **Run without `runtime.json`.** On a copy of the store, `method/runtime.json` was removed from the
  candidate's run. The installed `verify_store` names exactly that file; a 0.6.0 run without it
  still verifies.

**Interrupted approval.** On a fresh store without a baseline, `SIGINT` was sent to
`sudo isedraf baseline approve` while its unit ran. Then:

- exit 130, no traceback, no unit left, no baseline written, nothing left in staging, the store
  unchanged, and `verify_store` reported no problem;
- an uninterrupted approval afterwards wrote `BL-000001`.

This was reached on Debian 12, Ubuntu 24.04 and Rocky Linux 9. On AlmaLinux 9 the approval finished
before the signal at each of the six delays tried.

**Python 3.6.** On AlmaLinux 8.10 with only `platform-python` 3.6.8, the installed RPM gave a PASS on
the Standard Audit, section 4 steps 1 to 6:

- audit 2, evaluate 0, the reports 2, `isedraf verify` 0, a second run, every `explain`;
- `method/runtime.json` reads CPython 3.6.8, and no bytecode was written.

`sudo isedraf audit` exits 70 and names the missing `/usr/bin/python3`, as documented.

**Full falsification on the candidate tree: not clean.**

- 622 injections executed and detected, and 2 declared skips (the public export marker, which this
  checkout does not have).
- 2 could not be applied (`HARNESS_ERROR`): "D-115 the registry becomes a recursive directory walk"
  and "P5 the audit route stops recording its run mode". Their anchors were the code before
  `method/runtime.json`.
- With the two anchors updated, a full run on the same tree gave 624 executed and detected and 0
  unexpected non-firing, and both injections fire.

The fix is in `scripts/ci/falsifiable.sh`, which ships in the source tarball. It is carried by
0.7.0-rc2.

## 7. Release candidate 0.7.0-rc2: results

Candidate commit `c24f8a8` (2026-12-01): rc1 with the two falsification anchors updated and the
version, with no product code change. Packages:

- deb `isedraf_0.7.0~rc2_all.deb` (sha256 `e031c39f…`);
- rpm `isedraf-0.7.0-0.rc2.noarch.rpm` (`64b4f171…`);
- source tarball (`b7501c2c…`).

Evidence `rc2-070-c24f8a8-20261201`.

- **Full falsification on the rc2 tree:** 624 injections executed and detected, 2 declared skips (the
  public export marker), 0 unexpected non-firing.
- **Installed DEB and RPM, on Debian 12 (DEB) and Rocky Linux 9.7 with SELinux enforcing (RPM).** The
  real system store was moved aside and restored with its hash unchanged, and rc2 was left installed.
  On each host:
  - rc2 installed over rc1; `isedraf --version` reads 0.7.0-rc2; `/usr/share/isedraf/SOURCE` names
    `c24f8a8`, with the documentation copy identical; package verification reported nothing.
  - On a copy of the rc1 test store, a Full Audit and evaluation (exits 2 and 0) compared with the
    store's baseline: COMPARED, 0 change rows. Every earlier file was unchanged, the ledger an exact
    prefix, and the installed `verify_store` reported 0 problems.
  - The 80-column sweep: 123 of 123 cases on both routes.
  - No bytecode was written.

The rc1 results in section 6 carry over to rc2, because rc2 has the same product code and behaviour:
the upgrade from 0.6.0 on four platforms, the units, the run without `runtime.json`, the interrupted
approval and Python 3.6.

## 8. Release 0.7.0

Owner GO 2026-12-01. Version only, from 0.7.0-rc2 (`c24f8a8`) and the commit that records its results:
VERSION and ENGINE_VERSION 0.7.0 (DEB 0.7.0, RPM 0.7.0-1). No runtime semantics, evidence schema,
collector or criterion changed since `c24f8a8`. Verified on the build VM by `make check`, and by the
packages of the release build. The packages built from the tag are checked before publication.
