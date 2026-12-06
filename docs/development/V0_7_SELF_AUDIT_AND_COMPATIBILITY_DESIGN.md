<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.7 — Self-audit, documentation alignment and Standard Audit compatibility: design

Status: IMPLEMENTED, released in 0.7.0 (2026-12-01). A historical record of the v0.7 design and the owner decisions it carried.

Implements: D-133, D-129, D-12, D-16, D-86

For owner review. This document authorizes nothing: every batch below is implemented only after the
owner's GO for it. Claims are labelled REPOSITORY FACT, OWNER DECISION, INFERENCE or PROPOSAL.

## 1. What v0.7 is

v0.7 is the release in which ISEDRAF is audited itself, every documentation surface is aligned with
verified behaviour, and it is shown how far back the Standard Audit works (D-129, the roadmap's v0.7).
It adds no criterion, no collector domain and no Full Audit platform.

Out of v0.7: Full Audit on any further platform; physical IoT/ARM device testing (its own milestone,
section 9); pruning and retention (later, STORE-012/014/018); APT/DNF repositories (later); framework
mappings (v0.8, v0.9).

## 2. Owner decisions (2026-11-25, D-133)

Registered as D-133. Decisions 1-8 were given with the GO for this design; 9-13 answer its open
questions.

| # | Decision |
|---|---|
| 1 | **Full Audit stays on four platforms** for v0.7: Debian 12, Ubuntu 24.04, Rocky Linux 9, AlmaLinux 9 (AUTH-019). On Debian 13, Ubuntu 26.04 and EL10 the Standard Audit is tested and the documented Full Audit refusal (exit 70) is confirmed. Any later widening is a separate decision per platform. |
| 2 | **ARM64:** a physical Raspberry Pi or ARM board is accepted as a dedicated lab device, named before testing starts. Until then QEMU on the lab host may give functional results labelled `EMULATED`. RAM, time and storage figures offered to a customer come only from the named physical board. The workstation holds code only. |
| 3 | **Pruning and retention** are not a prerequisite for a single IoT audit. Periodic, unattended use on small storage needs first a tested retention policy that protects the approved baseline and the ledger's integrity. Exit 68 stops one write; it does not manage the store's life. |
| 4 | **IoT/edge** is written into this design now (requirements, section 9); physical-device testing is a separate roadmap milestone. Neither a Pi's availability nor the EL10 UEFI fault delays v0.7. |
| 5 | **Python 3.6 acceptance** is the end-to-end path of section 4, with the interpreter that actually ran recorded. |
| 6 | **Runtime provenance** (interpreter implementation and version) is recorded outside the state hash, with old artifacts still readable and baselines still comparable; a change to the storage contract is flagged before implementation (section 5). |
| 7 | **Documentation:** `PLATFORM_COMPATIBILITY.md`, `PYTHON_FLOOR_EVIDENCE.md` and, by owner kit, `CLAUDE.md` follow D-12. openSUSE Leap 15.6 keeps its real historical identity result on 3.6.15; the "below the floor" reasoning is corrected; full support is decided by the new test. Every matrix row states the version, architecture, Python and route tested; a missing image or device is recorded with its reason. |
| 8 | **Transparency:** one short README sentence, and the practical procedure in the existing guide (section 8). A future compiled component must show a measurable benefit and explain how this ability to check the tool is kept. |
| 9 | **Runtime provenance: option A,** `method/runtime.json`, the implementation and version of the interpreter that ran the collection, for every run including identity-only runs. It is part of the run's integrity verification; the Python version stays outside `state_hash` and outside every field that decides baseline comparability. For an older run, absence reads "not recorded"; for a new run whose contract requires the file, its absence or alteration is detected. The distinction is written into the amendment of D-115's auxiliary list, which comes with the implementation, and is tested. |
| 10 | **Stop rule:** the v0.7 campaign closes when every agreed test has a result with evidence or a specific recorded obstacle. A missing image, the UEFI fault or missing ARM hardware leaves that test `NOT_TESTED`. A failure in an already supported function goes to the release GO/NO-GO. "The Standard Audit works on Python 3.6" needs a successful end-to-end run on a real 3.6; if only one of the two distributions passes, exactly that one is published. |
| 11 | **`AUDITING_ISEDRAF.md` is written** (the promise of D-16): how a third party identifies the installed build, verifies its files, and follows one real criterion from its readable evaluator to the evidence and the result in the report. The campaign's results stay in the acceptance record, so the guide holds across releases. |
| 12 | **openSUSE Leap 15.6:** "Standard Audit: PASS via source tarball" when the full test passes from the official release tarball, as a normal user, on CPython 3.6.15, with instructions an operator can repeat. The RPM column records `zypper`'s actual result and, when it refuses, the reason. |
| 13 | **Reference ARM device:** Raspberry Pi 4 Model B, 2 GB RAM, Raspberry Pi OS Lite 64-bit. Its availability is unconfirmed and no purchase is needed for v0.7. An ARM64 board already in the lab is preferred, published with its exact model, RAM and storage medium. |

## 3. Facts this design rests on

| Fact | Label | Source |
|---|---|---|
| D-12: production code on a target host is written to a **Python 3.6 language and API level**; development and test tooling is not constrained | REPOSITORY FACT | `DECISIONS_REGISTER.md` D-12 (revised 2026-09-18) |
| `PLATFORM_COMPATIBILITY.md` says "the contract is Python ≥ 3.9 (D-12)" and marks openSUSE Leap 15.6 (3.6.15) `UNSUPPORTED`, "below the floor"; `PYTHON_FLOOR_EVIDENCE.md` says "D-12 declares ≥ 3.9"; `CLAUDE.md` says "Python ≥3.9" | REPOSITORY FACT | those files |
| The launcher accepts 3.6 or newer, newest first (`python3.14` … `python3`, `/usr/libexec/platform-python`, `python3.6`), and honours `ISEDRAF_PYTHON` on the user route; the DEB depends on `python3 (>= 3.6)`; the RPM on `python3 or platform-python`; `make check` holds the runtime code to the 3.6 language level statically | REPOSITORY FACT | `bin/isedraf`, `packaging/`, `scripts/ci/check_python_floor.py` |
| A real 3.6 last ran the product on 2026-09-18, before GA, and only host identity: AlmaLinux 8.10 `platform-python` 3.6.8 and openSUSE Leap 15.6 3.6.15, byte-identical to the golden corpus. The audit areas, evaluate, the criteria, baselines and the report have not run on 3.6. CI runs 3.9 and 3.12 | REPOSITORY FACT | `PYTHON_FLOOR_EVIDENCE.md`; the Governance workflow |
| No run records which interpreter executed it | REPOSITORY FACT | no interpreter version in `lib/isedraf` artifacts |
| Full Audit is fixed to four platforms by `os-release` (`SUPPORTED` in `launcher/outer.py`) and needs `/usr/bin/python3`, `systemd-run` and `setpriv` | REPOSITORY FACT | `launcher/outer.py`, `launcher/engine.py` |
| The store accepts ext2/3/4, xfs, btrfs, f2fs, zfs, bcachefs, tmpfs, overlay; it refuses network and FUSE filesystems and, as not established, anything else (ubifs, jffs2, vfat, exfat) with exit 67 | REPOSITORY FACT | `stateroot.py` |
| The DEB ships 93 readable `.py` files and no bytecode; the launcher runs Python with `-B` (D-86) | REPOSITORY FACT | the 0.6.0 DEB; `bin/isedraf` |
| The launcher resolves its library next to itself, so an unpacked source tarball can in principle run the user route; this is untested and undocumented | INFERENCE | `bin/isedraf` lines 108-120 |
| GitHub-hosted runners do not offer CPython 3.6 on current images, so the 3.6 proof stays a lab check per release candidate | INFERENCE | to confirm when the gate is designed |
| The lab host is x86 Hyper-V; ARM64 there is QEMU emulation only | REPOSITORY FACT | lab |
| The auxiliary artifacts of a run are a fixed list (D-115): `coverage/evidence_limits.json`, `method/host_identity.json`, `sections/*.json`, all bound by `manifest_hash`, none in `state_hash` | REPOSITORY FACT | `snapshot.py` |
| D-16 promised `docs/AUDITING_ISEDRAF.md`, explaining how to audit the tool itself; it was never written | REPOSITORY FACT | D-16; no such file |

## 4. Python 3.6: the acceptance path

**Hosts** (stock images, no interpreter installed by us): AlmaLinux 8.10 with only `platform-python`
3.6.8, and openSUSE Leap 15.6 with only `python3` 3.6.15. Two different 3.6 builds, so one vendor's
patches cannot stand in for the language level.

**Procedure**, on each host, as a normal user, from the installed package (RPM on AlmaLinux 8; on Leap,
the RPM if `zypper` accepts it, otherwise the source tarball, and the route recorded):

1. `isedraf audit` — exit 0 or 2, a committed run;
2. `isedraf evaluate` — 14 results; those needing a Full Audit `NOT_EVALUATED` with their reason;
3. `isedraf report`, `--json`, `--html --save` — rendered, verification line "verified";
4. the run's digests and ledger chain checked independently (the auditor guide's procedure);
5. a second `isedraf audit` and `isedraf evaluate`, which read the first run and the ledger back;
6. `isedraf list`, `isedraf explain` for every criterion, `isedraf help --all`;
7. `sudo isedraf audit` — exit 70 with the documented reason.

**Pass:** every step as stated, with the interpreter recorded by the run (section 5) and by the check
script. **A failure** is recorded with the exact operation, the traceback and the interpreter, then
triaged: a defect below the 3.6 level is fixed; a dependency on a newer standard library is either
removed or turned into a documented limit by owner decision.

**After v0.7:** the same path runs on one 3.6 host for every release candidate.

## 5. Runtime provenance: the storage-contract question

What is recorded: `implementation` (`sys.implementation.name`), `version` (`platform.python_version()`),
and the interpreter path the launcher chose. Classified `PROVENANCE`; never in `state_hash`; never in a
baseline profile.

**Decided: option A** (decision 9). The options as they were weighed:

| Option | Contract impact | Assessment |
|---|---|---|
| A. A new auxiliary artifact `method/runtime.json`, bound by `manifest_hash` | adds a name to D-115's fixed auxiliary list: an owner amendment | **Chosen** (decision 9). Every run (audit and identity) gets it; old runs simply lack it and read as "not recorded" |
| B. A field in the inventory section's platform data | a section schema change only | describes the run, not the host, inside host facts; identity-only runs would not carry it |
| C. A field in `method/host_identity.json` or the manifest core | changes W1-A frozen bytes and the golden vectors | rejected |

Checks with it: runs written by 0.6.0 and earlier read and verify unchanged; a 0.6.0 baseline compares
`UNCHANGED` on an unchanged host after the upgrade (`method_changed` false); the report shows the
interpreter, or "not recorded" for older runs.

## 6. Platform matrix

One row per distribution, version, architecture and hardware class. Each row records, separately:
package and install method, Standard Audit (section 4 steps 1-6), Full Audit, upgrade from 0.6.0 with
evidence kept, Python version and path, the ISEDRAF version tested, and the date. A row without an
image or device says why and the work moves on.

| Platform | Arch, hardware | Package | Standard Audit | Full Audit | Notes |
|---|---|---|---|---|---|
| Debian 12 | x86_64, VM | DEB | test | test, with upgrade | Full Audit platform |
| Ubuntu 24.04 | x86_64, VM | DEB | test | test, with upgrade | Full Audit platform |
| Rocky Linux 9 | x86_64, VM | RPM | test | test, with upgrade, SELinux enforcing | Full Audit platform |
| AlmaLinux 9 | x86_64, VM | RPM | test | test, with upgrade, SELinux enforcing | Full Audit platform |
| Debian 13 | x86_64, VM | DEB | test | confirm exit 70 | first DEB extension |
| Ubuntu 26.04 | x86_64, VM | DEB | test | confirm exit 70 | first DEB extension |
| Rocky Linux 10, AlmaLinux 10 | x86_64, VM | the same RPM | test, one result each | confirm exit 70 | needs the lab UEFI/OVMF fix; recorded and skipped if still blocked |
| AlmaLinux 8.10 | x86_64, VM | RPM | test on `platform-python` 3.6.8 | confirm exit 70 | the 3.6 proof |
| openSUSE Leap 15.6 | x86_64, VM | RPM or tarball | test on 3.6.15 | confirm exit 70 | the second 3.6 proof; historical identity result kept |
| Ubuntu 22.04 | x86_64, VM | DEB | test | confirm exit 70 | second priority |
| Debian 11, CentOS Stream 9 | x86_64, VM | DEB, RPM | when the image is present | confirm exit 70 | measured in 2026-09; re-run if cheap |
| Ubuntu 20.04 | x86_64, VM | DEB | only on a stated customer need | - | legacy |
| Debian 13 | arm64, QEMU on the lab host | DEB | test, labelled `EMULATED` | - | functional only; no performance figure |
| RHEL 8, 9, 10 | - | - | `NOT_TESTED` | - | no image (subscription) |
| Raspberry Pi OS 64-bit, ARM boards | arm64, physical | DEB | IoT milestone (section 9) | - | named device first |
| armhf / ARMv7 | - | - | best effort | - | until a device exists |

**Stop rule:** decision 10. A row is added only by owner decision.

## 7. Self-audit plan

Each area is reviewed against the frozen requirements and the code, with every finding triaged by the
GA gate question (does it stop the release?) into fix-now or backlog. The record is
`V0_7_SELF_AUDIT_RECORD.md`, one section per area, each finding with its evidence and disposition.

| Area | What is checked | How |
|---|---|---|
| Security boundaries | launcher refusals, the systemd unit properties, the four fixed operations, no caller input, no egress | read the code against AUTH-019 to AUTH-032; run each refusal on the lab; inspect the unit's applied properties |
| Privileges | what each route can read and write; the engine account; capability bounds | per route, list the effective identity and the files touched during a run |
| Evidence correctness | independent verification, golden vectors, what NOT_TESTED and PARTIAL mean in every section | the auditor guide's hand check on a Full Audit run; a fault per section (unreadable source, malformed file) shows the documented status |
| CLI | every command, help form, exit code and refusal on both routes | the 80-column sweep and the command table; exit codes against `exitcodes.json` |
| Packaging | payload, file modes, scripts, dependencies, removal keeps the store | DEB and RPM installed, verified, removed and reinstalled on the lab |
| Upgrades | from 0.4.0 and 0.5.0 to the candidate, evidence and baselines kept | the existing upgrade kit, extended to a 0.4.0 store |
| Documentation | every public and operator document against verified behaviour | section 8 |

`AUDITING_ISEDRAF.md` is written (decision 11). It is a guide, not a record: the build identification,
the file verification and one criterion followed end to end; the campaign's results stay in the
acceptance record.

## 8. Documentation alignment and transparency

**Alignment** (each a batch with `make check`):

- `PLATFORM_COMPATIBILITY.md`: the floor per D-12 (3.6), the tier rule recomputed from it, the Leap 15.6
  row corrected (historical identity result kept), the matrix of section 6 with results per route;
- `PYTHON_FLOOR_EVIDENCE.md`: states D-12 as it is; the 2026-09-18 results labelled historical; the v0.7
  results added;
- `CLAUDE.md` "Python ≥3.9": owner kit;
- README, Getting started, DEPENDENCIES: the requirement per route (Standard Audit: CPython 3.6+ with its
  standard library; Full Audit: the four platforms, systemd and `/usr/bin/python3`);
- the operator guides reviewed once more against the self-audit record.

**New gates (PROPOSAL):** a check that the Python floor stated in the README, Getting started,
DEPENDENCIES, the platform page, the DEB and RPM metadata and the launcher agree; and a check that no
public guide pins its scope to an older release ("ISEDRAF 0.x" where x is below the current one, outside
historical records). Both kinds of drift were found by hand at 0.6.0.

**Transparency.** README, one sentence: "ISEDRAF ships readable Python source: on the host you audit,
you can read what it collects, what it stores and how it turns evidence into a result." Getting started
gains "Check what you installed", answering three questions:

1. *Which code am I running?* `/usr/lib/isedraf/`, readable Python; no bytecode is written.
2. *Which build did it come from?* `/usr/share/doc/isedraf/SOURCE` names the commit; the release's
   attestations bind each package to the tag and commit (`gh attestation verify`).
3. *Are the installed files the packaged ones?* `dpkg --verify isedraf` or `rpm -V isedraf`.

The roadmap's "compiled acquisition core, when measurement justifies it" gains the owner's condition: a
measurable benefit and an explanation of how the operator keeps these three answers.

## 9. IoT and edge: requirements recorded now

The physical-device milestone follows v0.7. What it needs, so a device can be judged before it is tried:

- **Interpreter:** CPython 3.6 or newer with its standard library. Devices without CPython (many
  OpenWrt, BusyBox and minimal Yocto images) cannot run ISEDRAF; the platform page says so.
- **Storage:** a writable directory on an accepted local filesystem (section 3). On flash filesystems
  such as ubifs and jffs2, and on vfat/exfat, the store is refused with exit 67. A home on tmpfs loses the
  evidence at reboot; the page states the condition "evidence persists across a reboot" per device.
- **Single audit:** possible today, subject to the two points above (owner decision 3).
- **Periodic, unattended use:** needs the retention policy first (owner decision 3).
- **Without systemd:** Standard Audit only; the device page lists which areas are `NOT_TESTED` when sshd,
  PAM or sudo are absent, and checks the report says why.
- **Measurements, physical board only:** peak RAM, audit duration, snapshot size, and store growth over
  repeated runs (owner decision 2).
- **Install:** the same `_all.deb` on Raspberry Pi OS; elsewhere the source tarball for the user route,
  once section 4 has proved it.

## 10. Completion criteria for v0.7

1. Section 4 passes on both 3.6 hosts, with the interpreter recorded in the run.
2. Runtime provenance implemented as decision 9, with old runs readable and a 0.6.0 baseline comparing
   `UNCHANGED`.
3. Every row of section 6 filled or marked with its reason; the four Full Audit platforms upgraded from
   0.6.0 with evidence and baseline kept, on the release candidate.
4. The self-audit record complete, every fix-now finding fixed and every backlog finding registered.
5. The documentation of section 8 aligned, both new gates in `make check`, the transparency sentence and
   procedure published.
6. The full falsification run, the installed DEB and RPM acceptance and the 80-column sweep on the
   release candidate, as for 0.6.0.

## 11. Open questions

None at this design's revision: the five were answered on 2026-11-25 (decisions 9-13).

## 12. Order

1. The owner kit: D-133 registered, `CLAUDE.md` Python floor per D-12.
2. Runtime provenance (decision 9) with the D-115 amendment, in one owner kit, with its compatibility
   tests.
3. The 3.6 acceptance path on AlmaLinux 8.10 and openSUSE Leap 15.6.
4. Documentation alignment and the two new gates.
5. The platform matrix, batch by platform family.
6. The self-audit, area by area, its findings fixed or registered.
7. 0.7.0-rc1 and its acceptance.
