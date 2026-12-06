<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.7 Self-audit record

Status: IMPLEMENTED, released in 0.7.0 (2026-12-01). A historical record of the self-audit of D-133, in the seven areas of the v0.7 design (section 7).
Each area records what was checked, how, on which build, the evidence and every finding with its
disposition. Findings are triaged with the GA gate question, "does it stop the release?": **FIX-NOW**
(yes, fixed before the release candidate) or **BACKLOG** (no, registered).

The lab checks first ran on the development build **`b32edca`** (the report summary of F-1), a dry-run
commit in a scratch clone of the build VM. They were then repeated, with the interruption check of F-3,
on **`5d0d6c5`**, the dry-run commit of this batch's code and documentation; only this record's final
text was added after it. The tables below are from the `5d0d6c5` run.

The desk review read the code and the documents against the frozen requirements, without running
anything. Evidence directories are on the lab side (`isedraf-lab-evidence/`). The release candidate
repeats the installed-package acceptance on its exact commit; this record does not replace it.

## Lab runs

Two Full Audit platforms, each with its real system store moved aside (restore armed first, restored
at the end with its hash unchanged) and its starting package put back afterwards:

| Host | Platform | Package route |
|---|---|---|
| ga-d12 | Debian 12, systemd 252, x86_64 VM | DEB |
| ga-r9 | Rocky Linux 9.7, systemd 252, SELinux enforcing, x86_64 VM | RPM |

The script and all its runs are kept.

- **The first run, on `b32edca`,** had three defects in the script itself, not in the product:
  - a `find` expression that listed every path;
  - an import of the installed verifier without `-B`, which wrote bytecode;
  - a restore step that picked the rpm on Debian.

  They were fixed, and the Debian VM was put back to the published 0.6.0.
- **The second run, on `b32edca`,** gave the same results as the run recorded here, which is on
  `5d0d6c5`, with the interruption check added.

Evidence `self-audit-b32edca-20261128`: `final` for `5d0d6c5`, `run2` for `b32edca`, and
`run1-script-defects` and `NOTE.txt` for the first run.

## 1. Security boundaries

**Checked on the lab**, during one candidate Full Audit, from outside the unit:

- **The unit's applied properties** (`systemctl show`) are the constants in
  `lib/isedraf/launcher/outer.py`:
  - `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=-/var/lib/isedraf`;
  - `PrivateTmp`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups` and
    `ProtectClock`, all yes;
  - the bounding set `cap_dac_read_search cap_setgid cap_setuid cap_setpcap`, and an empty ambient set;
  - the system call filter;
  - `RestrictAddressFamilies=AF_NETLINK AF_UNIX`, `IPAddressDeny=0.0.0.0/0 ::/0`;
  - `UMask=0077`, `RuntimeMaxUSec=15min`, `KillSignal=SIGUSR2`.

  Both hosts showed the same values.
- **Refusals under sudo:** each exits 70 with the documented refusal text:
  - `verify`, `explain ISE-ACCOUNT-001`, `identity`, `inventory`;
  - `report --html --save`, `report --save`;
  - `evaluate --snapshot SDS-x`, `baseline approve SDS-x`;
  - `audit --root /tmp`, `list --newest-first`;
  - an unknown command.

  Root without `SUDO_USER` running `isedraf verify` exits 70; `sudo -u nobody isedraf audit` exits 70.
- **Files written outside the store.** No path outside `/var/lib/isedraf` changed during the Full Audit
  and its evaluation on Debian 12. The search covered the whole root filesystem except `/proc`, `/sys`,
  `/run`, `/dev`, `/tmp`, `/var/tmp`, `/var/log`, `/var/cache` and `/var/lib/systemd`. On Rocky 9 the
  only change was `/var/lib/rsyslog/imjournal.state`, rsyslog's own position in the journal.

**Desk review** of `bin/isedraf`, `lib/isedraf/launcher/` and `lib/isedraf/supervisor/` against
AUTH-019 to AUTH-035, EXEC-001, EXEC-002 and EXEC-010. It found the following consistent:

- **Admission:** the root route admits exactly the eight invocations, and the help forms are answered
  first by exact match.
- **No caller input reaches the unit, the engine or the supervisor:**
  - `env -i` with only PATH and LC_ALL;
  - stdin `/dev/null`;
  - a generated run id that every unit re-validates;
  - fixed tables for the report format and the listing scope.
- **The unit's properties** are constants, and each one the requirements name is present.
  NoNewPrivileges is not set on the unit, which EXEC-001 allows; the engine itself runs with
  no-new-privileges.
- **The supervisor** performs exactly four fixed operations, chosen by identifier from a constant
  table. No path or command comes from the engine; files are opened without following links, with
  bounded output and timeouts.
- **The install root** and its parents are checked for root ownership, no group or world write, and
  no link.
- **No egress path:** only the allowed standard-library imports, with no socket, ssl, urllib or http,
  and no call to a network tool.
- **No forbidden construct:** no `shell=True`, `os.system`, `eval`/`exec` or `pickle`, and no
  `os.execv*`. The only hand-over is the launcher's `exec` of fixed absolute paths.

It found F-3 (below).

## 2. Privileges

**Checked on the lab**, the processes in the unit while the audit ran (`/proc/<pid>/status`):

| Process | User | CapPrm / CapEff / CapBnd | NoNewPrivs |
|---|---|---|---|
| in-unit launcher (`isedraf.launcher.unit`) | root | `0x1c4` each: DAC_READ_SEARCH, SETGID, SETUID, SETPCAP | 0 |
| engine (`isedraf.fullaudit`) | `isedraf` | `0` each | 1 |

The same on both hosts. The `isedraf` account has home `/` and shell `/usr/sbin/nologin`.

**Desk review.** The engine's start is constant, through `setpriv`: the `isedraf` user and group, no
supplementary groups, every capability set empty, no-new-privileges. The engine, evaluator, approver
and renderer each refuse to run unless they hold exactly that identity. The launcher's bounding set is
the four capabilities above (AUTH-028). Root-side output goes only to stdout, stderr or
`/var/lib/isedraf`. Consistent.

## 3. Evidence correctness

**Checked on the lab:**

- **The auditor guide's hand check** (steps 1 to 4, `hashlib` and `json` only, no ISEDRAF import), run on
  the newest Full Audit snapshot. All 13 auxiliary artifacts recomputed equal to `manifest.json`; the
  manifest digest recomputed equal; every hash and link of the 6-record ledger held; and this run's
  record carries the manifest digest. The installed `verify_store` reported no problem. The same on
  both hosts.
- **One fault.** With `/etc/login.defs` made unreadable (mode restored afterwards), a Standard Audit
  reported `loginpolicy` PARTIAL (`/etc/login.defs (SOURCE_UNREADABLE)`) and ISE-AUTH-001
  NOT_EVALUATED `SOURCE_NOT_TESTED`, never PASS or FAIL.
- **Nine platforms, Standard Audit:** acceptance record section 5.
- **The report's account of NOT_EVALUATED:** acceptance record section 5, and the summary added in this
  batch.

**Desk review** of `lib/isedraf/evaluate/criteria.py` and the test suite:

- **Incomplete evidence never decides a result.** Every criterion gives NOT_EVALUATED, never PASS or
  FAIL, when a source it reads is not COLLECTED, and a collected source with malformed records is
  refused rather than guessed.
- **Fixtures.** Each of the ten areas has normal, malformed, missing-data and permission or failure
  fixtures, with three gaps (F-6).
- **Where the documents were narrower than the code:**
  - **NOT_EVALUATED.** The documents defined it only as incomplete collection. The code, following
    later register entries, also gives it for collected evidence that does not decide (F-4).
  - **Completeness.** It is judged per source the criterion reads, not per area. For example,
    ISE-ACCOUNT-001 is decided in a Standard Audit, where `accounts` is PARTIAL only because
    `/etc/shadow` is unreadable.

**Interruption (F-3)**, checked on the lab on `5d0d6c5`. `SIGINT` was sent to `sudo isedraf evaluate`
and to `sudo isedraf baseline approve` once their unit had started:

| Host | Route | Exit | Traceback | Units left after 3 s | Interrupt path reached |
|---|---|---|---|---|---|
| Debian 12 | `evaluate` | 130 | none | none | yes |
| Rocky 9 | `evaluate` | 0 | none | none | no: at each of the four delays tried (0.3 to 1.5 s) the evaluation completed before the signal |
| both | `baseline approve` | 65 | none | none | no: the test store already held `BL-000001`, so the approval was refused at once, as documented |

Afterwards `sudo isedraf list` exited 0 and the installed `verify_store` reported no problem.

`tests/test_launcher_relay.py` holds the stop of every route's unit. An interrupted approval on a
store without a baseline is left to the release candidate's acceptance.

## 4. CLI

**Checked on the lab**, on both hosts:

- every `isedraf COMMAND --help` exits 0 as the user;
- every `sudo isedraf help COMMAND`, `sudo isedraf --help`, `sudo isedraf help --all` and
  `sudo isedraf --version` exits 0;
- `sudo isedraf audit --help` exits 70. It is not one of the documented sudo help forms
  (`docs/reference/CLI.md`), so this is the documented behaviour.

The exit codes of the nine-platform campaign (acceptance record section 5) are the documented ones.
The 80-column terminal sweep belongs to the release candidate.

**Desk review.** For every command, the exit-code set in `lib/isedraf/commands.py` equals the one in
`lib/isedraf/exitcodes.json`, and `docs/reference/CLI.md` is generated from the same table. Its help
forms match the code. Two kinds of drift were found:

- the README exit table described 64 and 66 without the meanings `isedraf verify` gives them (F-5);
- the guides could be read as promising `sudo isedraf COMMAND --help` (F-5).

## 5. Packaging

**Checked on the lab**, on both hosts:

- `dpkg --verify` and `rpm -V` exit 0 with no output.
- No file under `/usr/lib/isedraf`, `/usr/bin/isedraf` or `/usr/share/isedraf` is anything but
  root-owned and not group- or world-writable. The launcher and the library directory are 0755, and
  `SOURCE` is 0644, with both copies identical.
- **Bytecode:** none under `/usr/lib/isedraf` after every run in the campaign. Two `__pycache__`
  directories found at the start were left by earlier lab kits that imported the installed code
  without `-B`; they were removed before the run.
- **Removal** (`dpkg -r`, `rpm -e`) removed `/usr/bin/isedraf` and `/usr/lib/isedraf` and kept
  `/var/lib/isedraf` with every file unchanged. Reinstalling read the same store (`sudo isedraf list`
  exit 0).
- The payload gate and `packaging/build.sh` passed on `b32edca`: three SBOMs, the same documentation
  set in both packages.

## 6. Upgrades

**Checked on the lab**, on both hosts. One isolated system store was written by the published packages
in turn, each matching its release's `SHA256SUMS`, and then upgraded to the candidate:

- **0.4.0:** Full Audit, evaluation, baseline approval (`BL-000001`), a second Full Audit and
  evaluation. Exits 2, 0, 0, 2, 0.
- **0.5.0, then 0.6.0:** a Full Audit and an evaluation each. Exits 2 and 0.
- **The candidate.** Every file written by 0.4.0, 0.5.0 and 0.6.0 was unchanged, and each version's
  ledger is a byte prefix of the ledger after the upgrade. The candidate's Full Audit and evaluation
  (exits 2 and 0) compared against the 0.4.0 baseline with no new approval: comparison COMPARED, the
  sections `accounts`, `host_identity`, `loginpolicy` and `ssh` with no method change, and
  `BL-000001` still the baseline in force.

The upgrade of an unchanged Debian 12 host from 0.6.0 is in the acceptance record, section 2.

## 7. Documentation

**Checked:** section 8 of the design.

- The transparency sentence is in the README, word for word, linked to `docs/AUDITING_ISEDRAF.md`.
- "Check what you installed" is in Getting started.
- `docs/AUDITING_ISEDRAF.md` is shipped in both packages.
- The platform page records results by route and build.

**Desk review** of the README, Getting started, the auditor and report guides, Auditing ISEDRAF, the
evidence model, security and limitations, dependencies, the platform and Python floor pages, and the
package metadata, against the verified results:

- **The Python floor:** 3.6 is stated alike in all of them, the DEB dependency and the launcher.
- **Wording:** no forbidden claim or comparison was found.
- **What was found:** F-5, F-7, F-8 and F-9.

## Findings

| # | Area | Finding | Disposition |
|---|---|---|---|
| F-1 | Evidence | The report gave each NOT_EVALUATED criterion's reason in its row but did not say which ones only need a Full Audit (owner review, 2026-11-28) | **FIX-NOW**, fixed: the summary under the native criteria table, `native_results.not_evaluated`, report schema 7, `tests/test_report_additions.py`; the report guide describes it |
| F-2 | Packaging | Lab kits that import the installed code with `python3` without `-B` leave `__pycache__` under `/usr/lib/isedraf`, which a later "no bytecode" check then reports | **BACKLOG** (lab procedure, not the product): lab kits use `-B` |
| F-3 | Security boundaries | The outer entry's stop admitted only the audit, report and list unit prefixes. An interrupted `sudo isedraf evaluate` or `sudo isedraf baseline approve` therefore raised an error: a traceback, exit 1 (which means an unaccepted change) and the unit left running, against AUTH-020, AUTH-033 and AUTH-034 | **FIX-NOW**, fixed: one constant list of unit prefixes, used by every unit builder and by the stop; regression test `tests/test_launcher_relay.py`; Ctrl-C checked on the lab (below) |
| F-4 | Evidence | The evidence model, the glossary and the control evidence map defined NOT_EVALUATED only as incomplete collection, judged per area | **FIX-NOW** (documentation), fixed: "not completely collected, or collected but not decisive, with the reason code", judged per source. D-121 amended accordingly (IQ-079) |
| F-5 | CLI | The README exit table gave 64 and 66 without the `isedraf verify` meanings. README, Getting started and Security and limitations could be read as promising `sudo isedraf COMMAND --help`, which is refused (70). `isedraf verify` was missing from Getting started and Auditing ISEDRAF | **FIX-NOW** (documentation), fixed. exit 64 kept; `exitcodes.json` adds the `isedraf verify` meaning (IQ-080, owner decision 2026-11-28) |
| F-6 | Evidence | Fixture gaps: no permission or failure fixture for the active mount table; no syntax-malformed fixture for inventory sources (truncation only); permission tested on `/etc/shadow` but not on `/etc/passwd` or `/etc/group`. Permission tests skip under euid 0 | **BACKLOG** |
| F-7 | Documentation | The package descriptions shown by `apt show` and `rpm -qi` said the release runs unprivileged and makes no pass/fail judgement | **FIX-NOW**, fixed in `packaging/deb/control.in` and `packaging/rpm/isedraf.spec.in` |
| F-8 | Documentation | Guides and runtime text pinned to older releases: the evidence model ("ISEDRAF 0.6"), security and limitations ("ISEDRAF 0.6"), the launcher's AlmaLinux 8 refusal ("ISEDRAF 0.5") | **FIX-NOW**, fixed. The proposed gate against such pins (design section 8) remains to be added |
| F-9 | Documentation | The platform page listed Debian 13, Ubuntu 26.04 and Ubuntu 22.04 as not run, and had no row for the nine-platform campaign or the Full Audit runs of this record. The report guide had no native criteria part and no Interpreter row | **FIX-NOW**, fixed |
| F-10 | Security boundaries | Run start and end are not logged to the journal with the run id and the user (EXEC-005), which waits on the open decision OD-13 | **BACKLOG** (open decision) |
| F-11 | Security boundaries | The lab observed the audit unit's properties only. The report, list, evaluate and baseline units are built from the same constants (report and list without write access) | **BACKLOG**: one `systemctl show` per route at the release candidate |
| F-12 | Security boundaries | Hardening notes, no requirement broken: the supervisor answers any number of bounded requests within the run's time limit; `sshd`'s own owner and mode are checked, its parent directories are not (read-only inside the unit) | **BACKLOG** |
| F-13 | Documentation | Smaller drift: the README says the package depends only on `python3` (the RPM also accepts `platform-python`); the per-route Python requirement is only in Getting started; the README badge counts 11 distributions, the platform page ten; the README's exit 0 row does not cover `evaluate`; the conditional part of the Python floor page predates the decision; a Getting started sample lacks the Interpreter line; the evidence model does not say why an unreadable source is ERROR for host identity but NOT_TESTED elsewhere; the two exit-code help lines shared by both routes (2 "expected without root", 70) | **BACKLOG** |

## Not covered by this record

- The 80-column terminal sweep, the full falsification run and the installed DEB and RPM acceptance on
  all four Full Audit platforms: the release candidate's acceptance, on its exact commit.
- Ubuntu 24.04 and AlmaLinux 9 Full Audit in this record: the release candidate's acceptance.
- An interrupted `sudo isedraf baseline approve` on a store without a baseline (F-3), and one
  `systemctl show` per route's unit (F-11): the release candidate's acceptance.
