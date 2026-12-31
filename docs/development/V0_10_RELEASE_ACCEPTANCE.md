<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.10.0 Release acceptance record

Status: IMPLEMENTED. This record is of the internal release candidate 0.10.0-rc2, which has no tag and was never
published. Tag and publication are the owner's acts. Raw evidence stays on the lab side
(`isedraf-lab-evidence/rc2-010-0343bd3-20261231`); this record is de-identified.

## 1. The candidate

Commit `0343bd3950222c6e9902137ee8c8276a5df081f3` (tree `a88471b599a0731b5e300cabdbef239579258adb`, 2026-12-31).
The artifacts were built twice from that commit, with umask 0002 and 0077, with the same bytes:

| Package | SHA-256 |
|---|---|
| `isedraf-0.10.0-0.rc2.noarch.rpm` | `7f9d4856adc608a6d1baf490d641d13ca20967dbe5bef02a5260680fc35dd747` |
| `isedraf_0.10.0~rc2_all.deb` | `03ceaa068f8462fb97f23d3da7e46a8e6a0eb63eea4be2d81ed66b078e65bb7c` |
| `isedraf-0.10.0-rc2.tar.gz` | `a4d5f69822821a00e726892709e46788ae37d2dba1a316cb9dbd756634d87c13` |

The first candidate, 0.10.0-rc1 (commit `ba04753d4585713abcfc29a0684f708f1384126b`), was rejected by the proof of section
3: on Debian 12 and AlmaLinux 9 it refused every sanitized report, because names and versions of some
packages have the shape of a host name. Nothing was disclosed: the scan stopped the copy, as it should. 0.10.0-rc2
replaces that part of a package row; the scan is unchanged.

## 2. Checks on the commit

- `make check`: all gates passed.
- **Full falsification:** clean. 895 injections executed and detected, 2 declared skips (subject not present in this
  checkout), 0 unexpected non-firing. The run was made in two halves at the same time, each in its own checkout.
- **Language and locale** (SCOPE-022): 33 checks passed, 0 failed, 0 skipped, in 15 languages, with mixed settings, with
  a missing locale and in several time zones.

## 3. Installed packages, Full Audit

Virtual machines, x86_64. Each upgraded from the published 0.9.0. The stores that were there before were moved aside
and put back.

| Host | Package | Full Audit proof | Run log proof |
|---|---|---|---|
| Debian 12 | DEB | 111 passed, 0 failed | 61 passed, 0 failed, 2 not tested |
| Ubuntu 24.04 | DEB | 111 passed, 0 failed | 61 passed, 0 failed, 2 not tested |
| Rocky Linux 9.7, SELinux enforcing | RPM | 111 passed, 0 failed | 62 passed, 0 failed, 1 not tested |
| AlmaLinux 9.7, SELinux enforcing | RPM | 111 passed, 0 failed | 62 passed, 0 failed, 1 not tested |

Not tested in the run log proof: a credential of the host, because none is there to look for; and SELinux on Debian and
Ubuntu, which do not have it.

Three runs were repeated. On Ubuntu another process held the lock of the package manager, so the candidate was not
installed the first time. The run log proof failed on three hosts because it found the device number `0:34` in the
time `23:30:34`; it now leaves the time of a line out. The product was not changed for either.

What the Full Audit proof covers:

- the upgrade changes nothing in the store, and is no change against the baseline approved with 0.9.0;
- ten runs of an unchanged host give no change, and the host is as it was;
- a sudo finding with one more rule in the third of four runs is reported as worsened, then as improved, and stays
  `FAIL` (D-143);
- the comparison with a named earlier run, and the refusal of a run that is not eligible or does not verify, with no
  report (D-140);
- the sanitized report holds none of the searched values of the host, and says that it is not evidence;
- forms that are not admitted under sudo are refused, and change nothing;
- a credential placed in the shadow file is not in the evidence, the run logs, the reports or the journal;
- of the audit commands, the kernel saw only `auditctl -s` and `auditctl -l` started; no denial by SELinux or AppArmor.

The clock of a chrony host (ISE-TIME-001): `PASS` on all four hosts. On AlmaLinux 9, with chronyd stopped and
the kernel flag still set, an earlier build of the same code gave `NOT_EVALUATED`, as it should.

## 4. Packages in containers

Install of 0.9.0, upgrade, Standard Audit, evaluation, HTML report, `isedraf verify`, removal with the evidence kept.
Passed on Debian 12 and 13; Ubuntu 22.04, 24.04 and 26.04; AlmaLinux 8, 9 and 10; Rocky Linux 9 and 10; the UBI 9 and 10
images. A container shares the kernel of its host, so this is not a Full Audit.

openSUSE Leap 15.6: **NOT_TESTED**. One Python package of the distribution could not be fetched in the test network, so
the install of 0.9.0 did not start. It was the same with 0.9.0.

## 5. Not covered

- ARM64: not tested on any system.
- Microsoft Excel: not tested. The workbook was not opened by hand for this candidate.
- A server in daily use was not part of this round; the four systems are lab machines.
- The verification matrix has no new rows from these runs. Its older rows say `NEEDS_RECHECK` where the code changed.
- ISE-SW-001 and ISE-NET-001 judge settings of the host. Whether a server or an answer is genuine was not tested, and
  the criteria do not say it.
- The packages of a release are built again from the public repository, so they are checked again before publication.
