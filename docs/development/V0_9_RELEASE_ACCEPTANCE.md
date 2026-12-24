<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.9.0 Release acceptance record

Status: IMPLEMENTED. Sections 1 to 5 record the internal release candidate 0.9.0-rc1, which has no tag and was never
published. Section 6 records the release. Tag and publication are the owner's acts. Raw evidence stays on the lab side
(`isedraf-lab-evidence/rc1-090-8f9e15e-20261224`); this record is de-identified.

## 1. The candidate

Commit `8f9e15e705bd375f062908461982b9601d6e4751` (tree `0a45f2217a5e2761cdee42cacd916fb014a073d9`, 2026-12-23).
Each package was built twice from that commit, with the same bytes:

| Package | SHA-256 |
|---|---|
| `isedraf-0.9.0-0.rc1.noarch.rpm` | `4e83ef421f0e7d67f05ca61dfa2453947d165a6fca05e29a6d8feb94e0030b06` |
| `isedraf_0.9.0~rc1_all.deb` | `6a5589e18da6fdafa9c61ef2cd805f52db99b7d847edd69c46bb4316cc252cb3` |
| `isedraf-0.9.0-rc1.tar.gz` | `a4a0a9190b9eaf61b2be39407da866eb31a85e1e297a431f1169e64647e579a9` |

With a umask of 077 on the build machine, the rights of three entries in the DEB's control data differed. The installed
files were the same. Section 6 has the correction.

## 2. Checks on the commit

- `make check`: all gates passed.
- **Full falsification: clean.** 852 injections executed and detected, 2 declared skips (subject not present in this
  checkout), 0 unexpected non-firing, exit 0.
- **Language and locale** (SCOPE-022): 33 checks passed, 0 failed, 0 skipped, in 15 languages, with mixed settings, with
  a missing locale and in seven time zones.
- **Damaged input:** 42,177 inputs to 51 parsers before the commit, 0 failures; the shorter run is part of `make check`.

## 3. Installed packages, Full Audit

Virtual machines, x86_64. Each upgraded from the published 0.7.1. The stores that were there before were moved aside
and put back.

| Host | Package | Full Audit proof | Run log proof |
|---|---|---|---|
| Debian 12 | DEB | 112 passed, 0 failed | 62 passed, 0 failed, 1 not tested (no SELinux) |
| Ubuntu 24.04 | DEB | 112 passed, 0 failed | 62 passed, 0 failed, 1 not tested (no SELinux) |
| Rocky Linux 9.7, SELinux enforcing | RPM | 112 passed, 0 failed | 63 passed, 0 failed |
| AlmaLinux 9.7, SELinux enforcing | RPM | 112 passed, 0 failed | 63 passed, 0 failed |

A server with Rocky Linux 9.8 and other software in use, SELinux permissive: 112 passed, 0 failed; run log 61 passed, 0
failed, 2 not tested.

What the Full Audit proof covers:

- the upgrade changes nothing in the store, and is no change against the baseline approved with 0.7.1;
- ten runs of an unchanged host give no change, and the host is as it was;
- a sudo finding with one more rule in the third of four runs is reported as worsened, then as improved, and stays
  `FAIL` (D-143);
- the comparison with a named earlier run, and the refusal of a run that is not eligible or does not verify, with no
  report (D-140);
- the sanitized report holds none of 20 values of the host, and says that it is not evidence;
- thirteen forms that are not admitted under sudo are refused, and change nothing;
- a credential placed in the shadow file is not in the evidence, the run logs, the reports or the journal;
- of the audit commands, the kernel saw only `auditctl -s` and `auditctl -l` started; no denial by SELinux or AppArmor.

## 4. Packages in containers

Install of 0.7.1, upgrade, Standard Audit, evaluation, HTML report, `isedraf verify`, removal with the evidence kept.
Passed on Debian 12 and 13; Ubuntu 22.04, 24.04 and 26.04; AlmaLinux 8, 9 and 10; Rocky Linux 9 and 10; the UBI 9 and 10
images. A container shares the kernel of its host, so this is not a Full Audit.

openSUSE Leap 15.6: **NOT_TESTED** on this candidate. The web filter of the test network refused one Python package of
the distribution. An earlier 0.9 build passed there on a virtual machine.

## 5. Not covered

- ARM64: not tested on any system.
- The changed GitHub workflows have not run on GitHub.
- Microsoft Excel: not tested. The owner opened four workbooks of the candidate in LibreOffice Calc on 2026-12-24 and
  exported them to PDF; each has nine sheets. Their layout on paper is a later improvement.
- The printed Management report was checked in Chromium only.
- The verification matrix has no new rows from these runs. Its older rows say `NEEDS_RECHECK` where the code changed.
- The packages of a release are built again from the public repository, so they are checked again before publication.

## 6. Release 0.9.0

The owner reviewed the candidate on 2026-12-24, confirmed the texts of D-140 items 5, 7 and 8 and of D-143, and asked
for the local preparation of the release. Changes since the candidate:

- the version;
- `packaging/build.sh` sets its umask, so the control data of the DEB has the same rights for every builder, and
  `make check-reproducible` builds the second time with a umask of 077;
- the launcher `bin/isedraf`, for an ordinary user: stricter rules for how it finds and starts the interpreter, the same on
  every supported version of Python; a relative path in `ISEDRAF_PYTHON` and a path with a colon are refused with 64;
- two unused imports in the report code, without a change of what it does;
- the statement of the source in three framework packs, which now says how each page was read;
- documents: the limits of sanitized copies, of finding evolution, of the baseline and of the framework drafts; and the
  report gallery with its check;
- the HTML report holds a content security policy (OUT-012); Markdown escapes the values of the host; `isedraf report`
  checks the owner of the store like the other commands; a named pipe or an oversized profile cannot block a run;
- the Full Audit launcher checks the creation time and the shape of a staged manifest before the commit, and its clean-up
  also empties closed directories;
- time limits of the workflows.

No collector, criterion, evidence schema, privileged operation or exit code changed. The proofs of section 3 were made with
the candidate and were not repeated as a whole. The packages of the public release are built again from the public
repository and are checked before publication.
