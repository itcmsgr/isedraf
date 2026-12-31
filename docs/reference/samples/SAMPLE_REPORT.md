<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE - DO NOT EDIT MANUALLY.
     Source: docs/reference/samples/evidence/ (committed evidence bytes)
     Regenerate: python3 scripts/docs/sample_report.py generate
     `make check` fails when this file and the evidence disagree.

     Real `isedraf report` output from a disposable Debian 12 VM, collected with the
     released 0.1.0-alpha1 package by an unprivileged user. The report identifier and
     generation timestamp are pinned to the values of that collection so the document is
     stable; nothing else is edited, and no value is supplied by hand. -->

> **Historical sample.** The evidence below was collected on 2026-09-20 with the
> 0.1.0-alpha1 package and is kept as a record; this page is rendered from it by the
> current build, whose version it shows. That evidence predates the manifest binding
> of auxiliary artifacts, so today's verifier reports DOES_NOT_VERIFY for it below, which is
> correct for evidence of that age. For current output, see the Report Guide.

# ISEDRAF System Assurance Report

Pages: [1. Overview](#1-overview) · [2. Host Profile](#2-host-profile) · [3. Security Assessment](#3-security-assessment) · [4. Audit & Visibility](#4-audit--visibility) · [5. Baseline & Changes](#5-baseline--changes) · [6. Frameworks](#6-frameworks) · [7. Administrator](#7-administrator) · [8. Technical & Evidence](#8-technical--evidence) · [9. Knowledge Centre](#9-knowledge-centre)

# 1. Overview

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## At a glance

| | |
|---|---|
| Host | **isd-sample** |
| Platform | Debian GNU/Linux 12 (bookworm) · x86_64 · virtual (kvm) |
| Mode | UNPRIVILEGED DEV |
| Evidence collected (UTC) | 2026-09-20T17:15:41Z |

**No evaluation is shown: no criterion result can be read from this report. Evidence collection: COMPLETE.**

*This run had no elevated privilege. Facts that need it were NOT_TESTED. NOT_TESTED does not mean those controls passed; it means they were not observed.*

*Development evidence (DEV): not production evidence.*

| | |
|---|---|
| Finding to look at first | not known: the criteria were not evaluated |
| Findings that worsened | not compared with an earlier run: NO_COMMITTED_RUN: the report was not made of a committed run |

| | | |
|---|---|---|
| Criterion results | not established (UNKNOWN) | not evaluated in this report |
| Evidence collection | COMPLETE | no audit sections in this report |
| Audit evidence | 0 of 4 evidence levels collected (DERIVED) | declared NOT_TESTED · active NOT_TESTED · observed NOT_TESTED · operational health NOT_TESTED |
| Recording of security events | **REVIEW REQUIRED** 9 of 9 event kinds not tested (DERIVED) | not tested: Authentication, SSH sessions, sudo and other use of privilege, Account and group changes, Audit configuration changes, Clock changes, Kernel module loading, Journal kept across a restart, Clock synchronization — see [What this host records](#what-this-host-records) |
| Evidence integrity | DOES_NOT_VERIFY | stored evidence and ledger; displayed evaluation: NOT_VERIFIED |
| Approved baseline | NOT_EVALUATED | the run has not been evaluated, so no comparison was recorded; run `isedraf evaluate` (a report never compares) |
| Comparison with an earlier run | NOT_SHOWN | shown in its own section |
| Framework views | NOT_SHOWN | no view was asked for; [how to add one](#framework-views) |
| Items that need attention | listed below | verification problems: 1 · operational observations: 0 |
| Run history | NOT_SHOWN | shown in its own section |

No score, percentage or saving is computed in this report. Every figure carries its kind: OBSERVED, DERIVED or UNKNOWN (see [Figure kinds](#figure-kinds)).

## What needs attention

### Failed criteria, manual reviews and other decisions

| Category | Count | What it means | What to check next | Where |
|---|---|---|---|---|
| Verification problems | 1 (DERIVED) | stored bytes do not match their recorded hashes | Run `isedraf verify` and find out who could write to the evidence store. | [What was verified](#what-was-verified) |
| Failed criteria | not established (UNKNOWN) | not counted: not evaluated | Evaluate the run (`isedraf evaluate`), then make the report again. | [Priorities](#priorities) |
| Manual reviews | not established (UNKNOWN) | not counted: not evaluated | Evaluate the run (`isedraf evaluate`), then make the report again. | [Priorities](#priorities) |
| Changes since the approved baseline | not established (UNKNOWN) | not counted: no comparison was made | — | [Baseline comparison](#baseline-comparison) |

### Operational observations

None was recorded in what this run read. What was not read is under the limits below.

### Limits of the collection

| Limit | State | What was not established | What to check next |
|---|---|---|---|
| Audit subsystem: declared | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established. | Check whether /etc/audit exists on the host and who can read it. |
| Audit subsystem: active | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established. | Read the kernel audit status on the host (`auditctl -s`, as root). |
| Audit subsystem: observed | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established. | Look for recent records in the local audit log on the host. |
| Audit subsystem: operational health | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established. | Read the lost and backlog counters on the host (`auditctl -s`, as root). |
| Criteria that need a Full Audit | not established (UNKNOWN) | not counted: not evaluated | Evaluate the run (`isedraf evaluate`), then make the report again. |
| Criteria not evaluated for another reason | not established (UNKNOWN) | not counted: not evaluated | Evaluate the run (`isedraf evaluate`), then make the report again. |
| Recorded evidence limitations | not established (UNKNOWN) | not counted: the run recorded no coverage | — |

*Separate categories, never added together. Only a failed criterion is a result that was not met; the other lines say what was not observed or needs a decision.*

## Priorities

| Item | Kind | What was recorded | Since the earlier run |
|---|---|---|---|
| Snapshot verification | EVIDENCE_DOES_NOT_VERIFY | 1 problem(s) | — |

### Snapshot verification: the five answers

| | |
|---|---|
| What was observed | 1 problem(s) |
| Why it matters | The stored evidence of this run does not verify against its recorded hashes or ledger chain. |
| What supports it | the stored files, their recorded hashes and the ledger |
| What remains unknown | nothing recorded as not observed for this item |
| What to verify next | Run isedraf verify and find out who could write to the evidence store since the run. |

Every item, with the commands to investigate it, is in the [Work list](#work-list).

No criterion is ranked: the criteria were not evaluated in this report (see Run summary).

## Suggested next steps

- Explain the verification problems before relying on any result of this report.

*Suggestions for a decision; ISEDRAF changes nothing on the host.*

## Coverage limits

| | |
|---|---|
| Audit subsystem | NOT_TESTED · declared NOT_TESTED · active NOT_TESTED · observed NOT_TESTED · operational health NOT_TESTED — see [Audit subsystem](#audit-subsystem) |
| Areas not completely collected | no audit sections in this report |
| Criteria that need a Full Audit | not shown: not evaluated |
| Recorded evidence limitations | coverage not established: no evidence-limits record |
| Framework views | none in this report |

*Each limit is listed with its reason in Audit & Visibility. NOT_TESTED means not observed - never passed.*

## What was verified

| Check | Result | What it covers | What it does not |
|---|---|---|---|
| Stored evidence and ledger | DOES_NOT_VERIFY | the ledger chain and every snapshot in the store (manifest hashes, state hashes and ledger bindings recomputed from the stored files) | A local root user can rewrite a store consistently; that is not detected. |
| Displayed evaluation | NOT_VERIFIED | nothing: no evaluation was looked up for this rendering. Run `isedraf evaluate` then `isedraf report` for your own store, or `sudo isedraf evaluate` then `sudo isedraf report` for a Full Audit (D-125, D-126) | Other stored evaluations are not checked, and no criterion is evaluated again. The ledger does not bind evaluations; they can be made again from the evidence. |

*VERIFIED says that stored bytes match their recorded hashes. It is not a criterion result and says nothing about the security of the host.*

## Run summary

| | | Detail |
|---|---|---|
| Run | SDS-20260920T171541Z-4810e53a3805777d, development run, Debian GNU/Linux 12 (bookworm) x86_64 | [Evidence](#evidence) |
| Evidence | does NOT verify: 1 problem; see Evidence | [Evidence](#evidence) |
| Areas | no audit sections in this report | [Audit sections](#audit-sections) |
| Native criteria | not shown: no evaluation was looked up for this rendering. Run `isedraf evaluate` then `isedraf report` for your own store, or `sudo isedraf evaluate` then `sudo isedraf report` for a Full Audit (D-125, D-126) | [Native criteria](#native-criteria) |
| Findings | none shown, because not shown: no evaluation was looked up for this rendering. Run `isedraf evaluate` then `isedraf report` for your own store, or `sudo isedraf evaluate` then `sudo isedraf report` for a Full Audit (D-125, D-126) | [Native criteria](#native-criteria) |
| Baseline | no comparison: the run has not been evaluated, so no comparison was recorded; run `isedraf evaluate` (a report never compares) | [Baseline comparison](#baseline-comparison) |

*Each line counts the section it names; nothing is judged again here, and Report status keeps its meaning.*

## Report

**PRIVILEGE LEVEL: UNPRIVILEGED · OVERALL EVIDENCE: COMPLETE**

| | |
|---|---|
| Report ID | `RPT-20260920T171548Z-71072fdd5e6cd97e` |
| Content digest | `sha256:dff85be9b10452ce99f5ea1dbac0cc66a7652661a9f749c4c8db6031bda6bb74` — the same in every format of this report; the Report ID differs per file |
| Generated (UTC) | 2026-09-20T17:15:48Z |
| ISEDRAF version | 0.10.0 |
| Evidence collection | **COMPLETE** |
| Collection level | development run |
| Collection method | DIRECT_HOST_COLLECTION |
| Evidence class | DEV |

> This report describes what was **observed**. It contains no secure/insecure verdict, because host inventory is evidence and a score would be a judgement the data does not support.

## Target

| | |
|---|---|
| Hostname | isd-sample |
| FQDN | *not resolvable locally — no resolver was consulted* |
| Host ID | `sha256:4d3e3c2abb1f71c13a45ba590cda91e3ded6c7ccdc3f28dc63b5ac20f74dcfd1` |

# 2. Host Profile

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Host profile summary

*Collected system inventory, recorded with this run. Each value names the method that observed it; the detail of each category follows.*

| Category | Item | Value | Kind | Source |
|---|---|---|---|---|
| System | Operating system | Debian GNU/Linux 12 (bookworm) | (OBSERVED) | `/etc/os-release + uname(2) + /proc/1/comm` COLLECTED |
| | Kernel | 6.1.0-53-cloud-amd64 | (OBSERVED) | `/etc/os-release + uname(2) + /proc/1/comm` COLLECTED |
| | Architecture | x86_64 | (OBSERVED) | `/etc/os-release + uname(2) + /proc/1/comm` COLLECTED |
| | Init system | systemd | (OBSERVED) | `/etc/os-release + uname(2) + /proc/1/comm` COLLECTED |
| Processor and memory | Processor | Intel(R) Xeon(R) CPU E5-2640 0 @ 2.50GHz | (OBSERVED) | `/proc/cpuinfo` COLLECTED |
| | Logical CPUs | 2 | (OBSERVED) | `/proc/cpuinfo` COLLECTED |
| | Memory | 1.9 GiB | (OBSERVED) | `/proc/meminfo` COLLECTED |
| Virtualization | Machine | virtual | (OBSERVED) | `systemd-detect-virt \| /sys/hypervisor + /sys/class/dmi/id` COLLECTED |
| | Hypervisor | kvm | (OBSERVED) | `systemd-detect-virt \| /sys/hypervisor + /sys/class/dmi/id` COLLECTED |
| Storage | Block device | vda · 6.4 GB · virtio | (OBSERVED) | `/sys/block + /proc/self/mounts + statvfs(2)` COLLECTED |
| | Root file system | /dev/vda1 · ext4 · read-write | (OBSERVED) | `/sys/block + /proc/self/mounts + statvfs(2)` COLLECTED |
| | Root file system use | 17.3% used (a volatile observation) | (OBSERVED) | `/sys/block + /proc/self/mounts + statvfs(2)` COLLECTED |
| Network | Interface | enp1s0 · UP | (OBSERVED) | `ip -json addr/route` COLLECTED |
| | IPv4 address | 192.168.122.128/24 (enp1s0) | (OBSERVED) | `ip -json addr/route` COLLECTED |
| | Default gateway | 192.168.122.1 (enp1s0) | (OBSERVED) | `ip -json addr/route` COLLECTED |
| | DNS server | 192.168.122.1 (private network) | (OBSERVED) | `/etc/resolv.conf` COLLECTED |
| | FQDN | not recorded | (UNKNOWN) | `/proc/sys/kernel/hostname + /etc/hosts` COLLECTED |
| Software | Package manager | not recorded | (UNKNOWN) | not recorded |
| | Installed packages | not recorded | (UNKNOWN) | not recorded |
| | Package source in use | not recorded | (UNKNOWN) | not recorded |
| Time synchronization | Clock synchronized | yes | (OBSERVED) | `timedatectl show` COLLECTED |
| | Time provider | systemd-timesyncd | (OBSERVED) | `timedatectl show` COLLECTED |
| | Network time enabled | yes | (OBSERVED) | `timedatectl show` COLLECTED |
| | Time zone | Etc/UTC | (OBSERVED) | `timedatectl show` COLLECTED |

## Platform

| | |
|---|---|
| Operating system | Debian GNU/Linux 12 (bookworm) |
| Version | 12 |
| Family | — |
| Kernel | `6.1.0-53-cloud-amd64` |
| Architecture | x86_64 |
| Init system | systemd |
| Machine | virtual |
| Hypervisor | kvm |
| Vendor / product | QEMU / Ubuntu 24.04 PC (Q35 + ICH9, 2009) |

## Compute and memory

*Hardware observations. They change legitimately on virtualized hosts and do not by themselves indicate configuration drift.*

| | |
|---|---|
| CPU | Intel(R) Xeon(R) CPU E5-2640 0 @ 2.50GHz |
| Vendor | GenuineIntel |
| Sockets / cores per socket | 2 / 1 |
| Logical CPUs | 2 |
| Memory | 1.9 GiB |
| Swap | — |

## Storage

| Device | Size | Kernel subsystem | Queue rotational | Kernel removable flag | Vendor | Model |
|---|---|---|---|---|---|---|
| `vda` | 6.4 GB | virtio | true | false | 0x1af4 | — |

*Kernel-reported block-device attributes. `Queue rotational` and `Kernel removable flag` describe how Linux presents the block queue; neither establishes the physical storage medium, and a block device does not necessarily correspond to one physical disk.*

| Mount point | Source | Type | Mode | Options |
|---|---|---|---|---|
| `/run` | `tmpfs` | tmpfs | read-write | `inode64,mode=755,nodev,noexec,nosuid,relatime` |
| `/` | `/dev/vda1` | ext4 | read-write | `discard,errors=remount-ro,relatime,rw` |
| `/dev/shm` | `tmpfs` | tmpfs | read-write | `inode64,nodev,nosuid,rw` |
| `/run/lock` | `tmpfs` | tmpfs | read-write | `inode64,nodev,noexec,nosuid,relatime,rw` |
| `/boot/efi` | `/dev/vda15` | vfat | read-write | `codepage=437,dmask=0022,errors=remount-ro,fmask=0022,iocharset=ascii,relatime` |
| `/run/user/1000` | `tmpfs` | tmpfs | read-write | `gid=1000,inode64,mode=700,nodev,nosuid,nr_inodes=50675` |

**Utilisation** — a volatile observation, not configuration:

| Mount point | Used |
|---|---|
| `/run` | 0.3% |
| `/` | 17.3% |
| `/dev/shm` | 0.0% |
| `/run/lock` | 0.0% |
| `/boot/efi` | 9.5% |
| `/run/user/1000` | 0.0% |

## Network

| Interface | State | MTU |
|---|---|---|
| `enp1s0` | UP | 1500 |

**IPv4**

| Address | Interface | Scope |
|---|---|---|
| `192.168.122.128/24` | `enp1s0` | global |

**IPv6**

| Address | Interface | Classification |
|---|---|---|
| `fe80::5054:ff:fe9c:1a7c/64` | `enp1s0` | LINK_LOCAL |

| Default route | Gateway | Interface |
|---|---|---|
| inet | `192.168.122.1` | `enp1s0` |

**DNS** — `192.168.122.1`

Source: `/etc/resolv.conf`

Addresses and routes describe local configuration. They do not prove that anything outside this host can reach it.

## Software and its sources

Not recorded: this run was made by a version that did not collect it.

## Time

| | |
|---|---|
| Timezone | Etc/UTC |
| NTP provider | systemd-timesyncd |
| NTP enabled | yes |
| **Clock synchronized** | yes |

*NTP enabled and clock synchronized are different facts.* Configuration says what was intended; synchronization says what is true now.

## Collection completeness

| Subdomain | Status | Method | Reason |
|---|---|---|---|
| host | COLLECTED | `/proc/sys/kernel/hostname + /etc/hosts` | — |
| platform | COLLECTED | `/etc/os-release + uname(2) + /proc/1/comm` | — |
| machine | COLLECTED | `systemd-detect-virt \| /sys/hypervisor + /sys/class/dmi/id` | — |
| compute | COLLECTED | `/proc/cpuinfo` | — |
| memory | COLLECTED | `/proc/meminfo` | — |
| storage | COLLECTED | `/sys/block + /proc/self/mounts + statvfs(2)` | — |
| network | COLLECTED | `ip -json addr/route` | — |
| dns | COLLECTED | `/etc/resolv.conf` | — |
| time | COLLECTED | `timedatectl show` | — |

An incomplete observation is reported as incomplete. A missing tool is `NOT_TESTED`, a present tool that failed is `ERROR`, and neither is rendered as an empty success.

# 3. Security Assessment

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Results by area

Not shown: no evaluation in this report; see [Native criteria](#native-criteria).

## Native criteria

*Native criterion results are separate from collection status. Each one is the result of one ISEDRAF criterion over the evidence that criterion names, and only that; it is not a verdict on the host. `isedraf explain <criterion>` says what a result does not establish.*

Not shown: no evaluation was looked up for this rendering. Run `isedraf evaluate` then `isedraf report` for your own store, or `sudo isedraf evaluate` then `sudo isedraf report` for a Full Audit (D-125, D-126) (NOT_SHOWN).

# 4. Audit & Visibility

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Audit subsystem

NOT_TESTED: AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established.

| Level | Status | Reason |
|---|---|---|
| DECLARED | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established |
| ACTIVE | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established |
| OBSERVED | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established |
| OPERATIONAL_HEALTH | NOT_TESTED | AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established |

*What each level means:* [Audit and visibility levels](#audit-and-visibility-levels).

## What this host records

*What this host records about security-relevant events, from one committed run. The answers say what the configuration establishes and what was seen; they are not results and set no requirement.*

No audit log window was read: AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem section, so nothing about what this host records is established.

| Event | Answer | Configuration | Observed | Source |
|---|---|---|---|---|
| Authentication | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | login programs, through the audit system; no audit rule is needed |
| SSH sessions | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | the SSH server, through the audit system; no audit rule is needed |
| sudo and other use of privilege | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | sudo, su and similar programs, through the audit system; no audit rule is needed |
| Account and group changes | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | account tools, through the audit system; no audit rule is needed |
| Audit configuration changes | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | the kernel and the audit daemon; no audit rule is needed |
| Clock changes | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | the kernel, only for the system calls an audit rule names |
| Kernel module loading | **not tested** | declared rules: not read; loaded rules: not read; kernel and daemon: not read | no log window was read | the kernel, only for the system calls an audit rule names |
| Journal kept across a restart | **not tested** | does not apply | does not apply | the journal configuration and the directory /var/log/journal |
| Clock synchronization | **not tested** | does not apply | does not apply | the time service and the kernel, asked once |

Limits of these answers:

- whether these programs were built to write audit records is not established (Authentication, SSH sessions, sudo and other use of privilege, Account and group changes)
- programs with a set-user-ID bit that write no record themselves need a rule (sudo and other use of privilege)
- a file that is edited directly leaves such a record only when a rule watches the file (Account and group changes, Audit configuration changes)
- a gradual correction by a time service is not counted in the window (Clock changes)
- the journal itself was not read (Journal kept across a restart)
- a changed setting applies only after the journal service restarts (Journal kept across a restart)
- a later loss of synchronization is not seen (Clock synchronization)

Operational health:

| Part | Status | Observed |
|---|---|---|
| Audit daemon | NOT_TESTED | the service state was not read |
| Records lost | NOT_TESTED | the kernel's audit status was not read |
| Records waiting | NOT_TESTED | the kernel's audit status was not read |
| Rotation and retention | NOT_TESTED | how the local log is kept is not known: its configuration was not read |
| Free space for the log | NOT_TESTED | not measured |
| Oldest record found | NOT_TESTED | no record time was read |

NOT_ASSESSED: whether records reach another system was not checked. A local log can be changed by whoever controls the root account of this host.

## Incomplete areas and Full Audit coverage

No audit sections in this report.

Which criteria need a Full Audit is not shown: the criteria were not evaluated in this report.

## Evidence limitations

*This run carries no evidence-limits record, so its coverage is not established. The absence of a limitation is not evidence that the collection was complete.*

# 5. Baseline & Changes

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Baseline comparison

*The comparison with the approved baseline, as the evaluation recorded it. Approved means accepted, not secure. MODIFIED means a section's recorded state differs from the approved one; it is REVIEW_REQUIRED, never a regression or an improvement by itself. NOT_COMPARABLE is not a change.*

Not shown: the run has not been evaluated, so no comparison was recorded; run `isedraf evaluate` (a report never compares).

## Changes since the previous run

*The difference between this run and an earlier one. It needs no baseline and approves nothing. A coverage change says what a run could see; it is never a change of the host, and evidence that was lost is never something removed.*

Not compared: NO_COMMITTED_RUN: the report was not made of a committed run.

## History of runs

Not shown: NO_COMMITTED_RUN: the report was not made of a committed run.

## What a baseline covers

*What a baseline tracks of each audited area. A part that it does not track can change without a baseline change; where a comparison of two runs covers the part, that comparison reports it.*

No comparison with a baseline is part of this report. This is what a new approval would track, under profile v0.9-default-1.

| Part | Baseline | Between two runs | This run | Compared fields | Why |
|---|---|---|---|---|---|
| `host_identity` | tracked | yes | COLLECTED | — | v0.9-default-1 requires it. It decides whether two runs are of one host. |
| `inventory` | not tracked: holds no state | no | NOT_RECORDED | — | The server inventory holds observations (sizes, use, uptime, leases), and none of its fields is classified as state. |
| `accounts.passwd` | tracked | yes | NOT_RECORDED | 7; left out: 4 derived, 13 observation, 8 provenance | v0.9-default-1 requires it. |
| `accounts.groups` | tracked | yes | NOT_RECORDED | 5; left out: 2 derived, 2 observation, 2 provenance | v0.9-default-1 requires it. |
| `accounts.shadow` | tracked | yes | NOT_RECORDED | 11; left out: 7 provenance | v0.9-default-1 requires it. |
| `nss` | not tracked: holds no state | no | NOT_RECORDED | — | Name service evidence says where identities may come from, and none of its fields is classified as state. |
| `hostname.declared` | not tracked: outside the profile | yes | NOT_RECORDED | 2; left out: 3 derived, 4 observation, 3 provenance | v0.9-default-1 does not name it. A comparison of two runs covers it. |
| `hostname.active` | not tracked: outside the profile | yes | NOT_RECORDED | 2; left out: 2 derived, 3 provenance | v0.9-default-1 does not name it. A comparison of two runs covers it. |
| `mounts.declared` | tracked when collected | yes | NOT_RECORDED | 8; left out: 2 derived, 7 observation, 5 provenance | An approval tracks it when the approved run collected it completely. |
| `mounts.active` | not tracked: outside the profile | yes | NOT_RECORDED | 9; left out: 13 observation, 7 provenance | v0.9-default-1 does not name it. D-140 leaves it out because it is not available in every Full Audit. A comparison of two runs covers it. Automounts and what they mounted, namespace handles, and mounts below session, credential and container directories are left out and counted. |
| `ssh.declared` | tracked | yes | NOT_RECORDED | 10; left out: 4 provenance | v0.9-default-1 requires it. |
| `ssh.effective` | tracked | yes | NOT_RECORDED | 10; left out: 4 provenance | v0.9-default-1 requires it. |
| `pam` | tracked | yes | NOT_RECORDED | 11; left out: 5 provenance | v0.9-default-1 requires it. |
| `sudo` | tracked when collected | yes | NOT_RECORDED | 13; left out: 5 provenance | An approval tracks it when the approved run collected it completely. |
| `loginpolicy` | tracked | yes | NOT_RECORDED | 8; left out: 4 derived, 8 provenance | v0.9-default-1 requires it. |
| `authorizedkeys` | not tracked: outside the profile | yes | NOT_RECORDED | 8; left out: 3 derived, 1 observation, 16 provenance | v0.9-default-1 does not name it. A comparison of two runs covers it. |
| `time.declared` | not tracked: outside the profile | yes | NOT_RECORDED | 2; left out: 1 provenance | v0.9-default-1 does not name it. D-140 leaves it out because it is not available in every Full Audit. A comparison of two runs covers it. |
| `auditsys.declared` | tracked when collected | yes | NOT_RECORDED | 22; left out: 3 derived, 3 observation, 5 provenance | An approval tracks it when the approved run collected it completely. |
| `auditsys.kernel_settings` | not tracked: outside the profile | yes | NOT_RECORDED | 6; left out: none | v0.9-default-1 does not name it. D-140 leaves it out because it is not available in every Full Audit. A comparison of two runs covers it. |
| `auditsys.loaded_rules` | not tracked: outside the profile | yes | NOT_RECORDED | 14; left out: 2 derived, 1 observation | v0.9-default-1 does not name it. D-140 leaves it out because it is not available in every Full Audit. A comparison of two runs covers it. |
| `auditsys.service` | not tracked: outside the profile | yes | NOT_RECORDED | 4; left out: none | v0.9-default-1 does not name it. D-140 leaves it out because it is not available in every Full Audit. A comparison of two runs covers it. |
| `auditsys.observed` | not tracked: holds no state | no | NOT_RECORDED | — | The records in the audit log are events, not state. |

**Fields that are left out.** Their names are in the JSON report and in the workbook.

- derived: computed from fields that are compared, so a change would be reported twice.
- observation: changes by itself, or says how a value was written; it is shown and not compared.
- provenance: says where and how a value was read, not what it is.

# 6. Frameworks

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Framework views

Not shown: no framework view is part of this report; the native results stand on their own and no framework item is shown as covered (D-112).

This report did not read the list of installed packs.

Commands, as your normal user: `isedraf explain --frameworks`

*How a framework view is read:* [Framework view rules](#framework-view-rules).

# 7. Administrator

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Work list

*Separate categories, never added together. Only a failed criterion is a result that was not met; the other lines say what was not observed or needs a decision.*

*What each validity state means:* [Work-list validity](#work-list-validity). Guidance is illustrative; ISEDRAF applies nothing.

Guidance cards: 1 of 1 with guidance (DERIVED). How to read them: [Administrator guidance](#administrator-guidance).

**Group: Failed criteria, manual reviews and other decisions.**

### Verification problems (1)

Stored bytes do not match their recorded hashes.

### 1. Snapshot verification

| | |
|---|---|
| Kind and validity | EVIDENCE_DOES_NOT_VERIFY · NEEDS_INVESTIGATION |
| What was observed | 1 problem(s) |
| Why it matters | The stored evidence of this run does not verify against its recorded hashes or ledger chain. |
| What supports it | the stored files, their recorded hashes and the ledger |
| What remains unknown | nothing recorded as not observed for this item |
| What to verify next | Run isedraf verify and find out who could write to the evidence store since the run. |
| Why it is listed | Recomputing the hashes from the stored files gave a different value than the one recorded, so the evidence may have been changed after it was committed. |
| Related file or service | — |
| Investigation (read-only) | `isedraf verify` |
| Host values (as recorded, never part of a command) | none recorded |
| Suggested next step and prerequisites | Keep a copy of the evidence store as it is now before anything else is done with it, and find out who can write to it. |
| How to verify afterwards | isedraf verify reports no problem for a new run; the earlier run stays as it is. |
| Limits and operational impact | Results from evidence that does not verify are not to be relied on. ISEDRAF evidence is not protected against a local root adversary. |
| Suggested role (advisory) | ISEDRAF_OPERATOR |

# 8. Technical & Evidence

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Evidence

### Host identity — committed host identity - part of the snapshot's host state, manifest-hashed and ledger-chained

| | |
|---|---|
| Snapshot ID | `SDS-20260920T171541Z-4810e53a3805777d` |
| Manifest hash | `sha256:32f41a2a89693063b85580791a257363833f0438f32732a645ec63fbcdd09c8f` |
| State hash | `sha256:8a69abe5f51d61d333818427118548224c0bc9d3efb31415e7355caf60e8d5b4` |
| Ledger record | sequence 1, `sha256:1dab505f28bdb65d63fe62e1ecaeecb4f099e6ef4b4109bd6784b2a319f12698` |
| Run ID | RUN-20260920T171541Z-706d3c21624288c6 |
| Run created (UTC) | 2026-09-20T17:15:41Z |
| Collection status | COLLECTED |
| Evidence root | `docs/reference/samples/evidence/state-root` (DEV) |
| Interpreter | not recorded (the run was written before ISEDRAF recorded it) |
| Independent verification | DOES_NOT_VERIFY |
| Verification problem | docs/reference/samples/evidence/state-root/snapshots/SDS-20260920T171541Z-4810e53a3805777d: D-115 manifest_core has no auxiliary_artifacts key |

### Host inventory — collected and normalized; committed with the audit run as a bound section, NOT part of the snapshot's host-state hash

| | |
|---|---|
| Collection ID | `INV-20260920T171548Z-11885ac7cb292572` |
| Artifact digest | `sha256:267f19bf54a7532559919a57e6b6b12c34db87d8c80141369e64c237b7e8f010` |
| Collected (UTC) | 2026-09-20T17:15:48Z |
| Inventory schema | 1 |
| Collection status | COLLECTED |

The artifact digest is a content SHA-256 over the deterministic inventory artifact. It is **not** a snapshot hash and the inventory is **not** inside the frozen snapshot.

## Audit sections

No audit sections in this report.

## Limitations

- Host identity derives from a locally readable machine identity. It is not remote attestation, and a local root adversary can change the source it derives from.
- Cloned systems share a machine identity when cloning did not regenerate it, so two hosts can legitimately present the same host_id.
- Hardware facts — CPU model, core counts, memory capacity, disk topology — are observations, not configuration. They change legitimately on virtualized hosts and do not by themselves indicate drift.
- Network addresses and routes describe local configuration. They do not prove that anything outside this host can reach it.
- Configured DNS servers are what this host is told to use. No query was performed, so nothing here describes resolution behaviour.
- Host inventory is not part of the frozen snapshot contract. It is bound to this report by an artifact digest, which is a content digest and not a snapshot hash.
- Assessment details identify the person or organization declared in the report metadata. They are declarative and are NOT cryptographically authenticated; this report is not signed.

# 9. Knowledge Centre

**The stored evidence does NOT verify. No result here is supported until the verification problems are explained.** [What was verified](#what-was-verified)

## Reading paths

Management: Overview, then Security Assessment, then Baseline & Changes.

Administrator: Overview, then Administrator, then Security Assessment, then Audit & Visibility, then Baseline & Changes and Host Profile.

Auditor: Technical & Evidence, then Audit & Visibility, then Frameworks, then this Knowledge Centre.

The HTML report has one reading-level switch (Management, Administrator, Auditor). It shows the pages and guidance parts of that level, and a printout follows it. Every level reads the same model: a level hides nothing from the JSON or Markdown report.

A reading level is not a protected copy: the file holds the names, addresses and evidence of every level. To give a report to someone outside, make a sanitized package with isedraf export.

## Figure kinds

No score, percentage or saving is computed in this report.

OBSERVED: a number recorded from the host or from the run's own records (state, observation or provenance fields).

DERIVED: a count or comparison made from observed values by the evaluation or by this report; it adds no observation.

UNKNOWN: a number that could not be established. It is never shown as zero.

## Administrator guidance

Each work-list item carries guidance written once per criterion, audited area, item kind and acquisition outcome in the ISEDRAF knowledge base. Guidance is advice, kept apart from the observed findings; ISEDRAF applies nothing and never states that a change is safe.

What is uncertain lists the unknowns behind a result: the sources that were not observed completely, with their recorded reasons.

Investigation commands are fixed, read-only templates, to be run by an authorised administrator. Values observed on this host are shown beside them and are never part of a command.

The suggested role is advisory. Who acts is decided by the organization.

Where the knowledge base holds no guidance for an item, the item says NOT_AVAILABLE and names what is missing; nothing is invented in its place.

## Investigation commands

Every command a guidance card names, once, with what it shows. Each is read-only; those marked ADMINISTRATOR need an authorised administrator.

- `isedraf verify` (UNPRIVILEGED): Recomputes the stored hashes and the ledger chain of your evidence store from the stored files and names every difference.

## Collection states

COLLECTED: the source was read completely by the identity that ran the audit.

PARTIAL: some of the source was read; what was not read is named with its reason.

NOT_TESTED: the source was not observed. NOT_TESTED means not observed - never passed.

ERROR: a present source or tool failed; the reason is recorded.

A collection state says what was observed. It is never a criterion result.

## Criterion results

PASS and FAIL: the result of one ISEDRAF criterion over the evidence it names, and only that; neither is a statement about the whole host.

MANUAL_REVIEW: the evidence was collected and a person has to read it.

NOT_APPLICABLE: the criterion does not apply to this host, for the reason recorded.

NOT_EVALUATED: the evidence did not establish the facts; not evaluated is never a pass or a failure.

## Collection levels

UNPRIVILEGED (Standard Audit): the audit ran as the invoking user. Facts that need elevated access are NOT_TESTED.

FULL_AUDIT: the audit ran through the fixed privileged operations of a Full Audit.

DEV: a development run; never production evidence.

## Audit and visibility levels

Declared: what the configuration says. Active: what the kernel holds. Observed: what was seen recorded in the observation window. Operational health: whether recording is keeping up.

An observed record shows that at least one event of a class was recorded; it never shows that every event of that class is recorded.

A level that was not collected is NOT_TESTED, with its reason, and is never read as recording being absent.

## Baseline and changes

Approved means accepted, not secure. A comparison is made only against the approved baseline in force when the run was evaluated.

CHANGED: the section's recorded state differs from the approved one; it needs review and is never a regression or an improvement by itself.

CANNOT_BE_REASSESSED: one side was not collected or not comparable; it is never removed and never resolved.

## Framework view rules

A framework view relates native results to the items of one framework. It never states that a host or an organization meets that framework, and an item no native criterion bears on is shown as a gap.

A REFERENCE_ONLY pack holds identifiers and ISEDRAF's own reasoning, nothing of the framework's text. PROPOSED means that its references were not reviewed yet.

## Work-list validity

OBSERVED: the item rests on a recorded result.

NEEDS_INVESTIGATION: the item rests on evidence that is incomplete, not evaluated, changed or for a person to read.

Guidance is illustrative. ISEDRAF applies nothing and confirms no change.

## Criterion articles

`isedraf explain <criterion>` explains each native criterion: what it reads, how its result is reached, and what a result does not establish.

## Personal data in this report

This report can name hosts, user accounts, home directories, network addresses and the people in the assessment details. The JSON model lists every such field in personal_data, so that a shared copy can replace them.

