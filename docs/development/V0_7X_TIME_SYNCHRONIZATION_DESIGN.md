<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.7.x: Time synchronization, and the native coverage matrix for recording

Status: PLANNING. Approved by the owner on 2026-12-01 with the decisions in section 6: the recording coverage matrix for four areas, and the first
batch, Time synchronization. Code follows the D-115 owner kit for `sections/time.json`.

## 1. What this is

**The owner's direction (2026-12-01).** The next native coverage starts with time synchronization:

> When an auditor compares an SSH event with a sudo event, or with a SIEM, they want to know what the host
> knew about its clock at the moment of collection.

The area is named **Time synchronization**, so that it also covers hosts that take their time from
another source.

The owner's order of priority is:

1. time;
2. log retention;
3. lost audit events;
4. forwarding resilience.

Batches:

- **v0.7.x** keeps the two criteria already agreed (`ISE-STORAGE-002`, `ISE-ACCOUNT-006`) and adds the
  time collector after this design.
- The journal and Linux Audit batches follow, and rsyslog forwarding comes after them.

This document gives:

- the matrix for all four areas, with the frozen requirements that bind each one (section 2);
- the design of the first batch only, with one real example per state (sections 3 to 5).

Every value below comes from the lab samples of 2026-12-01 (evidence `time-sync-samples-20261201`). Server addresses, pool host names and the reference IDs derived from them are replaced by documentation values (RFC 5737 addresses, `.test` names); every other value is as sampled.
They were taken on stock VMs with nothing installed by us, as the normal user `lab` and, separately, under
`sudo`:

| VM | Distribution | Time mechanism |
|---|---|---|
| ga-d12 | Debian 12 | systemd-timesyncd |
| ga-u2404 | Ubuntu 24.04 | systemd-timesyncd |
| ga-r9 | Rocky Linux 9.7 | chrony 4.6.1 |
| ga-a9 | AlmaLinux 9.7 | chrony 4.6.1 |

## 2. Native coverage matrix: recording

The requirements are frozen in REC-001 to REC-010 (D-76, `isedraf recording`). D-67 bounds the
providers: journald deep, and rsyslog/syslog-ng detected only.

### 2.1 Time synchronization (priority 1, this design)

- **The auditor's question:** what did the host know about its clock at collection?
- **Observed today:** in the inventory (`collect_time`, VOLATILE):
  - the kernel's synchronized flag through `timedatectl show`;
  - for chrony, the source, stratum and offset, but the offset without its sign, and nothing on the
    Full Audit route on SELinux EL9 (IQ-054);
  - for timesyncd, nothing beyond the flag.
- **Proposed:** a separate `time` section recording:
  - the mechanism found;
  - the kernel flag, and what the mechanism itself reports (selected source, stratum, leap status,
    last update);
  - the offset with its sign, as a measurement.

  Section 3.
- **Route:** the Standard Audit, local and read-only. The Full Audit route on EL9 needs a decision
  (section 3.5).
- **Requirements that bind it:** REC-001 (the time-synchronization class), REC-002, REC-005 (the
  `CLOCK_UNSYNCHRONIZED` / `CLOCK_STEPPED` qualifiers), and R-10 (an observation is never state).
- **Owner decisions:** section 6.

### 2.2 Local log retention, journald (priority 2)

- **The auditor's question:** where does this host keep its journal: persistent or volatile storage?
- **Observed today:** nothing.
- **Proposed:**
  - the `journald.conf` settings in force (the main file and its drop-ins);
  - whether `/var/log/journal` exists and is used;
  - whether this boot's journal is in `/run/log/journal`;
  - journal file sizes and `journalctl --header` as observations.

  `Storage=auto` alone decides nothing, and `persistent` can still use `/run` for a while.
- **Route:** Standard Audit for the configuration and the directories. Journal headers need group
  `systemd-journal` or root: Full Audit, or a fixed operation.
- **Requirements that bind it:** REC-001 (journal persistence), REC-002 (persistence and volatility),
  and D-67 (journald deep).
- **Next (owner decision E):** first establish which journal metadata are already readable, and by which
  route. A fixed operation for journal headers under Full Audit is considered only if the engine account
  cannot read them.

### 2.3 Linux Audit and lost events (priority 3)

- **The auditor's question:** is kernel auditing on, and has it lost events?
- **Observed today:** nothing.
- **Proposed:** kernel audit enabled and immutable, auditd present and active, the loaded rules where
  readable, and the `lost` and `backlog` counters as measurements.
  - "lost=17" is a counter value.
  - A claim of new loss needs an earlier, comparable measurement and a check for a reset.
- **Route:** Full Audit only. `auditctl -s` and `auditctl -l` need CAP_AUDIT_CONTROL.
- **Requirements that bind it:** REC-001 (audit subsystem), REC-010 (persistent and immutable against
  loaded and unlocked is a `MISMATCH`), D-26 and PRIV-005 (a privileged branch), and OD-06.
- **Next (owner decision E):** a new fixed operation for the supervisor, within OD-06 and never wider.
  `auditctl -s` (the counters) and `auditctl -l` (the rule list) are considered separately, because they
  answer different questions.

### 2.4 Forwarding and the local queue, rsyslog (priority 4)

- **The auditor's question:** if the SIEM link breaks, where do the events stay?
- **Observed today:** nothing.
- **Proposed:** for each supported forwarding action, as far as each can be determined:
  - its transport;
  - its retry policy;
  - its queue type;
  - its spool directory;
  - its disk limit.

  Receipt is never claimed. A disk-assisted queue still holds messages in memory first.
- **Route:** Standard Audit where `rsyslog.conf` is readable.
- **Requirements that bind it:** REC-004 (remote forwarding success is never claimed; forwarding
  configuration is inventory context only) and **D-67 (rsyslog detected only)**.
- **Next (owner decision E):** an amendment to D-67 for the local forwarding and queue configuration,
  prepared later; parsing rsyslog actions is beyond "detected only". REC-004 is sufficient for that
  scope: the result stays inventory context, and receipt is never claimed.

Each new criterion enters `NATIVE_CRITERIA.csv` only once its evidence, its privilege and its
NOT_EVALUATED conditions are exact (D-111).

## 3. Time synchronization: design

### 3.1 What the lab showed (2026-12-01)

Each host was sampled twice: right after boot, and about a minute later.

| Host, mechanism | Right after boot | About a minute later |
|---|---|---|
| Debian 12, systemd-timesyncd 252 | kernel flag `NTPSynchronized=no`; `timesync-status`: "Server: n/a", packet count 0; no `/run/systemd/timesync/synchronized` | flag `yes`; server, stratum 2, root distance 22.071 ms, offset **+1.037693 s** at packet count 1 (one measurement); flag file present |
| Ubuntu 24.04, systemd-timesyncd 255 | the same as Debian 12 | flag `yes`; stratum 2, root distance 785 µs, offset **+971.531 ms**; flag file present |
| Rocky 9.7, chrony 4.6.1 | flag `no`; `chronyc tracking`: Reference ID `00000000`, stratum 0, **Leap status: Not synchronised**; three sources listed, none selected (`^?`; their Reach fields 7, 7 and 3) | flag `yes`; Reference ID `C000023C (192.0.2.60)`, stratum 4, "0.000000559 seconds **slow** of NTP time", root dispersion 0.000311 s, Leap status Normal, one source selected (`^*`) |
| AlmaLinux 9.7, chrony 4.6.1 | the same as Rocky 9.7 | the same, with source `198.51.100.21` and stratum 4 |

Visibility as the normal user, on the four hosts:

- `timedatectl show` and `timedatectl timesync-status` both answer as the normal user.
- `chronyc -n tracking` and `sources` answer as the normal user. `/run/chrony` is closed to it, so chronyc
  uses chronyd's local command port; no traffic leaves the host.
- The flag file `/run/systemd/timesync/synchronized` is world-readable.
- The timesyncd journal is **not** readable by the normal user ("not seeing messages from other users and
  the system").

The Full Audit on Rocky 9.7 with SELinux enforcing:

- **0.7.0 records time as PARTIAL**, `MAC_DOMAIN_TRANSITION_UNAVAILABLE`. chronyc is labelled to enter
  its own domain, which the engine's no-new-privileges forbids (IQ-054), so the source, stratum and offset
  are not observed.
- **The privileged route sees less than the normal user here.**

### 3.2 What 0.7.0 records today, and its defects

From the same samples, `isedraf inventory --json`, section `time`:

| Host | Status | What is recorded | What is missing |
|---|---|---|---|
| Rocky 9.7, as user | COLLECTED | `synchronized: true`, `source: "C000023C"`, `stratum: 4`, `offset_nanoseconds: 559` | the sign, the leap status, the source address |
| Rocky 9.7, Full Audit | PARTIAL | `synchronized: true`, `provider: chrony` | source, stratum, offset |
| Debian 12, as user | COLLECTED | `synchronized: false`, then `true`; `provider: systemd-timesyncd` | server, stratum, offset and root distance, which `timesync-status` gives the user |

**Defects to fix in this batch:**

- **T-1, a lost sign.** chrony's "0.000000559 seconds slow" and "... fast" are stored alike as `559`.
  The sign is the direction of the error; without it the measurement misleads.
- **T-2.** chrony's `Leap status`, the only line of its own that says "Not synchronised", is not
  recorded.
- **T-3.** timesyncd's own view is not recorded, though the normal user can read it.

### 3.3 The proposed `time` section

The section is separate, so it can be reported and evaluated on its own, as the owner asked. Inventory
keeps its existing fields.

Each fact is recorded with how it was read. Classification follows SCOPE-045 and R-10.

**The artifact (owner decision A).** The section is `sections/time.json`, a new auxiliary artifact. It is
bound by `manifest_core` like the other sections, so the manifest binds its bytes, and it stays outside
`state_hash` (D-115). It is required per run from an explicit ISEDRAF version: a run written before
that version has none and still verifies and reads.

**The baseline (owner decision A).** Time settings are **not** added to the baseline profile in this
batch. Adding any later needs its own profile version and comparability rule.

**Configuration (recorded as declared):**

- the mechanism found (`chrony`, `systemd-timesyncd`, `other`, `none`) and how it was found: the
  executable, the unit state, or the runtime directory;
- the configured sources, as declared, from the supported files and directives of section 3.4 only;
  an `include`, `confdir` or drop-in that cannot be resolved is named as unresolved;
- NTP enabled, from `timedatectl show` (`NTP=`).

**Observations of this collection** (owner decision A). Each holds only for this run, and none is ever
compared:

- the kernel's synchronized flag (`NTPSynchronized=`);
- the mechanism's own report:
  - **for chrony:** the selected source and its reference ID, stratum, leap status, root delay and
    dispersion, and the time since the last update;
  - **for timesyncd:** server, stratum, leap, root distance, offset, packet count, and the flag file;
- **the offset, with its direction and unit fixed:**
  - the field is `offset_ns`, an integer in nanoseconds, signed as **local − reference**;
  - chrony's "System time: 0.000000559 seconds slow of NTP time" becomes `-559`, and "fast" a
    positive value;
  - timesyncd's `Offset:` is recorded under the same convention;
  - chrony's `Last offset` is a separate measurement, `last_offset_ns`, and is never merged into
    `offset_ns`;
- the moment of collection, and uptime.

There are **three answers**, and none of them is a pass or a fail by itself:

| Answer | When | Example from the lab |
|---|---|---|
| `REPORTED_SYNCHRONIZED` | the kernel flag is `yes` **and** the mechanism names a selected source (chrony `^*` and Leap status Normal; timesyncd a server with packet count > 0) | Rocky 9.7 a minute after boot |
| `REPORTED_NOT_SYNCHRONIZED` | the mechanism or the kernel says it is not synchronized (chrony "Not synchronised", or kernel flag `no`) | every host right after boot |
| `NOT_ESTABLISHED` | no mechanism could be read, or only a package or a running service was found, or the mechanism could not be asked on this route | Rocky 9.7 Full Audit (chronyc not executable); a host with an unknown mechanism |
| `NOT_ESTABLISHED` (conflicting signals) | two available indications disagree, for example the kernel flag `yes` while chrony reports "Not synchronised", or the reverse. Both are recorded, and the report explains the disagreement | the queries run one after another, and the lab showed the transition from not synchronized to synchronized happening within the first minute after boot; a run can fall exactly on it |

**Addition for 0.10.0 (owner request 2026-12-31): chrony on a route that cannot ask it.** On Linux
chronyd marks the clock not synchronized when it starts. It clears that mark, the kernel flag, only when
`rtcsync` is configured and it follows a source (chrony `sys_timex.c`, `set_sync_status`). It does not set
the mark again when it stops. So where `chronyc` gave no answer:

| Flag of the kernel | Also read | Answer |
|---|---|---|
| synchronized | the chrony service holds a process, started without `-x`, and `rtcsync` is configured | `REPORTED_SYNCHRONIZED`; the source and the offset stay unknown |
| synchronized | one of these is missing | `NOT_ESTABLISHED` |
| not synchronized | the service runs and no `rtcsync` line was read | `NOT_ESTABLISHED`: the flag never changes there |
| not synchronized | any other case | `REPORTED_NOT_SYNCHRONIZED` |

The process is read from the control group of the service, because any account can start a program named
`chronyd`. All sources are readable by every account. The facts are recorded in `chrony.kernel_flag`.

### 3.4 Routes and what they may run

The **Standard Audit** is local and read-only, needs nothing installed, and makes no network probe. It
runs:

- `timedatectl show`, already run, with its declared effect (F3: timedated may start and stop again);
- **new:** `timedatectl timesync-status`, a read-only D-Bus query to timesyncd. It is run only when
  timesyncd is the mechanism;
- **new:** a read of `/run/systemd/timesync/synchronized` (existence only);
- `chronyc -n tracking`, and **new:** `chronyc -n sources`. Both are chronyd's local command interface
  on the host;
- **new:** reads of the declared sources, from named files and directives only (owner decision C):
  - chrony: `/etc/chrony.conf` (EL) and `/etc/chrony/chrony.conf` (Debian family). The directives
    `pool`, `server`, `peer`, `sourcedir`, `confdir` and `include` are read. `confdir`, `sourcedir`
    and `include` are followed one level, to regular files only (`*.conf`, `*.sources`);
  - timesyncd: `/etc/systemd/timesyncd.conf` and `/etc/systemd/timesyncd.conf.d/*.conf`, with the keys
    `NTP=` and `FallbackNTP=`;
  - any other directive is ignored. An `include` or drop-in that cannot be resolved (a glob with no
    match, an unreadable file, a nested level, a link) is reported as unresolved, by name.

Each helper is optional, found by fixed path, and run with the existing constraints:

- argv list, `shell=False`, a clean environment, `LC_ALL=C`;
- a timeout and bounded output;
- stdin `/dev/null`.

A helper that is present and fails is a recorded limitation (IQ-054 fix 1), never a silent COLLECTED.

### 3.5 The Full Audit on SELinux EL9

IQ-054 still holds: the engine cannot run chronyc. There are three options.

- **A: record the limit.** The Full Audit's `time` section is `NOT_ESTABLISHED` for the chrony fields,
  with the reason. The Standard Audit of the same host gives them. Nothing new runs as root. Users must
  run both routes for the full picture.
- **B: a fifth fixed operation** in the supervisor: `chronyc -n tracking` and `sources`, run by the
  launcher, which keeps no-new-privileges off. It needs an owner amendment of the operation set
  (AUTH-003 and following, as for the four), with a fixed argv, bounded output and the existing
  contract. It widens the root-run surface by one read-only monitoring query.
- **C: read chrony's files** instead of asking chronyd. The drift file holds only the frequency.
  Tracking data is written to `logdir` only when a `log tracking` directive is configured, and the
  sampled EL9 configurations have `logdir /var/log/chrony` and no `log` line. Such files would describe
  an earlier moment, not the moment of collection. Rejected as the answer; a configured tracking log
  may be recorded later as a bounded observation.

**Decided: A (owner decision B, section 6).** It keeps the privileged
surface unchanged. B is a governance change with its own review.

### 3.6 REC-005: the event-time qualifiers

When the answer is `REPORTED_NOT_SYNCHRONIZED`, every event time the run records carries
`CLOCK_UNSYNCHRONIZED` (REC-005); `NOT_ESTABLISHED` does not.

`CLOCK_UNSYNCHRONIZED` is a **reservation on those times**, based on the state observed during this
collection. It says the host's own mechanism or kernel reported no synchronization at that moment. It
does not say the times are wrong, and it says nothing about other moments.

The lab measured an offset of about +1 s in timesyncd's first sample (Debian 12: `+1.037693s`, packet
count 1). The sample shows the measurement; it does not show what timesyncd then did with the clock.
chrony's configuration on EL9 declares `makestep 1.0 3`, which allows a step in the first three
updates.

**This batch records the measurements only:**

- chrony's `last_offset_ns`;
- timesyncd's offset and packet count;
- uptime.

`CLOCK_STEPPED` itself is applied only once the run has a step it can **observe**. That needs an earlier
measurement in the same boot, so it is a design question for the recording view, not this batch.

### 3.7 What the report would say: one real example per state

Each example below is the proposed rendering, built from the real values of the named sample. The
Markdown of the `time` section is shown.

**`REPORTED_SYNCHRONIZED`** (Rocky 9.7, chrony, a minute after boot, Standard Audit):

```text
Time synchronization                          COLLECTED
  Mechanism              chrony (chronyd active; /usr/bin/chronyc)
  Answer                 REPORTED_SYNCHRONIZED - chrony reported a selected source at collection
  Kernel flag            synchronized (timedatectl NTPSynchronized=yes)
  Selected source        192.0.2.60 (reference C000023C), stratum 4, leap status Normal
  Offset (measurement)   -559 ns, local - reference (chrony: 0.000000559 s slow of NTP time)
  Last offset            -1460 ns (chrony's last update, a separate measurement)
  Root dispersion        0.000311 s; update interval 2.0 s
  Declared sources       pool ntp-pool-2.example.test iburst; sourcedir /run/chrony-dhcp
  evidence: sections/time.json · sha256:…
```

**`REPORTED_NOT_SYNCHRONIZED`** (Debian 12, systemd-timesyncd, right after boot, Standard Audit):

```text
Time synchronization                          COLLECTED
  Mechanism              systemd-timesyncd (active; /run/systemd/timesync)
  Answer                 REPORTED_NOT_SYNCHRONIZED - the kernel and timesyncd reported no synchronization
  Kernel flag            not synchronized (timedatectl NTPSynchronized=no)
  timesyncd              server n/a (ntp-pool-1.example.test), packet count 0; no synchronized flag file
  Event times            CLOCK_UNSYNCHRONIZED: a reservation on this run's event times, from the
                         state observed at collection (REC-005)
  Declared sources       none declared (timesyncd.conf holds only [Time]); timesyncd's built-in
                         fallback ntp-pool-1.example.test was in use
  evidence: sections/time.json · sha256:…
```

**`NOT_ESTABLISHED`** (Rocky 9.7, chrony, Full Audit, SELinux enforcing):

```text
Time synchronization                          PARTIAL
  Mechanism              chrony (chronyd active; /usr/bin/chronyc)
  Answer                 NOT_ESTABLISHED - the time source was not observed on this route
  Kernel flag            synchronized (timedatectl NTPSynchronized=yes)
  Reason                 MAC_DOMAIN_TRANSITION_UNAVAILABLE: SELinux is enforcing and chronyc enters its
                         own domain, which the Full Audit engine's no-new-privileges forbids; chronyc
                         was not executed. A Standard Audit of this host observes it.
  evidence: sections/time.json · sha256:…
```

**Why this is `NOT_ESTABLISHED`, not synchronized.** The kernel flag alone is not taken as an answer.
It says the kernel's error estimate is below its limit, not which source or how far off, so on its own
it gives `NOT_ESTABLISHED`. A host with only a package or an active service and nothing readable gives
`NOT_ESTABLISHED` as well.

### 3.8 No criterion in this batch (owner decision D)

Only the section ships in this batch. Its three answers already tell the auditor what the host reported
at collection.

- **No uptime bound** is drawn from four VMs.
- **The criterion question stays open.** Whether a `REPORTED_NOT_SYNCHRONIZED` answer should give FAIL
  or MANUAL_REVIEW in a future ISE-TIME-001 is decided once a case of prolonged loss of synchronization
  has been observed, not only the minute after boot.
- **The owner's rules carry over to that criterion:**
  - with only an installed package or an active service, the result stays NOT_EVALUATED;
  - the offset stays a measurement, with no threshold.

### 3.9 Tests and lab acceptance

- **Fixtures for each parser** (`timedatectl show`, `timesync-status`, `chronyc tracking`, `chronyc
  sources`, the configuration files): normal, malformed, missing and permission or failure. The real
  outputs of section 3.1 are the normal fixtures.
- **Lab, three states on each family:**
  - synchronized (the default after a minute);
  - explicitly not synchronized (right after boot, which happens naturally, plus a host whose sources
    cannot be reached);
  - not established (Full Audit on SELinux EL9, and a host without a known mechanism).
- **Hosts:** Debian 12, Ubuntu 24.04, Rocky 9.7, AlmaLinux 9.7, and AlmaLinux 8.10 (chrony on Python 3.6).

### 3.10 What this does not establish

- The time a source served was correct. ISEDRAF records what the host's mechanism reported, and checks
  no source itself; no network probe is made.
- The clock was synchronized before or after the collection.
- An event time recorded elsewhere on the host is correct.

## 4. Fit with the roadmap

The batch is a v0.7.x collector and section. It does not delay v0.8: the framework design
(`V0_8_FRAMEWORK_MAPPING_DESIGN.md`) uses only the native results that exist, and shows the gaps.

## 5. Order

1. Owner decisions (section 6).
2. Parsers and fixtures from the real samples.
3. The `time` section, with T-1 to T-3 fixed.
4. The report and JSON renderings.
5. Lab acceptance on the three states.
6. No criterion in this batch (section 3.8).

## 6. Owner decisions (2026-12-01)

- **A. `sections/time.json`: yes.**
  - An owner kit extends D-115 with an explicit version boundary.
  - A test reads a snapshot written before that boundary.
  - The manifest binds the new section's bytes.
  - Offset, selected source, uptime and synchronization state are observations of that collection.
  - Adding time settings to the baseline profile later needs an explicit profile version and a
    comparability rule.
- **B. Full Audit on SELinux EL9: option A.**
  - The section records PARTIAL / `NOT_ESTABLISHED` with `MAC_DOMAIN_TRANSITION_UNAVAILABLE`.
  - A Standard Audit of the same host may show its own observation.
  - Each report uses only its own snapshot's evidence.
- **C. Local queries: yes** for `timedatectl timesync-status` and `chronyc -n sources`, under the
  existing execution constraints.
  - The chrony configuration is read from named files and directives only (section 3.4), not
    `/etc/chrony/**`.
  - An unresolved include or drop-in is stated in the report.
- **D. ISE-TIME-001: not in this batch.** Section 3.8.
- **E. Later areas, in this order:** journal persistence, Linux Audit, rsyslog forwarding.
  - **Journal:** first establish which journal metadata are already readable, and by which route.
  - **Linux Audit:** `auditctl -s` (counters) and `auditctl -l` (rules) are considered separately
    under OD-06, because they answer different questions.
  - **rsyslog:** the D-67 amendment is prepared later, for the local forwarding and queue
    configuration only. REC-004 is sufficient for that scope.
