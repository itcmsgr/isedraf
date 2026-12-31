<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Changelog

Status: IMPLEMENTED
Implements: D-88, §40

All notable changes to ISEDRAF are recorded here. Format follows Keep a Changelog; versioning follows
Semantic Versioning once a release exists. `VERSION` is the single source of the current version.

## [Unreleased]

## [0.10.0] - 2026-12-31

ISEDRAF 0.10.0, a Preview for evaluation: thirteen more native criteria, fifty-four in all, on where the audit
trail of a host is blind, who can change the sudo policy, where software comes from and how names are
resolved; the installed software and its sources; audit records lost between two runs.

### Upgrading
- From 0.9.0: existing runs, evaluations, baselines and the ledger keep their bytes and are still read.
  Nothing is approved, evaluated again or deleted automatically.
- A run evaluated by 0.9.0 reports `NO_EVALUATION` until `isedraf evaluate` (or `sudo isedraf evaluate`) runs
  again. That gives fifty-four results, not forty-one.
- A run of 0.9.0 holds no software and no resolver settings. The criteria that need them say so and are
  `NOT_EVALUATED` for that run; a new audit collects them.
- The JSON report's schema version is still 9.

### Added
- Six native criteria on where the audit trail of a host is blind, over evidence a Full Audit already
  collects; nothing new is read from the host.
  - `ISE-LOG-007`: the kernel holds no rule that records a file or a call. Until now such a host could
    show no result that says so.
  - `ISE-LOG-008`: which starts of programs the loaded rules record, by architecture and call.
  - `ISE-LOG-009`: whether the login identity in audit records can be changed.
  - `ISE-LOG-010`: rules and a rate limit that keep records from being written, among them a
    `never,task` rule that defeats every recording rule.
  - `ISE-LOG-011`: whether changes to account, sudo, SSH, PAM and audit files are recorded.
  - `ISE-LOG-012`: an audit rule that is declared twice, with the file and line of both places.
- Seven more native criteria.
  - `ISE-LOG-013` and `ISE-LOG-014`: what the audit daemon does when space runs low or the disk fails, and
    whether it deletes its oldest log files.
  - `ISE-LOG-015`: whether the system journal is kept over a restart.
  - `ISE-PRIV-005`: whether an account other than root can change a file of the sudo policy.
  - `ISE-SW-001`: package sources in use that are not a known host of the distribution.
  - `ISE-NET-001`: whether this host checks DNSSEC. No name is asked for.
  - `ISE-NET-002`: whether an account other than root can change `/etc/resolv.conf`, `/etc/hosts` or
    `/etc/nsswitch.conf`.
- The Host Profile lists every package of the system package manager with its version, architecture and
  supplier, and every package source with its address, its file, and whether signatures are checked. A user
  name, a password and the query of an address are removed before anything is stored. A mirror list of apt below
  `/etc/apt` is followed, so the servers in it are shown and judged. The offline
  collection does not take this list yet.
- The Host Profile shows where each DNS server is (this host, private network, public address) and, where
  the systemd resolver answers, its settings for DNSSEC, DNS over TLS, LLMNR and multicast DNS.
- `isedraf compare` and the report say how many audit records the kernel lost between two Full Audits of
  the same boot, and for how long that was measured. Loss from before is shown apart. After a restart, a
  reset, a clock change, or less than 60 seconds, no number is given and the reason is named.
- An empty rule list, a refused query and a rule ISEDRAF cannot read are three different answers.

### Changed
- `ISE-TIME-001` now gives an answer in a Full Audit on Rocky, AlmaLinux and every host where chrony runs
  with `rtcsync`. There the flag of the kernel is chronyd's own statement, so the audit reads the flag, the
  setting and the running service. It needs no new privilege, and `chronyc` is still not run. The source
  and the offset stay unknown, and the section stays `PARTIAL`.
- Without `rtcsync`, chronyd leaves that flag at "not synchronized" even on a correct clock. `ISE-TIME-001`
  could then report a failure that was not one; it now says that the clock state is not established.
- The first page of the report no longer reads as complete recording when only the evidence was collected.
  `Audit evidence` counts the collected levels; `Recording of security events` beside it names every kind
  of event that is not configured, recorded in part or not established, and says `REVIEW REQUIRED`.
- A report without a framework view says that none was asked for and links to the way to add one.
- The Knowledge Centre says that a reading level is not a protected copy, and names `isedraf export`.
- Sources that were not observed for the same reason share one card in the work list and one row in the
  limitations table, with all their names. The JSON report, the CSV and the workbook keep one entry each.
- A card no longer prints the values of a finding twice.
- A sanitized report lists the installed packages too. The part of a package name or version that has the shape
  of a host name (`pci.ids`, `2.15.2-6.el9.alma`) is replaced; the other names and versions stay.

### Limits to know
- Which commands a person ran is not analysed. Events are counted by kind and their content is not read.
- A package source is judged by its configured name, which does not show who answered. Packages are not compared
  with a list of known vulnerabilities.
- The thirteen new criteria have no link to a framework yet. The offline collection does not take the software
  list and the resolver settings.
- In a Full Audit of a host with chrony the time source and the offset are not known, and without `rtcsync` the
  clock is `NOT_EVALUATED`.

### Tested
- `docs/development/V0_10_RELEASE_ACCEPTANCE.md` says what was tested, on which system and with which package.

Two internal candidates were built, `0.10.0-rc1` and `0.10.0-rc2`.

## [0.9.0] - 2026-12-24

ISEDRAF 0.9.0, a Preview for evaluation: forty-one native criteria, the audit subsystem, what changed
since an earlier run, framework views as drafts, a new report with a workbook, offline collection and
sanitized copies. It carries everything planned for 0.8 and 0.9; there was no public 0.8.

### Upgrading
- From 0.7.1: existing runs, evaluations, baselines and the ledger keep their bytes and are still read.
  Nothing is approved, evaluated again or deleted automatically.
- A run evaluated by 0.7.1 reports `NO_EVALUATION` until `isedraf evaluate` (or `sudo isedraf evaluate`)
  runs again. That gives forty-one results, not sixteen.
- A baseline approved by an earlier version still applies to the four sections it holds. The wider profile
  comes with the next approval, which stays your decision.
- Runs written before this version have no audit subsystem section and verify without it.
- The JSON report's schema version is 9.

### Added
- A private run log: each `audit`, `evaluate` and `report`, as your normal user or with `sudo`, keeps one
  file under `<evidence store>/logs/` with its steps, times and exit code. It is not evidence and holds no value
  of the host. The newest 20 are kept, and a log that cannot be written never changes a run.
- `sudo isedraf audit` shows each area on the terminal as it is collected.

- The HTML report carries the ISEDRAF logo, and the organization's logo when the `--profile` file names
  one (`logo`: a PNG under 64 KiB). Both are embedded: the page still loads nothing.

- The report says how many criteria were evaluated, lists what needs attention in separate categories
  with suggested next steps, and shows what was verified and what each check does not cover. When a
  check fails, every page and every printed sheet says so.
- A content digest that is the same in the HTML, Markdown and JSON of one report.
- At the reading level Management the HTML report prints as a short report of three or four A4 sheets.
- Sample reports of an invented host in every release: HTML, XLSX, CSV, JSON and Markdown.
- The install guide says for each system what was tested and how.
- `isedraf report --csv`: the criterion results as one table for a spreadsheet.
- `isedraf report --xlsx`: the report as a workbook of nine sheets, without formulas or macros. With
  `--from-json FILE` it converts a saved JSON report, so a Full Audit report needs no new root command.
  The framework and gap sheets start with a summary of separate counts.
- Every printed sheet of a sanitized, restricted or imported report says what it is, and VERIFIED in an
  exported report is said of the original only.
- Framework views: `--framework` on `isedraf report` and `isedraf explain` reads an installed framework
  pack.
- Eight framework packs: ISO/IEC 27001 and 27002, NIST SP 800-53, the RHEL 9 STIG, NIS 2 and its
  implementing regulation, the Greek NIS 2 law, and ADAE Decision 304/2025. A pack holds item numbers and
  ISEDRAF's own wording, never the text of the framework, and gives no result of its own.
- The twenty criteria added in this version are linked to the items of seven framework packs, each as partial
  support and as a draft. `docs/development/V0_9_CRITERIA_MAPPING_REVIEW.md` states each decision.
- Framework packs of kind `REFERENCE_ONLY`: identifiers and ISEDRAF's own reasoning, without any text of
  the framework. The Frameworks page shows the installed packs, the overlap of the selected ones and
  their gaps; `isedraf explain --frameworks` lists the packs, and `isedraf explain CRITERION` names the
  references of the installed ones.
- `sudo isedraf report` also takes `--csv`, and `--html`, `--csv` or `--json` followed by `--framework all`,
  exactly in these forms, for the last Full Audit run. The three framework forms exit 64 while no pack is
  installed. The JSON one is a source for `isedraf report --xlsx --from-json`.
- A new baseline uses the profile `v0.9-default-1`: PAM is required too, and sudo, declared mounts and
  declared audit configuration are tracked when the approved run holds them. What is not tracked is named
  with its reason. Baselines approved by earlier versions keep their profile and their evaluations.
- `sudo isedraf report` compares the last Full Audit run with the one before it and shows the history of
  the earlier ones. They are found from the ledger and verified before they are used.
- `sudo isedraf report --since SDS-ID` compares with another earlier run instead, and `--sanitized` after
  `--html` or `--json` gives a copy without names, addresses and other personal values, or nothing.
- A finding that is in two runs says whether it worsened, improved, changed or stayed as it was. The
  things it concerns are compared, not their number, and an improved finding still fails. The first page
  names the finding to look at first and every finding that worsened; the work list, CSV and workbook too.
- The report states what a baseline covers: each part of each area, whether it is tracked, which fields
  are left out, and why.

- Five native criteria for the Linux audit subsystem, `ISE-LOG-001` to `ISE-LOG-005`: auditing enabled,
  declared rules loaded, failure mode, audit daemon with a local log, and lost records. They read the
  kernel's own status and rules, which only a Full Audit asks for. A Standard Audit gives `NOT_EVALUATED`.
- Twenty more native criteria over facts a run already holds: seven for SSH (`ISE-SSH-006` to
  `ISE-SSH-012`), three for login policy (`ISE-AUTH-002` to `ISE-AUTH-004`), two for sudo
  (`ISE-PRIV-003`, `ISE-PRIV-004`), four for `/tmp` and `/var/tmp` (`ISE-STORAGE-003` to
  `ISE-STORAGE-006`), two for accounts and groups (`ISE-ACCOUNT-007`, `ISE-ACCOUNT-008`), one for the
  clock (`ISE-TIME-001`) and one for a full audit log disk (`ISE-LOG-006`). A matter of policy gives
  `MANUAL_REVIEW`, never `FAIL`.
- The first page of the report shows evidence collection beside the number of criteria evaluated, audit
  visibility by level, and what needs attention in three groups, each line with what to check next.

- A Full Audit reads the declared audit configuration (`/etc/audit`): the daemon configuration, the rule
  files, and the names in `plugins.d`.
- A Full Audit reads a bounded window of the local audit log and keeps counts, times and sizes only,
  never the text of a record. `isedraf recording` and the report show it.
- A Full Audit asks the kernel for its audit status and its loaded rules, once each, in separate
  temporary units that hold `CAP_AUDIT_CONTROL` alone and run `auditctl -s` or `auditctl -l`.
- `isedraf recording` shows what the latest run established about event recording, and `isedraf compare`
  compares two committed runs: host changes, coverage changes and result changes, kept apart.
- Offline collection. `isedraf collector generate` prints a script, or a manual guide, for a host without
  ISEDRAF. `isedraf import` commits its bundle as an `IMPORTED` run in a store of its own, and
  `isedraf imported list`, `evaluate` and `report` read it. It never becomes a baseline.
- `isedraf export` writes one restricted or one sanitized package of a run, and sends nothing. Exit codes 69
  and 71 name a refused bundle and a refused export.
- A fuzz test gives damaged input to 51 parsers in every `make check`, and for longer in a weekly workflow.
- Workflows for dependency review and for known vulnerabilities in the pinned development packages, and
  rules that hold every workflow to pinned actions, time limits and checked downloads.

### Changed
- The project is presented as a Preview, for evaluation. Earlier releases keep the name they were published
  under. The README is new: it describes the version of its tree and names the public release apart.
- `llms.txt` and `AI.txt` state the project's facts and limits for search engines and AI tools. Both are
  generated from the registry and the code, and `make check` refuses them when they are stale.
- A Full Audit says why `chronyc` could not be asked: its sandbox has no way to the time daemon, which does
  not show that the time service is stopped. The inventory line names the area and its real reason.
- A Full Audit that cannot read an existing `/etc/audit` completely now exits 2, as for the other areas
  it reads as root. A Standard Audit keeps its exit codes.
- The HTML report has a new layout: a navy menu that marks the current page, a printed cover, numbered
  sheets, and tables that fit small screens. It still has no script and loads nothing.
- Reading levels differ more: Management is a short decision view, Administrator groups the guidance
  cards, Auditor shows everything.
- Verified evidence reads VERIFIED or DOES_NOT_VERIFY in the report; PASS and FAIL are criterion results
  only.

### Fixed
- Changing the reading level while on a page that level leaves out showed an empty report.
- The last line of an offline collection counted a directory with an unreadable file twice.
- Links were hard to read in dark mode, and words could break between letters in narrow columns.
- The language and regional settings of the user no longer reach the engine. In a session that is not UTF-8
  a home directory with a Greek name was looked for under another name, and its key file recorded as absent.
- A sanitized export or report replaces names in every script. A name without a Latin letter could stay.
- `#includedir` followed by a tab is followed, as sudo does.
- A value of the host stays text in a Markdown report, and the HTML report has a content security policy.
- `isedraf report` checks the evidence store like the other commands, and exits 64 when others can open it.
- `--profile` takes one regular file of at most 1 MiB. A pipe is refused, also as `--profile <(command)`.
- The start of the command for a normal user is stricter about the environment it accepts: a relative path in
  `ISEDRAF_PYTHON`, or an installation path with a colon, is refused with exit code 64.
- One value that is not UTF-8, for example in `sshd_config`, ended the whole run without evidence. Now that
  area alone is `ERROR`, with the reason `SECTION_NOT_STORABLE`, and the others are kept.
- Damaged input no longer stops a parser: a number too large to store, a superscript digit, or a very long
  run of blanks in a sudoers file.

### Changed in the evidence
- Host files are taken apart as the programs that own them do: a line ends at a newline only, words are
  separated by ASCII blanks, and digits and sudo alias names are ASCII. The parser version is raised for
  sudo, SSH, PAM, login policy, mounts, authorized keys, time and inventory. The same state stays silent
  after the upgrade. Where the old reading was wrong, the difference asks for a review and is not called
  a change of the host.
- The audit subsystem section records the state of the audit daemon's service, and has a place for the
  kernel's status and loaded rules, which only a Full Audit asks for.
- A login policy file that does not exist is recorded as a complete observation: it declares nothing.
  Its status stays NOT_TESTED. A file that was refused still supports no such claim.
- The report names a collected section that keeps no per-source coverage record apart from the
  evidence limitations.
- Every stored evidence and state file is read by one strict JSON reader
  (`lib/isedraf/strictjson.py`, NORM-034, NORM-035): a duplicate key, NaN or Infinity, a
  float, an integer outside the signed 64-bit range, a byte order mark, bytes that are not
  UTF-8, an unpaired surrogate, trailing data, or a size, depth, string or member count beyond
  its bound is refused with a named reason (`JSON_DUPLICATE_KEY`, ...) through the existing
  refusal of that read, with its existing exit code. Evidence written by released versions is
  read as before.

### Packages
- The bytes of the packages no longer depend on the umask of the person who builds them.

### Limits to know
- How a finding evolved is measured for 13 of the 41 criteria. The others say `NOT_MEASURED`.
- Every framework mapping is a draft. The RHEL 9 STIG pack has no link to the twenty newest criteria, and there
  is no NIST CSF pack.
- Some file names can stay in a sanitized report. Read it before you share it.
- Full Audit runs on Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux 9. ARM64 is not tested.

### Tested
- `docs/development/V0_9_RELEASE_ACCEPTANCE.md` says what was tested, on which system and with which package.

Development builds were versioned `0.8.0-dev`, and one internal candidate `0.9.0-rc1`.

## [0.7.1] - 2026-12-05

ISEDRAF 0.7.1: two more native criteria, a time synchronization area, where each criterion has been
verified, a run summary at the top of the report, the NSS sources beside the identity criteria, and
three fixes. The 0.7.1-rc1 entry below lists every change; after 0.7.1-rc1 only the version changed.

### Upgrading
- From 0.7.0: as in the 0.7.1-rc1 entry below. Existing runs, evaluations, baselines and the
  ledger are kept with their bytes; a run evaluated by 0.7.0 reports `NO_EVALUATION` until it is
  evaluated again, which gives sixteen results; a baseline approved under 0.7.0 still applies. The
  JSON report's schema version is 8.

### Tested
- 0.7.1-rc1: `make check`; the full falsification run, 632 injections detected; the installed
  packages upgraded from the published 0.7.0 with a Full Audit on Debian 12, Ubuntu 24.04, Rocky
  Linux 9.7 and AlmaLinux 9.7 (every 0.7.0 file unchanged, the 0.7.0 baseline compared with no
  change, a stored evaluation that does not verify said as such); `isedraf explain` "Verified on"
  from the DEB and the RPM; the Standard Audit on AlmaLinux 8.10 with CPython 3.6.8 from the
  installed package; every command and case on both routes in an 80-column terminal (125 cases
  each; one line, the manual check command of `isedraf explain ISE-ACCOUNT-006`, is 120 columns,
  whole in a code span alone on its line, and was accepted as a named exception).

## [0.7.1-rc1] - 2026-12-05

ISEDRAF 0.7.1: two more native criteria, a time synchronization area, where each criterion has been
verified, a run summary at the top of the report, the NSS sources beside the identity criteria, and
three fixes.

### Upgrading
- From 0.7.0: existing runs, evaluations, baselines and the ledger are kept with their bytes and
  still read; the ledger is only appended to. Nothing is approved, re-evaluated or deleted
  automatically.
- An evaluation binds the engine and the catalogue: after the upgrade, `isedraf report` of a run
  evaluated by 0.7.0 says `NO_EVALUATION` until `isedraf evaluate` (or `sudo isedraf evaluate`)
  runs again, which gives sixteen results. The 0.7.0 evaluation stays in the store unchanged.
- A baseline approved under 0.7.0 still applies: the sections it compares (accounts, host
  identity, login policy, SSH) have the same collection methods.
- Runs written before 0.7.1 have no time synchronization area and verify without it.
- The JSON report's schema version is 8.

### Added
- The verification matrix now covers the fourteen earlier criteria, only from what committed
  acceptance records prove: 100 more rows, each keeping the build that was measured. Eight are
  `LAB_CONFIRMED` (SSH and `/dev/shm` values compared with `sshd -T` and `findmnt` read as root
  outside ISEDRAF); the others are `RAN_NOT_VERIFIED` (0.6.0-rc1 on four platforms, the Standard
  Audit on nine). `isedraf explain` shows `NEEDS_RECHECK` beside a row whose criterion, section
  methods or access changed since that build.
- Beside each criterion that reads `/etc/passwd`, `/etc/group` or `/etc/shadow`, the report names
  the other sources NSS declares for that database, from the NSS section of the same run: "The
  criterion evaluated the entries of /etc/passwd. NSS also declares altfiles. Entries from that
  source were not evaluated." An NSS configuration that was not read, or a database line it does
  not declare, is said as such and never read as "files only". `compat` is not listed: it reads the
  file itself. Presentation only; no criterion result changes. JSON: `nss_scope`; report schema 8,
  which also marks the two 0.7.1 report fixes below.
- A run summary at the top of the Markdown and HTML report: six lines (run, evidence, areas,
  native criteria, findings, baseline), each counting the section it links to. It is rendered from
  the same report model and judges nothing again: a missing or failing evaluation and a comparison
  that was not performed are said as such, never as zero, and the evidence line names what the
  verifier checked. The JSON report is unchanged.
- A time synchronization area, `sections/time.json`. It records what the host's time mechanism
  (chrony or systemd-timesyncd) and the kernel reported about the clock at collection, and gives one
  of three answers: `REPORTED_SYNCHRONIZED`, `REPORTED_NOT_SYNCHRONIZED` or `NOT_ESTABLISHED`.
  - Conflicting signals are kept and explained.
  - The offset is in nanoseconds, signed local − reference.
  - The declared sources come from named configuration files and directives only, and any include
    it cannot resolve is named.
  - Nothing is installed and no network probe is made.
  - An audit run written by 0.7.1-dev or later must bind the area. Older runs verify without it.
- Two more native criteria (D-134), both needing a Full Audit:
  - `ISE-STORAGE-002`: `/dev/shm` mounted `nodev` in the host's mount table (medium). It is judged
    apart from `nosuid` (`ISE-STORAGE-001`), so `rw,nosuid` passes one and fails the other.
  - `ISE-ACCOUNT-006`: a local account's minimum password age above its maximum (low). A FAIL
    names the account and both values. An empty field and `-1` mean no limit and are not
    compared; 99999 is a number. A PASS gives the number of comparisons and of accounts without
    a set limit.
- Where each native criterion has been verified (D-134): `isedraf explain` ends with "Verified on",
  one line per platform, route and scenario, with the outcome and whether an independent reading
  confirmed it, or "No independent verification recorded.". The data is installed with the code, so
  an RPM installed without documentation still has it, and a file that cannot be read is reported as
  such. The first rows are the Debian 12 amd64 lab check of `ISE-ACCOUNT-006`, `ISE-STORAGE-001` and
  `ISE-STORAGE-002`, and the two fixtures that cover what that host could not show. The catalogue
  `docs/reference/NATIVE_CRITERIA_VERIFICATION.csv` lists every row.

### Fixed
- The report's inventory `collected_at` and `collection_id` were stamped when the report was
  rendered, so a field named as the collection time carried the render time, and two renderings
  of one run gave different values and a different `artifact_digest`. They now come from the run:
  its recorded time and an identifier derived from its snapshot. JSON reports of an earlier run
  rendered by 0.7.1 therefore show different values in these three fields than before; a run
  without a recorded time shows "not recorded".
- When a stored evaluation exists but does not verify, the report's Baseline comparison said the
  run "has not been evaluated". It now says that the evaluation exists, does not verify, and that
  this is why no comparison is shown (`baseline_comparison.status` `NOT_SHOWN`).
- The inventory's chrony offset kept its size but lost its direction. It is now signed local −
  reference, so a clock "slow of NTP time" is negative.

Development builds were versioned `0.7.1-dev`. The published release is 0.7.0; this is a release
candidate, not a release.

## [0.7.0] - 2026-12-01

ISEDRAF 0.7: an audit of ISEDRAF itself and the alignment of its documentation with verified
behaviour. Each run records the Python that ran it, `isedraf verify` checks your store, the packages
name the commit they were built from, the report says why criteria were not evaluated, and the
Standard Audit runs from Python 3.6. The 0.7.0-rc1 entry below lists every change; after 0.7.0-rc1
only two falsification injections (0.7.0-rc2) and the version changed.

### Upgrading
- From 0.6.0: existing runs, evaluations, baselines and the ledger are kept with their bytes;
  nothing is approved, re-evaluated or deleted automatically. A run evaluated by 0.6.0 reports
  `NO_EVALUATION` until it is evaluated again; a baseline approved under 0.6.0 still applies. Runs
  written before 0.7 read their interpreter as not recorded. The JSON report's schema version is 7.

### Tested
- 0.7.0-rc1 and 0.7.0-rc2: `make check`; the full falsification run, 624 injections detected on
  0.7.0-rc2; the installed packages upgraded from the published 0.6.0 with a Full Audit on Debian 12,
  Ubuntu 24.04, Rocky Linux 9.7 and AlmaLinux 9.7 (every 0.6.0 file unchanged, the 0.6.0 baseline
  compared with no change); the Standard Audit on AlmaLinux 8.10 with CPython 3.6.8 from the
  installed package; every command and case on both routes in an 80-column terminal (123 cases
  each). The Standard Audit on nine platforms, CPython 3.6.8 to 3.14.4, ran on the development build
  e18f54c.

## [0.7.0-rc2] - 2026-12-01

Internal release candidate. From the rc1 acceptance: two falsification injections (the auxiliary
registry turned into a directory walk; the audit route no longer recording its run mode) searched
for code as it was before 0.7 recorded the interpreter, so they could not be applied. Their anchors
now match the current code and both fire. The product code and the packages' contents are
unchanged apart from the version.

## [0.7.0-rc1] - 2026-12-01

ISEDRAF 0.7: an audit of ISEDRAF itself and the alignment of its documentation with verified
behaviour (D-133). Each run records the Python that ran it, `isedraf verify` checks your store, the
packages carry the commit they were built from, the report says why criteria were not evaluated,
and the Standard Audit is checked back to Python 3.6.

### Upgrading
- Existing runs, evaluations, baselines and the ledger are kept with their bytes and still read;
  the ledger is only appended to. Nothing is approved, re-evaluated or deleted automatically.
- An evaluation binds the engine: after the upgrade, `isedraf report` of a run evaluated by 0.6.0
  says `NO_EVALUATION` until `isedraf evaluate` (or `sudo isedraf evaluate`) runs again. The 0.6.0
  evaluation stays in the store unchanged.
- A baseline approved under 0.6.0 (or 0.5.0 or 0.4.0) still applies: an unchanged host compares
  without a method change.
- Runs written before 0.7 have no `method/runtime.json`; the report reads their interpreter as not
  recorded.
- The JSON report's schema version is 7.

### Added
- Each run records the Python that ran its collection, in `method/runtime.json`: the
  implementation and the full version (for example CPython 3.6.8), nothing else. It is bound with
  the run and checked by verification, and stays outside the host state, so a different Python never
  reads as a host change or a collection-method change in a baseline comparison. The report's run
  panel shows it; a run written before it reads "not recorded". A run written by 0.7.0-dev or later
  that lacks it fails verification. The JSON report's schema version is 6.
- `isedraf verify` checks the internal integrity of your personal evidence store, read-only: the
  ledger chain, every snapshot the ledger binds, and the baseline in force. It takes no lock,
  never recovers or repairs anything, and writes nothing; evaluations are not verified. Exit 0:
  everything the ledger binds verified (an absent store has nothing to verify). Exit 64: a proven
  integrity problem, each one named. Exit 66: no definitive result, because the store changed
  while it was read or its last ledger record is incomplete; run it again, and if an incomplete
  record stays, `isedraf audit` recovers it. Snapshot directories without a ledger record are
  listed apart and do not change the exit code. `sudo isedraf verify` is refused.
- The report's native criteria part ends, when some results are NOT_EVALUATED, with why: how many
  need a Full Audit in a run that was not one, and every other NOT_EVALUATED with its reason code.
  It is read from the committed evaluation and each criterion's declared minimum route; in the JSON
  report it is `native_results.not_evaluated`, and the schema version is 7.

### Changed
- The package descriptions (`apt show`, `rpm -qi`) no longer say that ISEDRAF runs only
  unprivileged and makes no pass/fail judgement: they name the Full Audit platforms and the native
  criteria and baseline comparison of `isedraf evaluate`.
- The packages record the commit they were built from in `/usr/share/isedraf/SOURCE`, an ordinary
  file, so the record is installed also where the system leaves out documentation (openSUSE with
  `rpm.install.excludedocs = yes`). `/usr/share/doc/isedraf/SOURCE` remains, with the same bytes.
  Getting started gains "Check what you installed".
- ISE-ACCOUNT-003 (version 2): when one name appears on several `/etc/passwd` lines with the same
  UID, the observation gives the line numbers and, for each of primary GID, home and shell whose
  value differs between those lines, its value on each line. Identical lines keep the short note.
  The results are unchanged, and which line the system uses is not stated.

### Fixed
- An interrupted `sudo isedraf evaluate` or `sudo isedraf baseline approve` (Ctrl-C, SIGTERM,
  SIGHUP) no longer ends in a Python error with exit 1 and its unit still running: the unit is
  stopped and the exit is 128 plus the signal, as for the other routes.

Development builds were versioned `0.7.0-dev`. The published release is 0.6.0; this is a release
candidate, not a release.

## [0.6.0] - 2026-11-24

ISEDRAF 0.6: native audit coverage. Fourteen native criteria in five families, a catalogue of every
criterion as a CSV file, PAM `@include` read on Debian-family hosts, and `nullok` and the maximum
password age per account in the report. The 0.6.0-rc1 entry below lists every change; nothing was
added after 0.6.0-rc1 but the version.

### Upgrading
- From 0.5.0: existing runs, evaluations, baselines and the ledger are kept with their bytes;
  nothing is approved, re-evaluated or deleted automatically. A run evaluated by 0.5.0 reports
  `NO_EVALUATION` until it is evaluated again; a baseline approved under 0.5.0 still applies.

### Tested
- 0.6.0-rc1: `make check`; the full falsification run, 620 injections detected; the installed
  packages upgraded from the published 0.5.0 with a Full Audit on Debian 12, Ubuntu 24.04, Rocky
  Linux 9.7 and AlmaLinux 9.7 (every 0.5.0 file unchanged, the 0.5.0 baseline comparing
  `UNCHANGED`, the new report content equal to the hosts' own files); every command and case on
  both routes in an 80-column terminal (115 cases each).

## [0.6.0-rc1] - 2026-11-24

ISEDRAF 0.6: native audit coverage. Fourteen native criteria in five families (six new: two over
the local sudo policy, three over the global SSH server configuration, the first over the mount
table), a catalogue of every criterion as a CSV file, PAM `@include` read on Debian-family hosts,
and two recorded settings in the report.

### Upgrading
- Existing runs, evaluations, baselines and the ledger are kept with their bytes and still read;
  the ledger is only appended to. Nothing is approved, re-evaluated or deleted automatically.
- An evaluation binds the engine and the criteria catalogue: after the upgrade, `isedraf report` of
  a run evaluated by 0.5.0 says `NO_EVALUATION` until `isedraf evaluate` (or `sudo isedraf
  evaluate`) runs again. The 0.5.0 evaluation stays in the store unchanged.
- A baseline approved under 0.5.0 still applies: the PAM parser change does not reach the baseline
  profile, so an unchanged host compares `UNCHANGED`.

### Added
- `docs/reference/NATIVE_CRITERIA.csv`: every native criterion this release delivers, one row each -
  title, description, lifecycle, criterion version and the release that introduced it, severity,
  check type, evidence sections, collection requirements, applicability, result meanings,
  limitations and where it is explained. Generated from the registry; UTF-8, opens in a
  spreadsheet. Installed with the offline documentation, with one page per criterion (D-130).
- `isedraf explain` shows each criterion's title, the release that introduced it and the collection
  route it needs at least.
- Two native criteria over the declared local sudo policy, read by a Full Audit (D-131):
  `ISE-PRIV-001` (every command as root without authentication) and `ISE-PRIV-002`
  (authentication disabled by `Defaults !authenticate`). Both say `MANUAL_REVIEW` when an alias, a
  named host, a negation or the order of files decides the answer, and `NOT_EVALUATED` when the
  policy was not fully read - including an `/etc/sudoers` that is not found.
- Four more native criteria (D-132): `ISE-SSH-003` (the global `PermitRootLogin`: `no` passes, `yes`
  fails, `prohibit-password` and `forced-commands-only` need a person), `ISE-SSH-004` (host-based
  authentication off globally), `ISE-SSH-005` (with host-based authentication on, users' `.rhosts` and
  `.shosts` ignored; not applicable when it is off) and `ISE-STORAGE-001` (`/dev/shm` mounted `nosuid`
  in the host's mount table). All four need a Full Audit.
- Two recorded settings in the report, neither a criterion (D-132): beside `ISE-ACCOUNT-002`, each
  `auth` line that loads `pam_unix` with `nullok`, with its service and file - the criterion keeps
  the result its evaluation recorded; and the maximum password age of each local account, keeping
  "no limit" (an empty field), a number of days as written (99999 included) and "not collected"
  apart. The JSON report's schema version is 5 (`pam_nullok`, `password_max_age`).

### Changed
- A new evaluation with no approved baseline gives the reason `NO_BASELINE: no approved baseline
  was in force in this store when the run was evaluated, so nothing was compared`. Earlier
  evaluations keep their bytes and their wording and read the same way.
- PAM: on Debian and Ubuntu, `@include common-auth` and the other `@include` lines are read as
  what libpam does with them - every line of the target, of every type - so the PAM area of a
  Debian-family host is no longer PARTIAL because of them. Elsewhere they are recorded as
  unsupported, with the reason; an absolute target is not read. The PAM section's parser version is
  2; earlier runs keep their recorded version and stay readable.

## [0.5.0] - 2026-11-20

ISEDRAF 0.5: operator experience. Help on both routes, bash completion, a summary after every
run, `isedraf list` and `sudo isedraf list`, refusals that say why, what was written and what
to run next, a free-space check before every run (exit 68), ledger recovery after an
interrupted write (`STORE-016`), and terminal text within 80 columns on every command. The
entries of the release candidates below (0.5.0-rc1 to 0.5.0-rc4) list every change; nothing was
added after 0.5.0-rc4 but the version.

### Upgrading
- From 0.4.0: existing runs, evaluations, baselines and the ledger are kept and still verify;
  nothing is approved, recovered or deleted automatically. Bare `isedraf` exits 0 with the start
  page (it was 64); exit code 68 (`INSUFFICIENT_SPACE`) is new.

### Tested
- 0.5.0-rc4: `make check`; the full falsification run, 601 injections detected; the installed
  packages on Ubuntu 24.04, Debian 12 and AlmaLinux 9.7, every command and case on both routes
  in an 80-column terminal (109 cases each), with exit codes and store checks.
- 0.5.0-rc1: the upgrade from the published 0.4.0 on Rocky Linux 9.7, Debian 12 and AlmaLinux
  8.10; ledger recovery and the free-space refusal in the lab on both routes. Running out of
  space during a commit or a recovery is covered by unit tests only.

## [0.5.0-rc4] - 2026-11-20

Internal release candidate: the terminal text of every command fits 80 columns, on both routes
(`explain`, `help --all`, `list`, the identity, inventory and evaluate views, argument errors and
refusals). An identifier, path or digest is never split; a long one stands alone on its line.
The Markdown, HTML and JSON reports keep their own formats. A coverage test of every command and
case holds the rule.

## [0.5.0-rc3] - 2026-11-20

Internal release candidate. From the rc2 acceptance in an 80-column terminal: the audit
summary's host-identity, development-store and privilege lines wrap too (the host id, a
hash, gets its own line and is never split). The README shows the ISEDRAF logo; its two lines
spell out the name, and the product description is unchanged (`docs/assets/LOGO.md`).

## [0.5.0-rc2] - 2026-11-20

Internal release candidate. From the rc1 acceptance: four messages wrap at 80 columns like the
rest of the human output - the ledger-recovery notice, the user-route and Full Audit evaluate
refusals, and the Full Audit free-space refusal; reason tokens, identifiers and paths stay whole.
Exit codes are unchanged.

## [0.5.0-rc1] - 2026-11-17

ISEDRAF 0.5: operator experience. A start page and help on both routes, bash completion, a
summary after every run, `isedraf list`, refusals that say why and what next, a free-space
check before every run, and ledger recovery after an interrupted write (`STORE-016`).

### Upgrading
- Existing runs, evaluations, baselines and the ledger are kept and still verify; a ledger
  written by 0.4 is segment 1 of the segmented ledger. Nothing is approved, recovered or
  deleted automatically.
- Bare `isedraf` now exits 0 with the start page (it was 64). New exit code 68
  (`INSUFFICIENT_SPACE`).

### Added
- `isedraf --help` lists every command grouped by purpose (collect evidence, evaluate and
  understand, approve a reference, view results; developer commands last), with the workflow
  to start from. `isedraf <command> --help` states what the command does, who runs it, what it
  writes, its exit codes and complete examples (v0.5, `D-129`).
- A missing argument now explains what to give: `isedraf explain` lists the installed criterion
  IDs; `isedraf baseline approve` points to `sudo isedraf baseline approve` for production
  baselines. The exit code is unchanged (64).
- `docs/reference/CLI.md`, the command reference, generated from the same command definitions
  as the help, and installed with the offline documentation.
- Bash completion, installed by both packages at
  `/usr/share/bash-completion/completions/isedraf`: commands, each command's own options and
  the installed criterion IDs. Generated from the command definitions; it never reads an
  evidence store or offers a snapshot ID. Loaded where the `bash-completion` package is
  installed; nothing changes without it.
- `isedraf` with no arguments, and `isedraf help`, print a start page: Standard Audit and Full
  Audit, the workflow with complete commands, and baseline approval as an explicit decision.
  `isedraf help --all` lists every command, grouped; `isedraf help <command>` explains one.
- Under `sudo` or root, `sudo isedraf`, `sudo isedraf help`, `sudo isedraf --help` and `sudo
  isedraf --version` print the same help from the installed definitions, exit 0, and read no
  evidence, open no store and start nothing (`AUTH-019` as amended for v0.5).

- A free-space check before every run (`isedraf audit`, `isedraf identity`, `sudo isedraf
  audit`): when the filesystem holding the evidence store has too little room for the run and
  a ledger recovery record, the run is refused with exit 68 (`INSUFFICIENT_SPACE`) before
  anything is collected or written, stating the space available and needed. A disk that fills
  during a run is reported with the same code, and the run is not committed. Nothing is ever
  deleted to make room.

- `isedraf list` shows what your evidence store holds: committed runs (with their collection
  time and class, and which one the baseline approved), evaluations with their result counts,
  the baseline, and saved reports with their absolute paths; `--all` for every entry. It
  reads committed metadata only and writes nothing. Snapshot directories the ledger does not
  record are counted, never listed as runs. `sudo isedraf list` lists the system store
  read-only: Full Audit runs, the baseline and evaluation identities, from the ledger and
  directory names; it opens no evidence and writes nothing.
- Refusals say the reason in plain words first, keep the reason token (for example
  `BASELINE_CLASS_NOT_ADMITTED`) whole, say whether anything was written and give the next
  command. The refusal under `sudo` also lists `sudo isedraf list` and shows how to export a
  Full Audit report privately. An account entered through `sudo -iu` is told why it is
  refused and to log in directly. Where `/usr/bin/python3` is missing (a stock AlmaLinux 8),
  the refusal says ISEDRAF runs there as the normal user only.
- Evaluation reasons and the Full Audit commit line wrap at 80 columns; identifiers, paths
  and reason tokens are never split.

- Ledger recovery (`STORE-016`): every ledger write checks that the whole record was written.
  If an earlier write was interrupted (a crash, or a disk that filled), the next audit or
  approval keeps the damaged segment byte for byte, and a new segment continues the ledger with
  a `ledger_recovered` record that names it and the hash of the incomplete bytes. Only an
  interrupted last record is recovered; an earlier damaged record or a broken chain is refused
  and nothing is written. `report`, `list` and `evaluate` never recover: each refuses an
  unrecovered ledger, writes nothing (`evaluate` writes evaluations, never the ledger) and says
  which command recovers it.

### Changed
- The report (Markdown and HTML) opens with what a reader needs first: the coverage of each
  area, the native criteria results and the baseline comparison. The target, the evidence
  detail with its digests, and the limitations follow. The JSON model is unchanged.
- The install instructions say why the `./` in `apt install ./...` and `dnf install ./...`
  matters, and the Evidence model explains why the evidence stores are private.
- `sudo isedraf audit` shows the same summary as a standard audit, naming the system store;
  the launcher then states the commit. `sudo isedraf evaluate` and `sudo isedraf baseline
  approve` end with the next command.
- Baseline approval, on both routes, first shows what is being approved - the run and its
  collection time, the store, the profile and every required section with its status - and
  that approval records accepted state without establishing that the host is secure, before
  anything is written.
- `isedraf report --save` prints the saved file's absolute path and how to view it. The
  Report guide shows how to export a Full Audit report privately, without overwriting a file.
- `isedraf audit` ends with a summary: whether the run was committed complete or
  incomplete, coverage counts, each area not fully collected with its reason (and, for the
  areas a Full Audit fixed operation reads, that `sudo isedraf audit` reads them), where the
  run is stored, the next commands, and what exit 2 means. `audit`, `identity`, `evaluate`,
  `baseline approve` and `inventory` start with a short header: version, command, and for
  evidence the store, snapshot and collection time from the committed run. `--json` output
  is unchanged.
- Refusals of the store, the run lock and engine failures on the user route say whether
  anything was written and, where one applies, the next command.
- `isedraf` with no arguments exits 0 with the start page; it was a usage error (64). It
  collects, approves and writes nothing. Invalid commands and arguments still exit 64;
  `isedraf help` naming an unknown command exits 64 and lists the valid ones.
- The refusal under `sudo` or root lists what runs there one command per line and points to
  `sudo isedraf help`.
- `isedraf baseline approve` without a snapshot ID, and its `--help`, describe the two separate
  contexts: a development (DEV) store, where a named run is approved, and the system store,
  where `sudo isedraf baseline approve` approves its latest Full Audit run. Approving under
  sudo never turns a personal-store run into production evidence.
- Development builds are versioned `0.5.0-dev`. Their packages carry the source commit in the
  package version (`0.5.0~dev.<commit time>.g<commit>` for the DEB; for the RPM, version
  `0.5.0` with release `0.<label>.<commit time>.g<commit>`, label `dev`), ordered below any
  0.5.0 prerelease or release, and both
  packages install `/usr/share/doc/isedraf/SOURCE`, naming the commit they were built from.

## [0.4.0] - 2026-11-13

ISEDRAF 0.4: approved baselines. `sudo isedraf baseline approve` approves the latest
complete Full Audit run as the baseline of the system store; each later evaluation records,
section by section, whether the host's recorded state is unchanged, MODIFIED (to review)
or NOT_COMPARABLE, and the report shows it. Approved means accepted, not secure.

### Added
- `isedraf baseline approve <SDS-id>` (v0.4, development stores only for now): explicitly
  approves one complete committed run as baseline `BL-000001` against the packaged profile
  `v0.4-default-1` (host identity, accounts, SSH, login policy). An incomplete run, or a run of
  any other store, is refused with exit 65 and a named reason; nothing is written.
- `isedraf evaluate` compares against the approved baseline when one is in force, after
  verifying it (exit 5 when it does not verify): one MODIFIED row per changed section,
  interpreted REVIEW_REQUIRED, or NOT_COMPARABLE with a reason. Its other exit codes are
  unchanged. With no baseline, its output is unchanged.
- `sudo isedraf baseline approve`: approves the latest complete Full Audit run as the
  production baseline of the system store. It names no snapshot; an incomplete run is
  refused with exit 65. `sudo isedraf evaluate` then compares against it.
- The report's "Baseline comparison" part (Markdown, HTML, and `baseline_comparison` in
  JSON; report schema 4): the comparison exactly as the evaluation recorded it.

### Changed
- Exit codes 5 (the baseline does not verify) and 65 (approval refused) are now reachable.
- Under sudo, ISEDRAF runs `audit`, `report`, `evaluate` and `baseline approve`; the
  refusal message for anything else names all four.
- An evaluation of a store with a baseline names the baseline in its identity, so it is a
  different evaluation from one made before the approval.

### Upgrading
- Existing runs, the ledger and earlier evaluations are kept and still verify. A store
  without a baseline evaluates exactly as before. Nothing is approved automatically.

### Fixed
- In 0.4.0-rc1, reports showed the run's host identifier, collection time, run identifier
  and run mode as empty while still reporting the evidence as verified; they now show the
  values of the reported run.

### Tested
- The release candidate was installed over the published 0.3.0 by the package manager on
  hosts with existing evidence stores, on Debian 12, Ubuntu 24.04, Rocky Linux 9.7 and
  AlmaLinux 9.7 (Full Audit, SELinux enforcing on the last two) and on AlmaLinux 8.10
  (standard audit; Full Audit refused as unsupported), all on x86_64. The upgrade changed
  no stored file; every earlier run still verified. On the four Full Audit platforms a
  complete run was approved, an unchanged run gave no change, a controlled change gave one
  section to review, and a run made incomplete on purpose was refused with the blocking
  section named. The report fix was checked on Debian 12 and Rocky Linux 9.7.
- Not tested: ARM64, and upgrades from 0.1.x or 0.2.x directly to 0.4.0.

## [0.3.0] - 2026-11-08

ISEDRAF 0.3: native criteria. `isedraf evaluate` reads one committed, verified run and
evaluates it against eight ISEDRAF-authored criteria; it never collects. Each result is PASS,
FAIL, MANUAL_REVIEW or NOT_EVALUATED, with the evidence it rests on, and is committed as a
regenerable evaluation beside the run. `isedraf explain <criterion>` shows what a criterion
checks and what it does not establish. The criteria are EXPERIMENTAL and are not a
compliance verdict.

### Added
- `isedraf evaluate` (user store) and `sudo isedraf evaluate` (the Full Audit store; the
  evaluation itself runs unprivileged).
- `isedraf explain <criterion>`, and a page per criterion in `docs/reference/criteria/`.
- Eight criteria: ISE-ACCOUNT-001 (UID 0 only for root), ISE-ACCOUNT-002 (empty shadow
  password fields), ISE-ACCOUNT-003 (duplicate UIDs), ISE-ACCOUNT-004 (MD5 password
  hashes), ISE-ACCOUNT-005 (duplicate GIDs), ISE-AUTH-001 (declared login.defs hashing
  method), ISE-SSH-001 (global PermitEmptyPasswords), ISE-SSH-002 (global StrictModes).
  Criteria that need /etc/shadow or `sshd -T` give NOT_EVALUATED on a standard audit.
- The report shows the committed evaluation of the reported run, if there is one.

### Changed
- `sudo isedraf report` checks that its renderer runs reduced, as the Full Audit engine
  does, and refuses otherwise.
- The rpm ships the same runtime files as the deb; it no longer installs `exitcodes.json`
  and `runtime-imports.allow`, which nothing at runtime reads.

### Upgrading
- The package upgrades 0.2.0 in place; existing runs are kept and still verify. A run
  made by 0.2.0 can be evaluated by 0.3.0.

### Tested
- The release candidate was installed over 0.2.0 by the package manager (`dpkg -i`,
  `rpm -Uvh`) on hosts with existing evidence stores, on Debian 12, Ubuntu 24.04, Rocky
  Linux 9.7 and AlmaLinux 9.7 (Full Audit, SELinux enforcing on the last two) and on
  AlmaLinux 8.10 (standard audit; Full Audit refused as unsupported), all on x86_64. The
  upgrade changed no stored file; every earlier run still verified; runs made by 0.2.0
  were evaluated, and evaluating them again gave identical results; new runs were audited,
  evaluated and reported.
- Not tested: ARM64, and upgrades from 0.1.x directly to 0.3.0.

## [0.2.0] - 2026-10-12

ISEDRAF 0.2: Full Audit. `sudo isedraf audit` collects, in a sandboxed systemd
unit, evidence a standard audit cannot read - `/etc/shadow`, the sudo policy files, the SSH
server configuration files and the global effective SSH configuration - through four fixed
privileged operations, while the engine that collects and interprets runs as the unprivileged
`isedraf` account with no capabilities. `sudo isedraf report` renders the result read-only.
The standard audit is unchanged apart from its exit codes 66 and 67.

### Upgrading
- The package upgrades 0.1.2 in place. The evidence in your own store is kept and still
  verifies; reports of 0.1.x runs show no run mode. The package now declares the `isedraf`
  system account and creates `/var/lib/isedraf` only when nothing exists there.
- A refused evidence store now exits 67 and a held lock 66; both exited 64 before.

### Tested
- The release candidate was installed, upgraded from 0.1.2, reinstalled, removed and run
  on Debian 12, Ubuntu 24.04, Rocky Linux 9.7 and AlmaLinux 9.7 (Full Audit, with SELinux
  enforcing on the last two, and after a reboot) and on AlmaLinux 8.10 (standard audit;
  Full Audit refused as unsupported), all on x86_64.
- Not tested: ARM64, and upgrades from 0.1.0 or 0.1.1 directly to 0.2.0.

### Changed
- Each committed snapshot now records its run mode, `STANDARD_AUDIT` or `FULL_AUDIT`.
  It is part of the snapshot manifest and never of host state,
  so host-state hashes are unchanged. Snapshots from 0.1.x have no run mode recorded
  and still verify (D-124).
- Exit codes: a run that finds another ISEDRAF run holding the lock now exits `66`, and
  an evidence store that cannot be used (wrong owner or mode, unsuitable storage, cannot
  be prepared) exits `67`. Both previously exited `64`, which stays the code for usage
  and engine errors. Nothing is collected or written in either case (D-124).
- Under `sudo` or as root, every command except `isedraf audit` and `isedraf report` is
  refused with exit `70` and the message "Under sudo or root, ISEDRAF runs only `sudo isedraf
  audit` (Full Audit) and `sudo isedraf report` (its report). Run other ISEDRAF commands as
  your normal user." `sudo isedraf audit` starts the Full Audit route on Debian 12, Ubuntu
  24.04, Rocky Linux 9 and AlmaLinux 9. Its first fixed privileged operation,
  `read_shadow_v1`, reads `/etc/shadow` for the accounts section;
  the evidence records that source as acquired by that operation, and every other source
  as read by the engine itself (D-124).
- Full Audit: the sudo section is acquired by the second fixed privileged
  operation, `read_sudoers_graph_v1`, within its fixed surface - `/etc/sudoers`, the listing of
  `/etc/sudoers.d` and each entry directly in it, a symlink observed and never followed. The
  engine builds the include graph from what the operation returned; an include outside that
  surface, a symlinked or non-regular entry, or a listing that could not be made makes the
  section PARTIAL, never absent. No capability is added (AUTH-029).
- Full Audit: the declared sshd configuration is acquired by the third
  fixed privileged operation, `read_sshd_declared_config_v1` - `/etc/ssh/sshd_config`, the
  listing of `/etc/ssh/sshd_config.d` and each entry directly in it, a symlink observed and
  never followed. The engine applies sshd's Include and Match grammar; an include outside
  that surface, at any depth, is read by the engine as itself and recorded as such, or is
  NOT_TESTED. sshd is never run. No capability is added (AUTH-030).
- Full Audit: the ssh section also records the global effective sshd
  configuration, from the fourth fixed privileged operation, `resolve_sshd_effective_config_v1`,
  which runs `/usr/sbin/sshd -T` with no other argument. It is the configuration sshd computes
  when no connection is known: Match blocks are not applied, so Match-dependent values are
  reported as not resolved, and the evidence and the report say so. Only a successful run with
  output yields settings; a failure, an empty or malformed output is ERROR or NOT_TESTED and
  nothing is derived from it. The output is kept byte-for-byte, and the order of a repeated
  setting such as `listenaddress` is kept, because it can change what sshd listens on. The
  standard route never runs sshd. No capability is added (AUTH-031).
- Full Audit: `sudo isedraf audit` now relays the audit's output through pipes
  it owns instead of handing your terminal, pipe or file to systemd-run. Redirecting the
  output to a file had disrupted systemd on AlmaLinux 9. If the output cannot be written (a
  reader that stopped early, a full disk), the audit still completes, one line on stderr says
  so, and the exit code still describes the audit (AUTH-020).
- Full Audit: an interrupted `sudo isedraf audit` is never committed afterwards.
  SIGTERM, SIGHUP or Ctrl-C stops the audit unit; if it had not yet committed its snapshot, nothing
  is committed, no staging is left, and the exit status is 128 plus the signal. If the snapshot
  was already committed, it stays valid, the exit code is the audit's, and one line on stderr says
  so. Stopping the unit with `systemctl stop`, or its time limit, no longer reports success
  (AUTH-020).
- Full Audit: `sudo isedraf report` (optionally `--json` or `--html`) renders the
  report of the latest committed Full Audit run, read-only. A root launcher reads the store's ledger
  and that run's snapshot files and hands them to a renderer running as the unprivileged `isedraf`
  account, which verifies the ledger chain and every hash before rendering and says what it
  verified. Nothing is written to the store; `--save` and `--profile` are refused under sudo. The
  report shows the run mode (AUTH-032).
- Full Audit reports: the SSH area shows its declared configuration, its global
  effective configuration (`sshd -T`, global only) and its Match-dependent values each with its own
  status, in Markdown as in HTML; the report states how each source was acquired, from the run's
  evidence-limits record; it says Full Audit has no operation for other users' `authorized_keys`;
  and the HTML privilege line reads `FULL_AUDIT`. Standard reports are unchanged (AUTH-009).
- The packages now declare the `isedraf` system account (through a systemd sysusers
  file; no home, no login shell, never removed on uninstall) and create
  `/var/lib/isedraf`, owned by root with mode 0700, for Full Audit evidence - only when
  nothing exists at that path. An existing file, link or directory there is never changed,
  replaced or removed by a package; Full Audit refuses a non-conforming one (D-124).

### Fixed
- sudo: the `@include` and `@includedir` directives (the sudo 1.9 spelling, the default on
  Debian and Ubuntu) were parsed as malformed policy lines, so a readable default sudoers
  was reported PARTIAL with a malformed line that is not there. They are directives now,
  like `#include` and `#includedir` (IQ-058).
- sudo, collection under `--root`: a symlink in the collection root's `sudoers.d` was
  followed, and an absolute one resolved against the machine running the collection
  rather than the root given. It is now observed as a symlink and not followed, and the
  section is PARTIAL (`SYMLINK_NOT_FOLLOWED`) (IQ-057).
- Full Audit: active mounts and the inventory's filesystem list are no
  longer taken from the Full Audit sandbox's own mount table, which is not the host's.
  They come from PID 1's mount table, which the engine reads with no added privilege;
  when it cannot be read they are NOT_TESTED / PARTIAL (`HOST_MOUNT_TABLE_UNREADABLE`),
  never the sandbox's table. Filesystem space is reported only where the path inside the
  sandbox is shown to be the same device as the host's mount; otherwise the storage
  subdomain is PARTIAL (`FILESYSTEM_IDENTITY_NOT_PROVEN`) (IQ-053, IQ-055). On an SELinux-enforcing host
  whose `chronyc` would need a domain transition that no-new-privileges forbids, Full
  Audit does not run it and records `MAC_DOMAIN_TRANSITION_UNAVAILABLE` (IQ-053, IQ-054).

## [0.1.2] - 2026-10-08

A correction release for 0.1.1. It makes the evidence say what was not observed:
incomplete collection is reported as such, and each run records its evidence limits.
It adds no privileged collection.

### Changed
- Each audit section now records which collector produced it - collector, collector
  version and parser version - so that a change in ISEDRAF can be told apart from a change
  on the host. The section format version is 2 (IQ-042).
- `isedraf audit` now writes `coverage/evidence_limits.json`, the Evidence Limits Manifest
  (schema 2): for every source each section tried to read, what happened, who read it and
  what that means for interpreting the evidence, and an explicit entry for any section
  that reported nothing. It is bound into the snapshot manifest and never into host state
  (IQ-042).
- `isedraf report` shows an "Evidence limitations" section: for each source the run
  could not observe completely, its section, source, status, recorded reason and what
  that means for interpreting the evidence. A run without an evidence-limits record says
  its coverage is not established. The report format version is 2 (IQ-042).

### Fixed
- Inventory time: when `chronyc` is present and `chronyc tracking` fails, the time
  subdomain is now PARTIAL with a recorded reason (`HELPER_FAILED`) instead of COLLECTED
  with the time source, stratum and offset silently missing (IQ-054).
- sudo: an `/etc/sudoers.d` that exists but cannot be listed was treated as an empty
  directory, so a readable `/etc/sudoers` was reported as the complete sudo policy. The
  section is now `PARTIAL`, the listing is recorded as not observed, and no absence of
  further policy is claimed (IQ-046).
- login policy: when every login-policy file existed but none could be read, the section
  said the sources were absent; it now says they were unreadable. A fragment directory
  such as `pwquality.conf.d` that exists but cannot be listed is no longer dropped
  silently: the section is `PARTIAL` and the listing is recorded as not observed (IQ-046).
- inventory: a file the inventory could not read because of permissions is now attributed
  to privilege rather than reported as an I/O error, and a mounted filesystem whose space
  could not be measured is no longer left out silently: the storage subdomain is `PARTIAL`
  and names the mount (IQ-046).
- PAM: when `/etc/pam.d` is absent or cannot be listed, the evidence now records the
  listing itself as not found or refused, instead of carrying no coverage record at all
  (IQ-046).
- SSH authorized keys: when the SSH server configuration could not be read, the section no
  longer says that the configuration declares no `AuthorizedKeysFile`; it says the SSH
  evidence was incomplete. An absent configuration is reported as before (IQ-046).

### Upgrading
- The package upgrades 0.1.1 in place and keeps the evidence in your store. Snapshots
  committed by 0.1.1 are not rewritten and still verify; they carry no evidence-limits
  record, so a report of one of them says its coverage is not established. A new audit
  records the corrected observations and the evidence limits.

## [0.1.1] - 2026-10-06

A correction release for 0.1.0. It changes one collector and nothing else.

### Fixed
- SSH authorized keys: a key file the collector could not examine - typically because
  another user's home directory is not traversable - was reported as absent, which
  allowed the section to be complete and to claim that no keys exist. It is now reported
  as not observed: the section is `PARTIAL` and no absence is claimed. A file that really
  does not exist is still reported as absent (IQ-044).

### Upgrading
- The package upgrades 0.1.0 in place and keeps the evidence in your store. Snapshots
  committed by 0.1.0 are not rewritten; a new audit records the corrected observation.

## [0.1.0] - 2026-09-28

The first release of ISEDRAF.

### Added
- Unprivileged Linux host evidence collection with one command, `isedraf audit`, across
  ten domains: host and platform inventory, local accounts and groups, NSS configuration,
  hostname, sudo, SSH server configuration, PAM, login policy, mounts and SSH authorized
  keys.
- A user-mode evidence store at `$XDG_STATE_HOME/isedraf` or `~/.local/state/isedraf`,
  private to the user (mode 0700). A store on a network or unknown filesystem is refused
  before anything is written.
- One committed evidence run per audit: canonical JSON, hash-bound, recorded in a
  hash-chained ledger and verified after every commit.
- `isedraf report`: a report of the latest committed run - Markdown, JSON, or a static HTML
  page - rendered from committed evidence only.
- DEB and RPM packages for the system Python (3.6 or later), with no compiled code and no
  third-party runtime module.

### Upgrading from a pre-release
- The package upgrades 0.1.0-alpha1 in place and keeps the evidence in your store.
- Running `sudo isedraf` is refused, as before, and no longer leaves Python bytecode in
  the installed package directory.
- Pre-release cleanup: If you previously ran 0.1.0-alpha1 with sudo, Python may have left
  unowned bytecode under `/usr/lib/isedraf`. After uninstalling ISEDRAF and confirming the
  package is no longer installed, the remaining ISEDRAF bytecode/directory may be removed
  manually.

### Limitations
- This release does not run with elevated privilege. Facts that need root, such as
  `/etc/shadow` and sudoers, are reported NOT_TESTED: not observed, never passed.
- PARTIAL means some evidence could not be collected. It does not mean the host is secure
  or insecure.
- There are no pass/fail judgements and no comparison between runs. A run with no
  observed problem does not show that a host is uncompromised.
- Evidence is protected by filesystem permissions. It is not protected against a local
  administrator.

### Comparability
- First release: there is no earlier normalized state to compare with, and no baseline to
  rebind.

<!-- Entry template:
## [0.1.0] - YYYY-MM-DD
### Added / Changed / Deprecated / Removed / Fixed / Security
- Description. (REQ-ID)

### Comparability
- State whether this release alters normalized state for an unchanged host, and whether
  `isedraf baseline rebind` is required. Required for every release (D-45, D-56).
-->
