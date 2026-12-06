<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Report guide

This page explains how to produce a report and how to read one, part by part.

## Producing a report

A report describes the last run committed by `isedraf audit`. It reads that run from the
evidence store, checks it, and renders it. It never collects anything, so rendering the
same run twice describes the same evidence.

```sh
isedraf report                       # Markdown, to the terminal
isedraf report --html > report.html  # static HTML
isedraf report --json                # the report model, for other tools
isedraf report --html --save         # write it into the store under reports/
```

`--save` writes `reports/<year>/<month>/RPT-<time>-<random>.<ext>` inside the evidence
store, readable only by you (0600 in your 0700 store). It prints the absolute path on one
line, so `path=$(isedraf report --save)` works, and how to view the file. `isedraf list`
shows every saved report with its path.

For a Full Audit, `sudo isedraf report` (or `--json`, `--html`) renders the last run in
`/var/lib/isedraf`. It never writes to that store and never writes to a path chosen under
root, so `--save` and `--profile` are refused under sudo. Export it through your own shell
instead, private and without replacing an existing file:

```sh
(umask 077; set -o noclobber; sudo isedraf report --html > ~/isedraf-report.html)
```

A plain `sudo isedraf report > file` creates the file with your usual umask, often readable
by other users, and silently replaces a file of that name; `umask 077` makes it private and
`set -o noclobber` refuses to overwrite. The file is created by your shell as you, not by
ISEDRAF as root.

The command exits 0 when every part of the run was COLLECTED and 2 when anything was not.
It exits 64 when there is no audit run to report on, or when the evidence does not verify,
in which case nothing is rendered. Under sudo it also exits 66 while a Full Audit is
running and 67 when the store cannot be used.

## The three formats

| Format | Best for | Contents |
|---|---|---|
| HTML | people | the full layout described below: banner, run panel, one section per area, limitations |
| JSON | tools | the same facts as data; the per-area results are under `audit_sections` |
| Markdown | a terminal or a ticket | host identity and inventory in detail, a completeness table and the limitations |

The HTML page is a single static file with no scripts and no external resources. All host
text in it is escaped, so a hostile hostname or account comment cannot run as code.

## The HTML report, top to bottom

The excerpt below is the text of a real report from a small test host, made with a
pre-release build and shortened. The digests are real; `web01` is the test host.

```text
ISEDRAF Host Evidence Report
PRIVILEGE LEVEL: UNPRIVILEGED · OVERALL EVIDENCE: PARTIAL
This run had no elevated privilege. Facts that need it were NOT_TESTED. NOT_TESTED does
not mean those controls passed; it means they were not observed.

Run
  Host                    web01
  Host id (pseudonymous)  sha256:e896539f9dd3b417d1fd5b8c327d8caeb02353d1c2714a2889d2593442d899fa
  Snapshot                SDS-20260928T140403Z-41a4d71af5303e60
  Run                     RUN-20260928T140403Z-baa8cafa71007650
  Collected at            2026-09-28T14:04:03Z
  Report generated        2026-09-28T14:04:16Z
  Engine version          0.1.0-alpha1
  Evidence class          USER_PRODUCTION
  Evidence verification   verified: hashes, bindings and ledger chain hold

Local accounts and groups                          PARTIAL
  etc/shadow: SOURCE_ABSENT: etc/shadow does not exist on this host.
  Local account records (/etc/passwd)   3
  Accounts with uid 0                   1
  Local group records (/etc/group)      4
  /etc/passwd consulted by NSS          ACTIVE
  evidence: sections/accounts.json · sha256:b78bea64006d0219e1abc0c87a3fa6c9d3023cb4668c0c72ee5450d8d879f8c3

Hostname                                           COLLECTED
  Declared (/etc/hostname)   web01.example.test
  Active (kernel)            web01
  Declared vs active         DIFFERENT
  evidence: sections/hostname.json · sha256:2583cf34c3d31e227cfeba04c1cc4c16c94ff3b3970c779ae4d2107e91aeaecc

SSH authorized keys                                NOT_TESTED
  NO_DECLARATION_OBSERVED: the declared sshd configuration carries no AuthorizedKeysFile,
  and a compiled-in default is not evidence this collection holds.
  Records observed   0
  evidence: sections/authorizedkeys.json · sha256:eaf5fc4354d205dd8b84d3adaf33c0346f811cac1f67def192c362fdc3cd13bd
```

## The banner

The first line you see states the privilege level and the overall evidence status:
`PRIVILEGE LEVEL: UNPRIVILEGED` for a standard audit, `PRIVILEGE LEVEL: FULL_AUDIT` for a
Full Audit. For a standard audit, the sentence under it says what NOT_TESTED means. Read
it before anything else: it tells you how much of the host this report could see.

## The run panel

The run panel identifies exactly which evidence the report describes.

- **Host** is the hostname as observed; **Host id** is the pseudonymous identifier, not
  the machine-id.
- **Snapshot** is the run directory in the evidence store; **Run** is the run identifier.
- **Collected at** is when the run was made; **Report generated** is when it was rendered.
- **Engine version** is the ISEDRAF version that collected it.
- **Evidence class** is USER_PRODUCTION for a standard audit, SYSTEM_PRODUCTION for a
  Full Audit, DEV for a development run.
- **Run mode** is STANDARD_AUDIT or FULL_AUDIT; runs committed by 0.1.x carry none.
- **Interpreter** is the Python that ran the collection, from the run's `method/runtime.json`; a
  run written before 0.7 reads "not recorded".
- **Evidence verification** is the result of re-checking the run's digests and the ledger
  chain at render time. A Full Audit report adds **Verification scope**: the ledger chain
  and the reported run.
- **Acquisition authority**, in a Full Audit report, counts the sources each fixed
  privileged operation read and those the `isedraf` account read itself, from the run's
  own record.

## One section per area

The eleven areas appear in a fixed order: host and platform, time synchronization, accounts, name
service, hostname, mounts, SSH server, PAM, sudo, SSH authorized keys, login policy. A run written
before 0.7.1 has the other ten, and no time synchronization area. Each has:

1. **Status**: COLLECTED, PARTIAL, NOT_TESTED or ERROR.
2. **Reason**, when the status is not COLLECTED. It names the source and what went wrong.
3. **Facts**: a short summary, such as counts or declared values. It is a summary, not
   the whole evidence; areas without a tailored summary show how many records were
   observed.
4. **Evidence reference**: the file in the run and its digest. This is where every fact in
   the section comes from, and what an auditor checks. See
   [Checking one observation by hand](AUDITOR_GUIDE.md#checking-one-observation-by-hand).

A count of zero under a NOT_TESTED or PARTIAL status means nothing was observed. It does
not mean nothing exists.

In a Full Audit report the SSH server area has three rows, each with its own status: the
declared configuration (the files), the global effective configuration (`sshd -T`, global
only) and the Match-dependent values, which are NOT_TESTED because `sshd -T` ran without a
connection context. COLLECTED for the area never means every connection's settings are
known.

The time synchronization area says what the host's time mechanism (chrony or systemd-timesyncd) and
the kernel reported about the clock at the moment of collection. Its answer is one of three:

- `REPORTED_SYNCHRONIZED`: the kernel's flag and the mechanism, which names a selected source, both
  reported synchronization;
- `REPORTED_NOT_SYNCHRONIZED`: one of them reported none. The area then adds `CLOCK_UNSYNCHRONIZED`,
  a reservation on this run's event times;
- `NOT_ESTABLISHED`: nothing usable could be read, only the kernel flag was, or the two disagreed. A
  disagreement is shown with both values.

The offset is a measurement in nanoseconds, signed local − reference; a negative value means the
host's clock was behind. A Full Audit on an SELinux-enforcing RHEL-family host cannot ask chrony and
says so; a Standard Audit of the same host can. Each report shows only its own run's evidence.

## Native criteria

The native criteria part lists the evaluation of this run: one row per criterion with its result,
the finding severity for a FAIL or MANUAL_REVIEW, and the reason, followed by what each criterion
observed and its scope. It is rendered from the committed evaluation; with no evaluation it says how
to make one. A result covers only the evidence its criterion names.

When some results are NOT_EVALUATED, the part ends with why, in two groups. The first group is the
criteria whose minimum route is a Full Audit, in a run that was not one. The second is every other
NOT_EVALUATED, with its reason code. A Debian 13 Standard Audit, for example, ends with:

```text
- 13 of 16 criteria are NOT_EVALUATED; not evaluated is never a pass or a failure.
- 12 need a Full Audit (`sudo isedraf audit`), which this run was not: ISE-ACCOUNT-002, ...
- 1 not evaluated for the reason in its row: ISE-AUTH-001 (PLATFORM_SUPPORT_NOT_EVIDENCED).
```

A Full Audit runs on Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux 9; elsewhere
`sudo isedraf audit` is refused with exit 70, and those criteria stay NOT_EVALUATED. In the JSON
report the same data is under `native_results.not_evaluated` (from report schema 7; the current
schema is 8).

## Baseline comparison

From 0.4 the report has a "Baseline comparison" part, after the native criteria. It
shows what the evaluation of this run recorded, and never compares by itself:

- with no evaluation: that nothing was compared, and how to evaluate;
- with no approved baseline: that nothing was compared, and how to approve one;
- with a baseline: the baseline, the run it was approved from, whether it applies to this
  host, one line per tracked section (UNCHANGED, MODIFIED or NOT_COMPARABLE, and whether
  the collection method changed) and one line per change.

MODIFIED means the section's recorded state differs from the approved one; it is to be
reviewed and is not a regression or an improvement by itself. A changed collection method
with an unchanged state is not a change. In the JSON report the same data is under
`baseline_comparison`.

## Recorded settings shown beside the criteria

From 0.6 the report shows two recorded settings. Both come from the run being reported, and
neither is a criterion: no threshold is applied and no result changes.

- **`pam_unix` with `nullok`**, beside ISE-ACCOUNT-002. Each `auth` line of the declared PAM
  configuration that loads `pam_unix` with the `nullok` argument is listed, with its service
  and file. With `nullok`, `pam_unix` does not refuse an account because its password field is
  empty; whether a login succeeds depends on the whole stack, which is not computed. Lines of
  other types are not listed. The criterion keeps the result its evaluation recorded, including
  NOT_EVALUATED when `/etc/shadow` could not be read. When the PAM area is PARTIAL and no such
  line was found, the report says that a line in what was not read is not excluded.
- **Maximum password age per local account**, from each account's `/etc/shadow` record, in
  three forms kept apart: `no limit` (the field is empty), a number of days exactly as written
  (99999 included), and `not collected`, with why (no `/etc/shadow` record, the file not read,
  or a malformed field).

In the JSON report they are under `pam_nullok` and `password_max_age`.

## Limitations

The report ends with the limitations that apply to this run, for example that host
identity is not remote attestation, that clock synchronization could not be determined
when that was the case, and, for a Full Audit, that other users' authorized_keys files are
not read by a privileged operation. They belong to the report; do not detach them.

## Adding assessor details

`--profile <file>` adds declared details, such as who prepared the report and for whom,
from a small JSON file. They are shown as declared, not verified: the report is not signed.
Keeping them in a file keeps personal details out of shell history.

## References

Normative sources, for readers who need them: reports render committed evidence only
(OUT-013, D-115); run modes and the report line (AUTH-009); the read-only Full Audit report
(AUTH-032). How the statuses are
defined: [Evidence model](EVIDENCE_MODEL.md).
