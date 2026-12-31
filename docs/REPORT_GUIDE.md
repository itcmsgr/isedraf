<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Report guide

This page explains how to produce a report and how to read one, part by part.

## Sample reports

Every release carries one report of an invented host in five forms: a Standard Audit, compared with an
approved baseline, with two failed criteria. No real host is described. Each link downloads a file; open the
HTML one in your browser.

- [HTML](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-sample-report.html)
- [Excel workbook](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-sample-report.xlsx)
- [CSV](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-sample-report.csv)
- [JSON](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-sample-report.json)
- [Markdown](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-sample-report.md)

[Report gallery](REPORT_GALLERY.md): the main screens as pictures.

## Producing a report

A report describes the last run committed by `isedraf audit`. It reads that run from the
evidence store, checks it, and renders it. It never collects anything, so rendering the
same run twice describes the same evidence.

```sh
isedraf report                       # Markdown, to the terminal
isedraf report --html > report.html  # static HTML
isedraf report --json                # the report model, for other tools
isedraf report --html --save         # write it into the store under reports/
isedraf report --csv > results.csv   # one table for a spreadsheet
isedraf report --xlsx --save         # a workbook of nine sheets
```

`--save` writes `reports/<year>/<month>/RPT-<time>-<random>.<ext>` inside the evidence
store, readable only by you (0600 in your 0700 store). It prints the absolute path on one
line, so `path=$(isedraf report --save)` works, and how to view the file. `isedraf list`
shows every saved report with its path.

For a Full Audit, `sudo isedraf report` (or `--json`, `--html`, `--csv`) renders the last run in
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

The HTML page is a single static file with no scripts and no external resources; the logos are
embedded in it. All host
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

The twelve areas appear in a fixed order: host and platform, time synchronization, audit subsystem,
accounts, name service, hostname, mounts, SSH server, PAM, sudo, SSH authorized keys, login policy. A
run written before 0.9.0 has no audit subsystem area, and one before 0.7.1 no time synchronization
area. Each has:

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
  reported synchronization. Where chrony could not be asked, the flag is enough if chronyd runs with
  `rtcsync`: then chronyd itself sets it;
- `REPORTED_NOT_SYNCHRONIZED`: one of them reported none. The area then adds `CLOCK_UNSYNCHRONIZED`,
  a reservation on this run's event times;
- `NOT_ESTABLISHED`: nothing usable could be read, only a kernel flag that chronyd may not have set was, or
  the two disagreed. A disagreement is shown with both values.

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
- 42 of 54 criteria are NOT_EVALUATED; not evaluated is never a pass or a failure.
- 41 need a Full Audit (`sudo isedraf audit`), which this run was not: ISE-ACCOUNT-002, ...
- 1 not evaluated for the reason in its row: ISE-AUTH-001 (PLATFORM_SUPPORT_NOT_EVIDENCED).
```

A Full Audit runs on Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux 9; elsewhere
`sudo isedraf audit` is refused with exit 70, and those criteria stay NOT_EVALUATED. In the JSON
report the same data is under `native_results.not_evaluated` (from report schema 7; the current
schema is 9).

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

A baseline approved from 0.9 also tracks PAM, and sudo, the declared mounts and the declared audit
configuration when the approved run holds them. One it does not track is named with its status and
reason ("Not tracked by this baseline"); a later run that holds it changes nothing here. A baseline
approved by an earlier version keeps its four sections.

"What a baseline covers" lists each part of each area: whether the baseline tracks it, whether two runs are
compared on it, how many fields are compared or left out, and why. The workbook and the JSON report
(`baseline_coverage`) name every field.

## Comparison with an earlier run

"Changes since the previous run" compares two runs and needs no baseline. `sudo isedraf report`
reads the earlier Full Audit runs of the same host that the ledger confirms, at most 20: the newest one
for the comparison, the others for the history. One that does not verify is named and not used; the
report of the current run is not affected. A run marked `RUN_NOT_CARRIED` is in the store and was not
read for this report.

To compare with another earlier run, name it. `sudo isedraf list --all` shows the identifiers:

```sh
sudo isedraf report --html --since SDS-ID
```

The latest run is always the one reported. Two earlier Full Audit runs cannot be compared with each
other. When the named run is not an earlier run of this host, or does not verify, no report is made.

A finding that is in both runs has an extent: what it concerns now and what it concerned before. The extent
is measured for 13 of the 54 criteria, the ones that record a list of failing things.

| Word | Meaning |
|---|---|
| `UNCHANGED` | the same things as before |
| `WORSENED` | everything from before, and more |
| `IMPROVED` | some went away and none came; the finding still fails |
| `CHANGED` | some went away and others came, or it fails for another reason |
| `UNKNOWN` | the evidence of the two runs does not allow an answer |
| `NOT_MEASURED` | this criterion records no list of failing things |

The first page names the finding to look at first and every finding that worsened. Without an earlier run
it says that nothing was compared, which is not the same as nothing worsened.

The things are compared, not their number. For sudo they are declarations: how many people can use one
is not said. An extent changes no result and no exit code.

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

## Pages and reading levels

The report has nine pages: Overview, Host Profile, Security Assessment, Audit & Visibility,
Baseline & Changes, Frameworks, Administrator, Technical & Evidence and Knowledge Centre. The
Markdown and JSON reports carry the same pages and content as the HTML report.

The Overview opens with the host, its platform and the audit mode. It says how many criteria were
evaluated and, beside it, whether the evidence was collected completely; the two are never one word.
Separate tiles show criterion results, evidence collection, audit evidence by level, the recording of
security events, evidence integrity, the approved baseline, the comparison with an earlier run, the number of frameworks and
references shown, and the items that need attention. A part this report does not hold reads "not
available in this report".

"What needs attention" keeps three groups apart: failed criteria and manual reviews; operational
observations, which never change a result or a severity; and collection limits. Each line says what to
check next. A count that could not be made reads "not established", never 0. "Suggested next steps" follow from those counts. No score,
percentage or saving is computed; every figure is labelled OBSERVED, DERIVED or UNKNOWN.

"What was verified" shows two checks apart: the stored evidence with its ledger, and the one
evaluation the report shows. The words are VERIFIED, DOES_NOT_VERIFY and NOT_VERIFIED; PASS is used
only for a criterion. When a check fails, every page and every printed sheet says so. `isedraf
verify` checks the store and not the stored evaluations.

Each file has its own Report ID. The content digest is the same in the HTML, Markdown and JSON made
from one run with the same profile, so it shows that three files are one report. The Host
Profile page lists the host's inventory by category, each value with the method that observed it.

In the HTML report the left menu shows one page at a time (in browsers with CSS `:has()`
support; older browsers show the pages one after another). The reading-level switch in the menu
selects what is shown. When the page on screen is not part of the chosen level, the Overview is shown:

| Level | Shows |
|---|---|
| Management | the Overview without its technical tables, results by area, and the baseline comparison |
| Administrator | every page except Frameworks and Technical & Evidence, with every guidance card |
| Auditor | everything (the default) |

A reading level changes what is shown and printed. It is not access control and it removes nothing:
the file holds the whole report at every level.

## Exported and imported reports

In an exported report VERIFIED is about the original: it was verified before the export, and the copy
cannot be verified. The JSON report keeps the plain word. Every printed sheet of a sanitized, restricted
or imported report has a header that says so, apart from the header of a failed check.

## Tables for a spreadsheet

`isedraf report --csv` writes one row per native criterion with its result and reason. Every row
names the run and whether its stored evidence verified. A cell that a spreadsheet would run as a
formula starts with an apostrophe. A run without an evaluation gives a table without rows, and the
command says so.

## Workbook

`isedraf report --xlsx` writes the whole report as a workbook of nine sheets: overview, host profile,
security, audit, history and changes, frameworks, gaps, actions and evidence. It holds the values of
the JSON report and gives no score. A value the report does not have reads "not in this report".
Every cell is text: the workbook has no formula, macro or external link. A value too long for one
cell continues in the next row and says so. A workbook is binary, so it is saved or redirected and
never shown in a terminal.

Four workbooks of 0.9.0-rc1 were opened in LibreOffice Calc and exported to PDF, each with its nine sheets.
Microsoft Excel was not tested. The print layout of the sheets is not prepared for paper.

`05_Frameworks` holds the installed packs, the items of the packs shown and their overlap.
`06_GAP_Analysis` holds what is missing: areas, criteria, inventory and evidence not collected, and the
gaps of the framework items. Both start with a summary whose lines lead to the rows they count. The counts
are separate things and are never added together.

A Full Audit report becomes a workbook in two steps, both as your own user. The second step reads
only the saved file; it needs no root and is refused under sudo:

```sh
(umask 077; sudo isedraf report --json > report.json)
(umask 077; isedraf report --xlsx --from-json report.json > report.xlsx)
```

With `sudo isedraf report --json --framework all` as the first step, the workbook also holds the items
of every installed framework pack.

The saved file must be a complete JSON report of a version this ISEDRAF reads, at most 32 MiB, with
the content digest it states. Anything else is refused with a named reason. The digest finds damage
and edits; it is not a signature. The workbook holds host names, account names and addresses, as the
report does: its last sheet lists which fields can hold personal data.

## Framework views

The Frameworks page can relate the native results to the items of a framework. It needs a framework
pack; `isedraf explain --frameworks` lists the installed ones. A pack is added only after its rights
are reviewed. `isedraf report --framework ID` adds its view and `isedraf explain --framework ID
ITEM` explains one item. With `--csv` the table then holds the framework items.

`isedraf explain --frameworks` lists the installed packs: the kind, version and review status of each,
and why one was refused. The Frameworks page shows the same list, which views were asked for, and the
commands that show one. The root route names only the packs it shows.

A `CONTENT` pack describes, in ISEDRAF's own words, what an item asks of one host. A `REFERENCE_ONLY`
pack holds identifiers, native criteria and ISEDRAF's own reasoning, and nothing of the framework's
text. `PROPOSED` means that its references were not reviewed yet.

With one or more views the page adds two tables. The first starts from a native criterion or audited
area and names the references of each pack that rest on it, and those that share the same evidence. The
second lists the gaps among the items the packs name; it says nothing about the rest of a framework.
`isedraf explain CRITERION` lists the references of the installed packs that name a criterion.

For each item the view shows what the pack can show, and beside it what this run found. An item
without native evidence is a gap, not a failure. No item has a result, score or percentage of its
own, and the view is not an assessment of an organization. The native report is the same with and
without a pack.

Under sudo the forms are fixed: `sudo isedraf report` with `--html`, `--csv` or `--json`, followed by
`--framework all`, shows every installed pack beside the last Full Audit run.
A single pack cannot be named there, and another order of the options is refused with exit 70. While
no pack is installed, all three exit 64 and render nothing.

## A report without names

```sh
(umask 077; sudo isedraf report --html --sanitized > report-sanitized.html)
```

`--html` and `--json` can end with `--sanitized`, also after `--framework all` and `--since SDS-ID`. Names
of accounts and hosts, addresses, paths and other personal values are replaced by pseudonyms. The
evidence is verified first; then every format is searched for what was replaced, and only then is the
report written. If a value it knows is left, nothing is written and the exit code is 64. The copy cannot be
verified and says so. For your own runs use `isedraf export`.

Sanitization replaces identified private values. Some filenames composed entirely of recognized system or
product vocabulary may remain visible, for example `50-isedraf-lab.rules`. Review sanitized reports before
sharing them externally.

## Administrator guidance

The Administrator page groups the items that need attention by category, with one card per item; what
applies to every item of a group is said once. Cards of results and changes start open, the others
folded.

A card says what was observed, why it matters, what the criterion expects (only beside a FAIL or
MANUAL_REVIEW), the supporting evidence, what is uncertain, which file or service is
involved, which read-only commands help to investigate, what to check before any change, how to
check afterwards, the limits and possible operational impact, and a suggested role. Guidance is
advice: ISEDRAF applies nothing. The commands are fixed templates to be run by an authorised
administrator; values observed on the host are shown beside them and are never part of a command.
An item without written guidance says `NOT_AVAILABLE`.

## Printing per audience

Open the HTML report in a browser, choose the reading level, then print (or print to PDF). The menu is
left out, and sheets are numbered in browsers that support CSS page margins.

At the Management level the print is a short report of three or four A4 sheets, not the pages on screen:

1. who and what was assessed, the finding to look at first, what worsened, the main figures;
2. changes since the earlier run and the baseline, audit visibility and what the host records;
3. the counts of each framework, what this run did not establish, what was verified;
4. one row for each failed criterion with a suggested role, the first next step and what became of the
   finding since the earlier run; then the suggested next steps.

The fourth part follows the third on one sheet when both fit. Long lists are cut to fit. A cut list says
how many rows are left out and which page has them all; a cut text ends with "(cut)". The pages are
in the same HTML file, at the Administrator or Auditor level. The Markdown, JSON, CSV and workbook
forms do not have this short report.

At the Administrator and Auditor levels the cover is on its own sheet, each page starts a new sheet, and
there is no limit of pages. Two repetitions are not printed: the "five answers" cards of the Overview,
whose rows are in the cards of the work list, and a note under a framework pack that the same page
already printed with the same words. Both stay on screen. Every state is a word, so a print without colours or
backgrounds stays readable. Fold-outs ("Show the detail") are printed open by browsers that
support the CSS `::details-content` pseudo-element; in other browsers, open them before printing.

## Adding assessor details

`--profile <file>` adds declared details, such as who prepared the report and for whom,
from a small JSON file. They are shown as declared, not verified: the report is not signed.
Keeping them in a file keeps personal details out of shell history. The organization and
customer also appear in the Overview header.

```sh
isedraf report --html --profile assessment.json > report.html
```

`logo` adds your organization's logo to the Overview and the printed cover. It names a PNG file under
64 KiB, relative to the profile file, for example `"logo": "example-logo.png"`. The file must be a
regular file, not a symbolic link. Text and other metadata inside the image are not copied into the
report. A logo that cannot be used is an error, and no report is written.

Every field is optional; an unknown field is refused, and so is a file that is not a JSON
object:

```json
{
  "prepared_by": "A. Assessor",
  "role": "Security assessor",
  "organization": "Example Assessor Ltd",
  "email": "assessor@example.invalid",
  "customer": "Example Customer",
  "engagement": "Annual host review",
  "reference": "2026/017",
  "report_title": "Host assurance report",
  "notes": "Standard Audit of one host."
}
```

`--profile` is refused under `sudo`: render a Full Audit report through your own shell as shown
above, without assessor details.

## References

Normative sources, for readers who need them: reports render committed evidence only
(OUT-013, D-115); run modes and the report line (AUTH-009); the read-only Full Audit report
(AUTH-032). How the statuses are
defined: [Evidence model](EVIDENCE_MODEL.md).
