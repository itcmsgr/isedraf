<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.8: report model v2, design

Status: IMPLEMENTED on the v0.8 report lane (owner GO 2026-12-20); extended by ISR-TASK-005 (guidance,
figure kinds, Host Profile, reading levels) within schema 9, which was never released (owner
decision). The model is a
**freeze candidate**: whether it is frozen, and from which release, is decided by the owner.
Implements: SCOPE-063, SCOPE-045, NORM-034, REC-005, OUT-013, OUT-020, OUT-022, D-112, D-117, D-129

## 1. What changes

The report model (`lib/isedraf/report/model.py`) keeps every block of schema 8 with the same name and
value. Schema 9 adds the v2 blocks, derived from those blocks by `lib/isedraf/report/views.py`, and
`personal_data` (`lib/isedraf/report/personal.py`). A consumer that reads schema 8 keys reads the
same values from a schema 9 model; `tests/test_report_model_v2.py` compares them with the schema 8
sample kept in `test-vectors/report-v2/v1/sample-model-schema8.json`.

| Block | Holds | Owns its values? |
| --- | --- | --- |
| `pages` | the nine pages and, per page, the sections and reading levels in reading order | layout only |
| `scope` | privilege level, unprivileged and development flags, route, collection method | yes |
| `posture` | the counts of the run summary: results, findings, areas, change rows, problems | counts only |
| `priorities` | the items of the work list ranked first | references |
| `criteria` | the criteria grouped by area, with result counts | counts; results by reference |
| `audit_visibility` | the four recording levels, `NOT_TESTED` with its reason until an audit-subsystem section is presented | status and reason |
| `changes` | each baseline change row with its category | category; row by reference |
| `frameworks` | no framework view: `NOT_SHOWN`, empty packs (D-112) | status and reason |
| `worklist` | every item an administrator has to look at, with kind, validity and guidance | kind, validity, guidance |
| `evidence` | the areas in report order, the network entries shown | references |
| `help_refs` | which Knowledge Centre article explains which block or criterion | article ids |
| `personal_data` | the path of every field that can carry a personal or host identifier | the schema |
| `guidance_commands` | the investigation commands the work list names, with what each shows | command text |
| `host_profile` | the Host Profile items, each by reference to its value, method and status | references |
| `figures` | the field class and figure kind of every number of the model | the rules |
| `report_identity` | the content digest, equal in every format of one report; it covers the model without this block, `report.report_id` and `report.generated_at` | the digest |

## 2. One owner per figure

A v2 block refers to a value another block owns by a dotted path into the model
(`native_results.results.3`, `audit_sections.pam`), resolved by `views.resolve`. It never copies the
value. `tests/test_report_model_v2.py` fails when a v2 block holds a string that another block holds,
other than a reference, an article id or a status word, and when a reference does not resolve.

Evidence invariants kept in the builder (CLAUDE.md §3):

- an unknown count is `null`, never `0`: a run without an evaluation has no result counts;
- collection status and criterion result stay separate fields; `NOT_TESTED`, `ERROR`, `PARTIAL` and
  `NOT_EVALUATED` never become `PASS`, `FAIL` or a removal;
- a work-list item rests on a `FAIL` (`OBSERVED`) or on evidence that is incomplete, not evaluated,
  changed or for a person to read (`NEEDS_INVESTIGATION`); guidance names `isedraf explain`, and
  ISEDRAF applies nothing;
- `audit_visibility` and `frameworks` state what is not shown and why; neither is empty silence.

## 3. Calculations moved out of the renderers

Every count, selection and wording decision is made once, in the builder. The renderers format.

| Was in | Calculation | Now in |
| --- | --- | --- |
| `run_summary.py` | result counts, always-shown results, Full Audit count | `posture.results` |
| `run_summary.py` | findings filter, first four named, remainder | `posture.findings` |
| `run_summary.py` | areas counted and grouped by status | `posture.areas` |
| `run_summary.py` | change rows by primitive; evaluation that does not verify | `posture.changes` |
| `run_summary.py` | verification problem count | `posture.verification` |
| `run_summary.py` | route words | `scope.route` |
| `render.to_html` | privilege level, unprivileged and development notes | `scope` |
| both renderers | order of the audited areas | `evidence.areas` |
| `render.to_markdown` | network entries shown (loopback dropped) | `evidence.network` |

Unit formatting (GiB, GB, per cent, milliseconds) stays in the renderer: the model holds no floats
(NORM-034).

Prose composed from a reason that another part wrote (a collector reason, a section reason, a
note) is ended, joined or bracketed only through `lib/isedraf/shared/text.py`: `sentence` ends it
once, `clause` drops its closing stop before a separator or bracket, `join`, `join_sentence` and
`sentences` put several reasons together. No other place adds a stop or a `; ` after such a
reason, and a reason states what happened to its source, never a bare path (D7). The
report and terminal outputs never print `..`, `.;`, `;.`, `;;`, `,.`, `.,`, `.).` or a stop,
semicolon or comma after a blank, outside code and literal evidence values;
`tests/test_report_pages.py` checks this over every format and terminal view of an incomplete
run (v0.8 merge, D2 and D6).

## 4. Pages and formats

`lib/isedraf/report/layout.py` turns the model into one format-neutral document: pages, sections,
and blocks (tables, paragraphs, lists). `render.to_markdown` and `render.to_html` write that document
and nothing else, so the two formats carry the same sections, in the order of `pages`, with the same
rows. JSON is the model itself.

1. Overview: at a glance (host, platform, mode, notices, tiles, two bars, no-score statement), what
   needs attention, priorities, suggested next steps, coverage limits, what was verified, run summary,
   assessment, report and target. The printed cover is composed from the same values.
2. Host Profile: the inventory summary by category, each value with its kind and source, then the
   detailed platform, compute, storage, network, time and completeness sections as fold-outs.
3. Security Assessment: results by area, native criteria, maximum password age.
4. Audit & Visibility: audit subsystem, incomplete areas and Full Audit coverage, evidence limitations.
5. Baseline & Changes: the comparison, with each change's category and state hashes.
6. Frameworks: no framework view in this model (D-112).
7. Administrator: the work list, grouped by `worklist.categories`, one guidance card per item.
8. Technical & Evidence: evidence, audit sections, each area's facts (fold-outs), limitations.
9. Knowledge Centre: reading paths and the meaning of every state word, figure kind, guidance part
   and investigation command used.

The HTML page has a left menu of plain anchors, no script, no external resource, and every value
escaped (OUT-013, D-117). Printing hides the menu, keeps the cover on its own sheet, and starts each
page on a new sheet. Everything interactive is CSS (report UX contract s7): with `:has()` support
one page shows at a time and a menu link or any link into a page shows that page (`:target`); without
it the pages read as one document. The reading-level switch is three radio inputs (`:checked`):
Management, Administrator, Auditor; each page, section and guidance part carries the levels of
`pages.order.*.levels`, `pages.order.*.sections.*.levels` and `pages.guidance_levels`, and printing
follows the selected level. When the named page is not for the level, a `:has()` rule shows the Overview
Fold-outs
are `<details>`. Dark mode (`prefers-color-scheme`) reuses the report's existing colour values; no new
colour is introduced (owner, 2026-12-22), and `tests/test_report_guidance.py` fails on any colour
outside that palette.

**Logos** (RUX-10, RUX-11; owner, 2026-12-22). The one `data:` form allowed is an `<img>` holding a PNG
under 64 KiB that `lib/isedraf/report/logo.py` checked: whole, CRC-correct, bounded in pixels, with every
ancillary chunk dropped. The menu carries the ISEDRAF logo, the printed cover the header rendition, and
`assessment.logo` (`png_base64`, `sha256`) the organization's, tagged `ORGANIZATION` in
`personal_data`. The self-containment test verifies and removes exactly that form, then applies its
earlier assertions to the rest of the page.

## 4a. Guidance, figure kinds and the Host Profile (v0.8, ISR-TASK-005)

**Guidance** (contract s4, s8). Every `worklist.items.*` has a `guidance` object composed once by
`lib/isedraf/report/guidance.py` from the knowledge base `lib/isedraf/report/guidance.json`
(strict JSON, installed with the package). The base holds the words once per criterion, audited
section, work-list kind and acquisition outcome (the manifest's `access_outcome`, never a parsed
reason). Parts: `problem`, `reasoning` (with `reasoning_ref` to the recorded reason), `uncertain`
(references to the evidence limitations behind the item), `related`, `investigation.commands`
(ids of fixed read-only commands; their text is in `guidance_commands`) and
`investigation.host_values` (references to host values, never placed in a command),
`action_prerequisites` (with the criterion record's `remediation_guidance` beside an observed FAIL
or a MANUAL_REVIEW), `verification`, `limits_impact`, `suggested_role` (fixed vocabulary,
advisory). An item without a base entry is `NOT_AVAILABLE` with `missing` naming the entry; no part
is filled in. A Full Audit run is never told to run a Full Audit.

**Figure kinds** (RUX-12). `figures.rules` gives every number of the model a field class
(`SCOPE-045`: STATE, OBSERVATION, DERIVED, PROVENANCE, or LAYOUT for page numbers and the report's
own schema versions) and so a kind: OBSERVED, DERIVED, or UNKNOWN when the number could not be
established. `views.figure_kind` is the lookup the renderers use; the Overview states that no score,
percentage or saving is computed.

**Host Profile** (contract s3). `host_profile.categories.*.items.*` refers to the inventory value,
to the method of the subdomain that observed it and to its collection status. Nothing new is
collected.

Output changes from schema 8, in both formats: the content is reorganized into the pages (eight, nine from ISR-TASK-005); the
HTML now carries what only the Markdown carried (FQDN, hashes, ledger record, inventory, platform,
the before and after state hash of a changed section) and the Markdown what only the HTML carried
(each area's facts, run id, run creation time). Verification reads `VERIFIED`, `DOES_NOT_VERIFY` or
`NOT_VERIFIED` in both; `PASS` and `FAIL` are criterion results only (owner, 2026-12-22).

## 5. Personal data

`personal_data.fields` lists, by path pattern and class (`HOSTNAME`, `FQDN`, `HOST_CORRELATOR`,
`USER_NAME`, `HOME_PATH`, `EMAIL`, `PERSON_NAME`, `ORGANIZATION`, `NETWORK_ADDRESS`, `FREE_TEXT`), every
field that can carry such a value (OUT-020, OUT-022). A sanitized export replaces the fields it lists
and needs no heuristic. A test plants identifiers in a run and fails if any reaches an untagged field.

## 6. Golden vectors

`scripts/vectors/report_v2.py` renders the sample run's v2 model as
`test-vectors/report-v2/v1/sample.{json,md,html}`, with the release version pinned.
`tests/test_report_pages.py` checks that they reproduce byte for byte, that every section has the
same rows in Markdown and HTML, that the section order of both is the order of `pages`, that the
Overview figures are the `posture` counts, and that the HTML has no script, no external URL and no
menu link without its target.

`tests/report_scenarios.py` builds synthetic scenarios S01 to S15, and
`tests/test_report_scenarios.py` checks them; `scripts/ci/report_browser_check.py` opens them in a real
browser. What the model still lacks is in [V0_8_REPORT_MODEL_GAP_MATRIX.md](V0_8_REPORT_MODEL_GAP_MATRIX.md).

## 7. Freeze candidate

Proposed for freezing: the block names of section 1, the reference form (dotted path), the page
ids and their order, the `personal_data` classes, and the rule that a v2 block owns no copied value.
Not proposed: section headings and wording, which stay with the renderers; the content of
`audit_visibility` and `frameworks`, which later lanes fill.
