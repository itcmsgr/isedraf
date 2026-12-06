<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.8: the first framework mapping, design

Status: PLANNING. Approved by the owner on 2026-12-01 with the decisions in section 9: NIST CSF 2.0, Mode B,
first scope PR.AA and PR.PS. No mapping pack is distributed before its rights are recorded under OD-08.

## 1. What v0.8 is

v0.8 is the first framework release (D-129): **one explicitly chosen framework**, shown as a mapping over
the native results. The first framework is NIST CSF 2.0 in **Mode B** (D-112): an open mapping whose reuse
rights are validated first. A framework may take more than one release, and v0.9 is a second
framework, scoped separately.

**The owner's direction (2026-12-01):**

- NIST CSF 2.0 as the first mapping, with its rights checked under OD-08 before any pack is distributed;
- the first version uses the native results that already exist, and shows the gaps plainly.

For example, PR.PS-04 stays `NO_NATIVE_EVIDENCE` until the pack can cite specific local evidence that logs are
generated on this host (section 5). Receipt and continuous monitoring at the organization's level always need
evidence of their own.

## 2. What binds the design

**D-112:**

- Mode A, the native report, always exists.
- B and C add information to A, and **neither may change A**: no collector, fact, native control,
  native result, evidence byte, `host_id`, snapshot, `manifest_hash` or ledger record.
- Mapping is not compliance. Whole-regime compliance is never inferred from one host.

**D-111:** the native catalogue comes first. An external framework is never the source of a control.

**D-63, the clean room:**

- no text, rules or mappings copied from CIS, ComplianceAsCode, OpenSCAP, Lynis or similar projects;
- the descriptions in a mapping are written independently.

**OD-08, the rights gate:**

- no mapping pack ships before its text rights are reviewed;
- the recommendation is identifiers plus independently written objectives only.

**D-65:**

- the mapping views belong to v0.8 (D-129);
- its earlier candidates (NIS2 Implementing Regulation 2024/2690, NIST SP 800-53, NIST IR 8477
  supportive relationships) were PROPOSED;
- the owner chose NIST CSF 2.0 first (2026-12-01); that choice is recorded in D-65 (section 9, A).

**The USER_SUPPLIED import question** (a framework the user brings) stays a separate design, with its
nine open questions. It is not part of v0.8 unless the owner moves it.

## 3. Rights first: OD-08 for NIST CSF 2.0

Before a pack is distributed, the record under OD-08 must answer, from the publisher's own terms:

- whether the subcategory **identifiers** (for example `PR.PS-04`) may be used and redistributed in a
  data file;
- whether the **titles and outcome texts** may be reproduced, or must be paraphrased or omitted;
- any **attribution** the publisher requires, and where it must appear: the pack, the report, the
  documentation;
- whether **derived works** (a mapping that relates the subcategories to ISE-* criteria) may be
  published under MPL-2.0, and under which conditions;
- **redistribution and attribution outside the United States** specifically: the publisher's terms
  distinguish US use from use elsewhere, and the record states which terms apply to a pack distributed
  worldwide.

**Who does what (owner decision B).** Engineering prepares the OD-08 record from the publisher's own
terms, and the owner approves the content that will be distributed. No answer is assumed here. Until the
owner approves, the pack is an **internal draft**, and carries only:

- the identifiers;
- ISEDRAF's own, independently written description of what each mapped subcategory asks of a single
  host.

That is OD-08's own recommendation. It is also Mode B (D-112): an open mapping whose reuse rights were
validated first.

## 4. The mapping model

**One mapping row** relates one framework subcategory to native evidence. Its fields:

- `framework`: identifier and version (`NIST-CSF`, `2.0`);
- `subcategory`: the identifier only (`PR.PS-04`);
- `host_scope`: ISEDRAF's own sentence on what the subcategory asks of a single host;
- `native`: the ISE-* criteria and native sections that give evidence for that host-level part;
- `relationship`, one of the values below. It describes **what this version of the pack can
  evidence**, not what a run found:
  - `SUPPORTS`: the native evidence bears on the host-level part;
  - `PARTIALLY_SUPPORTS`: it covers some of that part, and the row names the rest;
  - `NO_NATIVE_EVIDENCE`: nothing native bears on it yet, a gap.

  The vocabulary is ISEDRAF's own. It follows the idea of supportive relationships named in D-65's
  earlier candidate, NIST IR 8477, without its text.
- `out_of_host_scope`: the **specific part of this outcome** that needs evidence from outside the host,
  for example receipt by a collector or monitoring by the organization. It is written per row, not as a
  general list;
- `mapping_author: ISEDRAF`, `framework_source_origin: OPEN_AUTHORITY`, and the mapping's version and
  date.

**A view, computed for one run.** The framework view reads the committed evaluation and native sections
of that run only. For each mapped subcategory it shows:

- the relationship (what the pack version can evidence);
- **beside it, what was found in this run:** the native results the row rests on, each with its own
  result (PASS, FAIL, MANUAL_REVIEW, NOT_APPLICABLE, NOT_EVALUATED) and its evidence;
- the gap text and the `out_of_host_scope` text, unchanged.

The two never merge. `PARTIALLY_SUPPORTS` beside a native NOT_EVALUATED is an honest pair: the pack could
evidence part of the outcome, and this run did not collect what that part needs.

**No roll-up.** A subcategory gets no score, pass or "compliant" status of its own. A row with every
native result PASS still says only that those criteria passed on this host.

**The pack** is a data file in the repository:

- JSON;
- its version, mapping author, origin and rights record;
- hash-pinned in the release;
- checked by a gate: every referenced ISE-* exists, every row has a relationship and a host scope,
  no copied framework text beyond what the rights record allows, and an exact clean-room check.

It is installed with the package, **opt-in**, and identified by its version and digest wherever it is
shown. Only `isedraf report --framework` and `isedraf explain --framework` read it. It is never read by
collection or evaluation, which keeps Mode A unchanged.

## 5. The first content: what exists, and the gaps

The first pack maps only what the 14 native criteria and the existing sections can support. It shows
every other mapped subcategory as `NO_NATIVE_EVIDENCE`, rather than leaving it out.

- **Account and authentication** criteria (ISE-ACCOUNT-001 to 005, ISE-AUTH-001), sudo (ISE-PRIV-001,
  002) and SSH (ISE-SSH-001 to 005) bear on host-level identity, authentication and access protections.
  The rows are authored, and reviewed by the owner, once the rights record exists.
- **`/dev/shm nosuid`** (ISE-STORAGE-001) bears on host platform hardening.
- **PR.PS-04**, about log records being generated and made available for monitoring, in ISEDRAF's
  own words:
  - **Today, and also after the time section is added:** `NO_NATIVE_EVIDENCE` for the generation and
    availability of logs. A synchronized clock helps to relate two events, but by itself it shows no
    record was ever written.
  - **When it becomes `PARTIALLY_SUPPORTS`:** only when the pack can cite a specific local item of
    evidence, such as the current boot's journal with recorded entries, from the journal persistence
    batch (`V0_7X_TIME_SYNCHRONIZATION_DESIGN.md`, section 2.2).
  - **Its `out_of_host_scope`:** receipt by a SIEM or collector, and continuous monitoring by the
    organization, which always need external evidence (REC-004: remote forwarding success is never
    claimed).

**The scope of the first pack (owner decision C)** is the categories PR.AA and PR.PS:

- every subcategory of those two categories is shown, with `NO_NATIVE_EVIDENCE` where there is a gap,
  so the gaps are visible;
- every other category and function is listed once as **"out of scope of the first pack"**;
- `out_of_host_scope` is used only for the specific part of an outcome that needs evidence from outside
  the host.

## 6. The report

- **A separate part**, "Framework view: NIST CSF 2.0 (mapping version …)", after the native criteria
  and the baseline comparison, and only when a pack is installed and `--framework` is asked for. The
  native part is never changed or reordered.
- **Its header** states the rights record and the attribution, and says in so many words that this is
  a view of one host's evidence, not an assessment of the organization.
- **In JSON:** `framework_views`, one entry per pack, with the rows above. The report schema version
  rises.
- **`isedraf explain --framework NIST-CSF PR.PS-04`** prints the row. The namespace is required, which
  keeps `isedraf explain` with a bare identifier for native criteria only. The row shows:
  - the host scope;
  - the native criteria and sections;
  - what is out of host scope;
  - what the mapping does not establish.

## 7. What a mapping does not establish

- Compliance with NIST CSF 2.0, or with any part of it, by the host or the organization.
- That a subcategory is "met": only which native results bear on its host-level part, and their
  results.
- Anything outside the host: receipt, monitoring, governance, response.

## 8. Tests and acceptance

- **The pack gate:** the field checks of section 4, plus an injection for each (a missing relationship,
  an unknown ISE-*, copied text beyond the rights record).
- **A Mode A invariance test:** the same run evaluated with and without the pack has byte-identical
  native results, sections, manifest and ledger.
- **Report tests:** the framework part appears only when asked for, never alters the native part, and
  always carries the "not an assessment" header.
- **Lab:** the framework view on the four Full Audit platforms and one Standard Audit host. The view
  must equal the native results it cites.

## 9. Owner decisions (2026-12-01)

- **A and B. Framework and rights.**
  - NIST CSF 2.0 is the first framework, in **Mode B**, recorded in D-65 through an owner kit.
  - Engineering prepares the OD-08 record from the publisher's terms, covering redistribution,
    attribution and the terms for use outside the United States specifically.
  - The owner approves the content to be distributed. Until then the pack is an internal draft with
    identifiers and original wording.
- **C. Scope.** The categories PR.AA and PR.PS, with every gap visible. Every other category and
  function is "out of scope of the first pack". `out_of_host_scope` covers only the specific part of an
  outcome that needs evidence from outside the host.
- **D. Relationships.** `SUPPORTS`, `PARTIALLY_SUPPORTS` and `NO_NATIVE_EVIDENCE` are approved.
  - The relationship describes what the pack version can evidence.
  - What the specific run found is shown beside it.
  - So `PARTIALLY_SUPPORTS` and a native NOT_EVALUATED can stand together without misleading.
- **E. CLI.** `isedraf report --framework NIST-CSF` and `isedraf explain --framework NIST-CSF PR.PS-04`
  are approved. The explicit namespace keeps `explain` clean for native identifiers. The pack is
  opt-in, with a version and a digest.
- **F. USER_SUPPLIED import** stays in a separate design.
- **PR.PS-04** stays `NO_NATIVE_EVIDENCE` for log generation and availability, even after the time
  section (section 5).

## 10. Order

1. The D-65 owner kit (the choice of NIST CSF 2.0, Mode B).
2. The OD-08 rights record.
3. The pack format and its gate, with injections.
4. The first rows, reviewed by the owner.
5. The report part, JSON and `explain`.
6. The Mode A invariance test.
7. Lab acceptance.
8. The release candidate.

In parallel and independent of this order, the v0.7.x native batches proceed. A row moves to
`PARTIALLY_SUPPORTS` only when the pack can cite a specific local item of evidence for it.
