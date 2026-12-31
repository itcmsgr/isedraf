<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Report gallery

Real screens of the HTML report of ISEDRAF `0.10.0`. The data is synthetic: an invented server,
`web01.example.test`, audited once a week for four weeks. No real host, person or company is shown. Nothing
in a picture was drawn or changed by hand. Select a picture to open it at full size.

One HTML file holds everything below. A switch in its menu chooses the reading level; it hides pages, it
never changes a result.

| You are | Start with | Then |
|---|---|---|
| in management | [Management Overview](#management-overview) | [What was resolved](#what-was-resolved) |
| a system administrator | [Administrator work list](#administrator-work-list) | [Baseline and Changes](#baseline-and-changes) |
| an auditor or security professional | [Technical Evidence](#technical-evidence) | [Audit and Visibility](#audit-and-visibility), [Framework mappings](#framework-mappings-draft) |

## Management

### Management Overview

[![Management Overview of week 2: 54 of 54 criteria evaluated, evidence collection PARTIAL, the finding to look at first, five findings the earlier run did not have, and cards for results, evidence collection, audit evidence and the recording of security events, which says REVIEW REQUIRED.](assets/gallery/management-overview.png)](assets/gallery/management-overview.png)

**What needs attention?** Week 2. What was evaluated and what was not, which kinds of event the host does not record, the finding to look at first, and the findings that are new since the week before. There is no score.

### What was resolved

[![Comparison of week 3 with week 2: an account removed, two changes of the /tmp mount, three parts whose coverage was lost, and the statement that lost audit records could not be measured.](assets/gallery/what-was-resolved.png)](assets/gallery/what-was-resolved.png)

**What improved, and what could no longer be read?** Week 3. Findings went from FAIL to PASS. The same page also says which evidence could no longer be read: lost coverage is never shown as an improvement or as something removed.

## System administrator

### Administrator work list

[![Administrator work list of week 2: eight failed criteria, what applies to all of them, and for the first one what was observed, why it matters, which evidence supports it and what remains unknown.](assets/gallery/administrator-work-list.png)](assets/gallery/administrator-work-list.png)

**What should I check first?** Week 2. Each item says what was observed, why it matters, what supports it, what remains unknown and how to verify afterwards. ISEDRAF applies nothing.

### Baseline and Changes

[![Changes of week 2 since week 1: nine host changes, among them a new account, root login and password login over SSH changed from no to yes, and a wider sudo rule, each with its value before and now.](assets/gallery/baseline-and-changes.png)](assets/gallery/baseline-and-changes.png)

**What changed?** Week 2. The changes since the previous run, with the value before and now. Changes of the host and changes of what could be read are counted apart.

## Auditor and security professional

### Security Assessment

[![Security Assessment of week 2: a table of nine areas with the number of criteria, PASS, FAIL, MANUAL_REVIEW, NOT_APPLICABLE and NOT_EVALUATED, and the start of the list of native criteria.](assets/gallery/security-assessment.png)](assets/gallery/security-assessment.png)

**What was checked, and with what result?** Week 2. Results by area, then one row for each criterion with its reason. A result covers only the evidence its criterion names.

### Audit and Visibility

[![Audit and Visibility of week 4: the declared, active, observed and operational levels of the audit subsystem, the log window, 98 records counted, and what is recorded about authentication.](assets/gallery/audit-and-visibility.png)](assets/gallery/audit-and-visibility.png)

**What did the audit record?** Week 4. What the host is set to record, what the kernel holds and what the log shows, kept apart.

### Technical Evidence

[![Technical Evidence of week 4: snapshot identifier, manifest, state and ledger hashes, the fixed privileged operations that read the sources, and the result of the independent verification.](assets/gallery/technical-evidence.png)](assets/gallery/technical-evidence.png)

**Where did the result come from?** Week 4. The identifiers and hashes of the run, how each source was read, and what was verified again. The hashes show consistency with the local store; a local root user can change that store.

### Knowledge Centre

[![Knowledge Centre: reading paths for management, administrator and auditor, the meaning of OBSERVED, DERIVED and UNKNOWN figures, and how to read the administrator guidance.](assets/gallery/knowledge-centre.png)](assets/gallery/knowledge-centre.png)

**What do the words mean?** The meaning of the words and figures, inside the report, so that it can be read without a network connection.

### Framework mappings (DRAFT)

[![DRAFT framework mappings: eight packs with their mapping version 0.2 (draft) and review status, under a notice that this is a view of the evidence of one host and not an assessment of the organization.](assets/gallery/frameworks-draft.png)](assets/gallery/frameworks-draft.png)

**Which control numbers does a result touch?** **DRAFT.** Control numbers and links to native criteria, for discussion. No publisher and no second person reviewed the mappings. They hold no protected text and are not a statement of compliance.

## Open a report yourself

Each release carries a [sample report](REPORT_GUIDE.md#sample-reports) of another invented host, as HTML,
workbook, CSV, JSON and Markdown. The [Report guide](REPORT_GUIDE.md) explains every part.
