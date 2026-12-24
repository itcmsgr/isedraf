<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.8: report model gap matrix

Status: IMPLEMENTED. The owner approved the freeze of section 3 on 2026-12-22.
Implements: NORM-034, SCOPE-045, OUT-013, D-112

Schema 9 was never released, so an added key breaks no released reader; every schema 8 key keeps its
value (`tests/test_report_model_v2.py`). "Renderer" means layout, wording or style only.

## 1. Presentation requirements

| Requirement | Field or source | Missing before | Change made | Test |
| --- | --- | --- | --- | --- |
| Separate attention categories | `worklist.categories` | counts per category; unknown apart from zero | model: added | `test_the_categories_hold_every_item_once`, `test_unknown_counts_are_never_zero` |
| Evaluation coverage | `posture.results.evaluated` | the count | model: added | `test_coverage_is_stated_from_the_counts` |
| Evidence and evaluation verification apart | `posture.verification` | `evidence_state`, `evaluation_state` | model: added; checks unchanged | `test_integrity_words_are_not_results` |
| Expected state | `criteria.items.*.expected` | the PASS rule beside FAIL and MANUAL_REVIEW | model: added | `test_an_expected_state_is_shown_only_beside_a_result_that_did_not_meet_it` |
| Same report in three formats | `report_identity.content_digest` | the digest was computed and not carried | model: added | `test_the_digest_links_the_formats_and_not_two_reports` |
| Three different reading levels | `pages.order.*.sections.*.levels` | levels per section | model: added | `ReadingLevels`, browser check |
| Overview, menu, cards, dark mode | existing blocks | none | renderer | `tests/test_report_pages.py`, browser check |
| Printed cover, page numbers | existing blocks | none | renderer | browser check (PDF) |
| Organization identity and logo | `assessment` | none | renderer | S14, `tests/test_report_logo.py` |

## 2. Planned capabilities

| Requirement | Model today | Gap | Proposal | Compatibility | When |
| --- | --- | --- | --- | --- | --- |
| Search | every value is text in the page | the browser's own search finds only the page on screen | none in the model. A search field needs a script, which is excluded | none | not planned |
| Filtering | `kind`, `validity`, `categories` | none | renderer: CSS switches per category | none | RUX backlog |
| Offline collection | `scope.collection_method` has one value | a second method, and who transferred the evidence | add values and a transfer record with the lane that collects offline | additive | offline lane |
| Import and export | content digest, `personal_data` paths | source report and redaction record of an imported or sanitized copy | add one block with that lane | additive | import/export lane |
| Comparison of two runs | `baseline_comparison`, baseline only | no run-to-run comparison | separate block; the baseline block keeps its meaning | additive | comparison lane |
| Framework mapping | `frameworks.packs` holds the packs asked for (`report/frameworks.py`) | no pack is in the repository | `packs` is outside the freeze | none | a pack arrives after its rights review |
| Audit levels ACTIVE, OBSERVED, HEALTH | four levels, three always NOT_TESTED | none in the model | none | none | later collection |

## 3. Freeze scope

Frozen: block names, dotted references, page ids, category names, integrity words, and the
`personal_data` classes with the class of each field. `test-vectors/report-v2/frozen_names.json` holds
them and `tests/test_report_model_freeze.py` checks them. A later version may add a name; it may not
remove, rename or reclassify one. Not frozen: `frameworks.packs`, the section list of each page,
reading levels and all wording.

## 4. Known limits

- The current menu entry is marked by style only: without a script it cannot carry `aria-current`.
- A link to a page a level leaves out reads as plain text; from the keyboard it opens the Overview.
- When the stored evidence does not verify, every page and printed sheet warns first and the recorded
  results are still shown (owner decision, 2026-12-22).
- Browsers without CSS `:has()` show every page of the level in one document; without
  `::details-content` a closed fold-out is not printed.
- Scenarios S02 to S05 and S12 use invented results that each criterion can produce. They test the
  report, not a Full Audit.
