# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The Knowledge Centre of a report: articles that explain, held once, referenced by id.
# Implements: D-77, SCOPE-063
#
# The report model carries only article identifiers (help_refs); the words are here, so an
# explanation is written once and every page that needs it points to it. A criterion's own
# article is `isedraf explain <criterion>` (D-77), which this page names and never restates.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Knowledge Centre articles: (id, title, paragraphs), in the order the page shows them."""

ARTICLES = (
    ("reading-paths", "Reading paths", (
        "Management: Overview, then Security Assessment, then Baseline & Changes.",
        "Administrator: Overview, then Administrator, then Security Assessment, then Audit & "
        "Visibility, then Baseline & Changes and Host Profile.",
        "Auditor: Technical & Evidence, then Audit & Visibility, then Frameworks, then this "
        "Knowledge Centre.",
        "The HTML report has one reading-level switch (Management, Administrator, Auditor). It "
        "shows the pages and guidance parts of that level, and a printout follows it. Every "
        "level reads the same model: a level hides nothing from the JSON or Markdown report.",
        "A reading level is not a protected copy: the file holds the names, addresses and "
        "evidence of every level. To give a report to someone outside, make a sanitized package "
        "with isedraf export.",
    )),
    ("figure-kinds", "Figure kinds", (
        "No score, percentage or saving is computed in this report.",
        "OBSERVED: a number recorded from the host or from the run's own records "
        "(state, observation or provenance fields).",
        "DERIVED: a count or comparison made from observed values by the evaluation or by "
        "this report; it adds no observation.",
        "UNKNOWN: a number that could not be established. It is never shown as zero.",
    )),
    ("guidance", "Administrator guidance", (
        "Each work-list item carries guidance written once per criterion, audited area, "
        "item kind and acquisition outcome in the ISEDRAF knowledge base. Guidance is advice, "
        "kept apart from the observed findings; ISEDRAF applies nothing and never states that "
        "a change is safe.",
        "What is uncertain lists the unknowns behind a result: the sources that were not "
        "observed completely, with their recorded reasons.",
        "Investigation commands are fixed, read-only templates, to be run by an authorised "
        "administrator. Values observed on this host are shown beside them and are never part "
        "of a command.",
        "The suggested role is advisory. Who acts is decided by the organization.",
        "Where the knowledge base holds no guidance for an item, the item says "
        "NOT_AVAILABLE and names what is missing; nothing is invented in its place.",
    )),
    ("commands", "Investigation commands", (
        "Every command a guidance card names, once, with what it shows. Each is read-only; "
        "those marked ADMINISTRATOR need an authorised administrator.",
    )),
    ("evidence-states", "Collection states", (
        "COLLECTED: the source was read completely by the identity that ran the audit.",
        "PARTIAL: some of the source was read; what was not read is named with its reason.",
        "NOT_TESTED: the source was not observed. NOT_TESTED means not observed - never passed.",
        "ERROR: a present source or tool failed; the reason is recorded.",
        "A collection state says what was observed. It is never a criterion result.",
    )),
    ("result-states", "Criterion results", (
        "PASS and FAIL: the result of one ISEDRAF criterion over the evidence it names, and only "
        "that; neither is a statement about the whole host.",
        "MANUAL_REVIEW: the evidence was collected and a person has to read it.",
        "NOT_APPLICABLE: the criterion does not apply to this host, for the reason recorded.",
        "NOT_EVALUATED: the evidence did not establish the facts; not evaluated is never a pass "
        "or a failure.",
    )),
    ("privilege-levels", "Collection levels", (
        "UNPRIVILEGED (Standard Audit): the audit ran as the invoking user. Facts that need "
        "elevated access are NOT_TESTED.",
        "FULL_AUDIT: the audit ran through the fixed privileged operations of a Full Audit.",
        "DEV: a development run; never production evidence.",
    )),
    ("audit-levels", "Audit and visibility levels", (
        "Declared: what the configuration says. Active: what the kernel holds. Observed: what "
        "was seen recorded in the observation window. Operational health: whether recording is "
        "keeping up.",
        "An observed record shows that at least one event of a class was recorded; it never "
        "shows that every event of that class is recorded.",
        "A level that was not collected is NOT_TESTED, with its reason, and is never read as "
        "recording being absent.",
    )),
    ("baseline-and-changes", "Baseline and changes", (
        "Approved means accepted, not secure. A comparison is made only against the approved "
        "baseline in force when the run was evaluated.",
        "CHANGED: the section's recorded state differs from the approved one; it needs review "
        "and is never a regression or an improvement by itself.",
        "CANNOT_BE_REASSESSED: one side was not collected or not comparable; it is never "
        "removed and never resolved.",
    )),
    ("frameworks", "Framework view rules", (
        "A framework view relates native results to the items of one framework. It never "
        "states that a host or an organization meets that framework, and an item no native "
        "criterion bears on is shown as a gap.",
        "A REFERENCE_ONLY pack holds identifiers and ISEDRAF's own reasoning, nothing of the "
        "framework's text. PROPOSED means that its references were not reviewed yet.",
    )),
    ("validity-states", "Work-list validity", (
        "OBSERVED: the item rests on a recorded result.",
        "NEEDS_INVESTIGATION: the item rests on evidence that is incomplete, not evaluated, "
        "changed or for a person to read.",
        "Guidance is illustrative. ISEDRAF applies nothing and confirms no change.",
    )),
    ("criterion-articles", "Criterion articles", (
        "`isedraf explain <criterion>` explains each native criterion: what it reads, how its "
        "result is reached, and what a result does not establish.",
    )),
    ("personal-data", "Personal data in this report", (
        "This report can name hosts, user accounts, home directories, network addresses and "
        "the people in the assessment details. The JSON model lists every such field in "
        "personal_data, so that a shared copy can replace them.",
    )),
)

# Which article explains which v2 block.
BLOCK_ARTICLES = (("scope", "privilege-levels"), ("posture", "result-states"),
                  ("criteria", "result-states"), ("audit_visibility", "audit-levels"),
                  ("recording", "audit-levels"),
                  ("changes", "baseline-and-changes"), ("frameworks", "frameworks"),
                  ("worklist", "validity-states"), ("evidence", "evidence-states"),
                  ("guidance_commands", "commands"), ("figures", "figure-kinds"),
                  ("host_profile", "evidence-states"),
                  ("personal_data", "personal-data"))


def article(article_id):
    """(title, paragraphs) of an article; KeyError for an unknown id."""
    for aid, title, text in ARTICLES:
        if aid == article_id:
            return title, text
    raise KeyError(article_id)
