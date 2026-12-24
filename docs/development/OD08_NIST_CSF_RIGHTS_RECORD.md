<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# OD-08 rights record: NIST CSF 2.0 (draft for the owner)

Status: PLANNING. Prepared by engineering from the publisher's own pages (2026-12-01). The owner approved
the proposed decisions R-1 to R-5 on 2026-12-01; R-4 is done (section 2); R-3 is answered (section 4, 2026-12-20). It is
not legal advice and draws no legal conclusion; it records what the pages say.

## 1. Why this record exists

OD-08 is the rights gate: no mapping pack ships before its text rights are reviewed. The owner chose NIST
CSF 2.0 in Mode B for v0.8 (D-65 updated, D-112). The design is `V0_8_FRAMEWORK_MAPPING_DESIGN.md`,
section 3.

Until the owner approves the distributed content, the pack is an internal draft carrying identifiers and
ISEDRAF's own wording only (D-63).

The questions to answer, from the publisher's terms:

- whether the identifiers may be used and redistributed;
- whether titles and outcome texts may be reproduced;
- the attribution;
- derived works;
- redistribution outside the United States;
- endorsement.

## 2. What the publisher's pages say

Each statement below is quoted from the page named, as read on 2026-12-01, with the date the page shows.
Every statement was checked against the page's own text on 2026-12-01 (R-4).

**`https://www.nist.gov/open/license`** (Copyright, Fair Use, and Licensing Statements; "Updated November
5, 2026"). For the technical series:

- **In the United States:** "Works authored by NIST employees are not subject to Copyright protection
  within the United States."
- **Outside the United States:** "NIST data or other works may be subject to copyright protection in
  foreign countries"; "foreign rights are reserved".
- **Reprinting:** "the public is granted the non-exclusive, perpetual, paid-up, royalty-free, worldwide
  right to reprint works".
- **Credit line:** "Republished courtesy of the National Institute of Standards and Technology".

**`https://www.nist.gov/copyrights-disclaimers`** ("Updated June 2, 2026"):

- **Public information:** "With the exception of material marked as copyrighted, information presented on
  NIST sites are considered public information and may be distributed or copied."
- **Credits:** "Use of appropriate byline/photo/image credits is requested."
- **Endorsement:** a mention of commercial products "does not imply recommendation or endorsement by NIST".

**`https://www.nist.gov/cyberframework/faqs`** (CSF FAQ; "Created February 13, 2024, Updated August 13,
2026"):

- **In the United States:** "In general, publications created solely by NIST employees are not subject to
  United States Copyright protection."
- **Outside the United States:** "NIST publications are subject to copyright protection outside of the
  United States."
- **Permission:** "Permission to reprint or copy from them is therefore not required."
- **Recommended credit:** "Reprinted courtesy of the National Institute of Standards and Technology, U.S.
  Department of Commerce."
- **Endorsement:** "NIST does not offer certifications or endorsements of CSF-related products,
  implementations, or services."
- **Outside the United States (verified):** "Permission for reuse a NIST publication outside of the U.S.
  is often granted upon written request to the csf [at] nist.gov" (under "Do I need reprint permission
  to use material from a NIST publication?").
- **In the United States:** "The CSF and NIST publications are generally in the public domain and not
  subject to copyright in the U.S."
- **Translation and adaptation (verified):** "A translation is considered a direct, literal translation
  of the language of a version of the CSF." "In contrast, an adaptation is considered a version of the
  CSF that substantially references language and content but incorporates new, original content." "An
  adaptation can be in any language."
- **Correction to the draft:** the page does not say that adaptations follow a permission process. The
  permission process it names is for translations: "If you have developed a translation of the CSF,
  please reach out to cyberframework [at] nist.gov" for "the process for granting permission to use the
  CSF outside of the U.S."

**`https://www.nist.gov/cyberframework/informative-references`** ("Updated November 9, 2026"):

- informative references (mappings) "are developed by NIST and non-NIST entities";
- "the listing for non-NIST mappings in the catalog does not imply NIST endorsement";
- "NIST does not conduct correctness testing on non-NIST submitted mappings".

**`https://www.nist.gov/cyberframework/translations`** ("Updated August 25, 2026"):

- third-party translations carry a credit "with permission courtesy of the National Institute of
  Standards and Technology (NIST)".

**The CSF 2.0 publication itself** (NIST CSWP 29, dated "February 26, 2024",
`https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf`), front matter read from the PDF (cover, pages i
and ii): it carries no copyright, reuse or permission notice. The cover says "This publication is
available free of charge from" its DOI address.

## 3. What this means for the pack (engineering reading, for the owner to decide)

- **Identifiers** (`PR.PS-04`) are short references to the framework's structure. Using them to point at
  the framework is how informative references work, by NIST and by others.
- **Titles and outcome texts are not reproduced** in the pack or the report. Each row carries ISEDRAF's
  own sentence on what the subcategory asks of a single host. This avoids reproducing the publication
  outside the United States, where "foreign rights are reserved", until permission is recorded.
- **Attribution:** the pack, the report's framework part and the documentation carry NIST's recommended
  credit for any reproduced material. They also state that ISEDRAF's mapping is ISEDRAF's own work, not
  NIST's, and that it is not endorsed by NIST.
- **Endorsement:** no wording may suggest NIST certification or endorsement of ISEDRAF or of a host.
- **The mapping as a derived work:** the mapping relates CSF identifiers to ISE-* criteria in ISEDRAF's
  own words. By the FAQ's definition, an adaptation "substantially references language and content"; the
  pack reproduces no CSF language, only identifiers. Whether NIST sees the mapping as needing permission
  outside the United States is **not stated** on the pages read. That is the question for R-3.

## 4. Owner decisions (approved 2026-12-01)

- **R-1. Pack content.** Identifiers, plus ISEDRAF's own wording only. No CSF title or outcome text.
- **R-2. Attribution and non-endorsement.** The text that goes into the pack, the report and the
  documentation:

  > The identifiers are those of the NIST Cybersecurity Framework (CSF) 2.0, NIST CSWP 29, February 26,
  > 2024, https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf. The relationships to ISEDRAF
  > criteria and every description are ISEDRAF's own work, not NIST's. NIST has not reviewed, certified
  > or endorsed ISEDRAF, this mapping or any result it reports.

  Any CSF text reproduced later, after R-3, adds the credit line recorded under R-3, which takes the
  place of the credit the FAQ recommends.
- **R-3. A written request to NIST** (the CSF team's address from the FAQ). It asks for permission, or
  for confirmation that permission is not needed, to distribute worldwide an MPL-2.0 mapping of CSF 2.0
  identifiers to ISEDRAF's own criteria, with ISEDRAF's own descriptions. The owner sends it, or
  decides it is not needed.
  **Answered: 2026-12-20 received.** NIST's written permission was received. The original is kept
  outside the repository and is not reproduced here. The owner verifies its terms against the original
  before any pack carrying CSF content is distributed. The required credit line, shown on every surface
  that carries CSF content together with the R-2 text, is:

  > Reprinted courtesy of the National Institute of Standards and Technology (NIST), All rights
  > reserved, US Secretary of Commerce.
- **R-4. Verify the two TO VERIFY statements** and the CSF 2.0 front matter from the source documents
  before approval. **Done 2026-12-01** (section 2): one statement confirmed, one corrected; the front
  matter carries no notice.
- **R-5. Optional, later:** submitting the mapping to NIST's informative-reference catalogue, which
  lists non-NIST mappings without endorsing them.

R-1, R-2 and R-4 are settled; R-3 is answered. Until the owner has verified the terms of the archived
permission, the pack stays an internal draft and is not distributed (OD-08); OD-08 then closes for NIST
CSF 2.0 only. OD-08 itself is changed only by the owner.
