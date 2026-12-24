<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Framework source registry

Status: IMPLEMENTED
Implements: D-84, D-90, D-112, GOV-001, GOV-002

The authority is `scripts/ci/framework_sources.json`. This page explains it; the JSON decides.

## Current contents

**Eleven sources, recorded on 2026-12-22** (`D-112`, `OD-08`). A record is not a pack: it says what
is known about the terms of a source and what the owner decided. `UNVERIFIED` in a record means that
the point was not established. No record says that a publisher agrees.

| Disposition | Sources |
|---|---|
| `BUNDLED_OPEN` | the Annex to Regulation (EU) 2024/2690; ADAE Decision 304/2025 |
| `REFERENCE_ONLY` | ISO/IEC 27001:2022; ISO/IEC 27002:2022; NIST SP 800-53 Revision 5; Directive (EU) 2022/2555; Greek Law 5160/2024; DISA STIG for RHEL 9 |
| `UNDER_REVIEW` | NIST CSF 2.0, until the owner has verified the terms of the letter; the CIS Controls 8.1 and the CIS Ubuntu 24.04 benchmark, which are not distributed |

A pack directory without a record is refused, whatever it holds.

## Deny by default

> Unknown framework licensing state means NOT DISTRIBUTABLE.

The build and the public export **fail closed**. Content not recorded as `BUNDLED_OPEN` does not
enter the public repository, the export, the packages or the SBOM, with one exception: an
identifier-only pack may enter under a source recorded as `REFERENCE_ONLY` once the owner has approved
that pack by name (`OD-08`). Such a pack holds identifiers, links and ISEDRAF's own wording. It has a
closed list of fields, and the gate reads the pack and refuses anything else. No source becomes `BUNDLED_OPEN`
by assumption, by being publicly downloadable, or by being free of charge — only by a recorded
review with evidence.

## Dispositions

| Disposition | Meaning |
|---|---|
| `BUNDLED_OPEN` | Redistribution and commercial use verified in writing. May ship publicly. |
| `REFERENCE_ONLY` | May be named and cited. Content is **not** reproduced or bundled. An identifier-only pack may ship. |
| `PRIVATE_RESEARCH_ONLY` | Owner may study it privately. Never enters the export, packages, SBOM, fixtures or docs. |
| `LICENSE_REQUIRED` | Distribution needs a provider agreement that does not yet exist. |
| `PROHIBITED` | Determined not redistributable under any current model. |
| `UNDER_REVIEW` | Licensing not yet established. **Treated as `PROHIBITED` until it is.** |

## What every record must state

A record is incomplete — and the gate fails — unless it carries all of these:

```text
provider                                  framework            framework_version
official_source                           license              review_date
commercial_redistribution_allowed         derivatives_allowed  review_evidence
machine_readable_redistribution_allowed   attribution_required
trademark_restrictions                    disposition
```

`review_evidence` is the field that keeps this honest. A disposition without evidence behind it is
someone's recollection of a licence page.

## Where restricted content may not go

A separate distribution surface is required for content that is not `BUNDLED_OPEN`. Restricted content must
**not** be placed in the public repository, the public DEB, the public RPM or the source tarball and
then hidden behind a runtime boolean or a licence key. Shipping the bytes and gating the display is
not a distribution boundary — the bytes were still distributed.

## Private research is separate

Owner-downloaded framework material may be studied privately for gap analysis, collector planning and
provider discussions. It is kept **outside this repository entirely** — not merely gitignored — and
nothing from it is copied into public documentation, samples, fixtures, packages or source tarballs.
The gate refuses to see any such material tracked here.

The location is not named publicly. A public document describing where private material is kept adds
nothing a reader needs and is operational detail (`PUBLIC-OPS-001`).
