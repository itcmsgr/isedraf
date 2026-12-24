<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.9: review of the twenty new criteria against the framework packs

Status: EXPERIMENTAL. Every mapping is a draft of ISEDRAF, and no provider and no second person has reviewed one.
Implements: D-65, D-111, D-112

`D-139` added twenty criteria after the packs were written. This is the review of each of them against each of
the eight packs in `frameworks/`. The packs hold the links; this page holds the decisions and the reasons.
`tests/test_report_frameworks.py` compares the two.

## 1. How a link was decided

- A link needs an item that is already in a pack, and evidence that the criterion really reads. Every new link is
  `PARTIALLY_SUPPORTS`.
- No item was added to a pack. An item that may fit but is not in a pack is pending, with no number (section 4).
- The items were read as the packs describe them. The publications themselves were not opened for this review.
- A declared setting is not shown to work, and a log setting does not show that a record was written.
- A link is not a result. What a run found stands beside it in the report.

Status of a criterion: `LINKED` (at least one pack names it), `NO_RELEVANT_REFERENCE` (no item of any framework
reviewed bears on it), or `PENDING_REVIEW` (an item may exist, and its number is not checked).

## 2. The decisions

Short names of the packs: ISO 27001, ISO 27002, NIST SP 800-53, NIS 2 (EU), NIS 2 (Greece), EU 2024/2690,
ADAE 304/2025 and RHEL 9 STIG.
A paragraph below 5.2.10 of ADAE 304/2025 is written "5.2.10 no. 2" here, because the full number has the form
of a network address. All twenty criteria are `LINKED`; none is `NO_RELEVANT_REFERENCE` or `PENDING_REVIEW`
as a whole.

| Criterion | Status | Linked items | Packs without a link, and why |
| --- | --- | --- | --- |
| `ISE-ACCOUNT-007` | LINKED | ISO 27001: A.5.16; ISO 27002: 5.16; NIST SP 800-53: AC-2, IA-4; EU 2024/2690: 11.5 | NIS 2 (EU): a group number without a name is no right that somebody holds; NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: its account items ask about names, people and records, not about groups; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-ACCOUNT-008` | LINKED | ISO 27001: A.5.16; ISO 27002: 5.16; NIST SP 800-53: AC-2, IA-4; NIS 2 (EU): 21(2)(i); NIS 2 (Greece): 15(2)(θ); EU 2024/2690: 11.2, 11.5 | ADAE 304/2025: item 5.2.8 asks for a comparison with the record of the provider, which this criterion does not make; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-AUTH-002` | LINKED | ISO 27001: A.8.5; ISO 27002: 8.5; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 11.6; ADAE 304/2025: 5.2.10 no. 4 | NIST SP 800-53: no item of the pack is about failed logins; pending (section 4); RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-AUTH-003` | LINKED | ISO 27001: A.5.17; ISO 27002: 5.17; NIST SP 800-53: IA-5, IA-5(1); NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 11.6; ADAE 304/2025: 5.2.10 no. 2 | RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-AUTH-004` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 6.3 | ADAE 304/2025: the items in scope are about access, accounts, credentials and records, not about file permissions; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-PRIV-003` | LINKED | ISO 27001: A.8.2; ISO 27002: 8.2; NIST SP 800-53: AC-6; NIS 2 (EU): 21(2)(i); NIS 2 (Greece): 15(2)(θ); EU 2024/2690: 11.2, 11.3; ADAE 304/2025: 5.2.2 | RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-PRIV-004` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; EU 2024/2690: 6.3 | NIS 2 (EU): the setting protects the terminal of a user; it grants and limits no right; NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: the setting grants and limits no right; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-006` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: AC-17, CM-6; EU 2024/2690: 6.3 | NIS 2 (EU): it matters mostly for restricted logins, which is too narrow for these two general items; NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: remote access is outside the scope of the pack; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-007` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; EU 2024/2690: 6.3 | NIS 2 (EU): it protects the availability of the login service, which neither item is about; NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: remote access is outside the scope of the pack; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-008` | LINKED | ISO 27001: A.8.15; ISO 27002: 8.15; NIST SP 800-53: AU-12 | NIS 2 (EU): neither item is about records; NIS 2 (Greece): as NIS 2 (EU); EU 2024/2690: item 3.2 keeps logging as not covered: a log level does not show that a record was written; ADAE 304/2025: item 8.3.1 stays a gap for the same reason: a log level does not show that a record was written; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-009` | LINKED | ISO 27001: A.8.5; ISO 27002: 8.5; NIST SP 800-53: AC-17; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 11.6 | ADAE 304/2025: item 5.2.3 needs a credential for each login, and a password is one; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-010` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: AC-17, CM-6; EU 2024/2690: 6.3 | NIS 2 (EU): encryption has a point of its own in the source, which is not in the pack; pending (section 4); NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: remote access is outside the scope of the pack; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-011` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: AC-17, CM-6; EU 2024/2690: 6.3 | NIS 2 (EU): encryption has a point of its own in the source, which is not in the pack; pending (section 4); NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: remote access is outside the scope of the pack; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-SSH-012` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: AC-17, CM-6; EU 2024/2690: 6.3 | NIS 2 (EU): encryption has a point of its own in the source, which is not in the pack; pending (section 4); NIS 2 (Greece): as NIS 2 (EU); ADAE 304/2025: remote access is outside the scope of the pack; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-STORAGE-003` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 6.3 | ADAE 304/2025: no item in scope is about mount options; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-STORAGE-004` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 6.3 | ADAE 304/2025: no item in scope is about mount options; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-STORAGE-005` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 6.3 | ADAE 304/2025: no item in scope is about mount options; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-STORAGE-006` | LINKED | ISO 27001: A.8.9; ISO 27002: 8.9; NIST SP 800-53: CM-6; NIS 2 (EU): 21(2)(g); NIS 2 (Greece): 15(2)(ζ); EU 2024/2690: 6.3 | ADAE 304/2025: no item in scope is about mount options; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-TIME-001` | LINKED | ISO 27001: A.8.17; ISO 27002: 8.17; NIST SP 800-53: SC-45; EU 2024/2690: 3.2; ADAE 304/2025: 8.3.2 | NIS 2 (EU): neither item is about time or records; NIS 2 (Greece): as NIS 2 (EU); RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |
| `ISE-LOG-006` | LINKED | ISO 27001: A.8.15; ISO 27002: 8.15; NIST SP 800-53: AU-5; ADAE 304/2025: 8.3.2 | NIS 2 (EU): neither item is about records; NIS 2 (Greece): as NIS 2 (EU); EU 2024/2690: item 3.2 asks about logging, retention and protection; the action for a full disk shows none of them; RHEL 9 STIG: no item of the pack asks this; whether the source has one is pending (section 4) |

The weakest links are those of `ISE-SSH-007` and `ISE-PRIV-004`. They rest only on the items about secure
configuration, as one more setting that is read.

## 3. What changed in the packs

- All eight packs went from mapping version 0.1 to 0.2, still a draft. Their items are the same as before.
- RHEL 9 STIG has no new link. Each of its items asks for one setting, and none asks for one of these. Only
  the reasons of its audit items were corrected: they now say that the criterion needs a Full Audit.
- ADAE 304/2025: 5.2.10 no. 2 (password quality) and 5.2.10 no. 4 (lockout) were `NO_NATIVE_EVIDENCE` and
  are now `PARTIALLY_SUPPORTS`. The criteria show that a module is named, not that it works.
- The items about time rested on the time section alone. They now name `ISE-TIME-001`. In a Full Audit on a host
  with chrony that criterion usually gives `NOT_EVALUATED`, and an item that names no other evaluated criterion
  is then listed as not established in that run. A Standard Audit can answer it.

## 4. Pending review

Nobody has checked these numbers in the source, so none is written here or in a pack.

| Source | What to look for | Criteria |
| --- | --- | --- |
| RHEL 9 STIG | items for the settings these criteria read, in the release the pack names | all twenty |
| NIST SP 800-53 | failed logins | `ISE-AUTH-002` |
| NIST SP 800-53 | encryption of remote access and of data in transit | `ISE-SSH-010` to `ISE-SSH-012` |
| ISO 27001, ISO 27002 | use of cryptography | `ISE-SSH-010` to `ISE-SSH-012` |
| ISO 27001, ISO 27002 | granting and removing access rights | `ISE-ACCOUNT-008`, `ISE-PRIV-003` |
| NIS 2 (EU), NIS 2 (Greece), EU 2024/2690 | cryptography | `ISE-SSH-010` to `ISE-SSH-012` |

A new item also needs the provenance and the scope of its pack to be brought up to date, and the owner's
approval of what is distributed (`D-112`).
