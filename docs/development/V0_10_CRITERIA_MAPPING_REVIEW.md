<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# The 0.10 criteria beside the framework packs

Status: PLANNED
Implements: D-111

Thirteen criteria are new in 0.10. No pack names them yet. A link says that a criterion gives evidence
for an item, so each one needs the text of the item beside it and a decision of the owner. Until then
every row says `PENDING_REVIEW`, and the framework views show no link that nobody has checked.

| Criterion | State | Linked items | Reason |
|---|---|---|---|
| `ISE-LOG-007` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-008` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-009` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-010` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-011` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-012` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-013` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-014` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-LOG-015` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-PRIV-005` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-SW-001` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-NET-001` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |
| `ISE-NET-002` | PENDING_REVIEW |  | ISO 27001: pending; ISO 27002: pending; NIST SP 800-53: pending; NIS 2 (EU): pending; NIS 2 (Greece): pending; EU 2024/2690: pending; ADAE 304/2025: pending; RHEL 9 STIG: pending |

What each one answers, for the reviewer:

- `ISE-LOG-007`: whether any rule that records is loaded.
- `ISE-LOG-008`: which program starts are recorded.
- `ISE-LOG-009`: whether the login identity in a record can be changed.
- `ISE-LOG-010`: what keeps records from being written.
- `ISE-LOG-011`: whether changes to security files are recorded.
- `ISE-LOG-012`: a rule that is declared twice.
- `ISE-LOG-013`: what the audit daemon does when the log disk runs low or fails.
- `ISE-LOG-014`: whether the daemon deletes its oldest log files.
- `ISE-LOG-015`: whether the system journal survives a restart.
- `ISE-PRIV-005`: who can change the files of the sudo policy.
- `ISE-SW-001`: whether software comes from the distribution's own sources only.
- `ISE-NET-001`: whether the host checks DNSSEC.
- `ISE-NET-002`: who can change the files that decide where a name leads.
