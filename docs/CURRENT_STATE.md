<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: scripts/ci/project_status.json
     Regenerate: python3 scripts/docs/current_state.py generate
     `make check` fails when this file and the registry disagree. -->

# Current State

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page exists so that no reader — human or model — mistakes the roadmap or the architecture
for shipped functionality. It is generated from one registry, because the hand-maintained
version drifted until it announced that no product code existed while three commands worked.

What comes next, and where every other source of truth is: [`roadmap/ROADMAP.md`](roadmap/ROADMAP.md#sources-of-truth).

| | |
|---|---|
| Project stage | **PREVIEW** |
| Public release | **0.10.0** |
| Production Python floor | 3.6 |
| Tooling Python floor | 3.9 |
| Execution model | unprivileged by default (`isedraf audit`, user evidence store); Full Audit (`sudo isedraf audit`) from 0.2.0 |
| Runtime dependencies | Python standard library only |

## Releases and engineering status

Engineering status is not a release: an item marked NOT RELEASED is in no published package.

| Item | Status |
|---|---|
| 0.1.0 | PUBLISHED 2026-09-28 - general availability, unprivileged |
| 0.1.1 | PUBLISHED 2026-10-06 - correction release (authorized_keys evidence) |
| 0.1.2 | PUBLISHED 2026-10-08 - correction release (evidence truth, evidence limits) |
| 0.2.0 | PUBLISHED 2026-10-19 - Full Audit (sudo isedraf audit, sudo isedraf report) |
| v0.2 P0 authority model | DONE (D-122, D-123) |
| v0.2 P1 truth fixes | DONE - released in 0.1.1 and 0.1.2 |
| v0.2 P2 registry truth | DONE - released in 0.1.2 |
| v0.2 P3 evidence contract | DONE - released in 0.1.2 |
| v0.2 P4/P5 supervisor and Full Audit route | DONE - in 0.2.0 |
| read_shadow_v1 | IMPLEMENTED and corpus-validated in engineering - in 0.2.0 |
| v0.2 P6 corpus proof | PASSED 2026-10-08 (Debian 12, Ubuntu 24.04, Rocky 9, AlmaLinux 9) |
| OD-06 capability model under SELinux | CLOSED 2026-10-08 |
| AUTH-025 admission of privileged operations | AMENDED 2026-10-09 - one new operation at a time; validated: read_shadow_v1, read_sudoers_graph_v1, read_sshd_declared_config_v1, resolve_sshd_effective_config_v1 - the order is complete; admission grants no capability |
| read_sudoers_graph_v1 | IMPLEMENTED and corpus-validated in engineering (AUTH-029; lab proof 2026-10-09) - in 0.2.0 |
| read_sshd_declared_config_v1 | IMPLEMENTED and corpus-validated in engineering (AUTH-030; lab proof 2026-10-09) - in 0.2.0 |
| resolve_sshd_effective_config_v1 | IMPLEMENTED and corpus-validated in engineering (AUTH-031; lab proof 2026-10-09) - the global effective configuration only, Match not resolved - in 0.2.0 |
| Full Audit mounts and storage | engine reads PID 1's mount table with no added privilege (IQ-055); space only where the device matches; four-platform lab proof PASSED 2026-10-09 |
| Full Audit time on SELinux-enforcing EL9 | chronyc not executed; recorded as MAC_DOMAIN_TRANSITION_UNAVAILABLE. The clock is answered from the kernel flag where chronyd runs with rtcsync; the source and the offset stay unknown |
| Deferred past v0.2 (owner decision 2026-10-10) | inspect_mount_namespaces_v1 (PLANNED) and read_authorized_keys_v1 (DESIGN_OPEN) - post-v0.2 candidates, not v0.2 scope; Full Audit does not collect other users' authorized_keys |
| 0.3.0 | PUBLISHED 2026-11-09 - native criteria: isedraf evaluate and sudo isedraf evaluate (eight ISEDRAF-authored criteria, EXPERIMENTAL), isedraf explain |
| v0.4 slice 1 | DONE - in 0.4.0: DEV baseline approval and comparison inside evaluate (D-127) |
| v0.4 slice 2 | DONE - in 0.4.0: production baselines through Full Audit, sudo isedraf baseline approve (D-128) |
| 0.4.0 | PUBLISHED 2026-11-13 - approved baselines: sudo isedraf baseline approve, comparison in isedraf evaluate and sudo isedraf evaluate, Baseline comparison in the report |
| 0.5.0-rc1 | RELEASE CANDIDATE, NOT RELEASED - operator experience: start page and help on both routes, bash completion, run summaries, isedraf list, plain refusals, free-space check (exit 68), ledger recovery (STORE-016) |
| 0.5.0-rc2 | RELEASE CANDIDATE, NOT RELEASED - internal: the rc1 acceptance findings (four messages wrapped at 80 columns) |
| 0.5.0-rc3 | RELEASE CANDIDATE, NOT RELEASED - internal: the rc2 acceptance findings (the audit summary's identity and privilege lines wrapped at 80 columns); the README logo |
| 0.5.0-rc4 | RELEASE CANDIDATE, NOT RELEASED - internal: the terminal text of every command within 80 columns on both routes, with a coverage test |
| 0.6.0-rc1 | RELEASE CANDIDATE, NOT RELEASED - native audit coverage: fourteen native criteria in five families (ISE-PRIV-001, -002, ISE-SSH-003, -004, -005, ISE-STORAGE-001 new), the criteria catalogue CSV, PAM @include on Debian-family hosts, nullok and maximum password age in the report |
| 0.5.0 | PUBLISHED 2026-11-21 - operator experience: help on both routes, bash completion, run summaries, isedraf list and sudo isedraf list, plain refusals, a free-space check (exit 68), ledger recovery (STORE-016), terminal text within 80 columns |
| v0.4 release | 0.4.0 prepared; release-candidate acceptance of 0.4.0-rc1 PASSED 2026-11-12 (upgrade from 0.3.0 on existing stores: Debian 12, Ubuntu 24.04, Rocky 9.7, AlmaLinux 9.7 Full Audit; AlmaLinux 8.10 standard audit); a report regression found in review was fixed and checked on Debian 12 and Rocky 9.7; published 2026-11-13 as 0.4.0 (package upgrade from 0.4.0-rc1 with a Full Audit baseline comparison checked on the lab before publication) |
| v0.5 release | 0.5.0 prepared 2026-11-20 from 0.5.0-rc4 (version only); rc4 acceptance PASSED 2026-11-20: full falsification 601/601, installed packages on Ubuntu 24.04, Debian 12 and AlmaLinux 9.7, 109 cases each on both routes in an 80-column terminal; upgrade from the published 0.4.0 tested with rc1 on Rocky 9.7, Debian 12 and AlmaLinux 8.10; published 2026-11-21 as 0.5.0 (tag v0.5.0 -> public main 0f087bd, tree e36fac0b; release run 44919508226; attestations verified; tag-built packages smoke-tested on Debian 12 and Rocky 9.7; published assets re-downloaded and verified) |
| 0.6.0 | PUBLISHED 2026-11-24 - native audit coverage: fourteen native criteria in five families, the criteria catalogue CSV, PAM @include on Debian-family hosts, nullok and maximum password age in the report |
| v0.6 release | 0.6.0 prepared 2026-11-24 from 0.6.0-rc1 (version only); rc1 acceptance PASSED 2026-11-24: full falsification 620/620, installed packages upgraded from the published 0.5.0 with a Full Audit on Debian 12, Ubuntu 24.04, Rocky Linux 9.7 and AlmaLinux 9.7, 115 cases each on both routes in an 80-column terminal; published 2026-11-24 as 0.6.0 (tag v0.6.0 -> public main 9269f22, tree c06ec9df; release run 45465685156; attestations verified; tag-built packages smoke-tested on Debian 12 and Rocky 9.7; published assets, NATIVE_CRITERIA.csv included, re-downloaded and verified) |
| 0.10.0 | RELEASE of this tree, prepared from 0.10.0-rc2; its release page holds the date of publication - thirteen more native criteria (fifty-four in all), installed software and its sources, DNS, audit records lost between two runs, a shorter report (report schema 9). Since the candidate: the version and documents; no change of what is collected or how it is evaluated |
| 0.10.0-rc2 | RELEASE CANDIDATE, NOT RELEASED - internal, without a tag: 0.10.0-rc1 with one defect corrected - a sanitized report was refused on Debian 12, Ubuntu 24.04 and AlmaLinux 9, because the names or versions of some packages have the shape of a host name; that part of a package row is now replaced |
| 0.10.0-rc1 | RELEASE CANDIDATE, NOT RELEASED - internal, without a tag: thirteen more native criteria (fifty-four in all) on where the audit trail is blind, the sudo policy files, package sources and DNS, installed software and its sources in the Host Profile, audit records lost between two runs, one card per cause in the report, the clock of a chrony host answered in a Full Audit (report schema 9) |
| 0.9.0 | PUBLISHED 2026-12-24 - twenty-five more native criteria (forty-one in all), the audit subsystem, history and comparison, eight framework packs as drafts, the new report with a workbook, offline collection, sanitized copies (report schema 9). Since the candidate: the version, bytes of the DEB that no longer depend on the umask, corrected documents, the report gallery, and stricter handling of the environment, of staged runs and of host values in a report; no change of what is collected or how it is evaluated |
| 0.9.0-rc1 | RELEASE CANDIDATE, NOT RELEASED - internal, without a tag: twenty-five more native criteria (forty-one in all), the audit subsystem with the kernel queries of a Full Audit, history and comparison with an earlier run, how a finding evolved, a wider baseline profile with its coverage, eight framework packs, the assessment report with reading levels, a short Management print and a workbook, offline collection and import, restricted and sanitized export, a sanitized Full Audit report, progress lines and a private run log (report schema 9); acceptance recorded 2026-12-24 in docs/development/V0_9_RELEASE_ACCEPTANCE.md |
| 0.7.1 | PUBLISHED 2026-12-06 - two more native criteria (ISE-STORAGE-002, ISE-ACCOUNT-006; sixteen in all), the time synchronization area, the verification matrix with "Verified on" in isedraf explain, the run summary at the top of the report, the NSS sources beside the identity criteria (report schema 8) |
| v0.7.1 release | 0.7.1 prepared 2026-12-05 from 0.7.1-rc1 (version only); rc1 acceptance 2026-12-05: full falsification 632/632; installed packages upgraded from the published 0.7.0 with a Full Audit on Debian 12, Ubuntu 24.04, Rocky Linux 9.7 and AlmaLinux 9.7 (every 0.7.0 file unchanged, the 0.7.0 baseline compared with no change, a stored evaluation that does not verify said as such, explain "Verified on" from DEB and RPM); AlmaLinux 8.10 Python 3.6.8; 80-column sweep 125 cases each, one named exception (the explain ISE-ACCOUNT-006 manual check command in a code span) |
| 0.7.1-rc1 | RELEASE CANDIDATE, NOT RELEASED - two more native criteria (ISE-STORAGE-002, ISE-ACCOUNT-006; sixteen in all), the time synchronization area, the verification matrix with "Verified on" in isedraf explain, the run summary at the top of the report, the NSS sources beside the identity criteria (report schema 8), and three fixes; acceptance recorded 2026-12-05 in docs/development/V0_7X_RELEASE_ACCEPTANCE.md |
| 0.7.0 | PUBLISHED 2026-12-01 - self-audit and documentation alignment (D-133): each run records its Python (method/runtime.json), isedraf verify, the build record at /usr/share/isedraf/SOURCE, the report says why criteria were not evaluated, the Standard Audit from Python 3.6; latest |
| v0.7 release | 0.7.0 prepared 2026-12-01 from 0.7.0-rc2 (version only); rc1 acceptance 2026-12-01: installed packages upgraded from the published 0.6.0 with a Full Audit on Debian 12, Ubuntu 24.04, Rocky Linux 9.7 and AlmaLinux 9.7, systemctl show per route, interrupted approval, AlmaLinux 8.10 Python 3.6.8; its falsification found two stale injection anchors, fixed in rc2; rc2 acceptance: full falsification 624/624, installed packages on Debian 12 and Rocky Linux 9.7, 80-column sweep 123 cases each; published 2026-12-01 by the owner: tag v0.7.0 (541240d) -> public main a940ec4 (PR #43 rebase merge), tree d99e9087; release run 46641401891; attestations (provenance and SBOM) verified for the DEB, RPM and tarball; the tag-built packages equal the engineering build except SOURCE and were smoke-tested on Debian 12 and Rocky Linux 9.7; the published assets, NATIVE_CRITERIA.csv included, re-downloaded and checked against SHA256SUMS |
| 0.7.0-rc2 | RELEASE CANDIDATE, NOT RELEASED - internal: the rc1 acceptance finding (two falsification injections with stale anchors updated); product code unchanged |
| 0.7.0-rc1 | RELEASE CANDIDATE, NOT RELEASED - self-audit and documentation alignment (D-133): each run records its Python (method/runtime.json), isedraf verify, the build record at /usr/share/isedraf/SOURCE, the report says why criteria were not evaluated, the Standard Audit from Python 3.6 |
| v0.7 (in development) | Published as 0.7.0 (2026-12-01). The v0.7 decisions are registered (D-133): self-audit, documentation alignment, Standard Audit compatibility back to Python 3.6. Each run records the Python that ran its collection (method/runtime.json), required by contract from 0.7.0-dev, outside the host state. Self-audit record and acceptance record in docs/development (V0_7_SELF_AUDIT_RECORD.md, V0_7_RELEASE_ACCEPTANCE.md). Release candidate 0.7.0-rc1 prepared and accepted on the installed packages 2026-12-01; 0.7.0-rc2 (internal) carries the falsification anchor fix; its acceptance is open. |
| v0.6 (in development) | Published as 0.6.0 (2026-11-24). On the engineering line: the native criteria catalogue docs/reference/NATIVE_CRITERIA.csv (D-130), with title, lifecycle, introducing release and minimum collection route per criterion; isedraf explain describes a criterion's capability, never a store's state; the name without "codename" (D-108). Checked by make check and the falsification harness, and from installed 0.6.0-dev packages on Debian 12 and Rocky Linux 9.7 (the catalogue, the eight criterion pages, offline links, isedraf explain; the system store unchanged by the upgrade from 0.5.0). The 14-row CSV checked visually in a spreadsheet application by the owner (2026-11-24). PAM: @include lines are read on Debian-family hosts (parser version 2), checked from installed packages on Ubuntu 24.04 (the PAM area now COLLECTED) and Rocky Linux 9.7. The first PRIV criteria (ISE-PRIV-001, ISE-PRIV-002) and the NO_BASELINE wording are admitted (D-131); upgrade from the published 0.5.0 checked on Debian 12 and Rocky Linux 9.7 (every 0.5.0 file unchanged, the baseline comparison UNCHANGED) with the 80-column sweep. Four more criteria admitted (D-132: ISE-SSH-003, -004, -005, ISE-STORAGE-001; 14 in five families), checked from installed packages on Debian 12 and Rocky Linux 9.7. The report shows two recorded settings (D-132): pam_unix nullok on auth lines beside ISE-ACCOUNT-002, without changing its result, and the maximum password age per local account (no limit, days as written, not collected). Release candidate 0.6.0-rc1 (bf0c0a6) checked 2026-11-24: full falsification 620/620; installed DEB and RPM upgraded from the published 0.5.0 on Debian 12, Ubuntu 24.04, Rocky Linux 9.7 and AlmaLinux 9.7 (every 0.5.0 file unchanged, the baseline comparison UNCHANGED, the new reports equal to the hosts' files), 115 of 115 sweep cases on each. Owner GO 2026-11-24; 0.6.0 prepared from it. |
| v0.3 release | 0.3.0 prepared; upgrade and release-candidate acceptance of 0.3.0-rc1 PASSED 2026-11-08 (in-place upgrade from 0.2.0 on existing stores: Debian 12, Ubuntu 24.04, Rocky 9.7, AlmaLinux 9.7 Full Audit; AlmaLinux 8.10 standard audit); published 2026-11-09 as 0.3.0 (smoke of the tag-build packages on Debian 12 and Rocky 9.7 the same day) |
| v0.2 release | 0.2.0 prepared; release acceptance PASSED 2026-10-12 (Debian 12, Ubuntu 24.04, Rocky 9.7, AlmaLinux 9.7 Full Audit; AlmaLinux 8.10 standard audit); published 2026-10-19 as 0.2.0 (final smoke of the tag-build packages on the same five platforms 2026-10-19) |

## Implemented

What exists and runs today. Nothing else on this page does.

| Capability | Evidence | Command |
|---|---|---|
| `w1a_evidence_contract` | `docs/architecture/freeze/W1A_CORE_PUBLIC.sha256` | — |
| `artifact_attestation` | `.github/workflows/release-candidate.yml` | — |
| `audit_command` | `lib/isedraf/audit.py` | `isedraf audit` |
| `audit_subsystem_declared` | `lib/isedraf/auditsys/` | `isedraf audit` |
| `authorized_keys` | `lib/isedraf/authorizedkeys/` | `isedraf audit` |
| `baseline_approval` | `tests/test_baseline.py` | `isedraf baseline approve <SDS-id>; sudo isedraf baseline approve` |
| `block_storage_observation_model` | `lib/isedraf/inventory/collectors.py` | — |
| `clean_public_export` | `scripts/ci/release_export.sh` | — |
| `code_scanning` | `.github/workflows/codeql.yml` | — |
| `consolidated_product_model` | `docs/architecture/ISEDRAF_PRODUCT_HLD.md` | `make check-public-claims` |
| `criterion_explanation` | `lib/isedraf/explain.py` | `isedraf explain <criterion_id>` |
| `delta_comparison` | `tests/test_baseline.py` | `isedraf evaluate` |
| `event_recording_view` | `lib/isedraf/recording/view.py` | `isedraf recording` |
| `export` | `lib/isedraf/export/package.py` | `isedraf export SDS-ID --sanitized | --restricted` |
| `framework_mapping_packs` | `lib/isedraf/report/frameworks.py` | `isedraf report --framework ID|all; isedraf explain --frameworks` |
| `framework_neutral_core` | `docs/licensing/FRAMEWORK_MAPPING_POLICY.md` | — |
| `framework_source_registry` | `scripts/ci/framework_sources.json` | `make check-licensing` |
| `help_and_start_page` | `lib/isedraf/commands.py` | `isedraf help [--all] [COMMAND]` |
| `hostname_state` | `lib/isedraf/hostname/` | `isedraf audit` |
| `identity` | `lib/isedraf/identity.py` | `isedraf identity` |
| `independent_verifier` | `scripts/vectors/verify.py` | — |
| `inventory` | `lib/isedraf/inventory/` | `isedraf inventory` |
| `ledger` | `lib/isedraf/ledger.py` | — |
| `login_policy` | `lib/isedraf/loginpolicy/` | `isedraf audit` |
| `mounts` | `lib/isedraf/mounts/` | `isedraf audit` |
| `native_control_catalog` | `lib/isedraf/catalog/native_controls.json` | — |
| `native_evaluation` | `tests/test_evaluate.py` | `isedraf evaluate` |
| `nss_configuration` | `lib/isedraf/nss/` | `isedraf audit` |
| `offline_collection` | `lib/isedraf/importer/store.py` | `isedraf collector generate [--guide]; isedraf import FILE; isedraf imported list | evaluate | report` |
| `package_deb` | `packaging/deb/control.in` | — |
| `package_lifecycle_verified` | `scripts/compat/package_lifecycle.sh` | — |
| `package_rpm` | `packaging/rpm/isedraf.spec.in` | — |
| `pam` | `lib/isedraf/pam/` | `isedraf audit` |
| `production_mode_a` | `lib/isedraf/launcher` | `sudo isedraf audit` |
| `provider_alignment_check` | `scripts/ci/check_provider_alignment.py` | `make check-provider-alignment` |
| `public_licensing_boundary` | `scripts/ci/public_licensing_policy.json` | `make check-licensing` |
| `report_html` | `lib/isedraf/report/render.py` | `isedraf report --html` |
| `report_json` | `lib/isedraf/report/render.py` | `isedraf report --json` |
| `report_markdown` | `lib/isedraf/report/render.py` | `isedraf report` |
| `reproducible_build` | `scripts/ci/check_reproducible.sh` | `make check-reproducible` |
| `run_comparison` | `lib/isedraf/compare/runs.py` | `isedraf compare [--from ID] [--to ID]; isedraf list --history [--all]` |
| `sbom` | `scripts/ci/generate_sbom.py` | — |
| `scorecard` | `.github/workflows/scorecard.yml` | — |
| `snapshot` | `lib/isedraf/snapshot.py` | — |
| `software_inventory` | `tests/test_software.py` | `isedraf inventory` |
| `ssh_state` | `lib/isedraf/ssh/` | `isedraf audit` |
| `store_listing` | `lib/isedraf/listing.py` | `isedraf list [--all]` |
| `store_verification` | `lib/isedraf/storecheck.py` | `isedraf verify` |
| `sudo_privilege` | `lib/isedraf/sudo/` | `isedraf audit` |
| `time_synchronization` | `lib/isedraf/timesync/` | `isedraf audit` |
| `users_groups` | `lib/isedraf/accounts/` | `isedraf audit` |

## Planned

Designed, not built. No part of this runs.

- `audit_subsystem`
- `framework_entitlement` — intended boundary recorded (signed pack plus signed local entitlement file, verified offline); no cryptography and no licensing server is implemented or designed, because a protocol written before its legal constraints are known is one that will be rewritten (design: `docs/licensing/FRAMEWORK_PACK_ARCHITECTURE.md`)
- `journald_recording`
- `mode_b_open_mapping` — optional mapping to an external authority whose exact reuse rights were validated first. NIST is the candidate and its rights are NOT yet verified - 'government' and 'open source' are where everyone assumes and nobody checks (design: `docs/architecture/ISEDRAF_PRODUCT_HLD.md`)
- `mode_c_licensed_byol` — provider-authorized pack plus the customer's own provider entitlement, only after a written agreement. Zero providers approached, zero agreements, and the architecture being ready is not a provider having agreed (design: `docs/architecture/ISEDRAF_PRODUCT_HLD.md`)
- `report_pdf`
- `services`
- `signing`

## Not tested

No evidence exists in either direction.

- `arm64` — zero campaigns have run; planned second architecture
- `framework_specific_reports` — not available: framework-specific output does not exist, and core reports are complete without it

## Platforms

| | |
|---|---|
| Architectures measured | x86_64 |
| Architectures **not tested** | aarch64, armhf |
| Distributions measured | 11: Debian 11, Debian 12, Debian 13, Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, AlmaLinux 8.10, AlmaLinux 9.7, Rocky 9.7, CentOS Stream 9, openSUSE Leap 15.6 |
| Certified | **none** — no external or independent certification exists or is claimed. Reboot and version-upgrade stability are exercised in the release rehearsals and the v0.2 corpus proof; that is testing, not certification |

## Counted from the repository

Not asserted. Each number is counted at generation time.

| | |
|---|---|
| Gates | 39 |
| Falsification injections | 897 |
| Golden vector cases | 15 |
| Frozen artifacts | 7 |
| Test files | 111 |

## Release blockers

None recorded.
