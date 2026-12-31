<div align="center">

<img src="docs/assets/isedraf-banner.svg" width="100%" alt="ISEDRAF, with its logo: a penguin examining a ledger line through a magnifying glass. What is on this Linux host, what changed, what could not be read. Collect, evaluate, compare, report.">

# ISEDRAF

**Linux Host Assurance with Approved Baselines, State Delta & Verifiable Evidence**

[![Status](https://img.shields.io/badge/status-preview-orange)](docs/CURRENT_STATE.md) [![Version](https://img.shields.io/badge/version-0.10.0-lightgrey)](VERSION) [![Latest public release](https://img.shields.io/github/v/release/itcmsgr/isedraf?label=latest%20public%20release)](https://github.com/itcmsgr/isedraf/releases/latest) [![Downloads](https://img.shields.io/github/downloads/itcmsgr/isedraf/total?label=downloads)](https://github.com/itcmsgr/isedraf/releases) [![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)<br>
[![Platforms](https://img.shields.io/badge/platforms-11%20Linux%20distributions%20measured-informational)](docs/reference/PLATFORM_COMPATIBILITY.md) [![Packages](https://img.shields.io/badge/packages-DEB%20%7C%20RPM-blue)](docs/INSTALL.md) [![Python](https://img.shields.io/badge/python-3.6%2B-blue)](docs/DEPENDENCIES.md) [![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-standard%20library%20only-blue)](docs/DEPENDENCIES.md)<br>
[![Governance](https://github.com/itcmsgr/isedraf/actions/workflows/governance.yml/badge.svg)](https://github.com/itcmsgr/isedraf/actions/workflows/governance.yml) [![Lint](https://github.com/itcmsgr/isedraf/actions/workflows/lint.yml/badge.svg)](https://github.com/itcmsgr/isedraf/actions/workflows/lint.yml) [![CodeQL](https://github.com/itcmsgr/isedraf/actions/workflows/codeql.yml/badge.svg)](https://github.com/itcmsgr/isedraf/actions/workflows/codeql.yml) [![Security](https://github.com/itcmsgr/isedraf/actions/workflows/security.yml/badge.svg)](https://github.com/itcmsgr/isedraf/actions/workflows/security.yml) [![Scorecard analysis](https://github.com/itcmsgr/isedraf/actions/workflows/scorecard.yml/badge.svg)](https://github.com/itcmsgr/isedraf/actions/workflows/scorecard.yml)<br>
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/itcmsgr/isedraf/badge)](https://scorecard.dev/viewer/?uri=github.com/itcmsgr/isedraf) [![OpenSSF Baseline](https://www.bestpractices.dev/projects/15010/baseline)](https://www.bestpractices.dev/en/projects/15010/baseline-2) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15010/badge)](https://www.bestpractices.dev/en/projects/15010/passing)

[Get Started](#install) · [Latest Release](https://github.com/itcmsgr/isedraf/releases/latest) · [Sample Report](docs/REPORT_GUIDE.md#sample-reports) · [Screenshots](docs/REPORT_GALLERY.md) · [Documentation](#where-to-read-next) · [Security](#security)

</div>

ISEDRAF is a Linux host assurance, state comparison and evidence collection tool. It helps administrators establish approved baselines, evaluate system state and investigate changes through verifiable evidence.

## What changed on your Linux server?

**What failed? What improved? What still needs attention?**

<p align="center"><a href="docs/assets/gallery/management-overview.png"><img src="docs/assets/gallery/management-overview.png" width="100%" alt="Management Overview of an ISEDRAF report: 54 of 54 criteria evaluated, the finding to look at first, five findings the earlier run did not have, and cards for results, evidence collection, audit evidence and the recording of security events."></a></p>

| What changed? | What should I check first? |
|:---:|:---:|
| [![Baseline and Changes: nine host changes since the previous run, among them a new account, root login over SSH changed from no to yes, and a wider sudo rule, each with its value before and now.](docs/assets/gallery/baseline-and-changes.png)](docs/assets/gallery/baseline-and-changes.png) | [![Administrator work list: eight failed criteria, each with what was observed, why it matters, which evidence supports it, what remains unknown and how to verify afterwards.](docs/assets/gallery/administrator-work-list.png)](docs/assets/gallery/administrator-work-list.png) |

<p align="center"><em>Real screens of ISEDRAF 0.10.0 with synthetic data: an invented server, one week after its first audit. Select a picture for full size, or see <a href="docs/REPORT_GALLERY.md">all screens</a>.</em></p>

- **For the manager:** three or four printed pages with the findings in order, and what was not covered. No score.
- **For the administrator:** what changed since the state you approved, and which finding to look at first.
- **For the auditor:** what was observed, from which source, and what could not be read. Every fact can be checked by hand.

> [!IMPORTANT]
> **ISEDRAF is a Preview, for evaluation.** Try it on a test system first, and check a result before you act on it.
>
> **Latest public release: 0.10.0**, with 54 native criteria and twelve areas. [What is new](CHANGELOG.md).

## What is ISEDRAF?

ISEDRAF is the Linux Host Assurance, State Delta & Evidence Engine. The name spells Integrity · State · Evidence · Delta · Reporting · Analysis · Facts. It is a command you run on one host. It reads what the host exposes locally, records where each fact came from and whether it could be read at all, and commits the result as one evidence run on local disk.

- **Standard Audit**, `isedraf audit`, runs as your own user. What needs root is NOT_TESTED.
- **Full Audit**, `sudo isedraf audit`, runs on Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux 9 with systemd. The engine works in a sandbox as the `isedraf` account without capabilities. A small supervisor makes six fixed reads for it, and two short units ask the kernel for its audit status and rules. [Exactly what runs as root](docs/SECURITY_AND_LIMITATIONS.md#privilege).

It has no daemon, database or network connection, and is built not to change the host it inspects. It ships as [readable Python source](docs/AUDITING_ISEDRAF.md): you can follow each result from the code to the evidence.

One run reads [twelve areas](docs/GETTING_STARTED.md#the-twelve-areas): host and platform, accounts, name service, hostname, sudo, SSH, PAM, login policy, mounts, authorized keys, time and the audit subsystem.

Each area gets a status: **COLLECTED**, **PARTIAL**, **NOT_TESTED** or **ERROR**, with the reason.

## Install

One click downloads the package for your system. **[Every step for your system, and what was tested](docs/INSTALL.md)**.

| System | Package | Audits |
|---|---|---|
| Debian 12 | [![isedraf-debian12.deb](https://img.shields.io/badge/download-DEB-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-debian12.deb) | Standard and Full |
| Debian 13 | [![isedraf-debian13.deb](https://img.shields.io/badge/download-DEB-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-debian13.deb) | Standard |
| Ubuntu 24.04 | [![isedraf-ubuntu24.04.deb](https://img.shields.io/badge/download-DEB-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-ubuntu24.04.deb) | Standard and Full |
| Ubuntu 22.04 | [![isedraf-ubuntu22.04.deb](https://img.shields.io/badge/download-DEB-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-ubuntu22.04.deb) | Standard |
| Ubuntu 26.04 | [![isedraf-ubuntu26.04.deb](https://img.shields.io/badge/download-DEB-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-ubuntu26.04.deb) | Standard |
| Rocky Linux 9, AlmaLinux 9, RHEL 9 | [![isedraf-el9.rpm](https://img.shields.io/badge/download-RPM-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-el9.rpm) | Standard and Full; RHEL: Standard |
| Rocky Linux 10, AlmaLinux 10, RHEL 10 | [![isedraf-el10.rpm](https://img.shields.io/badge/download-RPM-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-el10.rpm) | Standard |
| AlmaLinux 8 | [![isedraf-el8.rpm](https://img.shields.io/badge/download-RPM-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-el8.rpm) | Standard |
| openSUSE Leap 15.6 | [![isedraf-opensuse15.6.rpm](https://img.shields.io/badge/download-RPM-1f3a5a)](https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-opensuse15.6.rpm) | Standard |

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-debian12.deb
sudo apt update && sudo apt install -y ./isedraf-debian12.deb
```

The package depends only on `python3`, starts no service and never touches evidence in `/var/lib/isedraf`.

## First run

```sh
isedraf audit                    # Standard Audit, as your own user
isedraf evaluate                 # evaluate that run against the native criteria
isedraf report --html --save     # its report, as one HTML file
isedraf explain ISE-ACCOUNT-001  # what a criterion checks and does not establish
sudo isedraf audit               # Full Audit
sudo isedraf evaluate            # evaluate the last Full Audit run
sudo isedraf report              # its report (read-only)
sudo isedraf baseline approve    # approve the last complete Full Audit run as the baseline
```

Under `sudo`, ISEDRAF runs only `audit`, `report`, `evaluate`, `baseline approve` and `list`, and answers `help [COMMAND]`, `--help` and `--version`; everything else is refused, `sudo isedraf audit --help` too. Next: [approve a baseline and compare](docs/GETTING_STARTED.md#approve-a-baseline-and-compare). Every command and exit code: [CLI reference](docs/reference/CLI.md).

| Exit | Meaning |
|---|---|
| 0 | committed (or rendered), and every area was COLLECTED |
| 2 | committed (or rendered), but some areas are PARTIAL, NOT_TESTED or ERROR: the normal result on a real host |
| 64 | usage or engine error; nothing was committed (`isedraf verify`: an integrity problem was found) |
| 66 | another ISEDRAF run holds the lock; nothing was collected (`isedraf verify`: inconclusive, run it again) |
| 70 | refused under sudo or root, or Full Audit not supported here; nothing was collected |

## What output do I get?

- **Evidence**: one directory per run, its evaluations and a hash-chained ledger, in `~/.local/state/isedraf` or, for Full Audit, in `/var/lib/isedraf` (root only). Removing the package never deletes it.
- **A report** of the last committed run, as Markdown, HTML, JSON, CSV or a workbook. It never collects. It says how each source was read and which evidence it verified again. [Report guide](docs/REPORT_GUIDE.md).

## What it does not claim

- **NOT_TESTED is not a pass.** It means the fact was not observed, for example because your user may not read it. The report names the reason.
- **Results come only from the 54 native criteria** (EXPERIMENTAL; [one list](docs/reference/NATIVE_CRITERIA.csv), [one page each](docs/reference/criteria/)), over committed evidence. FAIL or MANUAL_REVIEW is a finding. An approved baseline means accepted, not secure.
- **`sshd -T` is the global effective configuration only.** Values that depend on `Match` blocks are reported as not resolved.
- **Full Audit does not read other users' authorized_keys files** that the `isedraf` account cannot read; those stay NOT_TESTED.
- **It is not a compliance tool, and not remote attestation.** A local root user can alter what ISEDRAF reads, its evidence and ISEDRAF itself.
- **It does not assess firewalls, antivirus, EDR, SIEM, backups, cloud or network controls, patch availability or CVEs.** A missing product is not a missing control.

The full list, with reasons, is in [Security and limitations](docs/SECURITY_AND_LIMITATIONS.md).

## Questions

**Does it change my host or send data?** It writes only to its own evidence store, opens no network connection and sends nothing.

**Does a change mean a compromise?** No. It is something to review, and a comparison without changes does not exclude a compromise.

**May I share a report?** Treat it as sensitive: it names accounts and addresses. [A report without names](docs/REPORT_GUIDE.md#a-report-without-names) explains sanitized copies.

## Where to read next

| If you want to | Read |
|---|---|
| install, run, and fix a refused run | [Getting started](docs/GETTING_STARTED.md) |
| understand statuses, runs and verification | [Evidence model](docs/EVIDENCE_MODEL.md) |
| review a run as an auditor, and check a fact by hand | [Auditor guide](docs/AUDITOR_GUIDE.md) |
| see what exists today, the design and the plans | [Current state](docs/CURRENT_STATE.md), [`docs/`](docs/README.md), [Roadmap](docs/roadmap/ROADMAP.md) |

[Project facts and limitations](AI.txt) · [Documentation index for AI tools](llms.txt)

## Security

[Report a vulnerability privately](SECURITY.md), or write to contact@itcms.gr. For bugs and ideas, [open an issue](https://github.com/itcmsgr/isedraf/issues/new/choose). Never put host evidence in a public issue.

## AI assistance and license

ISEDRAF is developed with AI assistance. AI systems help with design review, implementation, testing and documentation; they hold no ownership or architectural authority. Decisions, acceptance, releases and responsibility remain with Antonios Voulvoulis / ITCMS: [AI-assisted development](AI_ASSISTED_DEVELOPMENT.md).<br>
Mozilla Public License 2.0. Copyright © 2026 Antonios Voulvoulis / ITCMS. See [LICENSE](LICENSE).
