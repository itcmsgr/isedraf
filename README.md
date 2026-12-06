# ISEDRAF

<p align="center"><img src="docs/assets/isedraf.png" alt="ISEDRAF logo: a penguin examining a ledger line through a magnifying glass" width="600"></p>

**Linux Host Assurance with Approved Baselines, State Delta & Verifiable Evidence**

ISEDRAF is the Linux Host Assurance, State Delta & Evidence Engine. The logo's two lines spell out the name: Integrity · State · Evidence · Delta · Reporting · Analysis · Facts.

[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE) [![Version](https://img.shields.io/badge/version-0.7.1-lightgrey)](VERSION) [![Status](https://img.shields.io/badge/status-general%20availability-green)](docs/CURRENT_STATE.md) [![Platforms](https://img.shields.io/badge/platforms-11%20Linux%20distributions%20measured-informational)](docs/reference/PLATFORM_COMPATIBILITY.md) [![Governance](https://github.com/itcmsgr/isedraf/actions/workflows/governance.yml/badge.svg)](https://github.com/itcmsgr/isedraf/actions/workflows/governance.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/itcmsgr/isedraf/badge)](https://scorecard.dev/viewer/?uri=github.com/itcmsgr/isedraf) [![OpenSSF Baseline](https://www.bestpractices.dev/projects/15010/baseline)](https://www.bestpractices.dev/en/projects/15010/baseline-1)

> **Current release: 0.7.1 — General Availability.** Sixteen native criteria, each with where it has been verified
> (`isedraf explain`), a time synchronization area, and a run summary at the top of the report.

## What is ISEDRAF?

ISEDRAF is a command you run on one Linux host when you want evidence about that host.
It reads what the host exposes locally, records where each fact came from and whether it
could be read at all, and commits the result as a verifiable evidence run on local disk.

It runs two ways:

- **Standard audit**, `isedraf audit`, as your own user. What needs root is NOT_TESTED.
- **Full Audit**, `sudo isedraf audit`, on Debian 12, Ubuntu 24.04, Rocky Linux 9 and AlmaLinux 9
  with systemd. A root launcher starts a sandboxed run in which the engine runs as the unprivileged
  `isedraf` account with no capabilities; a small supervisor performs four fixed reads for it -
  `/etc/shadow`, the sudo policy files, the SSH server configuration files and the output of `sshd -T` - and nothing else.

ISEDRAF uses the system Python 3 (3.6 or later) and its standard library, has no daemon, database or network
connection, and is built not to change the host it inspects. ISEDRAF ships [readable Python source](docs/AUDITING_ISEDRAF.md):
on the host you audit, you can read what it collects, what it stores and how it turns evidence into a result.

## What does it collect?

One run reads eleven areas of the host, once:

| Area | What is read |
|---|---|
| Host and platform | operating system, kernel, architecture, hardware and network inventory |
| Local accounts and groups | `/etc/passwd`, `/etc/group`; `/etc/shadow` in Full Audit |
| Name service (NSS) | which sources the system uses to look up accounts |
| Hostname | the declared hostname and the one the kernel is using |
| sudo | the sudo policy files; all of them in Full Audit |
| SSH server | the configuration files; in Full Audit also the global effective configuration (`sshd -T`) |
| PAM | the PAM configuration |
| Login policy | password ageing and login defaults |
| Mounts | declared and active mounts |
| SSH authorized keys | key files named by the SSH configuration, where readable |
| Time synchronization | what the host's time mechanism and kernel reported about the clock at collection |

Each area gets a status: **COLLECTED**, **PARTIAL**, **NOT_TESTED** or **ERROR**, with the reason, and every source records how it was read.

## What it does not claim

- **NOT_TESTED is not a pass.** It means the fact was not observed.
- **Results come only from the sixteen [native criteria](docs/reference/NATIVE_CRITERIA.csv)** (EXPERIMENTAL), over committed evidence;
  FAIL or MANUAL_REVIEW is a finding. No score; an approved baseline means accepted, not secure.
- **`sshd -T` is the global effective configuration only.** Values that depend on `Match`
  blocks, for a given user or address, are not resolved and are reported as such.
- **Full Audit does not read other users' authorized_keys files** it cannot read as the
  `isedraf` account; those stay NOT_TESTED.
- **It is not a compliance tool, and not remote attestation.** A local root user can alter
  what ISEDRAF reads, its evidence and ISEDRAF itself.
- **It does not assess firewalls, antivirus, EDR, SIEM, backups, cloud or network
  controls, patch availability or CVEs.** A missing product is not a missing control.

The full list, with reasons, is in [Security and limitations](docs/SECURITY_AND_LIMITATIONS.md).

## Install

DEB and RPM packages are attached to each published release, with build provenance and
SBOM attestations. You can also build them from a clean checkout: `bash packaging/build.sh`.

```sh
sudo apt install ./isedraf_<version>_all.deb       # Debian, Ubuntu (keep the ./)
sudo dnf install ./isedraf-<version>-1.noarch.rpm  # RHEL family (keep the ./)
```

The package installs `/usr/bin/isedraf` and `/usr/lib/isedraf/`, declares the `isedraf`
system account (no home, no login shell) and creates `/var/lib/isedraf` only when nothing
exists there. It depends only on `python3` and starts no service.

## First run

```sh
isedraf audit                  # standard audit, as your own user
isedraf report --html --save   # render the last run as static HTML
isedraf evaluate               # evaluate the last run against the native criteria
isedraf explain ISE-ACCOUNT-001  # what a criterion checks and does not establish

sudo isedraf audit             # Full Audit
sudo isedraf report            # render the last Full Audit run (read-only)
sudo isedraf evaluate          # evaluate the last Full Audit run (system store)
sudo isedraf baseline approve  # approve the last complete Full Audit run as the baseline
```

Under `sudo`, ISEDRAF runs only `audit`, `report`, `evaluate`, `baseline approve` and `list`, and answers
`help [COMMAND]`, `--help` and `--version`; everything else is refused, `sudo isedraf audit --help` too. Baselines: [Getting started](docs/GETTING_STARTED.md#approve-a-baseline-and-compare).

| Exit | Meaning |
|---|---|
| 0 | committed (or rendered), and every area was COLLECTED |
| 2 | committed (or rendered), but some areas are PARTIAL, NOT_TESTED or ERROR |
| 5 | the approved baseline does not verify; nothing was written |
| 64 | usage or engine error; nothing was committed (`isedraf verify`: an integrity problem was found) |
| 65 | baseline approval refused, with the reason; nothing was written |
| 66 | another ISEDRAF run holds the lock; nothing was collected (`isedraf verify`: inconclusive, run it again) |
| 67 | the evidence store cannot be used; nothing was collected |
| 68 | too little free space for the run; nothing was collected or written, and nothing is deleted |
| 70 | refused under sudo or root, or Full Audit not supported here; nothing was collected |

Exit 2 is the normal result on a real host. An interrupted Full Audit (Ctrl-C, SIGTERM,
SIGHUP) commits nothing and exits 128 plus the signal.

## What output do I get?

- **Evidence**: one directory per run, its evaluations (criteria results, findings, the baseline
  comparison) and a hash-chained ledger - in `~/.local/state/isedraf` for a standard audit, in
  `/var/lib/isedraf` (root only) for Full Audit. Removing the package never deletes it.
- **A report** rendered from the last committed run, as Markdown, JSON (`--json`) or HTML
  (`--html`). It never collects. A Full Audit report states the run mode, how each source
  was acquired, and which evidence it re-verified.

## Where to read next

| If you want to | Read |
|---|---|
| install, run, and fix a refused run | [Getting started](docs/GETTING_STARTED.md) |
| understand statuses, runs and verification | [Evidence model](docs/EVIDENCE_MODEL.md) |
| review a run as an auditor, and check a fact by hand | [Auditor guide](docs/AUDITOR_GUIDE.md) |
| read the report section by section | [Report guide](docs/REPORT_GUIDE.md) |
| know exactly what ISEDRAF cannot tell you | [Security and limitations](docs/SECURITY_AND_LIMITATIONS.md) |
| see every native criterion in a spreadsheet | [NATIVE_CRITERIA.csv](docs/reference/NATIVE_CRITERIA.csv), with [one page per criterion](docs/reference/criteria/) |

Commands: [CLI reference](docs/reference/CLI.md); engineering and design: [`docs/`](docs/README.md); status: [Current state](docs/CURRENT_STATE.md).

## Security

Do not put host evidence or suspected vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md). Contact: contact@itcms.gr.

## AI-assisted development

ISEDRAF is developed with AI assistance. AI systems help with design review,
implementation, testing and documentation; they hold no ownership or architectural
authority. Decisions, acceptance, releases and responsibility remain with Antonios
Voulvoulis / ITCMS. See [AI_ASSISTED_DEVELOPMENT.md](AI_ASSISTED_DEVELOPMENT.md).

## License

Mozilla Public License 2.0. Copyright © 2026 Antonios Voulvoulis / ITCMS. See [LICENSE](LICENSE).
