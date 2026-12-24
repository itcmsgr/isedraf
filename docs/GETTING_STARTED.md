<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Getting started

This page takes you from a checkout to your first report, and explains what to do when
ISEDRAF refuses to run. It assumes you administer Linux hosts; it does not assume you know
anything about how ISEDRAF is built.

## What you need

- A Linux host with Python 3.6 or later as `python3` (or a newer `python3.x`, or
  `/usr/libexec/platform-python` on a stock AlmaLinux 8). ISEDRAF uses the interpreter
  the host already has and never installs one.
- A normal user account for the standard audit, and a home directory, or
  `XDG_STATE_HOME`, on a local filesystem such as ext4, XFS or btrfs.
- For Full Audit: `sudo`, systemd, and Debian 12, Ubuntu 24.04, Rocky Linux 9 or
  AlmaLinux 9. The package provides the rest.

Nothing else: no extra Python modules, no service, no network access.

## Build and install the package

To install a release, follow [Install](INSTALL.md): two commands for your system. You can also
build the packages yourself from a clean checkout. The build refuses a tree with
uncommitted changes, so the DEB and RPM always carry the same code.

```sh
git clone https://github.com/itcmsgr/isedraf.git
cd isedraf
bash packaging/build.sh
```

The results are in `dist/packages/`. The RPM is built only when `rpmbuild` is installed.

```sh
sudo apt install ./dist/packages/isedraf-latest_all.deb        # Debian, Ubuntu
sudo dnf install ./dist/packages/isedraf-latest.noarch.rpm     # RHEL family
```

Keep the `./`: with it, `apt` and `dnf` install that file; without it, they look the name up in
your configured repositories instead. A downloaded release package installs the same way, for
example `sudo apt install ./isedraf_<version>_all.deb`.

Installing needs root, as any package does. The package installs `/usr/bin/isedraf` and
`/usr/lib/isedraf/`, declares the `isedraf` system account through systemd-sysusers (no
home, no login shell, never removed on uninstall) and creates `/var/lib/isedraf`, owned by
root with mode 0700, only when nothing exists at that path. It starts nothing.

**Tab completion (bash).** The package also installs a bash completion file at
`/usr/share/bash-completion/completions/isedraf`. In a new shell, where the distribution's
`bash-completion` package is installed, `isedraf <Tab>` completes commands, each command's own
options and the installed criterion IDs (`isedraf explain ISE-<Tab>`). It never reads an
evidence store and never offers a snapshot ID. Without `bash-completion` nothing is loaded and
`isedraf` works the same; to use the completion anyway, run
`source /usr/share/bash-completion/completions/isedraf` in your shell. Other shells: not
provided. After `sudo isedraf`, completion offers the same commands as for your user; under
sudo only `audit`, `report` (`--json`, `--html`), `evaluate` and `baseline approve` run.

### Check what you installed

1. *Which code am I running?* `/usr/lib/isedraf/`: readable Python, and no bytecode is
   written.
2. *Which build did it come from?* `cat /usr/share/isedraf/SOURCE` names the version and the
   commit the package was built from. It is an ordinary file, so it is installed even where
   the system leaves out documentation (openSUSE does, with `rpm.install.excludedocs = yes`).
   Where the documentation is installed, `/usr/share/doc/isedraf/SOURCE` holds the same bytes.
3. *Are the installed files the packaged ones?* `dpkg --verify isedraf` or `rpm -V isedraf`.

To try ISEDRAF without installing, run it from the checkout: `./bin/isedraf audit`.

## Run it once

As your normal user:

```sh
isedraf audit
```

This reads the [twelve areas](#the-twelve-areas), commits them as one run
and prints a summary. This is a real run: ISEDRAF 0.7.1-rc1 · CPython 3.6.8 · Standard Audit, on
AlmaLinux 8.10 with only `platform-python` (the snapshot id, host id and evidence path are
replaced by placeholders):

```text
------------------------------------------------------------------------------
ISEDRAF 0.7.1-rc1 | isedraf audit
Standard Audit, your personal evidence store
snapshot SDS-<time>-<id>, collected <time>
------------------------------------------------------------------------------
host identity: COLLECTED, host id
  sha256:<host id>
privilege level: UNPRIVILEGED - evidence that needs root is NOT_TESTED, never
  assumed

Committed: one run, incomplete (some areas could not be fully read).
Coverage of 11 areas: 8 COLLECTED, 2 PARTIAL, 1 NOT_TESTED, 0 ERROR.
Not fully collected:
  accounts        PARTIAL    etc/shadow: SOURCE_UNREADABLE: etc/shadow could
                             not be read: permission denied. Password and
                             ageing evidence requires privilege; nothing about
                             it was observed. Full Audit (sudo isedraf audit)
                             reads /etc/shadow.
  sudo            NOT_TESTED /etc/sudoers could not be read
                             (SOURCE_UNREADABLE). Full Audit (sudo isedraf
                             audit) reads the sudo policy files.
  authorizedkeys  PARTIAL    UNRESOLVED_SOURCE_UNIVERSE for 30 of 30
                             account(s): ACCOUNT_EVIDENCE_INCOMPLETE,
                             CANDIDATE_NOT_OBSERVED
Full Audit runs on Debian 12, Ubuntu 24.04, Rocky Linux 9, AlmaLinux 9, with
systemd.
Stored in your personal evidence store: <your state directory>/isedraf
  (private to you: a 0700 directory only your account can read)
Next:
  isedraf evaluate     evaluate this run against the native criteria
  isedraf report       show the report of this run
Exit 2 means the run was committed with incomplete areas. Without root that is
expected. It is not a security verdict.
```

The exit code was 2: the run was committed, and some areas were not fully observed. Each
area that was not fully collected is listed with its reason; where a Full Audit fixed
operation reads more, the summary says so. On a real host run without root, that is the
expected result. [Evidence model](EVIDENCE_MODEL.md) explains each status.

### The twelve areas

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
| Audit subsystem | the daemon's configuration, rule files and service state; in Full Audit also what the kernel holds and what the log shows |

## Run a Full Audit

```sh
sudo isedraf audit
sudo isedraf report            # or --json, --html, --csv
sudo isedraf report --html --framework all --since SDS-ID --sanitized
```

Under sudo the report accepts fixed forms only: a format, then `--framework all`, then `--since` with the
identifier of an earlier Full Audit run, then `--sanitized`. `isedraf report --help` lists them. No path, no
file name and no other option is accepted.

Full Audit runs in a sandboxed systemd unit. The engine runs as the `isedraf` account with
no capabilities; a supervisor in the unit performs six fixed reads for it and nothing
else: `/etc/shadow`, the sudo policy files, the SSH server configuration files,
`sshd -T`, the audit configuration in `/etc/audit`, and a bounded window of the audit log
(counts and times only, never the text of a record). Two separate temporary units
first ask the kernel for its audit status and loaded rules (`auditctl -s`, `auditctl -l`). Every other source is read by the engine itself, and the evidence records which
way each source was read.

The run is committed to `/var/lib/isedraf`, readable only by root. `sudo isedraf report`
renders the last Full Audit run read-only: it changes nothing in the store, and the report
says which evidence it re-verified. Ctrl-C, SIGTERM or SIGHUP stops a Full Audit before it
commits; nothing is committed and the exit code is 128 plus the signal.

## Render the report

```sh
isedraf report                 # Markdown to the terminal
isedraf report --html --save   # static HTML file inside the evidence store
isedraf report --json          # the machine-readable report
```

`--save` prints the path of the file it wrote. The report is rendered from the last
committed run and never collects anything new. [Report guide](REPORT_GUIDE.md) explains
what each part means.

## Approve a baseline and compare

A baseline is one run you approve as the reference. Later evaluations record, section by
section, whether the host's recorded state still matches it.

```sh
sudo isedraf audit
sudo isedraf baseline approve   # approves the run just committed; it takes no snapshot name
sudo isedraf audit              # later
sudo isedraf evaluate           # compares the new run with the approved one
sudo isedraf report             # shows the comparison under "Baseline comparison"
```

- The baseline profile `v0.9-default-1` requires host identity, accounts, SSH, login policy
  and PAM. It also tracks sudo, the declared mounts and the declared audit configuration
  when the approved run holds them; the approval names each one it does not track, and why.
  A baseline approved by an earlier version keeps its profile.
- A run where a required one is not COLLECTED is refused with exit 65, naming each section and
  why; nothing is written, and no earlier run is approved instead.
- Approved means accepted, not secure. A MODIFIED section is to be reviewed; it is never
  called a regression or an improvement. NOT_COMPARABLE means the two runs cannot be
  compared for that section (for example it was not COLLECTED), not that something was
  removed.
- One baseline per store in this release; approving again is refused with exit 65.
  Accepting a change, re-approving and choosing the tracked sections come later.
- If an approval was interrupted, `sudo isedraf baseline approve` completes it for the run
  it had recorded. Until then `evaluate` exits 5.
- `evaluate` exits 5, writing nothing, when the baseline files or the run they approve do
  not verify.
- A standard audit cannot read `/etc/shadow`, so it is always refused. In a development
  store (`ISEDRAF_STATE_ROOT`), `isedraf baseline approve <SDS-id>` approves a complete run
  marked `DEV`; it is never a production baseline.

## Where the evidence lives

The evidence store is `$XDG_STATE_HOME/isedraf` when `XDG_STATE_HOME` is an absolute
path, and `~/.local/state/isedraf` otherwise. ISEDRAF creates it with mode 0700.

Inside it, each run is a directory under `snapshots/`, recorded in a ledger under
`ledger/`. Saved reports go to `reports/`. Each `audit`, `evaluate` and `report` also keeps a
private log of its steps in `logs/`; the newest 20 stay. A log is not evidence and holds no value
read from your host ([details](operator/STORAGE_AND_OUTPUTS.md#the-run-log)). Back up the whole
directory if you need to keep the evidence. Uninstalling the package does not touch it; delete it yourself when you no
longer need it.

## When a run is refused

ISEDRAF never falls back to another location or quietly repairs anything. It stops and
says why.

| Message says | Exit | What to do |
|---|---|---|
| Under sudo or root, ISEDRAF runs only: (then one line each for `sudo isedraf audit`, `report`, `evaluate`, `baseline approve`, `list`, whether anything was written, and the private export command) | 70 | run other commands as your normal user; under sudo, `baseline approve` takes no snapshot name. `sudo isedraf help [command]`, `sudo isedraf --help` and `sudo isedraf --version` are answered; `sudo isedraf <command> --help` is refused like the command |
| this session was started through sudo for a non-root account (SUDO_USER is set) | 70 | log in as that account directly, for example `su - <account>`, and run `isedraf` there |
| FULL_AUDIT_UNSUPPORTED | 70 | Full Audit needs systemd and one of the four platforms above |
| ENGINE_IDENTITY_MISSING | 70 | reinstall the package, which declares the `isedraf` account |
| ENGINE_UNSAFE_INSTALL | 64 | `/usr/lib/isedraf` must be root-owned and not writable by others |
| the evidence store ... has mode ... it must be 0700 | 67 | `chmod 700` the directory yourself |
| is not a directory (a symlink or file is refused) | 67 | replace the link with a real directory |
| is owned by uid ..., not the invoking uid | 67 | use your own directory; stores are per user |
| INSUFFICIENT_SPACE: the filesystem holding ... has ... available; this run needs ... | 68 | free space on that filesystem and run the command again. The message states what is available and what the run needs (a margin over the store's recent snapshots, at least 8 MiB, plus 1 MiB kept for a ledger recovery record). Nothing was collected; ISEDRAF never deletes evidence to make room |
| STORAGE_UNSUITABLE ... nfs, cifs, fuse ... | 67 | point `XDG_STATE_HOME` at a directory on a local disk |
| STORAGE_NOT_ESTABLISHED | 67 | use a local ext4, XFS or btrfs directory |
| STATE_ROOT_UNUSABLE: /var/lib/isedraf ... | 67 | restore it as a root-owned 0700 directory; ISEDRAF never repairs it |
| neither XDG_STATE_HOME nor HOME is an absolute path | 64 | set one of them |
| another ISEDRAF run holds the lock | 66 | wait for the other run to finish |
| no committed audit run ... run `isedraf audit` first | 64 | run the audit, then report |
| INCOMPLETE_FOR_BASELINE | 65 | the run lacks a COLLECTED required section; the message names each one. Fix the cause, run a Full Audit again, approve |
| BASELINE_CLASS_NOT_ADMITTED | 65 | a standard-audit run cannot become a baseline; use `sudo isedraf baseline approve` |
| BASELINE_ALREADY_APPROVED | 65 | this store already has its baseline |
| BASELINE_POINTER_MISSING | 5 | an approval was interrupted; run the same approve command again |
| BASELINE_ARTIFACT_INVALID, BASELINE_SOURCE_INVALID, BASELINE_POINTER_MISMATCH | 5 | the baseline or the run it approves was changed or removed; ISEDRAF never repairs it |

Nothing is collected or committed in any of these cases.

The last row also appears when the most recent run was made with `isedraf identity`, which
records host identity only. A report is always built from an audit run.

## Development runs

Setting `ISEDRAF_STATE_ROOT` to an absolute path sends evidence there instead. Everything
produced that way is marked `DEV`, and is never production evidence. It is meant for
development and testing, and it is refused under root and sudo.

## The other commands

| Command | What it does |
|---|---|
| `isedraf audit` | collect all twelve areas once and commit one run |
| `isedraf report` | render the last committed run; `--json`, `--html`, `--save` |
| `isedraf list` | what your store holds: committed runs, evaluations, the baseline, saved reports with their paths, the last run log; `--all` for every entry |
| `isedraf verify` | check your store's internal integrity, read-only: the ledger chain, every run it binds and the baseline in force; exit 0 verified, 64 a problem found, 66 inconclusive (run it again) |
| `sudo isedraf list` | what the system store holds, read-only: Full Audit runs, the baseline, evaluation identities; `--all` for every entry |
| `sudo isedraf audit` | Full Audit; commits to `/var/lib/isedraf` |
| `sudo isedraf report` | render the last Full Audit run, read-only; `--json`, `--html` or `--csv`, each also with `--framework all`; `--since SDS-ID` compares it with that earlier run, `--sanitized` replaces the names of the host |
| `isedraf evaluate` | evaluate the last run against the native criteria and, when a baseline is approved, compare with it |
| `sudo isedraf evaluate` | the same for the Full Audit store |
| `isedraf explain <criterion>` | what a criterion checks and what a result does not establish |
| `sudo isedraf baseline approve` | approve the latest complete Full Audit run as the baseline |
| `isedraf baseline approve <SDS-id>` | approve a complete development (`DEV`) run |
| `isedraf identity` | record host identity only, as its own committed run |
| `isedraf inventory` | print the host inventory now; commits nothing (`--json` for the data) |
| `isedraf` or `isedraf help` | the start page: the workflow, with complete commands |
| `isedraf help --all` or `isedraf --help` | every command, grouped |
| `isedraf help <command>` or `isedraf <command> --help` | one command: what it does, who runs it, what it writes, its exit codes and examples; an unknown command exits 64 and lists the valid ones |
| `isedraf --version` | print the version |

Help and the version work the same under `sudo` in these forms: `sudo isedraf help`, `sudo isedraf help <command>`, `sudo isedraf --help`,
and `sudo isedraf --version`; `sudo isedraf <command> --help` is refused with exit 70. They read no
evidence, open no store and start nothing. Under sudo they
need `/usr/bin/python3`; on a host without it (a stock AlmaLinux 8 has only `platform-python`)
they are refused with exit 70, and `isedraf help` as your normal user gives the same text.

The same help, for every command, is in the [command reference](reference/CLI.md).

## References

Normative sources, for readers who need them: storage and store refusal
(STORE-026, STORE-027, D-116); the Full Audit route and its report (AUTH-019, AUTH-032);
exit codes (OUT-001, `lib/isedraf/exitcodes.json`); development state root (PRIV-004). Measured platforms:
[Platform compatibility](reference/PLATFORM_COMPATIBILITY.md).
