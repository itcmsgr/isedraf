<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Security and limitations

This page states what ISEDRAF does to a host, how its evidence is protected, what it
does not cover, and what it cannot conclude. It is meant to be read before relying on a
report.

## What a run does to the host

A run reads files under `/etc`, `/proc` and `/sys`, and may call a few standard read-only
tools when they are present: `ip`, `systemd-detect-virt`, `timedatectl` and `chronyc`. Tools
are run with fixed arguments and a clean environment, without a shell, with a time limit. A tool
that is missing makes the affected fact NOT_TESTED. Full Audit also runs `sshd -T`, with exactly
that one argument; it prints the configuration sshd would use and changes nothing.

ISEDRAF writes only inside its own evidence store. It is built not to change the host it
inspects: it does not edit configuration, restart services, create users, load kernel
modules or change audit, SSH, PAM or firewall settings.

It opens no network connection, sends no telemetry and checks for no updates. It runs no
daemon and leaves nothing running after a run. A Full Audit runs in a transient systemd unit
that ends with the run.

## Privilege

The standard audit runs as your own user. Facts it cannot read, such as `/etc/shadow` and
the sudo policy, are NOT_TESTED or PARTIAL, with the reason.

Under `sudo`, ISEDRAF runs only `audit`, `report`, `evaluate`, `baseline approve` and `list`, and answers `help [COMMAND]`, `--help` and `--version` from its installed definitions without reading evidence; every other command, `<command> --help` included, is refused with exit 70. It never asks for a password and never calls `sudo` itself. In a Full Audit:

- a root launcher starts a sandboxed systemd unit with a fixed property set: the file
  system read-only except the evidence store, no network, four capabilities as its bound;
- the engine that collects and interprets runs as the `isedraf` account, with no
  capabilities and no way to gain any;
- a supervisor performs exactly six fixed reads for the engine: `/etc/shadow`, the sudo
  policy files, the SSH server configuration files, `sshd -T`, the audit configuration and
  a bounded window of `/var/log/audit`. It accepts no path, no argument and no command from
  the engine, and interprets nothing. The engine keeps counts, times and sizes of the audit
  log only, never the text of a record;
- before that unit starts, two separate temporary units ask the kernel for its audit status
  and its loaded rules, with `auditctl -s` and `auditctl -l`. Each holds one capability,
  `CAP_AUDIT_CONTROL`, which the kernel wants for these questions and which would permit
  changes too; each runs its one command and ends. No other part of ISEDRAF holds it.

`sudo isedraf report` reads the Full Audit store without changing it and renders through
an unprivileged renderer that verifies the evidence first. `sudo isedraf baseline approve`
takes no argument: root reads only ISEDRAF's own records, an unprivileged
process verifies the evidence and builds the baseline, and root writes it only after
checking it against values it computes itself.

## How the evidence is protected

The standard store is a directory owned by the user who ran ISEDRAF, mode 0700, with files
mode 0600. The Full Audit store is `/var/lib/isedraf`, owned by root with mode 0700; ISEDRAF
refuses it, and never repairs it, if it is anything else. ISEDRAF refuses to use a store that is a symlink, belongs to someone else, or has
wider permissions, and refuses network and FUSE filesystems, where an atomic commit cannot
be relied on.

Each run is bound by SHA-256 digests and a hash-chained ledger, which ISEDRAF checks after
every commit and before every report. This detects accidental or casual change. It does
not protect against someone with root on the host, who can rewrite the store and the
ledger together. Runs are not signed, and there is no off-host copy unless you make one.

## What the evidence contains

A run contains account names, home directories, group memberships, hostnames, mount
points, network addresses and configuration content. Treat it as sensitive, like the host
configuration it describes.

The host is identified by a pseudonymous digest of its machine-id. The raw machine-id is
never stored in a run or shown in a report. Password hashes are never copied into
evidence.

`audit`, `evaluate` and `report`, with `sudo` too, also keep a private log of their steps in the
store, under `logs/`. It holds times, step names, status words and exit codes from a fixed list,
and no value read from the host. It is not evidence, and nothing protects it by a hash.

Do not attach evidence or reports to public issues.

## What ISEDRAF does not include

These are not part of this release. Some are the direction of the project; none is
promised here.

- beyond the one approved baseline: accepting a single change, exit codes that report a change
  (`check`), and per-domain judgements of a change;
- scores, and any judgement beyond the fifty-four native criteria;
- a statement that a framework or standard is met: the installed framework packs relate native
  results to item numbers, their mappings are drafts, and no pack states compliance;
- connection-specific SSH settings: `sshd -T` gives the global effective configuration,
  and values that depend on `Match` blocks are reported as not resolved;
- other users' authorized_keys files that the `isedraf` account cannot read: Full Audit
  has no privileged read for them, and they stay NOT_TESTED;
- PAM lines that the platform's libpam itself does not read: `@include` is followed on Debian
  and Ubuntu, where libpam reads it - the family is taken from `/etc/os-release`, an assumption
  about the library, not a check of it - and recorded as unsupported elsewhere; an absolute
  `@include` target is not read, and the PAM area says so;
- the mount tables of other processes and containers (the host's own is read);
- on SELinux-enforcing Rocky Linux and AlmaLinux, the time source details from `chronyc`
  in Full Audit: the tool is not run there, and the time area says so;
- signed evidence and signed exports, and PDF files (a browser prints the HTML report);
- kernel parameters, mandatory access control, services and scheduled jobs;
- software installed outside the system package manager (snap, Flatpak, containers, pip, by hand), the
  source each package came from, and whether a version is current or has a known defect;
- whether a DNS answer was false: no name is asked for.

## Limits of the results in this release

- **How a finding evolved** is measured for 13 of the 54 criteria, the ones that record a list of
  failing things. The others say `NOT_MEASURED`: they show that a finding is new, still there or
  resolved, not whether it grew.
- **A baseline does not track everything.** It always tracks host identity, accounts, login policy, PAM
  and SSH. It also tracks sudo, declared mounts and the declared audit configuration when the approved run
  holds them. It does not track the hostname, active mounts, authorized keys, time settings, the audit
  service, or the audit settings and rules in the kernel; two runs are still compared on these. Inventory,
  name services and the audit log are not compared: only a change of their collection status is shown.
- **Framework mappings are drafts.** No publisher and no second person reviewed them, and none of them
  is a statement of compliance. The RHEL 9 STIG pack has no link to the twenty criteria added in 0.9.0.
  There is no NIST CSF pack.
- **Sanitized copies.** Sanitization replaces identified private values. Some filenames composed entirely
  of recognized system or product vocabulary may remain visible, for example `50-isedraf-lab.rules`.
  The list of installed packages stays, with names and versions; a package your organization built can carry
  its name. Review sanitized reports before sharing them externally.
- **Clock synchronization** in a Full Audit of a host with chrony comes from the flag of the kernel, because
  the sandbox cannot ask the time service. chronyd clears that flag only with `rtcsync` in its configuration;
  without it, or when chronyd does not run, the result is NOT_EVALUATED. The time source and the offset are
  not known on this route. A Standard Audit can ask chrony.

## Outside the scope of ISEDRAF

ISEDRAF describes the local host only. It does not assess firewall effectiveness,
antivirus or EDR products, intrusion detection, SIEM, web application firewalls, backup
systems, cloud or network controls, remote patch availability, or vulnerabilities and CVEs.

A product that is not present on the host is never reported as a missing control. The
control may exist elsewhere.

## What no run can prove

- NOT_TESTED is not PASS: it means not observed.
- A host with no observed change is not shown to be uncompromised.
- An approved baseline is a decision to accept a state, not a security judgement.
- An unchanged comparison shows that the recorded state matches the approved one for the
  sections compared; it does not show what was not collected, and a reordering of
  configuration lines is reported as a change to review.
- The baseline and its ledger record are checked before every comparison, but someone with
  root on the host can rewrite the store, the baseline and the ledger together.
- Host evidence is not organizational compliance.
- Local verification is not remote attestation.

The [Auditor guide](AUDITOR_GUIDE.md) explains each of these, and how to check a fact
by hand.

## Where ISEDRAF has been run

The runtime is Python standard library only, with no compiled code, so the same package
installs on any architecture. That is not the same as having been tested there. Only
x86_64 has been measured; ARM64 has not been tested. The distributions and versions
actually measured are listed in the
[Platform compatibility record](reference/PLATFORM_COMPATIBILITY.md).

## How the project checks itself

- Every change passes an automated check suite before it is committed, covering tests,
  documentation claims, privacy and licensing.
- Static analysis runs on the code and the build workflows. The OpenSSF
  Scorecard result is public and linked from the README; it is about the repository, not about a host.
- Build artifacts carry build provenance and an SBOM. The source tarball and the DEB have
  been rebuilt byte-for-byte on a different distribution. On one machine all three packages are the
  same bytes in two builds with a umask of 022 and of 077. The RPM is not claimed to be byte-identical
  across rpm versions; its payload is consistent.
- Controls that are intended but not yet in force are recorded as such in the repository.
  Release signing and an SLSA level are not claimed.

## Reporting a security problem

Report vulnerabilities privately to contact@itcms.gr, not in a public issue.
[SECURITY.md](../SECURITY.md) explains what to include and what counts as a
security-sensitive defect. For ISEDRAF, a report that states something untrue, such as a
fact shown as observed when it was not, is a security defect.

## References

Normative sources, for readers who need them: the Full Audit authority model (AUTH-019 to
AUTH-032); store ownership and storage checks (STORE-026, STORE-027, AUTH-022); collector
execution rules (EXEC-011, D-13); scope boundary (D-09). Known gaps in
project controls: [Governance gaps](development/GOVERNANCE_GAPS.md). The frozen design is
under [docs/architecture](architecture/).
