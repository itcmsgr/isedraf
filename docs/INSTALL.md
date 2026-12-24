<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Install

Find your system and run its two commands. The link always gives the newest release. Keep the
`./` before the file name: without it the package manager looks in its repositories instead.
Where `wget` is missing, use `curl -fLO` with the same address. What was tested on each system is in
[What was tested](#what-was-tested).

## Debian 12

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-debian12.deb
sudo apt update && sudo apt install -y ./isedraf-debian12.deb
```

Both audits run here: `isedraf audit` and `sudo isedraf audit`.

## Debian 13

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-debian13.deb
sudo apt update && sudo apt install -y ./isedraf-debian13.deb
```

The standard audit runs here: `isedraf audit`. The Full Audit is refused with exit 70, and nothing is collected.

## Ubuntu 24.04

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-ubuntu24.04.deb
sudo apt update && sudo apt install -y ./isedraf-ubuntu24.04.deb
```

Both audits run here: `isedraf audit` and `sudo isedraf audit`.

## Ubuntu 22.04

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-ubuntu22.04.deb
sudo apt update && sudo apt install -y ./isedraf-ubuntu22.04.deb
```

The standard audit runs here: `isedraf audit`. The Full Audit is refused with exit 70, and nothing is collected.

## Ubuntu 26.04

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-ubuntu26.04.deb
sudo apt update && sudo apt install -y ./isedraf-ubuntu26.04.deb
```

The standard audit runs here: `isedraf audit`. The Full Audit is refused with exit 70, and nothing is collected.

## RHEL 9, Rocky Linux 9 and AlmaLinux 9

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-el9.rpm
sudo dnf install -y ./isedraf-el9.rpm
```

On Rocky Linux 9 and AlmaLinux 9 both audits run: `isedraf audit` and `sudo isedraf audit`. On RHEL 9 the
standard audit runs, and the Full Audit is refused with exit 70.

## RHEL 10, Rocky Linux 10 and AlmaLinux 10

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-el10.rpm
sudo dnf install -y ./isedraf-el10.rpm
```

The standard audit runs here: `isedraf audit`. The Full Audit is refused with exit 70, and nothing is collected.

## AlmaLinux 8

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-el8.rpm
sudo dnf install -y ./isedraf-el8.rpm
```

The standard audit runs here: `isedraf audit`. The Full Audit is refused with exit 70, and nothing is collected.
A stock AlmaLinux 8 has no `/usr/bin/python3`. ISEDRAF then runs with the system's own `platform-python`, as
your normal user only: under root or `sudo` every command is refused, `--version` and help included.

## openSUSE Leap 15.6

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/isedraf-opensuse15.6.rpm
sudo zypper install --allow-unsigned-rpm ./isedraf-opensuse15.6.rpm
```

The standard audit runs here: `isedraf audit`. The Full Audit is refused with exit 70, and nothing is collected. The packages are not signed yet, so `zypper` needs the option above.

## What was tested

| System | Install, upgrade, standard audit, report, remove | Full Audit |
|---|---|---|
| Debian 12 | tested, 12 | supported |
| Debian 13 | tested, 13 | refused |
| Ubuntu 22.04, 24.04, 26.04 | tested, 22.04.5, 24.04.5, 26.04.1 | supported on 24.04 only |
| AlmaLinux 8, 9, 10 | tested, 8.10, 9.9, 10.3 | supported on 9 only |
| Rocky Linux 9, 10 | tested, 9.9, 10.3 | supported on 9 only |
| RHEL 9, 10 | tested in Red Hat's own base image, 9.9, 10.3; not on an installed RHEL | refused |
| openSUSE Leap 15.6 | tested, 15.6, on a virtual machine | refused |
| SUSE Linux Enterprise, Fedora, Oracle Linux, Amazon Linux | not tested | refused |
| Every ARM64 system | not tested | not tested |

The second column was tested on x86_64: openSUSE on a virtual machine, the others in containers. The full record, with the
results on virtual machines, is in [Platform compatibility](reference/PLATFORM_COMPATIBILITY.md).

## Check the download

```sh
wget https://github.com/itcmsgr/isedraf/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

The answer names your file and says `OK`. A release also carries build provenance:
`gh attestation verify FILE --repo itcmsgr/isedraf`.

## First audit

The installation ends with these commands on the screen. It starts nothing and collects nothing.

```sh
isedraf audit                  # as your own user
isedraf report --html --save   # the report of that run
```

Exit 2 is the normal answer on a real host: some areas need root and are NOT_TESTED. For the Full
Audit run `sudo isedraf audit`, then `sudo isedraf report`. More in
[Getting started](GETTING_STARTED.md).

## Upgrade

Run the same two commands again. Your evidence and your approved baseline stay as they are.

## Remove

```sh
sudo apt remove isedraf        # Debian, Ubuntu
sudo dnf remove isedraf        # RHEL, Rocky Linux, AlmaLinux
sudo zypper remove isedraf     # openSUSE
```

Evidence in `/var/lib/isedraf` and in `~/.local/state/isedraf` stays until you delete it.
