<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-NET-002

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-NET-002` does. The record is the only description of the criterion.

```text
ISE-NET-002  (version 1, EXPERIMENTAL)
Name Files Changed by Root Only
Introduced in ISEDRAF 0.10.0. Needs at least a Standard Audit: the owner and
  mode of these files can be seen by every user; that is necessary, not
  sufficient.

Purpose
  Name Files Changed by Root Only: whether an account other than root can
  change a file that decides where a name leads.

Why it matters
  A line in /etc/hosts or another DNS server in /etc/resolv.conf redirects
  names on this host without any attack on the network.

Check type      name resolution
Severity        high (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host. Role-independent. This criterion never yields
                NOT_APPLICABLE.

Facts required
  - owner, group and mode of /etc/resolv.conf, /etc/hosts and
    /etc/nsswitch.conf, and of the file a link leads to

Dimensions
  declared  the three files as observed in the committed snapshot
  resolved  not evaluated
  active    not evaluated

How it is evaluated
  Input: the committed, verified snapshot only: sections/inventory.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - the owner and mode of all three files were observed
  Results:
    NOT_EVALUATED  one of the files was not there or was not observed, and none
                   of the others can be changed.
    PASS           only root can change the files. The file the systemd
                   resolver writes may belong to its own account.
    FAIL           a file belongs to another account, or another group or every
                   user may write to it.
  Never produced: NOT_APPLICABLE, MANUAL_REVIEW
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - What the files say is not judged. The DNS servers are listed in the report
    for a person to check.
  - Access lists (ACL) and the directories above the files are not evaluated.
  - A program that runs as root, such as a network manager or a DHCP client,
    can write these files.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1inventory.json
      the digest that binds the inventory section
  - sections/inventory.json
      /evidence/subdomains/dns/data/files
      owner, group and mode of /etc/resolv.conf, /etc/hosts and
      /etc/nsswitch.conf

Manual verification (read-only)
  Read-only: `ls -lnL /etc/resolv.conf /etc/hosts /etc/nsswitch.conf` prints
  owner, group and mode as numbers.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Find out which program writes the
  file before its owner or mode is changed.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
