<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-SW-001

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-SW-001` does. The record is the only description of the criterion.

```text
ISE-SW-001  (version 1, EXPERIMENTAL)
Package Sources of the Distribution
Introduced in ISEDRAF 0.10.0. Needs at least a Standard Audit: the
  configuration of the package manager is readable without privilege on common
  distributions; that is necessary, not sufficient.

Purpose
  Package Sources of the Distribution: whether every package source in use is a
  known host of the distribution.

Why it matters
  A package from any source in use is installed with full rights. A source that
  nobody remembers adding is a way in, and one that replaced the usual source
  can deliver changed programs.

Check type      package sources
Severity        medium (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with apt, dnf, yum or zypper. NOT_APPLICABLE
                where no source is in use.

Facts required
  - every configured package source: file, address, switched on or off
  - which distribution this is

Dimensions
  declared  the configuration files of apt or of dnf, yum and zypper
  resolved  not evaluated
  active    not evaluated

How it is evaluated
  Input: the committed, verified snapshot only: sections/inventory.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - every configuration file of the package sources could be read
  Results:
    NOT_EVALUATED  the package sources were not collected, or a file or line
                   could not be read.
    NOT_APPLICABLE no source is switched on.
    PASS           every address of every source in use is a known host of this
                   distribution.
    MANUAL_REVIEW  a source in use has another address, or this version holds
                   no list for the distribution. The observations give file and
                   address.
  Never produced: FAIL
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - A company mirror and a supplier's own source are listed too: the criterion
    cannot know who chose them.
  - The name in the configuration is compared. Which server answered, and what
    it delivered, is not known.
  - Whether signatures are checked is shown in the list of sources and is not
    judged here.
  - Programs installed in another way, such as snap, Flatpak, containers, pip
    or by hand, are not covered.
  - A user name and password in an address are removed before anything is
    stored.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1inventory.json
      the digest that binds the inventory section
  - sections/inventory.json
      /evidence/subdomains/platform/data/id
      which distribution this is
  - sections/inventory.json
      /evidence/subdomains/software/collection_status
      whether the package sources were read
  - sections/inventory.json
      /evidence/subdomains/software/data/sources
      the configured package sources and their addresses

Manual verification (read-only)
  Read-only: `apt-cache policy` on Debian and Ubuntu, or `dnf repolist -v` on
  the others, lists the sources; the second one can contact them.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Find out who added the source and
  which packages came from it before it is switched off.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
