<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
<!-- GENERATED FILE — DO NOT EDIT MANUALLY.
     Source: lib/isedraf/catalog/native_controls.json and verification.json
     Regenerate: python3 scripts/docs/criteria_pages.py generate
     `make check` fails when this page and the registry disagree. -->

# ISE-NET-001

**GENERATED FILE — DO NOT EDIT MANUALLY**

This page renders the registry record, exactly as `isedraf explain ISE-NET-001` does. The record is the only description of the criterion.

```text
ISE-NET-001  (version 1, EXPERIMENTAL)
DNS Answers Checked on This Host
Introduced in ISEDRAF 0.10.0. Needs at least a Standard Audit: resolv.conf and
  the state of the local resolver are readable without privilege; that is
  necessary, not sufficient.

Purpose
  DNS Answers Checked on This Host: whether this host checks the DNSSEC
  signature of the answers it gets.

Why it matters
  A false DNS answer sends users and programs to another server. DNSSEC lets
  the host see that an answer was changed, but only if something on the host
  checks it.

Check type      name resolution
Severity        low (default_severity; a FAIL finding takes it unchanged)
Applicability   Every Linux host with a DNS server. Role-independent. This
                criterion never yields NOT_APPLICABLE.

Facts required
  - the DNS servers of the host
  - who answers: the local systemd resolver, another local program, or a remote
    server
  - the DNSSEC setting the running resolver reports, for each link

Dimensions
  declared  not evaluated: the setting in use is read, not the file
  resolved  the DNS servers in resolv.conf, or those behind the local resolver
  active    what the running resolver reported at the time of the run

How it is evaluated
  Input: the committed, verified snapshot only: sections/inventory.json whose
    digest matches the snapshot manifest.
  Evidence is sufficient when:
    - at least one DNS server was read
    - where the local systemd resolver answers, it reported its DNSSEC setting
  Results:
    NOT_EVALUATED  no DNS server was read, the running resolver gave no answer,
                   or the value is not known.
    PASS           the local resolver checks DNSSEC on every link.
    FAIL           DNSSEC is off for the host or for a link, or programs ask a
                   remote server directly, so nothing on this host checks an
                   answer.
    MANUAL_REVIEW  the resolver gives up DNSSEC when a server seems not to
                   support it, or another program on this host answers and its
                   configuration is not read.
  Never produced: NOT_APPLICABLE
  the result is a function of the committed evidence alone; evaluating the same
  snapshot again yields the same result and the same evidence references.

Limitations - what a result does not establish
  - No name is asked for: whether an answer was false cannot be seen here.
  - A DNS server in the network can check DNSSEC itself. That helps, but the
    way from it to this host stays open.
  - Most distributions ship with DNSSEC off, so FAIL is the usual result on a
    new host.
  - Names of a domain that is not signed cannot be checked by anyone.
  - The records of your own domain at its provider are outside a host audit.

Evidence pointers
  - manifest.json
      /manifest_core/auxiliary_artifacts/sections~1inventory.json
      the digest that binds the inventory section
  - sections/inventory.json
      /evidence/subdomains/dns/data/servers
      the DNS servers of the host
  - sections/inventory.json
      /evidence/subdomains/dns/data/resolver
      who answers: the local systemd resolver, another local program, or a
      remote server
  - sections/inventory.json
      /evidence/subdomains/dns/data/settings
      what the running resolver reported about DNSSEC, for the host and for
      each link

Manual verification (read-only)
  Read-only: `resolvectl dnssec` prints the setting for each link;
  `cat /etc/resolv.conf` shows the DNS servers.

Remediation guidance (illustrative; ISEDRAF changes nothing)
  Guidance only; ISEDRAF changes nothing. Test on one host first: with DNSSEC
  on, a name whose signature is broken no longer resolves, and some company DNS
  servers do not support it.

Baseline state  belongs to an evidence store, not to a criterion:
                `isedraf evaluate` (or `sudo isedraf evaluate`) compares the
                latest run with the store's approved baseline
Delta           per run, in the Baseline comparison of the evaluation and of
                the report (since 0.4.0)

Verified on (matrix 7aea7e19d7ff)
  No independent verification recorded.
```
