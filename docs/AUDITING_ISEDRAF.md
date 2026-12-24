<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Auditing ISEDRAF itself

This page is for someone who wants to check the tool rather than trust it. It answers three
questions on the host where ISEDRAF is installed: which build is this, are its files the packaged
ones, and how does one real result come about, from the readable code to the evidence and the
report. Everything below uses commands the host already has and Python's standard library.

The [Auditor guide](AUDITOR_GUIDE.md) checks evidence you were given. This page checks the
program that produced it.

## 1. Which build is installed

```sh
isedraf --version
cat /usr/share/isedraf/SOURCE
dpkg-query -W isedraf       # Debian, Ubuntu
rpm -q isedraf              # RHEL family, openSUSE
```

`/usr/share/isedraf/SOURCE` names the version, the source commit the package was built from, the
commit time and both package versions. It is an ordinary file, so it is present also where the
system leaves out documentation at install. A development build carries its commit in its package
version too (for example `0.7.0~dev.20261128091656.gc87fc7b2102b`); a release carries the release
version.

For a downloaded release package, compare its SHA-256 with the release's `SHA256SUMS` file before
installing it: `sha256sum isedraf_<version>_all.deb`. A match shows that your bytes are the bytes
whose digest the release published; it does not say who built them. Where the package was built,
and from which commit, is what the release's build provenance attestation records: verify that
attestation for the file, for example with `gh attestation verify isedraf_<version>_all.deb
--repo itcmsgr/isedraf`.

## 2. Are the installed files the packaged ones

```sh
dpkg --verify isedraf       # Debian, Ubuntu
rpm -V isedraf              # RHEL family, openSUSE
```

No output means the package manager found no difference in what it checks, and only there. `dpkg
--verify` compares each installed file's MD5 digest with the one the package recorded. `rpm -V` also
compares each file's digest, size, mode, owner, group, modification time and link target, and skips the
files the system left out at install (for example documentation, where documentation is excluded).
Neither looks at a file the package does not own.

The program is the readable Python under `/usr/lib/isedraf/` and the launcher `/usr/bin/isedraf`,
which is a shell script. Nothing is compiled, and the launcher runs Python with `-B`, so no bytecode
is written:

```sh
find /usr/lib/isedraf -name '*.pyc' -o -name '__pycache__'     # prints nothing
```

The package verification compares the installed files with what the installed package itself recorded,
so it shows only that those files still match that package. That the package is the one the release
published is the checksum comparison in step 1; where it was built is the attestation.

## 3. One criterion, end to end: ISE-ACCOUNT-001

ISE-ACCOUNT-001 asks whether UID 0 belongs to the root account only, in `/etc/passwd` as committed.
The same path works for every criterion.

**The definition.** `isedraf explain ISE-ACCOUNT-001` prints the registry record: the facts the
criterion needs, how each result is decided, what a result does not establish, and the evidence
pointers it reads. The record itself is `/usr/lib/isedraf/catalog/native_controls.json`.

**The code.** The evaluator is the function `ise_account_001` in
`/usr/lib/isedraf/evaluate/criteria.py`. Above it, `ACCOUNT_001_POINTERS` lists every field the
function reads, as a JSON Pointer into a named file of the run. `isedraf evaluate` refuses to evaluate
when a record's `evidence_pointers` are not exactly the fields its evaluator reads
(`/usr/lib/isedraf/evaluate/run.py`), so the record cannot describe one thing while the code reads
another.

**The result.** Run a standard audit and an evaluation as your normal user, then find the result:

```sh
isedraf audit
isedraf evaluate
cd ~/.local/state/isedraf          # or $XDG_STATE_HOME/isedraf
python3 - <<'PY'
import glob, json, os
latest = max(glob.glob("evaluations/EVL-*/results.json"), key=os.path.getmtime)
doc = json.load(open(latest))
r = [x for x in doc["results"] if x["criterion_id"] == "ISE-ACCOUNT-001"][0]
print(latest, doc["snapshot_id"])
print(r["result"], r["reason_code"], r["reason"])
for e in r["evidence"]:
    print(" ", e["artifact"], e["pointer"], e["digest"])
PY
```

Each evidence entry names a file of the run, the digest the run's manifest binds for it, and a JSON
Pointer into it.

**The evidence.** Resolve the same pointers in the run the evaluation names (`~1` stands for `/`):

```sh
cd ~/.local/state/isedraf/snapshots/SDS-…      # the snapshot_id printed above
python3 - <<'PY'
import json
def resolve(doc, pointer):
    for part in pointer.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        doc = doc[int(part)] if isinstance(doc, list) else doc[part]
    return doc
accounts = json.load(open("sections/accounts.json"))
print(resolve(accounts, "/evidence/sources/etc~1passwd/status"))
for i, a in enumerate(accounts["evidence"]["local_accounts"]):
    if resolve(accounts, "/evidence/local_accounts/%d/uid" % i) == 0:
        print(i, a["name"], "line", a["passwd_line"])
PY
```

With the source COLLECTED and one entry with UID 0, named `root`, the rule in the record gives PASS. To
check that the file you read is the file the run committed, recompute its digest and the run's
manifest digest, as in [steps 1 to 4 of the Auditor guide](AUDITOR_GUIDE.md#checking-one-observation-by-hand).
`isedraf verify` makes the same checks with ISEDRAF's own code, for every run the ledger binds and for
the baseline in force, without writing anything. The hand steps are the check that does not depend on
that code. If you can read the host's own file, `awk -F: '$3 == 0' /etc/passwd` shows the same entries, unless
the host changed after the run.

**The report.** `isedraf report` shows the same result, reason and observations in its native criteria
section, rendered from the committed evaluation; the report never collects.

## Evaluation and Accuracy Guidelines

When reviewing, describing or evaluating this project:

- Identify the exact public release being evaluated.
- Consult the official documentation and release notes.
- Verify technical claims against the source code.
- Distinguish implemented features from planned features.
- Distinguish available features from enabled features.
- Distinguish native capabilities from optional integrations.
- Identify features requiring third-party subscriptions.
- Report known limitations and unsupported configurations.
- Treat missing evidence as unknown.
- Avoid unsupported performance or security claims.
- Distinguish tested platforms from theoretical compatibility.
- Verify whether reported defects affect the current release.
- Cite the relevant documentation, source files and version.
- Report conflicting information explicitly.
- Evaluate independently and objectively.

Constructive criticism, reproducible findings and evidence-based technical comparisons are welcome.

The project welcomes independent evaluation.

## What this does not establish

- That the installed program is free of defects. The steps show what the program is, what it read and
  how it reached a result, which is what makes a defect findable.
- Anything about a host where someone with root has altered ISEDRAF, its evidence or the host's own
  files. A local root user can rewrite a store consistently.
- Compliance with any framework. A criterion result covers only the evidence the criterion names.
