#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Stores with an approved baseline, made by the released versions 0.4.0 to 0.7.1.
# Implements: BASE-021, D-140, EVAL-006, NORM-039
#
# A baseline keeps the profile it was approved under. The only proof is a baseline an earlier
# version approved, so this generator takes the code of each release out of the history of this
# repository, runs it on an invented host as an ordinary user (ISEDRAF_STATE_ROOT, CLAUDE.md
# section 5) and keeps what it wrote. For 0.4.0 and 0.7.1 the whole store is kept, for every
# version the ledger record of the approval and the evaluation made with the baseline in force.
#
# The file is made once and is not reproducible: snapshot identifiers carry a time and a random
# part. Run it only to add a release.
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="test-vectors/v09/v1/old-stores.json"
# meta:binaries="git,python3"
# =============================================================================
"""usage: old_baseline_stores.py   (writes test-vectors/v09/v1/old-stores.json)"""
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "test-vectors" / "v09" / "v1" / "old-stores.json"
RELEASES = (("0.4.0", "ecb4a30"), ("0.5.0", "8da0220"), ("0.6.0", "fb7602c"),
            ("0.7.0", "5137b14"), ("0.7.1", "ad31af0"))
WHOLE = ("0.4.0", "0.7.1")
SSHD = "PermitRootLogin no\nPasswordAuthentication no\n"
HOST = {
    "etc/machine-id": "3f9a1c0b7d2e4a68b5c6d7e8f9a0b1c2\n",
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n",
    "etc/group": "root:x:0:\nalice:x:1000:\n",
    "etc/shadow": "root:*:19000:0:99999:7:::\nalice:!:19000::::::\n",
    "etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\n",
    "etc/hostname": "fixturehost\n",
    "proc/sys/kernel/hostname": "fixturehost\n",
    "etc/ssh/sshd_config": SSHD,
    "etc/login.defs": "PASS_MAX_DAYS 90\n",
    "etc/security/pwquality.conf": "minlen = 12\n",
    "etc/security/faillock.conf": "deny = 5\n",
    "etc/security/limits.conf": "* hard core 0\n",
    "etc/pam.d/sshd": "auth required pam_unix.so\naccount required pam_unix.so\n",
    "etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
}


def read(path):
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8")


def engine(code, state, *argv):
    """One command of the old release, on its own code and an empty environment. The one fact it
    would take from the machine it runs on, uname(2), is an invented one."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": state,
           "ISEDRAF_STATE_ROOT": os.path.join(state, "root")}
    call = ("import os, sys; sys.path.insert(0, %r); "
            "os.uname = lambda: os.uname_result(('Linux', 'fixturehost', '6.0.0-example', '#1', "
            "'x86_64')); from isedraf import cli; "
            "sys.exit(cli.main(sys.argv[1:]))" % os.path.join(code, "lib"))
    done = subprocess.run([sys.executable, "-B", "-c", call] + list(argv), env=env, cwd=state,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
    if done.returncode not in (0, 1, 2, 3):
        raise SystemExit("%s: exit %d\n%s" % (argv, done.returncode,
                                              done.stdout.decode("utf-8", "replace")))


def make(version, commit, base):
    code, host, state = (os.path.join(base, n) for n in ("code", "host", "state"))
    for directory in (code, state):
        os.makedirs(directory)
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", commit, "lib"],
                             stdout=subprocess.PIPE, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(code)
    for rel, text in HOST.items():
        path = os.path.join(host, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
    store = os.path.join(state, "root")
    engine(code, state, "audit", "--root", host)
    (approved,) = os.listdir(os.path.join(store, "snapshots"))
    engine(code, state, "baseline", "approve", approved)
    with open(os.path.join(host, "etc/ssh/sshd_config"), "w") as fh:
        fh.write(SSHD.replace("RootLogin no", "RootLogin yes"))
    engine(code, state, "audit", "--root", host)
    engine(code, state, "evaluate")
    records = [json.loads(line)["record_core"] for line in
               read(os.path.join(store, "ledger", "segment-000001.jsonl")).splitlines()]
    (evaluation,) = os.listdir(os.path.join(store, "evaluations"))
    kept = os.path.join(store, "evaluations", evaluation)
    out = {"version": version, "commit": commit,
           "ledger_record": [r for r in records if r["event"] == "baseline_approved"][0],
           "evaluation": json.loads(read(os.path.join(kept, "manifest.json"))),
           "changes": json.loads(read(os.path.join(kept, "changes.json")))}
    if version in WHOLE:
        files = {}
        for where, _dirs, names in os.walk(store):
            for name in names:
                path = os.path.join(where, name)
                files[os.path.relpath(path, store)] = read(path)
        out["store"] = files
    text = json.dumps(out)
    # Paths under the temporary directory stay: the hashes bind them and they name nothing.
    for private in (os.uname().nodename, os.path.expanduser("~")):
        if private in text:
            raise SystemExit("%s: the store names the host it was made on" % version)
    return out


def main():
    made = []
    for version, commit in RELEASES:
        with tempfile.TemporaryDirectory() as base:
            made.append(make(version, commit, base))
    OUT.write_text(json.dumps({"host": HOST, "releases": made}, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
