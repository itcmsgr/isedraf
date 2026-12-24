# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: An invented host, the offline script run against it, and hostile edits of its bundle.
# Implements: D-136
#
# The host is a directory tree and the tools are small shell scripts, both made here. Names and
# addresses are invented (example.test, 192.0.2.0/24). Nothing of the testing machine is read.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temp-only"
# meta:binaries="python3"
# =============================================================================
"""Fixtures of the offline tests (not a test file)."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

from isedraf.importer import bundle                                    # noqa: E402
from isedraf.offline import definitions, script                        # noqa: E402

HOST = "web01.example.test"
ADDRESS = "192.0.2.17"
SECRET = "$6$saltsalt$" + "h" * 40
MACHINE_ID = "0123456789abcdef0123456789abcdef"
FILES = {
    "etc/machine-id": MACHINE_ID + "\n",
    "etc/hostname": HOST + "\n",
    "proc/sys/kernel/hostname": HOST + "\n",
    "etc/hosts": "127.0.0.1 localhost\n192.0.2.17 web01.example.test web01\n192.0.2.99 other\n",
    "etc/os-release": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n'
                      'HOME_URL="https://example.test/"\n',
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
                  "jdoe:x:1000:1000:Jane Doe,,,:/home/jdoe:/bin/bash\n"
                  "old:" + SECRET + ":1001:1001::/home/old:/bin/sh\n",
    "etc/group": "root:x:0:\njdoe:x:1000:\nold:x:1001:\nsudo:x:27:jdoe\n",
    "etc/shadow": "root:*:19000:0:99999:7:::\njdoe:" + SECRET + ":19000:0:99999:7:::\n"
                  "old:!" + SECRET + ":19000:0:90:7:::\n",
    "etc/sudoers": "# a note about jdoe and a password\nDefaults env_reset\n"
                   "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
    "etc/sudoers.d/90-ops": "jdoe ALL=(ALL) NOPASSWD: ALL\n",
    "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n"
                           "# hidden comment\nPasswordAuthentication no\n",
    "etc/ssh/sshd_config.d/10-local.conf": "PermitEmptyPasswords no\n",
    "etc/ssh/ssh_host_ed25519_key": "PRIVATE KEY MATERIAL\n",
    "etc/login.defs": "PASS_MAX_DAYS 90\nENCRYPT_METHOD YESCRYPT\n",
    "etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n",
    "etc/pam.d/sshd": "auth required pam_unix.so\n",
    "etc/resolv.conf": "search example.test\nnameserver 192.0.2.53\n",
    "etc/fstab": "/dev/sda1 / ext4 defaults 0 1\n",
    "etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\nlog_format = ENRICHED\n",
    "etc/audit/audit.rules": "-D\n-b 8192\n",
    "etc/audit/rules.d/10-base.rules": "-w /etc/passwd -p wa -k identity\n",
    "proc/self/mountinfo": "24 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
    "proc/self/mounts": "/dev/sda1 / ext4 rw,relatime 0 0\n",
    "proc/cpuinfo": "processor\t: 0\nvendor_id\t: Example\nmodel name\t: Example CPU\n"
                    "Serial\t: SERIAL-0001\nflags\t: fpu hypervisor sse\n\n",
    "proc/meminfo": "MemTotal: 2048 kB\nSwapTotal: 0 kB\n",
}
IP_ADDRESSES = ('[{"ifname":"eth0","address":"52:54:00:00:00:01","broadcast":"52:54:00:ff:ff:ff",'
                '"flags":["UP"],"addr_info":[{"family":"inet","local":"192.0.2.17",'
                '"prefixlen":24,"scope":"global"}]}]')
TOOLS = {
    "uname": 'case $1 in -r) echo 6.1.0-9-amd64;; -m) echo x86_64;; esac\n',
    "ip": "case \"$*\" in *addr*) printf '%%s' '%s';; *) printf '[]';; esac\n" % IP_ADDRESSES,
}


class Host(object):
    """The invented host; run() executes the generated script against it as the current user."""

    def __init__(self, files=None, tools=None):
        self.base = tempfile.mkdtemp(prefix="isedraf-offline-test-")
        self.root = os.path.join(self.base, "root")
        self.tools = os.path.join(self.base, "tools")
        self.home = os.path.join(self.base, "home")
        for path in (self.root, self.tools, self.home):
            os.mkdir(path, 0o700)
        for name, text in dict(FILES, **(files or {})).items():
            if text is not None:
                self.put(name, text)
        for name, text in dict(TOOLS, **(tools or {})).items():
            path = os.path.join(self.tools, "usr", "bin", name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write("#!/bin/bash\n" + text)
            os.chmod(path, 0o755)

    def path(self, name):
        return os.path.join(self.root, name)

    def put(self, name, text):
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(text if isinstance(text, bytes) else text.encode("utf-8"))

    def run(self, text=None, argv=("bash", "-p")):
        """(exit status, printed text, bundle path or None)."""
        name = os.path.join(self.base, "collect.sh")
        with open(name, "w") as fh:
            fh.write(text or script.script(self.root, self.tools))
        before = set(os.listdir(self.home))
        done = subprocess.run(list(argv) + [name], env={"HOME": self.home, "PATH": "/nowhere"},
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300,
                              cwd=self.base, executable="/bin/bash")
        made = sorted(set(os.listdir(self.home)) - before)
        found = os.path.join(self.home, made[0], "evidence.isedraf") if made else None
        return done.returncode, done.stdout.decode("utf-8", "replace"), found

    def close(self):
        for folder, names, _files in os.walk(self.base):
            for name in names:
                if not os.path.islink(os.path.join(folder, name)):
                    os.chmod(os.path.join(folder, name), 0o700)
        shutil.rmtree(self.base)


def raw(path):
    with open(path, "rb") as fh:
        return fh.read()


def write(folder, data, name="evidence.isedraf"):
    path = os.path.join(folder, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def lines(data):
    text = base64.b64encode(data).decode("ascii")
    return "".join(text[i:i + 76] + "\n" for i in range(0, len(text), 76)), len(text)


def member(name, data):
    body, size = lines(data)
    return "MEMBER %s %d %d\n%s" % (name, len(data), size, body)


def pack(found, manifest=True):
    """The bytes of a bundle of these members, with a right member list unless told otherwise."""
    found = dict(found)
    if manifest:
        found.pop(bundle.MANIFEST_JSON, None)
        found[bundle.MANIFEST_JSON] = json.dumps({"schema_version": 1, "members": [
            {"path": n, "sha256": hashlib.sha256(d).hexdigest(), "bytes": len(d)}
            for n, d in sorted(found.items())]}).encode("ascii")
    text = script.MAGIC + "\n" + "".join(member(n, d) for n, d in found.items())
    return (text + "END %d\n" % len(found)).encode("ascii")


def edited(data, change):
    """The bundle after `change(members)`; JSON members are given and taken as objects."""
    found = bundle.members(data)
    objects = dict((n, json.loads(d.decode("ascii")) if n.endswith(".json") else d)
                   for n, d in found.items() if n != bundle.MANIFEST_JSON)
    change(objects)
    return pack(dict((n, json.dumps(d).encode("ascii") if n.endswith(".json") else d)
                     for n, d in objects.items()))


def item(name):
    """The item that reads this path or runs this program."""
    for entry in definitions.ITEMS:
        if entry["path"] == name or (entry["argv"] and " ".join(entry["argv"]) == name):
            return entry["item_id"]
    raise KeyError(name)
