# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The sample reports of a release: one invented host in the five report forms.
# Implements: D-88, D-90, SCOPE-063
#
# A reader sees what ISEDRAF produces before installing it. The host is the fixture host of the
# tests: the real engine audits it twice, approves the first run, evaluates both and renders the
# second, so changes, a failed criterion and areas that need root are all in the report. It is
# never the cleaned report of a real host. The files are searched for the names of the machine
# that builds them, and nothing is written when one is found.
#
# meta:type="doc-generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="the output directory only"
# meta:binaries="python3"
# =============================================================================
"""usage: release_samples.py OUTPUT_DIRECTORY"""
import glob
import io
import os
import pwd
import shutil
import sys
import tempfile
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from isedraf import catalog, report                         # noqa: E402
from isedraf.report import workbook                          # noqa: E402
import report_scenarios as scenarios                         # noqa: E402

NAME = "isedraf-sample-report"
SCENARIO = "S08"            # an approved baseline, and a host that changed after it
HOST = "web01.example.test"
FILES = {
    "etc/hostname": HOST + "\n",
    "proc/sys/kernel/hostname": HOST + "\n",
    "etc/os-release": 'ID="rocky"\nVERSION_ID="9.7"\nPRETTY_NAME="Rocky Linux 9.7"\n',
    "etc/login.defs": "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nENCRYPT_METHOD SHA512\nUMASK 027\n",
    "etc/pam.d/passwd": "password requisite pam_pwquality.so\npassword required pam_unix.so\n",
    "etc/pam.d/sshd": "auth required pam_faillock.so preauth\nauth required pam_unix.so\n"
                      "account required pam_unix.so\n",
    "etc/fstab": "/dev/vda1 / xfs defaults 0 1\n/dev/vdb1 /data ext4 ro 0 2\n",
    "etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\nmax_log_file_action = rotate\n"
                              "disk_full_action = halt\n",
    "etc/audit/audit.rules": "-D\n-b 8192\n-w /etc/passwd -p wa -k identity\n",
    "etc/audit/rules.d/10-base.rules": "-D\n-b 8192\n-w /etc/passwd -p wa -k identity\n",
    "proc/self/mountinfo": "24 1 8:1 / / rw,relatime - xfs /dev/vda1 rw\n"
                           "25 24 8:17 / /data ro - ext4 /dev/vdb1 ro\n",
    "proc/self/mounts": "/dev/vda1 / xfs rw,relatime 0 0\n/dev/vdb1 /data ext4 ro 0 0\n",
    "proc/cpuinfo": "processor\t: 0\nvendor_id\t: Example\nmodel name\t: Example CPU\n\n",
    "proc/meminfo": "MemTotal: 33554432 kB\nSwapTotal: 0 kB\n",
}
# What happened to the host after its baseline was approved.
CHANGED = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Room 12:/home/alice:/bin/sh\n"
                  "backup2:x:0:0:Added later:/root:/bin/sh\n",
    "etc/shadow": "root:*:19000:0:99999:7:::\nalice:!:19000::::::\nbackup2:!:20000::::::\n",
    "etc/login.defs": "PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1\nENCRYPT_METHOD SHA512\nUMASK 022\n",
}
NOTE = "Sample. The host, its accounts and its addresses are invented; no real host is described."


class Sample(scenarios.Scenario):
    """The scenario with every installed framework pack and an invented assessment."""

    def prepare(self, sid):
        self.approve(self.audit(**FILES))
        self.audit(**CHANGED)
        code, out, err = self.run_cli(["evaluate"])
        self.assertLess(code, 64, out + err)

    def inventory(self, sid, host):
        return super(Sample, self).inventory(sid, HOST)

    def assessment(self, sid):
        return {"report_title": "ISEDRAF sample report", "customer": "Example Customer",
                "organization": "Example Assessor Ltd", "engagement": "Sample host review",
                "reference": "SAMPLE", "notes": NOTE}


def packs_of_the_release(registry):
    """(packs, listing), read from the names under which the packages install frameworks/."""
    with tempfile.TemporaryDirectory() as installed:
        for path in glob.glob(os.path.join(ROOT, "frameworks", "*", "pack.json")):
            name = os.path.basename(os.path.dirname(path))
            shutil.copy(path, os.path.join(installed, name + ".json"))
        return (report.frameworks.select(report.frameworks.ALL, registry, installed),
                report.frameworks.catalogue(registry, installed))


def model():
    packs, listing = packs_of_the_release(catalog.load()[0])
    real = report.build

    def with_packs(*args, **kwargs):
        return real(*args, framework_packs=packs, framework_listing=listing, **kwargs)
    case = Sample()
    case.setUp()
    try:
        with mock.patch.object(report, "build", with_packs):
            return case.model(SCENARIO)
    finally:
        case.doCleanups()


def forms(m):
    """{file name: bytes} of the five forms."""
    texts = {"html": report.render.to_html(m), "md": report.render.to_markdown(m),
             "json": report.render.to_json(m) + "\n", "csv": report.render.to_csv(m)}
    found = dict(("%s.%s" % (NAME, end), text.encode("utf-8")) for end, text in texts.items())
    found[NAME + ".xlsx"] = workbook.to_xlsx(m)
    return found


def builder_names():
    """What identifies the machine and the account that run this."""
    names = {os.uname().nodename, os.path.expanduser("~"), ROOT}
    try:
        names.add(pwd.getpwuid(os.getuid()).pw_gecos.split(",")[0])
    except KeyError:
        pass
    try:
        with open("/etc/machine-id") as fh:
            names.add(fh.read().strip())
    except OSError:
        pass
    return sorted(n for n in names if len(n) > 4 and n != "localhost")


def leaks(files, names):
    """The files that hold one of the names; a workbook is searched part by part."""
    found = []
    for name, data in sorted(files.items()):
        parts = [data]
        if name.endswith(".xlsx"):
            with zipfile.ZipFile(io.BytesIO(data)) as book:
                parts = [book.read(part) for part in book.namelist()]
        if any(n.encode("utf-8") in part for n in names for part in parts):
            found.append(name)
    return found


def main(argv):
    if len(argv) != 2:
        sys.stderr.write(__doc__ + "\n")
        return 64
    files = forms(model())
    found = leaks(files, builder_names())
    if found:
        sys.stderr.write("  FAIL  a sample names the machine that built it: %s\n" % ", ".join(found))
        return 1
    os.makedirs(argv[1], exist_ok=True)
    for name, data in sorted(files.items()):
        with open(os.path.join(argv[1], name), "wb") as fh:
            fh.write(data)
        print("  sample %s (%d bytes)" % (name, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
