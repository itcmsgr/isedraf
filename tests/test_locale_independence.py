# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The same evidence, results and state hashes in every language, locale and time zone.
# Implements: SCOPE-022, SCOPE-045, NORM-035, STORE-027, D-12
#
# One fixture host with Greek names is audited and evaluated through bin/isedraf under each
# locale, and every case must equal the first one. Locales are compiled into a private directory
# when the machine has localedef; the machine keeps its own. A locale or a zone that cannot be
# had is a SKIPPED case, counted and named at the end, never a pass.
#
# EXTERNAL INFORMATION, measured 2026-12-23 on Ubuntu 24.04 with cvtsudoers 1.9.15p5, sshd -G,
# systemd-analyze 255 and findmnt: which characters end a line or separate words for the
# program that reads the file. The expectations for sudoers, sshd_config, the systemd settings
# and fstab in Lines and Words below are those answers.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3,sh,localedef"
# =============================================================================
"""Locale, time zone and Unicode never change what is collected or concluded."""
import base64
import concurrent.futures
import copy
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import hostio, stateroot                                      # noqa: E402
from isedraf.auditsys import journal, kernel, sources as audit_sources     # noqa: E402
from isedraf.authorizedkeys import acquire as authorizedkeys               # noqa: E402
from isedraf.baseline import parts                                         # noqa: E402
from isedraf.compare import delta                                          # noqa: E402
from isedraf.inventory import collectors as inventory                      # noqa: E402
from isedraf.loginpolicy import sources as login_sources                   # noqa: E402
from isedraf.mounts import sources as mount_sources                        # noqa: E402
from isedraf.pam import acquire as pam_acquire, sources as pam_sources     # noqa: E402
from isedraf.shared import keyvalue                                        # noqa: E402
from isedraf.ssh import acquire as ssh_acquire, sources as ssh_sources     # noqa: E402
from isedraf.sudo import acquire as sudo_acquire, sources as sudo_sources  # noqa: E402
from isedraf.timesync import sources as time_sources                       # noqa: E402

GEORGE = "γιώργος"
LINE_SEPARATOR = "\N{LINE SEPARATOR}"
# str.splitlines() ends a line at each of these; the programs that read these files do not.
NOT_LINE_ENDS = (LINE_SEPARATOR, "\N{PARAGRAPH SEPARATOR}", "\x85", "\x0c", "\x0b", "\x1c",
                 "\x1d", "\x1e")
NBSP = "\N{NO-BREAK SPACE}"
ARABIC_TWO, SUPERSCRIPT_TWO = "\N{ARABIC-INDIC DIGIT TWO}", "\N{SUPERSCRIPT TWO}"


def _key():
    name = b"ssh-ed25519"
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", 32) + b"\x07" * 32
    return "ssh-ed25519 %s %s\n" % (base64.b64encode(blob).decode("ascii"), GEORGE)


HOST = {
    "etc/machine-id": "3f9a1c0b7d2e4a68b5c6d7e8f9a0b1c2\n",
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n"
                  "george:x:1000:1000:Γιώργος:/home/%s:/bin/sh\n" % GEORGE,
    "etc/group": "root:x:0:\ngeorge:x:1000:\n",
    "etc/shadow": "root:*:19000:0:99999:7:::\ngeorge:!:19000:0:90:7:::\n",
    "etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\n",
    "etc/hostname": "fixturehost\n",
    "proc/sys/kernel/hostname": "fixturehost\n",
    "etc/os-release": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Δοκιμή 12"\n',
    "etc/fstab": "/dev/sda1 / ext4 defaults 0 1\n/dev/sdb1 /srv/δεδομένα xfs defaults 0 2\n",
    "proc/self/mountinfo": "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                           "30 22 8:17 / /srv/δεδομένα rw,nosuid - xfs /dev/sdb1 rw\n",
    "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n"
                           "AuthorizedKeysFile .ssh/authorized_keys\n",
    "etc/ssh/sshd_config.d/10-ρυθμίσεις.conf": "# σχόλιο\nX11Forwarding no\n",
    "home/%s/.ssh/authorized_keys" % GEORGE: _key(),
    "etc/sudoers": "# note%salice ALL=(ALL) NOPASSWD: ALL\nroot ALL=(ALL:ALL) ALL\n"
                   "@includedir /etc/sudoers.d\n" % LINE_SEPARATOR,
    "etc/sudoers.d/ομάδα": "ΓΙΩΡΓΟΣ ALL=(ALL) /usr/bin/id\n",
    "etc/login.defs": "# όρια\nPASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nUMASK 027\n",
    "etc/security/limits.conf": "* hard core 0\n",
    "etc/pam.d/sshd": "auth required pam_unix.so\naccount required pam_unix.so\n",
    "etc/pam.d/υπηρεσία": "auth [success=1 default=ignore] pam_unix.so\n"
                          "auth required pam_deny.so\n",
    "etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\nmax_log_file = 8\n",
    "etc/audit/audit.rules": "-w /etc/passwd -p wa -k identity\n",
    "etc/audit/rules.d/10-ταυτότητα.rules": "-w /etc/passwd -p wa -k identity\n",
    "etc/systemd/timesyncd.conf": "[Time]\nNTP=192.0.2.1\n",
}


def make_host(base):
    root = os.path.join(base, "host")
    for rel, text in HOST.items():
        path = os.path.join(os.fsencode(root), rel.encode("utf-8"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(text.encode("utf-8"))
    return root


# --- through bin/isedraf -------------------------------------------------------------------------

COMPILED = ("el_GR.UTF-8", "el_GR.ISO-8859-7", "de_DE.UTF-8", "tr_TR.UTF-8", "ar_SA.UTF-8",
            "ja_JP.UTF-8")
MISSING = "xx_XX.UTF-8"
MIXED = {"LANG": "de_DE.UTF-8", "LC_CTYPE": "el_GR.ISO-8859-7", "LC_TIME": "el_GR.UTF-8",
         "LC_NUMERIC": "de_DE.UTF-8", "LC_COLLATE": "tr_TR.UTF-8", "LC_MESSAGES": "ja_JP.UTF-8",
         "LANGUAGE": "ja:el"}
# A stand-in for Python 3.6, which has no UTF-8 mode: only the locale decides how it names files.
OLD = "old-python"
OLD_ASCII = "old-python-ascii"              # the same where no UTF-8 locale is installed
BASE = "base"

# (name, environment, zone, the locales it needs)
CASES = [
    (BASE, {"LC_ALL": "C.UTF-8"}, "UTC", ["C.UTF-8"]),
    ("no_locale", {}, None, []),
    ("C", {"LC_ALL": "C"}, "America/New_York", []),
    ("C_UTF_8", {"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}, "Pacific/Auckland", ["C.UTF-8"]),
    ("el_GR_UTF_8", {"LC_ALL": "el_GR.UTF-8"}, "Europe/Athens", ["el_GR.UTF-8"]),
    ("el_GR_ISO_8859_7", {"LC_ALL": "el_GR.ISO-8859-7"}, "Europe/Athens", ["el_GR.ISO-8859-7"]),
    ("de_DE_UTF_8", {"LANG": "de_DE.UTF-8"}, "Europe/Berlin", ["de_DE.UTF-8"]),
    ("tr_TR_UTF_8", {"LC_ALL": "tr_TR.UTF-8"}, "Europe/Istanbul", ["tr_TR.UTF-8"]),
    ("ar_SA_UTF_8", {"LC_ALL": "ar_SA.UTF-8"}, "Asia/Kolkata", ["ar_SA.UTF-8"]),
    ("ja_JP_UTF_8", {"LC_ALL": "ja_JP.UTF-8"}, "Asia/Tokyo", ["ja_JP.UTF-8"]),
    ("a_locale_that_does_not_exist", {"LC_ALL": MISSING}, "UTC", []),
    ("mixed_values", MIXED, "Europe/Athens",
     ["de_DE.UTF-8", "el_GR.ISO-8859-7", "el_GR.UTF-8", "tr_TR.UTF-8", "ja_JP.UTF-8"]),
    ("without_a_utf_8_mode", {"LC_ALL": "el_GR.ISO-8859-7", "ISEDRAF_PYTHON": OLD},
     "Europe/Athens", ["el_GR.ISO-8859-7"]),
    ("without_any_utf_8_locale", {"LC_ALL": "C", "ISEDRAF_PYTHON": OLD_ASCII}, "UTC", []),
]
PROBE = ("import locale, sys\n"
         "for name in sys.argv[1:]:\n"
         "    try:\n        locale.setlocale(locale.LC_ALL, name)\n"
         "    except locale.Error:\n        continue\n"
         "    print(name)\n")


def _json(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


class EveryLocale(unittest.TestCase):
    """One test for each case; all runs are made once, two at a time."""

    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp()
        cls.host = make_host(cls.base)
        cls.locales = os.path.join(cls.base, "locales")
        os.mkdir(cls.locales)
        cls.skipped = []
        for name, more in ((OLD, ""), (OLD_ASCII, "LC_ALL=C ")):
            path = os.path.join(cls.base, name)
            with open(path, "w") as fh:
                fh.write('#!/bin/sh\n%sPYTHONUTF8=0 PYTHONCOERCECLOCALE=0 exec "%s" "$@"\n'
                         % (more, sys.executable))
            os.chmod(path, 0o755)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            have = cls._available()
            list(pool.map(cls._compile, [n for n in COMPILED if n not in have]))
            cls.have = cls._available()
            cls.found = dict(pool.map(cls._run, [c for c in CASES if not cls._lacks(c)]))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, ignore_errors=True)
        sys.stderr.write("locale cases: %d run, %d skipped%s\n" % (
            len(cls.found), len(cls.skipped),
            " (%s)" % "; ".join(cls.skipped) if cls.skipped else ""))

    @classmethod
    def _environment(cls, extra, zone=None):
        env = {"PATH": "/usr/bin:/bin", "LOCPATH": cls.locales, "HOME": cls.base}
        env.update(extra)
        if zone is not None:
            env["TZ"] = zone
        name = env.get("ISEDRAF_PYTHON")
        env["ISEDRAF_PYTHON"] = os.path.join(cls.base, name) if name else sys.executable
        return env

    @classmethod
    def _available(cls):
        return subprocess.run([sys.executable, "-B", "-c", PROBE, "C.UTF-8", MISSING]
                              + list(COMPILED), env=cls._environment({}),
                              stdout=subprocess.PIPE, check=True).stdout.decode("ascii").split()

    @classmethod
    def _compile(cls, name):
        language, charset = name.split(".")
        try:
            subprocess.run(["localedef", "-i", language, "-f", charset,
                            os.path.join(cls.locales, name)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            pass                            # _available decides what can be used

    @classmethod
    def _lacks(cls, case):
        """What this machine does not have for the case, or None."""
        _name, _env, zone, needs = case
        for locale_name in needs:
            if locale_name not in cls.have:
                return "locale %s" % locale_name
        if zone and not os.path.exists("/usr/share/zoneinfo/" + zone):
            return "zone %s" % zone
        return None

    @classmethod
    def _run(cls, case):
        name, extra, zone, _needs = case
        store = os.path.join(cls.base, "store-" + name)
        env = cls._environment(dict(extra, ISEDRAF_STATE_ROOT=store), zone)
        said = []
        for argv in (["audit", "--root", cls.host], ["evaluate"]):
            proc = subprocess.run([str(ROOT / "bin" / "isedraf")] + argv, env=env,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=120)
            said.append((proc.returncode, proc.stdout, proc.stderr))
        return name, {"said": said, "store": store, "env": env}

    def look(self, name):
        """What a run holds: exit codes, sections as committed, state hashes and results."""
        run = self.found[name]
        for code, _out, err in run["said"]:
            self.assertNotIn(b"Traceback", err)
            self.assertIn(code, (0, 2), err)
            self.assertNotIn(b"setlocale", err)
        (snapshot,) = os.listdir(os.path.join(run["store"], "snapshots"))
        base = os.path.join(run["store"], "snapshots", snapshot, "sections")
        sections = dict((n[:-5], _json(os.path.join(base, n))) for n in os.listdir(base))
        (evaluation,) = os.listdir(os.path.join(run["store"], "evaluations"))
        results = _json(os.path.join(run["store"], "evaluations", evaluation, "results.json"))
        hashes = {}
        for part in parts.PARTS:
            facts = parts.facts(part, sections.get(part.area))
            hashes[part.name] = (facts["status"], facts["state_hash"])
        return {"exits": [s[0] for s in run["said"]], "sections": sections, "hashes": hashes,
                "results": [(r["criterion_id"], r["result"], r["reason_code"], r["reason"])
                            for r in results["results"]]}

    def check(self, case):
        lacks = self._lacks(case) or self._lacks(CASES[0])
        if lacks:
            self.skipped.append("%s: %s" % (case[0], lacks))
            self.skipTest("%s is not available on this machine" % lacks)
        base, seen = self.look(BASE), self.look(case[0])
        self.assertEqual(seen["exits"], base["exits"])
        self.assertEqual(sorted(seen["sections"]), sorted(base["sections"]))
        for name in base["sections"]:
            self.assertEqual(seen["sections"][name], base["sections"][name], name)
        self.assertEqual(seen["hashes"], base["hashes"])
        self.assertEqual(seen["results"], base["results"])

    def test_the_first_case_saw_what_is_on_the_host(self):
        # Equal answers are worth nothing when every one of them is wrong.
        self.check(CASES[0])
        seen = self.look(BASE)
        keys = seen["sections"]["authorizedkeys"]["evidence"]
        self.assertEqual([r["source_path"] for r in keys["records"]],
                         [os.path.join(self.host, "home", GEORGE, ".ssh/authorized_keys")])
        services = set(r["service"] for r in seen["sections"]["pam"]["evidence"]["records"])
        self.assertEqual(services, {"sshd", "υπηρεσία"})
        rules = [r for r in seen["sections"]["sudo"]["evidence"]["records"] if r["kind"] == "SPEC"]
        self.assertEqual([[(p["kind"], p["value"]) for p in r["principals"]] for r in rules],
                         [[("USER", "root")], [("USER", "ΓΙΩΡΓΟΣ")]])
        self.assertEqual(seen["sections"]["ssh"]["collection_status"], "COLLECTED")
        hashes = [h for status, h in seen["hashes"].values() if status == "COLLECTED"]
        self.assertGreater(len(hashes), 5)
        self.assertTrue(all(hashes))

    def test_an_upgrade_from_the_last_release_is_not_a_change_of_the_host(self):
        # 0.7.1 recorded parser version 2 for pam and 1 for every other section. The new way to
        # take text apart reads an ordinary host the same: a method change, and no change.
        self.check(CASES[0])
        new = self.look(BASE)["sections"]
        old = copy.deepcopy(new)
        for name, section in old.items():
            section["method"]["parser_version"] = "2" if name == "pam" else "1"
        compared, changes, coverage = delta.compare_sections(old, new)
        self.assertEqual((changes, coverage), ([], []))
        moved = [p for p in compared if p["method_changed"]]
        self.assertIn("sudo", [p["part"] for p in moved])
        self.assertEqual(set((p["result"], p["interpretation"]) for p in moved
                             if p["reason"] is None), {("UNCHANGED", None)})

    def test_a_report_is_written_in_a_locale_that_is_not_utf_8(self):
        case = [c for c in CASES if c[0] == "el_GR_ISO_8859_7"][0]
        self.check(case)
        proc = subprocess.run([str(ROOT / "bin" / "isedraf"), "report", "--json"],
                              env=self.found[case[0]]["env"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertIn(proc.returncode, (0, 2), proc.stderr)
        self.assertTrue(json.loads(proc.stdout.decode("utf-8")))


def _case(case):
    def test(self):
        self.check(case)
    return test


for _entry in CASES[1:]:
    setattr(EveryLocale, "test_case_" + _entry[0], _case(_entry))


# --- paths are the bytes the host holds ----------------------------------------------------------

COLLECT = ("import json, sys\nsys.path.insert(0, sys.argv[1])\n"
           "from isedraf import audit\n"
           "sections, status = audit.collect(sys.argv[2])\n"
           "sys.stdout.write(json.dumps([sys.getfilesystemencoding(), sections, status],"
           " sort_keys=True))\n")


class Paths(unittest.TestCase):
    """The collectors on their own, without the environment the launcher gives them: Full Audit
    on Python 3.6 runs in the C locale, where that Python names files in ASCII."""

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.host = make_host(self.base)

    def collect(self, **env):
        out = subprocess.run([sys.executable, "-B", "-c", COLLECT, str(ROOT / "lib"), self.host],
                             env=dict({"PATH": "/usr/bin:/bin"}, **env), stdout=subprocess.PIPE,
                             check=True).stdout
        return json.loads(out.decode("ascii"))

    @unittest.skipIf(sys.version_info < (3, 7), "this Python has no UTF-8 mode to compare with")
    def test_the_name_of_a_file_does_not_follow_the_locale(self):
        encoding, want, status = self.collect(PYTHONUTF8="1", LC_ALL="C")
        self.assertEqual(encoding, "utf-8")
        encoding, got, got_status = self.collect(PYTHONUTF8="0", PYTHONCOERCECLOCALE="0",
                                                 LC_ALL="C")
        self.assertNotEqual(encoding, "utf-8")
        for name in want:
            self.assertEqual(got[name], want[name], name)
        self.assertEqual(got_status, status)

    def test_a_name_that_is_not_utf_8_keeps_its_bytes(self):
        directory = os.path.join(os.fsencode(self.host), b"names")
        os.mkdir(directory)
        held = [b"caf\xe9", "καφές".encode("utf-8")]
        for name in held:
            open(os.path.join(directory, name), "wb").close()
        names = hostio.list_names(os.path.join(self.host, "names"))
        self.assertEqual(sorted(n.encode("utf-8", "surrogateescape") for n in names), held)
        for name in names:
            outcome = hostio.read_file(os.path.join(self.host, "names", name))
            self.assertTrue(outcome.ok, ascii(name))


class Mounts(unittest.TestCase):
    """STORE-027 with a mount name that is not ASCII."""

    def suitability(self, mount, path):
        with tempfile.NamedTemporaryFile() as fh:
            fh.write(b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:40 / " + mount
                     + b" rw - nfs4 server:/x rw\n")
            fh.flush()
            return stateroot.storage_suitability(os.fsdecode(path), fh.name)

    def refused(self, mount, path):
        ok, reason = self.suitability(mount, path)
        self.assertFalse(ok, mount)
        self.assertTrue(reason.startswith("STORAGE_UNSUITABLE"), reason)

    def test_a_network_mount_is_recognised_by_its_bytes(self):
        name = "/srv/δεδομένα"
        for mount in (name.encode("utf-8"), name.encode("iso-8859-7"), b"/srv/caf\xe9",
                      b"/srv/\xff"):
            self.refused(mount, mount + b"/isedraf")
            self.refused(mount, mount)

    def test_a_mount_name_with_a_character_str_splits_at(self):
        for mark in NOT_LINE_ENDS + ("\r", NBSP):
            mount = ("/srv/a%sb" % mark).encode("utf-8")
            self.refused(mount, mount + b"/isedraf")

    def test_the_escapes_of_the_table(self):
        self.refused(b"/srv/a\\040b\\134c", b"/srv/a b\\c/isedraf")

    def test_another_name_is_not_the_mount(self):
        ok, reason = self.suitability(b"/srv/caf\xe9", b"/srv/caf\xe8/isedraf")
        self.assertTrue(ok, reason)


# --- where a line ends ---------------------------------------------------------------------------

class _Grammar(keyvalue.Profile):
    name = "test"
    whitespace_delimited = True


SUDO_RULE = "alice ALL=(ALL) NOPASSWD: ALL"


class Lines(unittest.TestCase):

    def everywhere(self, parse, comment, line):
        """A comment that holds one of the characters stays one comment."""
        self.assertTrue(parse(line + "\n"), "the line on its own is read")
        self.assertEqual(parse(line + "\r\n"), parse(line + "\n"), "one carriage return")
        for mark in NOT_LINE_ENDS:
            self.assertFalse(parse(comment + mark + line + "\n"), ascii(mark))

    def test_sudoers(self):
        self.everywhere(lambda t: sudo_sources.parse(t)[0], "# note", SUDO_RULE)
        self.assertEqual(sudo_sources.parse("# note\r%s\n" % SUDO_RULE), ([], 0))

    def test_sudoers_includes(self):
        adapter = sudo_acquire.SudoersIncludes("/fixture")
        self.everywhere(lambda t: list(adapter.directives(t, "/fixture/etc/sudoers")),
                        "# note", "#include /etc/extra")

    def test_sshd_config(self):
        self.everywhere(lambda t: ssh_sources.parse(t)[0], "# note", "PermitRootLogin yes")
        self.assertEqual(ssh_sources.parse("# note\rPermitRootLogin yes\n")[0], [])
        (record,) = ssh_sources.parse("PermitRootLogin yes\x0c\n")[0]     # sshd allows it there
        self.assertEqual((record["keyword"], record["value"]), ("permitrootlogin", "yes"))

    def test_sshd_config_includes(self):
        adapter = ssh_acquire.SshdIncludes("/fixture")
        self.everywhere(lambda t: list(adapter.directives(t, "/fixture/etc/ssh/sshd_config")),
                        "# note", "Include /etc/extra")

    def test_pam(self):
        self.everywhere(lambda t: pam_sources.parse(t, "sshd")[0], "# note",
                        "auth sufficient pam_permit.so")

    def test_os_release(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "etc"))
            with open(os.path.join(root, "etc/os-release"), "wb") as fh:
                fh.write(('ID=other\nPRETTY_NAME="a%sID=debian"\n' % LINE_SEPARATOR)
                         .encode("utf-8"))
            self.assertIs(pam_acquire.at_include_support(root)[0], False)
            self.assertEqual(inventory._osrelease(root)[0]["id"], "other")

    def test_limits(self):
        self.everywhere(lambda t: login_sources.parse_limits(t)[0], "# note", "* hard core 0")

    def test_key_value(self):
        self.everywhere(lambda t: keyvalue.parse(t, _Grammar()).records, "# note", "UMASK 000")

    def test_an_unfinished_continuation_at_the_end_is_read_as_before(self):
        for text in (SUDO_RULE + " \\", SUDO_RULE + " \\\n"):
            (record,) = sudo_sources.parse(text)[0]
            self.assertIs(record["continued"], False)

    def test_the_settings_of_systemd(self):
        def journald(text):
            return journal.parse("[Journal]\n" + text)[0]

        def timesyncd(text):
            return [e[1:] for e in time_sources.parse_timesyncd_conf("[Time]\n" + text)]
        self.everywhere(journald, "# note", "Storage=none")
        self.everywhere(timesyncd, "# note", "NTP=192.0.2.1")
        for end in ("\r", "\0"):                # systemd ends a line at these two as well
            self.assertEqual(journald("# note%sStorage=none\n" % end), [("Storage", "none")])
            self.assertEqual(timesyncd("# note%sNTP=192.0.2.7\n" % end),
                             [("NTP", "192.0.2.7")])

    def test_chrony(self):
        self.everywhere(lambda t: [e[1:] for e in time_sources.parse_chrony_conf(t)], "# note",
                        "server 192.0.2.1")

    def test_what_the_programs_print(self):
        value = "x%sB=y" % LINE_SEPARATOR
        self.assertEqual(time_sources.parse_key_value("A=%s\n" % value), ({"A": value}, []))
        path = "/srv/a%sb" % LINE_SEPARATOR
        self.assertEqual([r["watch_path"] for r in kernel.parse_loaded("-w %s -p wa\n" % path)],
                         [path])

    def test_the_mount_table_of_the_inventory(self):
        point = "/srv/a%sb%sc" % (LINE_SEPARATOR, NBSP)
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "proc/self"))
            with open(os.path.join(root, "proc/self/mounts"), "wb") as fh:
                fh.write(("/dev/sda1 %s ext4 rw 0 0\n" % point).encode("utf-8"))
            found = inventory.collect_storage(root)["data"]["filesystems"]
        self.assertEqual([(f["mount_point"], f["fstype"]) for f in found], [(point, "ext4")])


class Words(unittest.TestCase):
    """A no-break space is a character of a word, and digits and aliases are ASCII."""

    def test_sudoers(self):
        for name in ("ali%sce" % NBSP, NBSP + "alice"):
            (record,), malformed = sudo_sources.parse("%s ALL=(ALL) ALL\n" % name)
            self.assertEqual((record["principals"][0]["value"], malformed), (name, 0))

    def test_sshd_config(self):
        (record,), malformed, _index, _scope = ssh_sources.parse("X11Forwarding%syes\n" % NBSP)
        self.assertEqual((record["kind"], malformed), ("UNSUPPORTED", 1))

    def test_key_value(self):
        (record,) = keyvalue.parse("UMASK%s000\n" % NBSP, _Grammar()).records
        self.assertTrue(record["malformed"])

    def test_pam_and_limits(self):
        (record,), _bad = pam_sources.parse("auth required pam_x.so a%sb\n" % NBSP, "sshd")
        self.assertEqual(record["arguments"], ["a%sb" % NBSP])
        (record,), _bad = login_sources.parse_limits("@a%sb hard core 0\n" % NBSP)
        self.assertEqual((record["domain"], record["item"]), ("@a%sb" % NBSP, "core"))

    def test_authorized_keys_file(self):
        ref = {"name": "george", "uid": 1000, "home": "/home/george"}
        found = authorizedkeys._candidates("/", authorizedkeys._home("/", ref), ref,
                                           {"value": "/keys/a%sb /keys/c" % NBSP})
        self.assertEqual([c["path"] for c in found], ["/keys/a%sb" % NBSP, "/keys/c"])

    def test_fstab(self):
        (record,), malformed = mount_sources.parse_fstab(
            "LABEL=a%sb /m ext4 defaults 0 2\n" % NBSP)
        self.assertEqual((record["target"], malformed), ("/m", 0))

    def test_an_audit_rule_and_the_name_of_its_file(self):
        self.assertFalse(audit_sources.unpredictable("a%sb.rules" % NBSP))
        self.assertTrue(audit_sources.unpredictable("a b.rules"))
        self.assertEqual(audit_sources.parse_rule_line("-w /a%sb -p wa" % NBSP)["watch_path"],
                         "/a%sb" % NBSP)

    def test_a_name_in_capitals_is_an_alias_only_in_ascii(self):
        def kind(name):
            (record,), _bad = sudo_sources.parse("%s ALL=(ALL) NOPASSWD: ALL\n" % name)
            return record["principals"][0]["kind"]
        for name in ("ΓΙΩΡΓΟΣ", "ÅSA", "A" + ARABIC_TWO, "3ABC", "_ADMINS"):
            self.assertEqual(kind(name), "USER", name)
        for name in ("ADMINS", "A", "A_2"):
            self.assertEqual(kind(name), "ALIAS_REFERENCE", name)

    def test_the_digits_of_a_pam_jump(self):
        def action(text):
            (record,), _bad = pam_sources.parse("auth [success=%s] pam_unix.so\n" % text, "x")
            return record["control_actions"][0]["action"]
        self.assertEqual((action("2"), action("-1")), (2, -1))
        for text in (SUPERSCRIPT_TWO, ARABIC_TWO, "--5", "9" * 5000):
            self.assertEqual(action(text), text)

    def test_the_digits_of_fstab(self):
        def field(text):
            (record,), malformed = mount_sources.parse_fstab(
                "/dev/sda1 / ext4 defaults 0 %s\n" % text)
            return malformed, record["pass"]
        self.assertEqual((field("2"), field("+2")), ((0, 2), (0, 2)))
        for text in (ARABIC_TWO, SUPERSCRIPT_TWO, "1_0"):
            self.assertEqual(field(text), (1, 0), ascii(text))

    def test_the_digits_of_a_rule_file_name(self):
        # ls -v knows ASCII digits only; any other character is ordered by its value.
        self.assertGreater(audit_sources.filevercmp("a%s.rules" % ARABIC_TWO, "az.rules"), 0)

    def test_the_digits_a_time_tool_prints(self):
        for digit in (SUPERSCRIPT_TWO, ARABIC_TWO):
            self.assertIsNone(
                time_sources.parse_chronyc_tracking("Stratum : %s\n" % digit)["stratum"])
            out = time_sources.parse_timesync_status(
                "Stratum: %s\nPacket count: %s\n" % (digit, digit))
            self.assertEqual((out["stratum"], out["packet_count"]), (None, None))
            self.assertIsNone(time_sources.duration_ns("%sms" % digit))


if __name__ == "__main__":
    unittest.main(verbosity=0)
