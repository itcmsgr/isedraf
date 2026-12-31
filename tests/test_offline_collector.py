# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The generated collection script and guide: one register, read-only, honest about what failed.
# Implements: D-136, D-137
#
#
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temp-only"
# meta:binaries="python3"
# =============================================================================
"""D-136 offline collection."""
import json
import re
import stat
import subprocess
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import offline_fixtures as fx                                          # noqa: E402
from isedraf import audit, hostio                                      # noqa: E402
from isedraf.inventory import collectors as inventory, software        # noqa: E402
from isedraf.importer import bundle                                    # noqa: E402
from isedraf.offline import definitions, reduction, script             # noqa: E402
from isedraf.timesync import acquire as time_sources                   # noqa: E402

NOT_ROOT = os.geteuid() != 0


class Text(unittest.TestCase):
    """The script as text."""

    def setUp(self):
        self.text = script.script()
        self.code = "\n".join(l for l in self.text.splitlines()
                              if not l.lstrip().startswith("#"))

    def test_the_same_version_writes_the_same_script(self):
        self.assertEqual(self.text, script.script())
        self.assertEqual(re.findall(r"@[A-Z_]+@", self.text), [])

    def test_bash_accepts_it(self):
        for text in (self.text, script._functions(script.MANUAL)):
            done = subprocess.run(["/bin/bash", "-n"], input=text.encode("ascii"),
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual((done.returncode, done.stdout), (0, b""))

    def test_it_names_no_writing_or_network_command(self):
        """One mkdir, one opened file, no other redirection to a name, no shared directory."""
        # The item calls name paths and the register's own queries (OneRegister below).
        words = set(re.findall(r"[A-Za-z0-9_.-]+", "\n".join(
            l for l in self.code.splitlines() if not re.match(r"collect_[a-z]+ OFF-", l))))
        for word in ("rm", "mv", "cp", "ln", "touch", "tee", "chmod", "chown", "install", "sed",
                     "mktemp", "kill", "curl", "wget", "nc", "ssh", "scp", "sudo", "su", "eval",
                     "source", "systemctl", "mount", "python", "python3", "perl", "awk", "sysctl"):
            self.assertNotIn(word, words)
        self.assertEqual(self.code.count("mkdir -"), 1)
        self.assertIn('\n  mkdir -m 700 -- "$OUT" || stop ', self.code)
        plain = re.sub(r"\(\(.*?\)\)|'[^'\n]*'|\[\[.*?\]\]", "", self.code)
        targets = set(re.findall(r"[0-9]?>+\s*(&?[^\s;|)]+)", plain))
        self.assertEqual(targets - {"&1", "&2", "&3", "&-", "/dev/null"}, {'"$BUNDLE"'})
        self.assertNotIn("/tmp", self.code)
        self.assertNotIn("<<", self.code)

    def test_the_guide_has_every_item_of_the_script(self):
        guide = script.guide()
        for item in definitions.ITEMS:
            self.assertEqual(guide.count("\n" + script.call(item) + "\n"), 1, item["item_id"])
            self.assertIn("\n" + script.call(item) + "\n", self.text)
        for what, _why, shown in definitions.LEFT_OUT:
            self.assertIn(what[1:], guide)
            self.assertIn(shown, guide)

    def test_values_cannot_leave_their_quotes(self):
        for bad in ("a'b", "a\nb", "\xe9"):
            self.assertRaises(ValueError, script._quote, bad)


class Reductions(unittest.TestCase):
    """The shell functions and reduction.py are one rule, and it removes what it says."""

    M = reduction.MARKER

    def shell(self, kind, content):
        text = script._functions(script.MANUAL) + "\nreduce_%s\n" % kind
        done = subprocess.run(["/bin/bash", "-c", text], input=content, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=120)
        self.assertEqual((done.returncode, done.stderr), (0, b""), kind)
        return done.stdout

    def both(self, kind, text):
        content = text if isinstance(text, bytes) else text.encode("utf-8")
        out = self.shell(kind, content)
        self.assertEqual(out, reduction.reduce(kind, content), (kind, text))
        self.assertEqual(reduction.reduce(kind, out), out, (kind, text))
        self.assertEqual(out.count(b"\n"), content.count(b"\n"))
        return out.decode("utf-8", "surrogateescape")

    def test_a_credential_becomes_the_marker_and_its_option_stays(self):
        m = self.M
        for kind, line, expected in (
                ("fstab", "//nas/s /m cifs user=al,password=hunter2,uid=5 0 0",
                 "//nas/s /m cifs user=al,password=%s,uid=5 0 0" % m),
                ("fstab", "//nas/s /m cifs password2=a,,b\\054c,ro 0 0",
                 "//nas/s /m cifs password2=%s,ro 0 0" % m),
                ("fstab", "//al:hunter2@nas/s /m cifs username=dom/al%hunter2,ro 0 0",
                 "//al:%s@nas/s /m cifs username=dom/al%%%s,ro 0 0" % (m, m)),
                ("fstab", "//nas/s /m cifs credentials=/root/.smb,ro 0 0",
                 "//nas/s /m cifs credentials=/root/.smb,ro 0 0"),
                ("mount_table", "31 1 0:5 / /m rw - fuse https://al:hunter2@dav/x rw,secret=k",
                 "31 1 0:5 / /m rw - fuse https://al:%s@dav/x rw,secret=%s" % (m, m)),
                ("pam", "auth required pam_ldap.so bindpw=a,b] use_first_pass",
                 "auth required pam_ldap.so bindpw=%s use_first_pass" % m),
                ("pam", "auth required pam_ldap.so [bindpw=a b] ignore_unknown_user",
                 "auth required pam_ldap.so [bindpw=%s] ignore_unknown_user" % m),
                ("pam", "-password required pam_unix.so sha512 use_authtok",
                 "-password required pam_unix.so sha512 use_authtok"),
                ("pam", "password [success=1 default=ignore] pam_unix.so",
                 "password [success=1 default=ignore] pam_unix.so"),
                ("sudoers", "al ALL=(ALL) /usr/bin/x --password\\=hunter2, /usr/bin/y",
                 "al ALL=(ALL) /usr/bin/x --password\\=%s, /usr/bin/y" % m),
                ("sudoers", "al ALL=(ALL) NOPASSWD: /usr/bin/x --token hunter2 -v",
                 "al ALL=(ALL) NOPASSWD: /usr/bin/x --token %s -v" % m),
                ("sudoers", "al ALL=/usr/bin/x token=hunter2 : B=/usr/bin/y",
                 "al ALL=/usr/bin/x token=%s : B=/usr/bin/y" % m),
                ("sudoers", "Cmnd_Alias PASSWD = /usr/bin/passwd : SECRET=/usr/bin/y",
                 "Cmnd_Alias PASSWD = /usr/bin/passwd : SECRET=/usr/bin/y"),
                ("sudoers", "al TOKEN=(root) ALL", "al TOKEN=(root) ALL"),
                ("sudoers", "Defaults passwd_tries=3, passwd_timeout=0",
                 "Defaults passwd_tries=3, passwd_timeout=0"),
                ("sudoers", "Defaults mailerflags=\"-t --password=hunter2\"",
                 "Defaults mailerflags=\"-t --password=%s\"" % m),
                ("comments", "PasswordAuthentication=no", "PasswordAuthentication=no"),
                ("comments", "PASS_MAX_DAYS 90", "PASS_MAX_DAYS 90"),
                ("comments", "Password = \"a b\" # note", "Password = \"%s\" # note" % m)):
            self.assertEqual(self.both(kind, line + "\n"), expected + "\n")

    def test_a_credential_that_goes_on_in_the_next_line(self):
        m = self.M
        for kind, text, expected in (
                ("sudoers", "al ALL=/x --password\\=hun\\\n  ter2, /y\n",
                 "al ALL=/x --password\\=%s\\\n  %s, /y\n" % (m, m)),
                ("sudoers", "al ALL=/x --token \\\nhunter2 -v\n",
                 "al ALL=/x --token \\\n%s -v\n" % m),
                ("sudoers", "al ALL=/x --token \\\n-v\n", "al ALL=/x --token \\\n-v\n"),
                ("pam", "auth required x.so [bindpw=a \\\nb c] debug\n",
                 "auth required x.so [bindpw=%s\\\n%s] debug\n" % (m, m)),
                ("pam", "auth required x.so bindpw=a\\\ndebug\n",
                 "auth required x.so bindpw=%s\\\ndebug\n" % m)):
            self.assertEqual(self.both(kind, text), expected)

    def test_a_comment_line_is_emptied_as_its_format_reads_it(self):
        note = "x # kept with its setting\n"
        for kind, text, expected in (
                ("comments", "  # a\n;b\n# c \\\nd\n" + note, "#\n;b\n#\nd\n" + note),
                ("ini", "#a\n ;b\n!c\n" + note, "#\n#\n!c\n" + note),
                ("chrony", "#a\n;b\n!c\n%d\n", "#\n#\n#\n#\n"),
                ("fstab", "# //nas/s password=x\n", "#\n"),
                ("pam", "# a \\\nstill a comment \\\nand this\nnot this\n",
                 "# \\\n# \\\n#\nnot this\n"),
                ("sudoers", "# a \\\nstill\n#include /x\n#included in a note\n#1001 ALL=ALL\n"
                            "#includedir /y\n", "# \\\n#\n#include /x\n#\n#1001 ALL=ALL\n"
                            "#includedir /y\n"),
                ("mount_table", "# x\n", "# x\n")):
            self.assertEqual(self.both(kind, text), expected)

    def test_both_agree_on_hostile_lines(self):
        parts = ["password=", "pass\\=", "--token ", "//u:", "@", "user=", "%", ":", ",", ",,",
                 "\\", "\\\n", "\n", " ", "\t", "\"", "'", "[", "]", "/", "#", "Defaults ", "-",
                 "abc", "credential=", "pw =", "\x0b", "\r", b"\xff", "\xe9"]
        parts = [p if isinstance(p, bytes) else p.encode("utf-8") for p in parts]
        seed = 1
        for kind in sorted(reduction.FORMATS):
            text = b""
            for _step in range(4000):
                seed = (seed * 1103515245 + 12345) % 2 ** 31
                text += parts[(seed >> 8) % len(parts)]
            self.both(kind, text)

    def test_a_hostile_line_costs_no_more_than_its_length(self):
        for part in ("a-", "user=", "//", "pass ", "[", "\"", "password=", "\\"):
            started = os.times()[0]
            reduction.reduce("fstab", (part * (400000 // len(part))).encode("ascii"))
            reduction.reduce("pam", (part * (400000 // len(part))).encode("ascii"))
            self.assertLess(os.times()[0] - started, 20, part)


class OneRegister(unittest.TestCase):
    """The native collectors read nothing that the register does not name or explain."""

    def test_every_native_read_is_in_the_register_or_left_out_by_name(self):
        host = fx.Host()
        self.addCleanup(host.close)
        reads, commands = set(), set()
        real_read, real_run = hostio._read_bytes, hostio.run

        def read(path, *args, **kwargs):
            reads.add(os.path.relpath(path, host.root) if path.startswith(host.root)
                      else path.lstrip("/"))
            return real_read(path, *args, **kwargs)

        def run(argv, *args, **kwargs):
            commands.add(tuple(argv))
            return real_run(argv, *args, **kwargs)
        hostio._read_bytes, hostio.run = read, run
        try:
            audit.collect(host.root)
            audit.collect("/")
        finally:
            hostio._read_bytes, hostio.run = real_read, real_run
        files = set(i["path"] for i in definitions.ITEMS if i["path"])
        folders = tuple(i["path"] + "/" for i in definitions.ITEMS
                        if i["kind"] == definitions.DIRECTORY)
        known = set(tuple(i["argv"]) for i in definitions.ITEMS if i["argv"])
        # Left out by name (LEFT_OUT): the packages, their sources and the resolver's settings.
        known |= set((software.DPKG_QUERY, software.RPM_QUERY)) | set(
            inventory.RESOLVER_QUERY + (s,) for s in inventory.RESOLVED_SETTINGS)
        files |= set((software.APT_LIST,) + software.DNF_MAIN)
        folders += tuple(d + "/" for d in (software.APT_DIRECTORY,) + software.REPO_DIRECTORIES)
        # A mirror list that an apt source names is one of the apt files. Whether chronyd runs is
        # asked of a live host only; these reads depend on the machine the test runs on.
        chrony = "|".join(re.escape("%s/%s/cgroup.procs" % (g, u)) for g in time_sources.SERVICE_GROUPS
                          for u in time_sources.CHRONY_UNITS)
        machine = re.compile(r"etc/apt/[^/]+|proc/[0-9]+/cmdline|" + chrony)
        left = " ".join(what for what, _why, _shown in definitions.LEFT_OUT)
        unknown = sorted(p for p in reads if p not in files and not p.startswith(folders)
                         and not machine.fullmatch(p)
                         and "authorized_keys" not in p and not p.startswith("sys/block/"))
        self.assertEqual(unknown, [], left)
        self.assertEqual(sorted(c for c in commands if c not in known), [])
        self.assertGreater(len(reads), 15)


@unittest.skipUnless(NOT_ROOT, "the script is run as an ordinary user")
class Run(unittest.TestCase):
    """The script, run against the invented host."""

    def host(self, **kwargs):
        host = fx.Host(**kwargs)
        self.addCleanup(host.close)
        return host

    def items(self, path):
        found = bundle.members(fx.raw(path))
        return found, dict((n[6:-5], json.loads(d.decode("ascii"))) for n, d in found.items()
                           if n.startswith("items/") and n.endswith(".json"))

    def test_a_complete_collection(self):
        host = self.host()
        code, text, path = host.run()
        self.assertEqual(code, 0, text)
        self.assertIn("Every item was collected or is absent", text)
        self.assertNotIn("INCOMPLETE", text)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(os.listdir(os.path.dirname(path)), ["evidence.isedraf"])
        found, items = self.items(path)
        self.assertEqual(sorted(items), sorted(i["item_id"] for i in definitions.ITEMS))
        self.assertTrue(fx.raw(path).endswith(b"END %d\n" % len(found)))
        self.assertTrue(all(len(l) <= 79 for l in text.splitlines() if "/" not in l), text)

    def test_nothing_forbidden_is_in_the_bundle(self):
        host = self.host()
        found = bundle.members(fx.raw(host.run()[2]))
        content = b"\n".join(found.values())
        for secret in (fx.SECRET, "saltsalt", fx.MACHINE_ID, "hidden comment", "a note about",
                       "SERIAL-0001", "52:54:00:00:00:01", "PRIVATE KEY", "192.0.2.99", "fpu"):
            self.assertNotIn(secret.encode("ascii"), content, secret)
        shadow = found["items/%s.out" % fx.item("etc/shadow")].decode("ascii")
        self.assertEqual(shadow, "root:*:19000:0:99999:7:::\njdoe:$6$:19000:0:99999:7:::\n"
                                 "old:!$6$:19000:0:90:7:::\n")
        self.assertIn(b"old:$6$:1001:1001", content)

    def test_no_credential_is_in_the_bundle_and_its_option_is(self):
        host = self.host(files={
            "etc/fstab": "//nas/s /m cifs username=al,password=hunter2,ro 0 0\n",
            "proc/self/mountinfo": "24 1 0:9 / /m rw - cifs //al:hunter2@nas/s rw,pass=hunter2\n",
            "proc/self/mounts": "//al:hunter2@nas/s /m cifs rw,pass=hunter2 0 0\n",
            "etc/pam.d/sshd": "auth required pam_ldap.so bindpw=hunter2\n# hunter2 \\\n hunter2\n",
            "etc/sudoers.d/90-ops": "al ALL=(ALL) /usr/bin/x --password\\=hunter2\n",
            "etc/systemd/journald.conf": "; hunter2\n[Journal]\nStorage=none\n",
            "etc/chrony.conf": "! hunter2\nserver 192.0.2.1\n"})
        found = bundle.members(fx.raw(host.run()[2]))
        content = b"\n".join(found.values())
        self.assertNotIn(b"hunter2", content)
        for option in (b"username=al,password=", b"rw,pass=", b"pam_ldap.so bindpw=",
                       b"--password\\="):
            self.assertIn(option + reduction.MARKER.encode("ascii"), content)

    def test_a_normal_answer_with_an_exit_status_is_not_a_failure(self):
        name = fx.item("systemd-detect-virt")
        for text, code, outcome in (("echo none; exit 1\n", 0, "collected"),
                                    ("echo kvm\n", 0, "collected"),
                                    ("echo none; exit 2\n", 2, "failed"),
                                    ("echo oops; exit 1\n", 2, "failed"),
                                    ("exit 1\n", 2, "failed")):
            host = self.host(tools={"systemd-detect-virt": text})
            got, printed, path = host.run()
            self.assertEqual(got, code, printed)
            _found, items = self.items(path)
            self.assertEqual(items[name]["outcome"], outcome, text)
            self.assertEqual("INCOMPLETE" in printed, bool(code))
            bundle.load(path)

    def test_failures_are_named_and_never_success(self):
        host = self.host(tools={"ip": "exit 3\n"})
        os.chmod(host.path("etc/shadow"), 0)
        os.chmod(host.path("etc/sudoers.d"), 0)
        code, text, path = host.run()
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE", text)
        self.assertNotIn("Every item was", text)
        _found, items = self.items(path)
        shadow, folder = items[fx.item("etc/shadow")], items[fx.item("etc/sudoers.d")]
        self.assertEqual((shadow["outcome"], shadow["data"]), ("denied", None))
        self.assertEqual((folder["outcome"], folder["entries"]), ("denied", None))
        failed = [i for i in items.values() if i["outcome"] == "failed"]
        self.assertTrue(failed)
        for item in failed + [shadow, folder]:
            self.assertRegex(text, r"\n  %s \w+" % item["item_id"])
        self.assertEqual({i["exit_code"] for i in failed}, {3})

    def test_the_last_line_counts_each_item_once(self):
        for unreadable, partly, missing in (((), 0, 0), (("etc/sudoers.d/90-ops",), 1, 0),
                                            (("etc/sudoers.d/90-ops", "etc/shadow"), 1, 1)):
            host = self.host(files={"etc/sudoers.d/90-ops": "al ALL=(ALL) ALL\n"})
            for path in unreadable:
                os.chmod(host.path(path), 0)
            code, text, _path = host.run()
            self.assertEqual(code, 2 if unreadable else 0, text)
            said = re.search(r"^Collected (\d+) \((\d+) only in part\), absent (\d+), "
                             r"not collected (\d+)\.$", text, re.M)
            self.assertTrue(said, text)
            got, part, absent, lost = (int(n) for n in said.groups())
            self.assertEqual((part, lost), (partly, missing), text)
            self.assertEqual(got + absent + lost, len(definitions.ITEMS), text)

    def test_a_large_file_is_truncated_and_nothing_of_it_is_kept(self):
        limit = next(i["max_bytes"] for i in definitions.ITEMS if i["path"] == "etc/login.defs")
        for size, outcome in ((limit, "collected"), (limit + 1, "truncated")):
            host = self.host(files={"etc/login.defs": "#" * (size - 1) + "\n"})
            _code, _text, path = host.run()
            _found, items = self.items(path)
            item = items[fx.item("etc/login.defs")]
            self.assertEqual((item["outcome"], item["data"] is None),
                             (outcome, outcome == "truncated"))

    def test_links_special_files_and_slow_commands(self):
        host = self.host(tools={"ip": "sleep 60\n"})
        os.unlink(host.path("etc/shadow"))
        os.symlink("/etc/passwd", host.path("etc/shadow"))
        os.unlink(host.path("etc/fstab"))
        os.mkfifo(host.path("etc/fstab"))
        text = script.script(host.root, host.tools)
        limit = "\nTIME_LIMIT=%d\n" % definitions.TIMEOUT
        self.assertIn(limit, text)
        code, _text, path = host.run(text.replace(limit, "\nTIME_LIMIT=1\n"))
        self.assertEqual(code, 2)
        _found, items = self.items(path)
        self.assertEqual(items[fx.item("etc/shadow")]["outcome"], "not_followed")
        self.assertEqual(items[fx.item("etc/fstab")]["reason"], "NOT_REGULAR")
        self.assertIn("timed_out", [i["outcome"] for i in items.values()])

    def test_malformed_lines_keep_their_number_and_lose_their_content(self):
        host = self.host(files={
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nbroken " + fx.SECRET + "\n"
                          + fx.SECRET + ":x:5:5::/:/bin/sh\n+@net::::::\nlast:x:7:7::/:/bin/sh"})
        found = bundle.members(fx.raw(host.run()[2]))
        self.assertEqual(found["items/%s.out" % fx.item("etc/passwd")].decode("ascii"),
                         "root:x:0:0:root:/root:/bin/sh\nMALFORMED\nMALFORMED\n+@net::::::\n"
                         "last:x:7:7::/:/bin/sh")

    def test_an_unsafe_home_or_a_plain_start_collects_nothing(self):
        host = self.host()
        self.assertEqual(host.run(argv=("bash",))[0::2], (64, None))
        os.chmod(host.home, 0o777)
        code, text, path = host.run()
        self.assertEqual((code, path), (64, None))
        self.assertIn("nothing was collected", text)

    def test_the_manual_commands_make_the_same_bundle(self):
        host = self.host()
        calls = [script.call(i) for i in definitions.ITEMS]
        text = "\n".join([script._functions(script.MANUAL, host.root, host.tools),
                          "start_collection"] + calls[:-1] + ["end_collection"])
        code, printed, path = host.run(text)
        self.assertEqual(code, 2, printed)                       # one item was left out
        manual = bundle.load(path)
        self.assertEqual(manual.header["collection_method"], script.MANUAL)
        self.assertIsNone(manual.header["collector_script"])
        self.assertEqual(manual.items[definitions.ITEMS[-1]["item_id"]]["outcome"], "not_run")
        scripted = bundle.load(host.run()[2])
        self.assertEqual(scripted.header["collection_method"], script.SCRIPTED)
        self.assertEqual(manual.data, scripted.data)


if __name__ == "__main__":
    unittest.main()
