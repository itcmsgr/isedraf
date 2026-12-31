# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Restricted and sanitized export: consistent pseudonyms, no original left, refusals that write nothing.
# Implements: D-136, OUT-020, OUT-022, BASE-003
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
"""D-136 export."""
import copy
import hashlib
import io
import json
import stat
from unittest import mock
import os
import re
import sys
import unicodedata
import unittest
import urllib.parse
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import report_scenarios as scenarios                                   # noqa: E402
from isedraf import report, stateroot                                  # noqa: E402
from isedraf.export import package, sanitize                           # noqa: E402
from isedraf.inventory import model as inventory_model                 # noqa: E402
from isedraf.report import workbook                                    # noqa: E402

PASSWD = ("root:x:0:0:root:/root:/bin/sh\n"
          "jdoe:x:0:1000:Jane Doe,,,:/home/jdoe:/bin/sh\n"
          "report:x:1001:1001:Ops Desk:/srv/zanzibar/report:/bin/sh\n")
HOST = "zeta9.corp.example.test"


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.words, cls.reference = sanitize.vocabulary()

    def setUp(self):
        self.host = scenarios.Scenario()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        self.host.audit(**{"etc/hostname": HOST + "\n", "proc/sys/kernel/hostname": HOST + "\n",
                           "etc/passwd": PASSWD, "etc/resolv.conf": "nameserver 192.0.2.53\n"})
        self.host.evaluate()
        self.root = self.host.store
        self.run_ = report.committed_run(self.root)
        self.sid = self.run_["snapshot_id"]

    def model(self):
        return report.build(self.root, self.run_["sections"]["inventory"]["evidence"],
                            assessment={"prepared_by": "Jane Doe", "organization": "Quux Ltd",
                                        "notes": "for jdoe at 192.0.2.7",
                                        "logo": {"png_base64": "AAAA", "sha256": "x"}},
                            audit_sections=self.run_["sections"],
                            audit_digests=self.run_["digests"], snapshot_id=self.sid,
                            coverage_manifest=self.run_["evidence_limits"])

    def exports(self):
        path = os.path.join(self.root, package.EXPORTS_DIRECTORY)
        return os.listdir(path) if os.path.isdir(path) else []


class Sanitized(Case):
    def test_no_original_and_one_pseudonym_for_one_value(self):
        clean, rendered, counts = sanitize.sanitize(self.model(), self.run_["sections"])
        for name, text in rendered.items():
            for original in ("jdoe", "Jane", "zeta9", "corp.example.test", "192.0.2.",
                             "zanzibar", "Quux", b"jdoe".hex(), self.root):
                self.assertNotIn(original, text, name)
            self.assertIsNone(re.search(r"\bDoe\b", text), name)          # "Does" is a word
        rows = dict((r["passwd_line"], r["name"]) for r in clean["password_max_age"]["rows"])
        found = [r for r in clean["native_results"]["results"]
                 if r["criterion_id"] == "ISE-ACCOUNT-001"][0]
        self.assertEqual(rows[1], "root")
        self.assertRegex(rows[2], r"\AUSER-[0-9]{4}\Z")
        self.assertRegex(rows[3], r"\AUSER-[0-9]{4}\Z")             # "report" is an own word too
        self.assertIn(rows[2], [o["name"] for o in found["observations"]])
        self.assertEqual(clean["target"]["hostname"], "HOST-0001")
        self.assertIsNone(clean["assessment"]["logo"])
        self.assertGreaterEqual(counts["USER"], 2)

    def test_a_reading_level_is_no_sanitized_copy_and_the_two_do_not_depend_on_each_other(self):
        """The full page keeps the names at every level; the sanitized one has none at any."""
        model = self.model()
        model["assessment"]["logo"] = None                  # the one of this fixture is no image
        full = report.render.to_html(model)
        _clean, rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        pages = [text for text in rendered.values() if "<html" in text[:400]]
        self.assertEqual(len(pages), 1)
        for page in (full, pages[0]):
            for level in ("Management", "Administrator", "Auditor"):
                self.assertIn(">%s<" % level, page)
        self.assertIn("jdoe", full)
        self.assertNotIn("jdoe", pages[0])
        self.assertIn("A reading level is not a protected copy", full)

    def test_results_and_numbers_are_unchanged(self):
        before = self.model()
        clean, _rendered, _counts = sanitize.sanitize(before, self.run_["sections"])

        def figures(node):
            if isinstance(node, dict):
                return [figures(node[k]) for k in sorted(node, key=str) if k != "personal_data"]
            if isinstance(node, list):
                return [figures(v) for v in node]
            return node if not isinstance(node, str) else None
        for block in ("native_results", "password_max_age", "worklist", "posture", "evidence"):
            self.assertEqual(figures(clean[block]), figures(json.loads(json.dumps(before[block]))))
        pick = lambda m: [(r["criterion_id"], r["result"], r["reason_code"],      # noqa: E731
                           r["finding_severity"]) for r in m["native_results"]["results"]]
        self.assertEqual(pick(clean), pick(before))
        self.assertEqual(clean["posture"], json.loads(json.dumps(before["posture"])))
        self.assertEqual(clean["report"], before["report"])

    def test_values_inside_a_text_are_replaced(self):
        model = self.model()
        model["limitations"].append("Seen: jdoe, root@zeta9, JDOE's /home/jdoe and 192.0.2.8/24, "
                                    "2001:db8::9, 52:54:00:00:00:01, a.b@example.test at 21:10:02")
        clean, _rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        text = clean["limitations"][-1]
        self.assertEqual(sorted(set(sanitize._TOKEN.findall(text)) and
                                {t.split("-")[0] for t in sanitize._TOKEN.findall(text)}),
                         ["ADDRESS", "HOST", "MAIL", "USER"] if "PATH" not in text else
                         ["ADDRESS", "HOST", "MAIL", "PATH", "USER"])
        self.assertIn("21:10:02", text)
        for original in ("jdoe", "JDOE", "zeta9", "192.0", "2001:", "52:54", "example.test"):
            self.assertNotIn(original, text)

    def test_the_name_of_a_drop_in_file_is_replaced_wherever_it_stands(self):
        """An administrator names these files; the name can hold a customer or a product."""
        for path, kept in (("etc/audit/rules.d/77-quuxbank.rules", "77-"),
                           ("/etc/sudoers.d/quuxbank", None),
                           ("/etc/ssh/sshd_config.d/10-quuxbank.conf", None),
                           ("etc/pam.d/quuxbank", None)):
            sections = dict(self.run_["sections"], auditsys={"evidence": {"sources": [
                {"path": path}, {"path": "etc/audit/rules.d/audit.rules"}]}})
            model = self.model()
            model["provenance"]["note"] = "read %s and etc/audit/rules.d/audit.rules" % path
            clean, rendered, counts = sanitize.sanitize(model, sections)
            note = clean["provenance"]["note"]
            self.assertNotIn("quuxbank", note)
            self.assertRegex(note, r"FILE-[0-9]{4}")
            self.assertIn("etc/audit/rules.d/audit.rules", note)
            self.assertEqual(note.count(".rules"), 2 if kept else 1)
            self.assertEqual(counts["FILE"], 1)
            for text in rendered.values():
                self.assertNotIn("quuxbank", text)

    def test_the_name_of_an_ssh_algorithm_is_no_mail_address(self):
        model = self.model()
        model["provenance"]["note"] = ("aes128-gcm@openssh.com,curve25519-sha256@libssh.org,"
                                       "sk-ssh-ed25519-cert-v01@openssh.com jdoe@openssh.com")
        clean, _rendered, counts = sanitize.sanitize(model, self.run_["sections"])
        self.assertRegex(clean["provenance"]["note"],
                         r"\Aaes128-gcm@openssh\.com,curve25519-sha256@libssh\.org,"
                         r"sk-ssh-ed25519-cert-v01@openssh\.com MAIL-[0-9]{4}\Z")
        self.assertEqual(counts["MAIL"], 1)

    def test_a_name_that_only_the_run_before_holds_is_replaced(self):
        model = self.model()
        model["provenance"]["note"] = "gone: karolina"
        before = {"accounts": {"evidence": {"local_accounts": [{"name": "karolina"}]}}}
        clean, _rendered, _counts = sanitize.sanitize(model, self.run_["sections"], before)
        self.assertRegex(clean["provenance"]["note"], r"\Agone: USER-[0-9]{4}\Z")

    def test_the_scan_refuses_what_the_replacement_missed(self):
        """A value glued into a longer word, in an untagged field, in a hex form."""
        for text in ("xxjdoeyy", "9zeta9", "jdoe2024", "id-" + b"jdoe".hex()):
            model = self.model()
            model["provenance"]["note"] = text
            with self.assertRaises(sanitize.SanitizeRefused) as caught:
                sanitize.sanitize(model, self.run_["sections"])
            self.assertEqual(caught.exception.reason, sanitize.SCAN_HIT, text)
            self.assertNotIn("jdoe", str(caught.exception))

    def test_an_account_added_since_the_run_before_is_replaced_in_its_bytes_too(self):
        """The comparison of two runs lists the name of a new account also as bytes in hex,
        which for this name are digits only."""
        self.host.audit(**{"etc/passwd": PASSWD + "reviewtest:x:1002:1002::"
                                                "/home/reviewtest:/bin/sh\n"})
        self.host.evaluate()
        self.run_ = report.committed_run(self.root)
        self.sid = self.run_["snapshot_id"]
        model = self.model()
        self.assertIn(b"reviewtest".hex(), json.dumps(model["run_comparison"]))
        clean, rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        for name, text in rendered.items():
            self.assertNotIn("reviewtest", text, name)
            self.assertNotIn(b"reviewtest".hex(), text, name)
        self.assertIn(b"USER-".hex(), json.dumps(clean["run_comparison"]))

    def test_what_a_distribution_and_the_package_create_keeps_its_name(self):
        """The home of sshd on EL 9 has the shape of a host name, and isedraf is the package's own
        account: with pseudonyms for them, 'sshd -T' and '/var/lib/isedraf' cannot be read."""
        self.host.audit(**{"etc/passwd": PASSWD + "sshd:x:74:74::/usr/share/empty.sshd:/sbin/nologin\n"
                           "isedraf:x:993:993::/nonexistent:/sbin/nologin\n",
                           "etc/group": "root:x:0:\nssh_keys:x:101:\nutempter:x:35:\n"})
        self.host.evaluate()
        self.run_ = report.committed_run(self.root)
        self.sid = self.run_["snapshot_id"]
        clean, _rendered, _counts = sanitize.sanitize(self.model(), self.run_["sections"])
        names = [r["name"] for r in clean["password_max_age"]["rows"]]
        self.assertEqual(names[3:], ["sshd", "isedraf"])
        self.assertNotRegex(json.dumps(clean), r"DOMAIN-0002|GROUP-")
        self.assertRegex(names[1], r"\AUSER-[0-9]{4}\Z")

    def test_a_package_with_the_shape_of_a_host_name_does_not_stop_the_copy(self):
        """0.10.0-rc1 refused every sanitized report on Debian 12 and AlmaLinux 9: the software list
        holds pci.ids and versions that end in .alma."""
        software = inventory_model.subdomain(inventory_model.COLLECTED, {
            "manager": "rpm", "package_count": 3, "sources": [], "packages": [
                {"name": name, "version": version, "architecture": "noarch", "supplier": "AlmaLinux",
                 "state": "INSTALLED"}
                for name, version in (("bash", "5.1.8-9.el9"), ("pci.ids", "0.0~2023.04.11-1"),
                                      ("libreport-filesystem", "2.15.2-6.el9.alma"))]},
            method="rpm")
        model = self.model()
        model["inventory"]["subdomains"]["software"] = software
        sections = json.loads(json.dumps(self.run_["sections"]))
        sections["inventory"]["evidence"]["subdomains"]["software"] = software
        clean, rendered, _counts = sanitize.sanitize(model, sections)
        rows = clean["inventory"]["subdomains"]["software"]["data"]["packages"]
        self.assertEqual((rows[0]["name"], rows[0]["version"]), ("bash", "5.1.8-9.el9"))
        self.assertEqual(rows[2]["name"], "libreport-filesystem")
        for value in (rows[1]["name"], rows[2]["version"]):
            self.assertRegex(value, r"TEXT-[0-9]{4}\Z")
        for name, text in rendered.items():
            for original in ("pci.ids", "el9.alma"):
                self.assertNotIn(original, text, name)

    def test_a_host_that_only_a_mount_names(self):
        model = self.model()
        storage = json.loads(json.dumps(model["inventory"]["subdomains"]["storage"]))
        storage["data"] = dict(storage.get("data") or {}, **{"filesystems": [
            {"mount_point": "/mnt/data%d" % i, "source": source, "fstype": "nfs4",
             "read_only": False, "options": ["rw", "addr=192.0.2.9"]}
            for i, source in enumerate((
                "nas01.lan.example.test:/export/zq7", "//files7/share", "backup:/vol",
                "node3,node4.lan.example.test:/gluster", "sync@vault9:/x", "/dev/sda1",
                "https://dav8.example.test/x"))]})
        model["inventory"]["subdomains"]["storage"] = storage
        model["audit_sections"]["mounts"]["summary"].append(
            ["remote", "from nas01 and files7, mounted by mbrown for dba-team"])
        sections = json.loads(json.dumps(self.run_["sections"]))
        sections["inventory"]["evidence"]["subdomains"]["storage"] = storage
        clean, rendered, _counts = sanitize.sanitize(model, sections)
        for name, text in rendered.items():
            for original in ("nas01", "lan.example.test", "files7", "node3", "node4", "vault9",
                             "sync@", "dav8", "backup:/", "mbrown", "dba-team"):
                self.assertNotIn(original, text, (name, original))
        shown = [f["source"] for f in
                 clean["inventory"]["subdomains"]["storage"]["data"]["filesystems"]]
        self.assertRegex(shown[0], r"\AHOST-[0-9]{4}:PATH-[0-9]{4}\Z")
        self.assertRegex(shown[2], r"\AHOST-[0-9]{4}:")
        self.assertEqual(shown[5], "/dev/sda1")

    def test_an_entity_of_an_earlier_run_is_replaced(self):
        model = self.model()
        model["run_comparison"] = dict(model["run_comparison"], host_changes=[
            {"entity": "account mbrown", "fields": {"home": ["/home/mbrown", None]}},
            {"entity": "PermitRootLogin", "fields": {"value": ["no", "yes"]}}])
        clean, rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        self.assertNotIn("mbrown", rendered["json"])
        self.assertEqual(clean["run_comparison"]["host_changes"][1],
                         model["run_comparison"]["host_changes"][1])

    def test_the_scan_refuses_a_host_name_nobody_learned(self):
        for text in ("db7.lan.example.test", "see backup.example.test.", "line\nmail.example.test"):
            model = self.model()
            model["provenance"]["note"] = text
            with self.assertRaises(sanitize.SanitizeRefused) as caught:
                sanitize.sanitize(model, self.run_["sections"])
            self.assertEqual(caught.exception.reason, sanitize.SCAN_HIT, text)
            self.assertNotIn("example", str(caught.exception))
        model = self.model()
        model["provenance"]["note"] = ("sshd.service, /etc/sudoers.d/90-x, libc.so, 6.1.0-9-amd64, "
                                       "inventory.subdomains.host, results.json, fuse.sshfs")
        sanitize.sanitize(model, self.run_["sections"])

    def test_the_scan_reads_every_spelling(self):
        worker = sanitize.Sanitizer(self.words)
        worker.token("PERSON", 'O"Neil <x> & \xe9')
        for form in sanitize._spellings('O"Neil <x> & \xe9'):
            self.assertRaises(sanitize.SanitizeRefused, worker.scan, "html", "a %s b" % form)
        for text in ("x 192.0.2.9 y", "2001:db8::1", "a@b.example.test", "52:54:00:00:00:01"):
            self.assertRaises(sanitize.SanitizeRefused, worker.scan, "md", text)
        worker.scan("md", "127.0.0.1, ::1, 12:30:01, 6.1.0-9, sha256:" + "ab" * 32)

    def test_an_account_named_like_an_own_word_is_checked_in_its_fields(self):
        worker = sanitize.Sanitizer(self.words)
        worker.token("USER", "report")
        self.assertTrue(worker.ambiguous("report"))
        self.assertRaises(sanitize.SanitizeRefused, worker.check_fields,
                          {"password_max_age": {"rows": [{"name": "report"}]}})
        worker.check_fields({"password_max_age": {"rows": [{"name": "USER-0001"}]}})

    def test_every_scenario_can_be_sanitized(self):
        for sid in ("S02", "S05", "S08", "S13", "S14"):
            model = scenarios.build(sid)
            clean, _rendered, _counts = sanitize.sanitize(model, {})
            self.assertTrue(clean["target"]["hostname"].startswith("HOST-"), sid)

    def test_no_vocabulary_no_export(self):
        with mock.patch.object(sanitize, "_own_text", side_effect=OSError):
            with self.assertRaises(package.ExportRefused) as caught:
                package.export(self.root, self.sid, package.SANITIZED)
        self.assertEqual(caught.exception.reason, sanitize.SCAN_UNAVAILABLE)
        self.assertEqual(self.exports(), [])


# (account, person, mount point): Greek, Cyrillic, Arabic, Chinese, accented Latin, and names of which
# the ASCII part alone is a word of ISEDRAF's own text. Every one is also tried decomposed.
SCRIPTS = (("γιώργος", "Γιώργος Παπαδόπουλος", "/mnt/Πελάτης"), ("иван", "Иван Петров", "/mnt/Клиент"),
           ("محمد", "محمد علي", "/mnt/عميل"), ("张伟", "张 伟", "/mnt/客户"),
           ("josé", "José Müller", "/mnt/Señor"), ("report-γιώργος", "Admin Ελένη", "/mnt/data-Αθήνα"),
           ("ελένη.report", "é report", "/srv/report/Ωμέγα"), ("иван_admin", "modé", "/mnt/客户/data"))
NAMES = SCRIPTS + tuple(tuple(unicodedata.normalize("NFD", v) for v in row) for row in SCRIPTS)


def forms(word):
    """How a format, or a program that quotes one, can write a word."""
    coded = json.dumps(word)[1:-1]
    out = [word, coded, urllib.parse.quote(word),
           "".join("&#%d;" % ord(c) for c in word), "".join("&#x%x;" % ord(c) for c in word)]
    raw = word.encode("utf-8").hex()
    return out + ([raw] if len(raw) >= 12 else [])      # a shorter one is found in any digest


class OtherScripts(Case):
    """Text without one ASCII letter is not ISEDRAF's own because it has no ASCII word."""

    def write(self, relative, text):
        path = os.path.join(self.host.host, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(text.encode("utf-8", "surrogateescape"))
        self.host.files.pop(relative, None)             # write_host() would put its own back

    def collect(self):
        """A host whose accounts, members, sudoers, mounts and PAM files have these names."""
        accounts, members = NAMES[::2], [n for n, _p, _m in NAMES[1::2]]
        self.write("etc/passwd", PASSWD + "".join("%s:x:%d:1000:%s:/home/%s:/bin/sh\n" % (
            n, 2000 + i, p, n) for i, (n, p, _m) in enumerate(accounts)))
        self.write("etc/group", "root:x:0:\nstaff:x:50:%s\n" % ",".join(members))
        self.write("etc/sudoers", "root ALL=(ALL) ALL\n" + "".join(
            "%s ALL=(ALL) NOPASSWD: ALL\n" % n for n, _p, _m in NAMES))
        self.write("etc/pam.d/" + NAMES[0][0], "auth required pam_unix.so\n")
        self.write("proc/self/mountinfo", "".join(
            "%d 1 8:1 / %s rw - ext4 /dev/sda1 rw\n" % (30 + i, m)
            for i, (_n, _p, m) in enumerate(NAMES)))
        self.host.audit()
        self.host.evaluate()
        self.run_ = report.committed_run(self.root)
        self.sid = self.run_["snapshot_id"]
        evidence = self.run_["sections"]
        text = json.dumps([evidence[s]["evidence"] for s in ("accounts", "sudo", "mounts", "pam")],
                          ensure_ascii=False)
        for row in accounts:
            self.assertIn(row[1], text)
        for name, _person, mount in NAMES:
            self.assertIn(name, text)
            self.assertIn(mount, text)

    def quoting(self):
        """A report that quotes every name where each kind of field can hold one."""
        model = json.loads(json.dumps(self.model()))
        found = model["native_results"]["results"][0]
        storage = model["inventory"]["subdomains"]["storage"]
        storage["data"] = dict(storage.get("data") or {}, filesystems=[
            {"mount_point": m, "source": "/dev/sda1", "fstype": "ext4", "read_only": False,
             "options": ["rw"]} for _n, _p, m in NAMES])
        found["observations"] = [{"principals": [n], "name": n, "member": n, "path": m}
                                 for n, _p, m in NAMES]
        found["reason"] = "Seen: " + "; ".join("%s (%s) at %s" % row for row in NAMES)
        model["limitations"].append(found["reason"])
        model["run_comparison"]["host_changes"] = [
            {"part": "accounts", "change": "CHANGED", "entity": "account " + n,
             "fields": {"gecos": [None, p]}} for n, p, _m in NAMES]
        model["audit_sections"]["mounts"]["summary"] += [["mount", m] for _n, _p, m in NAMES]
        model["provenance"]["note"] = found["reason"]
        model["provenance"]["by_place"] = dict((m, n) for n, _p, m in NAMES)
        return model

    def assert_clean(self, rendered):
        words = set(w for row in NAMES for v in row for w in re.split(r"[\s/._-]+", v)
                    if any(ord(c) > 127 for c in w))
        self.assertGreater(len(words), 20)
        own = set("".join(self.reference.values()))
        for name, text in rendered.items():
            lowered = text.lower()
            for word in words:
                for form in forms(word):
                    self.assertFalse(form.lower() in lowered, (name, form))
            # Not even an accent is left of one: every letter and mark is one of ISEDRAF's own.
            self.assertEqual([c for c in set(text) - own if ord(c) > 127
                              and unicodedata.category(c)[0] in "LMNC"], [], name)

    def assert_sanitized(self, model, sections):
        clean, rendered, _counts = sanitize.sanitize(model, sections)
        self.assertEqual(sorted(rendered), ["csv", "html", "json", "md"])
        with zipfile.ZipFile(io.BytesIO(workbook.to_xlsx(clean))) as book:
            sheets = "".join(book.read(n).decode("utf-8") for n in book.namelist())
        self.assert_clean(dict(rendered, xlsx=sheets))
        return clean

    def test_no_name_in_any_script_is_left(self):
        self.collect()
        self.assert_sanitized(self.model(), self.run_["sections"])
        self.assert_sanitized(self.quoting(), self.run_["sections"])
        path, _facts = package.export(self.root, self.sid, package.SANITIZED)
        files = {}
        for name in os.listdir(path):
            with open(os.path.join(path, name), "rb") as fh:
                files[name] = fh.read().decode("utf-8")
        self.assert_clean(files)

    def test_a_name_no_section_lists_is_not_left_either(self):
        clean = self.assert_sanitized(self.quoting(), {})
        rows = clean["native_results"]["results"][0]["observations"]
        self.assertEqual(len(set(r["name"] for r in rows)), len(set(n for n, _p, _m in NAMES)))
        for row in rows:
            self.assertRegex(row["name"],
                             r"\A(?:report-)?(?:USER|TEXT|HOST)-[0-9]{4}(?:_admin|\.report)?\Z")
            self.assertEqual(row["name"], row["member"])

    def test_the_names_are_learned(self):
        worker = sanitize.Sanitizer(self.words)
        worker.learn({"accounts": {"evidence": {
            "local_accounts": [{"name": "root", "gecos": "Li 李,,", "home": "/root"}],
            "local_groups": [{"name": "staff", "explicit_members": ["иван", "李"]}]}},
            "sudo": {"evidence": {"records": [{"principals": [
                {"kind": "USER", "value": "γιώργος"}, {"kind": "GROUP", "value": "客户"}]}]}},
            "pam": {"evidence": {"path": "/etc/pam.d/Αθ"}}})
        self.assertLessEqual({"李", "иван", "γιώργος", "客户", "Αθ"}, set(worker._tokens))
        self.assertFalse(any(worker.ambiguous(o) for o in worker._tokens))

    def test_an_account_name_that_is_not_utf8_is_replaced_in_its_bytes(self):
        raw = "γιώργοσα".encode("iso8859-7")            # sixteen digits, as an identifier has
        self.write("etc/passwd", PASSWD + "%s:x:0:0::/root:/bin/sh\n"
                   % raw.decode("utf-8", "surrogateescape"))
        self.host.audit()
        self.host.evaluate()
        self.run_ = report.committed_run(self.root)
        self.sid = self.run_["snapshot_id"]
        model = self.model()
        model["limitations"].append("account hex:%s" % raw.hex())
        self.assertIn(raw.hex(), json.dumps(model["native_results"]))
        clean, rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        for name, text in rendered.items():
            self.assertFalse(raw.hex() in text, name)
        self.assertRegex(clean["limitations"][-1], r"\Aaccount hex:USER-[0-9]{4}\Z")

    def test_hosts_and_mail_addresses_in_another_script(self):
        model = self.model()
        model["limitations"].append("from διακομιστής.example.test, backup.παράδειγμα.δοκιμή, "
                                    "γιώργος@example.test and αποθήκη:/export")
        model["provenance"]["note"] = "see josé@example.test"
        model["password_max_age"]["rows"][0]["name"] = "ιωάννα 192.0.2.5"
        clean, rendered, counts = sanitize.sanitize(model, self.run_["sections"])
        self.assertRegex(clean["limitations"][-1], r"\Afrom HOST-\d{4}, HOST-\d{4}, MAIL-\d{4} and "
                                                   r"HOST-\d{4}:/")
        self.assertRegex(clean["provenance"]["note"], r"\Asee MAIL-\d{4}\Z")
        self.assertEqual(counts["MAIL"], 2)
        for name, text in rendered.items():
            self.assertIsNone(re.search("διακομιστής|παράδειγμα|αποθήκη|ιωάννα|γιώργος|josé",
                                        text), name)

    def test_the_scan_refuses_a_name_in_another_script(self):
        """Also one nobody learned, in each spelling, and no package is left behind."""
        for word in ("γιώργος", "Иван", "محمد", "张伟", "josé", "report-γιώργος",
                     unicodedata.normalize("NFD", "josé")):
            for form in [word, json.dumps(word)[1:-1], "".join("&#%d;" % ord(c) for c in word),
                         "".join("&#x%X;" % ord(c) for c in word)]:
                for name in ("html", "json", "csv", "md"):
                    worker = sanitize.Sanitizer(self.words)
                    with self.assertRaises(sanitize.SanitizeRefused) as caught:
                        worker.scan(name, "a\\n%s, b" % form if name == "json" else "a %s b" % form)
                    self.assertEqual(caught.exception.reason, sanitize.SCAN_HIT)
                    self.assertNotIn(word, str(caught.exception))
        self.collect()
        with mock.patch.object(sanitize.Sanitizer, "text", lambda self, text: text), \
                mock.patch.object(sanitize.Sanitizer, "free", lambda self, text: text), \
                mock.patch.object(sanitize.Sanitizer, "untagged", lambda self, text: text):
            with self.assertRaises(package.ExportRefused) as caught:
                package.export(self.root, self.sid, package.SANITIZED)
        self.assertEqual(caught.exception.reason, sanitize.SCAN_HIT)
        self.assertEqual(self.exports(), [])

    def test_a_letter_with_two_lower_case_forms_does_not_hide_a_name(self):
        worker = sanitize.Sanitizer(self.words)
        worker.token("USER", "jdoe")
        # The lower case of this capital is two characters: the search moved by one for each.
        capital = "\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}"
        worker.words = worker.words | {capital.lower()}
        self.assertRaises(sanitize.SanitizeRefused, worker.scan, "md",
                          " ".join([capital] * 5) + " jdoe  report")
        worker.host("ΠΕΛΆΤΗΣ.example")
        self.assertEqual(worker.untagged("πελάτης.example"), "HOST-0001")

    def test_the_rest_of_a_host_name_does_not_stay(self):
        """A known short name, or a known domain, with labels nobody learned beside it."""
        model = self.model()
        model["provenance"]["note"] = "seen files7.lan.acme-corp.example and nas9.corp.initech.example"
        model["limitations"].append("also FILES7.lan.acme-corp.example, files7 and backup.nas9.corp."
                                    "initech.example")
        sections = dict(self.run_["sections"], mounts={"evidence": {"sources": [
            "files7:/export", "vault.corp.initech.example:/x"]}})
        clean, rendered, _counts = sanitize.sanitize(model, sections)
        self.assertRegex(clean["provenance"]["note"], r"\Aseen HOST-\d{4} and HOST-\d{4}\Z")
        for name, text in rendered.items():
            self.assertIsNone(re.search("(?i)acme-corp|initech|nas9|files7", text), name)
        for left in ("HOST-0001.lan.acme-corp.example", "nas9.DOMAIN-0001"):
            with self.assertRaises(sanitize.SanitizeRefused):
                sanitize.Sanitizer(self.words).scan("md", "seen %s, b" % left)
        for fine in ("HOST-0001.html", "HOST-0001. Next", "HOST-0001.DOMAIN-0001"):
            sanitize.Sanitizer(self.words).scan("md", "seen %s, b" % fine)

    def test_the_bytes_of_a_name_that_is_no_utf8_do_not_stay(self):
        model = self.model()
        model["provenance"]["note"] = "rule file 10-\\xe3\\xe9\\xfe.rules was read"
        model["limitations"].append("key \\xe3\\xe9\\xfe")
        clean, rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        self.assertRegex(clean["provenance"]["note"], r"\Arule file TEXT-\d{4} was read\Z")
        for name, text in rendered.items():
            self.assertNotIn("\\xe3", text, name)
        self.assertRaises(sanitize.SanitizeRefused, sanitize.Sanitizer(self.words).scan, "md",
                          "key \\xe3\\xe9")

    def test_isedrafs_own_punctuation_is_no_name(self):
        model = self.model()
        text = "Not tested — see §3 · a → b … “quoted” ’s • 5 × 3 ≥ 2 ™ ©"
        model["provenance"]["note"] = text
        model["limitations"].append("Not tested — see §3 → reason …")
        clean, _rendered, _counts = sanitize.sanitize(model, self.run_["sections"])
        self.assertEqual(clean["provenance"]["note"], text)
        self.assertEqual(clean["limitations"][-1], "Not tested — see §3 → reason …")


class Package(Case):
    def test_a_run_that_is_not_evidence_says_so_first(self):
        for kind in package.KINDS:
            path, facts = package.export(self.root, self.sid, kind)
            self.assertEqual(facts["label"], package.NOT_EVIDENCE)
            self.assertTrue(facts["reasons"][0].startswith("DEV"))
            names = sorted(os.listdir(path))
            self.assertEqual(names, ["PACKAGE_MANIFEST.json", "README.txt", "report.csv",
                                     "report.html", "report.json", "report.md"])
            for name in names:
                full = os.path.join(path, name)
                self.assertEqual(stat.S_IMODE(os.stat(full).st_mode), 0o600)
                with open(full, "rb") as fh:
                    self.assertIn(package.NOT_EVIDENCE.encode("ascii"), fh.read(), name)
            with open(os.path.join(path, "PACKAGE_MANIFEST.json"), "rb") as fh:
                manifest = json.loads(fh.read().decode("ascii"))
            for entry in manifest["files"]:
                with open(os.path.join(path, entry["path"]), "rb") as fh:
                    data = fh.read()
                self.assertEqual((entry["bytes"], entry["sha256"]),
                                 (len(data), hashlib.sha256(data).hexdigest()))
            text = json.dumps(manifest)
            self.assertEqual("jdoe" in text or "zeta9" in text, False)
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_the_printed_sheets_name_the_export_and_no_failed_check(self):
        for kind in package.KINDS:
            path, _facts = package.export(self.root, self.sid, kind)
            with open(os.path.join(path, "report.html"), "rb") as fh:
                page = fh.read().decode("utf-8")
            self.assertIn('@top-center{content:"%s REPORT - NOT EVIDENCE";' % kind, page)
            self.assertNotIn("VERIFICATION FAILED", page)
            self.assertIn({"SANITIZED": "this copy cannot be verified",
                           "RESTRICTED": "this copy was not verified again"}[kind], page)

    def test_only_a_complete_full_audit_is_evidence(self):
        complete = {"accounts": {"collection_status": "COLLECTED"}}
        partial = {"accounts": {"collection_status": "PARTIAL"}}
        core = {"state_root": "SYSTEM_PRODUCTION", "run_mode": "FULL_AUDIT"}
        self.assertEqual(package.eligibility(core, complete), [])
        self.assertEqual(len(package.eligibility(core, partial)), 1)
        for store in (stateroot.DEV, stateroot.USER_PRODUCTION, stateroot.IMPORTED):
            self.assertEqual(len(package.eligibility(dict(core, state_root=store), complete)), 1)
        self.assertEqual(len(package.eligibility(dict(core, run_mode="STANDARD_AUDIT"),
                                                 complete)), 1)

    def test_a_restricted_evidence_package_is_a_full_copy(self):
        with mock.patch.object(package, "eligibility", return_value=[]):
            path, facts = package.export(self.root, self.sid, package.RESTRICTED)
            _other, clean = package.export(self.root, self.sid, package.SANITIZED)
        # A sanitized copy of the same run is none: nothing in it can be checked (D-140 item 8).
        self.assertEqual((facts["label"], clean["label"]), (package.EVIDENCE, package.NOT_EVIDENCE))
        self.assertTrue(clean["reasons"][0].startswith("SANITIZED"))
        source = os.path.join(self.root, "snapshots", self.sid)
        for folder, _folders, names in os.walk(source):
            for name in names:
                full = os.path.join(folder, name)
                copied = os.path.join(path, "snapshot", os.path.relpath(full, source))
                with open(full, "rb") as one, open(copied, "rb") as two:
                    self.assertEqual(one.read(), two.read())
        self.assertFalse(os.path.exists(os.path.join(_other, "snapshot")))

    def test_refusals_write_nothing(self):
        def reason(sid, kind):
            with self.assertRaises(package.ExportRefused) as caught:
                package.export(self.root, sid, kind)
            self.assertEqual(self.exports(), [])
            return caught.exception.reason
        self.assertEqual(reason(self.sid, "PUBLIC"), package.KIND_UNKNOWN)
        self.assertEqual(reason("SDS-20260101T000000Z-" + "0" * 16, package.SANITIZED),
                         package.RUN_NOT_FOUND)
        with mock.patch.object(sanitize.Sanitizer, "text", lambda self, text: text):
            self.assertEqual(reason(self.sid, package.SANITIZED), sanitize.SCAN_HIT)
        self.host.damage("snapshots", "sections", "ssh.json")
        self.assertEqual(reason(self.sid, package.RESTRICTED), package.EVIDENCE_DOES_NOT_VERIFY)

    def test_the_mapping_is_written_nowhere(self):
        before = copy.deepcopy(sorted(os.listdir(self.root)))
        path, facts = package.export(self.root, self.sid, package.SANITIZED)
        self.assertEqual(sorted(set(os.listdir(self.root)) - set(before)), ["exports"])
        self.assertEqual(os.listdir(os.path.dirname(path)), [os.path.basename(path)])
        self.assertTrue(all(isinstance(n, int) for n in facts["replaced"].values()))


if __name__ == "__main__":
    unittest.main()
