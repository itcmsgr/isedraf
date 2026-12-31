# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Installed packages, package sources and DNS settings, from text to criterion (v0.10).
# Implements: D-66, D-82, D-125, SCOPE-022, EVAL-004
#
# Every address and package here is invented; the formats are the ones measured on lab hosts.
# No package manager and no DNS tool is run.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Installed packages, where they come from, and who answers for a name."""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import catalog, hostio                                      # noqa: E402
from isedraf.evaluate import criteria                                    # noqa: E402
from isedraf.inventory import collectors, model, software                # noqa: E402
from isedraf.report import layout                                        # noqa: E402

REGISTRY, _RAW = catalog.load()
DIGESTS = dict((n, "sha256:" + "0" * 64) for n in (
    "manifest.json", "sections/inventory.json", "sections/sudo.json"))
DEB822 = """# written by the installer
Types: deb deb-src
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main
 universe

Enabled: no
Types: deb
URIs: https://packages.example.test/apt
Suites: stable
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 -----END PGP PUBLIC KEY BLOCK-----
"""
REPO = """[main]
gpgcheck=0
[baseos]
name=Example - BaseOS
mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS
gpgcheck=1
[tools]
baseurl=https://alice:s3cret@tools.example.test:8443/el9/?token=abc
   https://two.example.test/el9
enabled = 0
[plain]
baseurl=file:///srv/packages
"""


class Texts(unittest.TestCase):
    def test_packages(self):
        rows, bad = software.parse_dpkg(
            "adduser\t3.137\tall\tii \tA Team <team@example.test>\n"
            "half\t1\tamd64\tiU \t\nremoved\t1\tamd64\trc \tB\nnothing\t\t\tun \t\n")
        self.assertEqual(bad, 0)
        self.assertEqual([(r["name"], r["state"], r["supplier"]) for r in rows],
                         [("adduser", "INSTALLED", "A Team"), ("half", "INCOMPLETE", None)])
        rows, bad = software.parse_rpm("bash\t5.1-9\tx86_64\tExample\n"
                                       "shadow-utils\t2:4.9-1\tx86_64\t(none)\n"
                                       "gpg-pubkey\t1-2\t(none)\t(none)\n")
        self.assertEqual([(r["name"], r["version"], r["supplier"]) for r in rows],
                         [("bash", "5.1-9", "Example"), ("shadow-utils", "2:4.9-1", None)])
        self.assertEqual(software.parse_rpm("bash 5\n")[1], 1)

    def test_an_address_never_keeps_its_account_or_query(self):
        for text in ("https://alice:s3cret@h.example.test:8443/p?token=abc",
                     "http://s3cret@h.example.test/p", "mirror+https://a:s3cret@h.example.test/p"):
            found = software.address(text)
            self.assertEqual(found["host"], "h.example.test")
            self.assertTrue(found["credentials_removed"])
            self.assertNotIn("s3cret", json.dumps(found))
            self.assertNotIn("abc", json.dumps(found))
        self.assertIsNone(software.address("file:/srv/x")["host"])
        self.assertNotIn("s3cret", json.dumps(software.address("a:s3cret@h/x")))

    def test_apt_sources(self):
        rows, bad = software.parse_deb822(DEB822, "/f")
        self.assertEqual((bad, [(r["kind"], r["name"], r["enabled"]) for r in rows]),
                         (0, [("deb", "noble", True), ("deb-src", "noble", True),
                              ("deb", "stable", False)]))
        self.assertEqual(rows[0]["detail"], "noble noble-updates main universe")
        rows, bad = software.parse_sources_list(
            "# deb http://off.example.test x main\ndeb [arch=amd64 trusted=yes] "
            "http://on.example.test/d stable main # note\nnonsense\n", "/f")
        self.assertEqual((len(rows), bad, rows[0]["signatures"]), (1, 1, "SWITCHED_OFF"))
        self.assertEqual(rows[0]["addresses"][0]["host"], "on.example.test")

    def test_rpm_sources(self):
        rows, bad = software.parse_repo(REPO, "/f", {"gpgcheck": "0"})
        self.assertEqual(bad, 0)
        self.assertEqual([(r["name"], r["enabled"], r["signatures"]) for r in rows],
                         [("baseos", True, "REQUIRED"), ("tools", False, "SWITCHED_OFF"),
                          ("plain", True, "SWITCHED_OFF")])
        self.assertEqual([a["host"] for a in rows[1]["addresses"]],
                         ["tools.example.test", "two.example.test"])
        self.assertEqual(software.parse_repo("[a]\nbaseurl=http://h/\n", "/f")[0][0]["signatures"],
                         "NOT_SET")
        self.assertNotIn("s3cret", json.dumps(rows))

    def test_the_resolver_and_its_settings(self):
        self.assertEqual(collectors.dns_resolver(["127.0.0.53"]), "SYSTEMD_RESOLVED")
        self.assertEqual(collectors.dns_resolver(["127.0.0.1"]), "LOCAL")
        self.assertEqual(collectors.dns_resolver(["127.0.0.53", "192.0.2.1"]), "REMOTE")
        self.assertIsNone(collectors.dns_resolver([]))
        self.assertEqual(collectors.parse_resolved("Global: no\nLink 2 (eth0): yes\nOdd: x\n"),
                         [("Global", "no"), ("Link 2 (eth0)", "yes")])

    def test_where_a_server_is(self):
        for server, words in (("127.0.0.1", "this host"), ("10.0.0.1", "private network"),
                              ("192.168.122.1", "private network"),
                              ("192.0.2.1", "public address"),
                              ("fd00::1", "private network"), ("2001:db8::1", "public address"),
                              ("fe80::1%eth0", "private network")):
            self.assertEqual(layout._placed(server), words, server)
        for second, words in ((15, "public address"), (16, "private network"),
                              (31, "private network"), (32, "public address")):
            self.assertEqual(layout._placed("172.%d.0.1" % second), words, second)


class Files(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def make(self, path, text):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(text)
        return full

    def test_a_fixture_never_gets_the_packages_of_the_machine_that_runs_it(self):
        self.make("var/lib/dpkg/status", "")
        self.make("etc/apt/sources.list.d/a.sources", DEB822)
        self.make("etc/apt/sources.list.d/a.sources.save", "nonsense")
        found = software.collect_software(self.root)
        self.assertEqual((found["collection_status"], found["data"]["packages"]),
                         (model.PARTIAL, None))
        self.assertEqual(len(found["data"]["sources"]), 3)

    def test_a_local_mirror_list_is_followed(self):
        """The Debian cloud images name a list; the servers in it are where packages come from."""
        self.make("etc/apt/sources.list", "deb mirror+file:///etc/apt/mirrors/a.list stable main\n"
                  "deb mirror+file:/etc/apt/../shadow stable main\n"
                  "deb mirror+file:/srv/b.list stable main\n"
                  "deb mirror+file:/etc/apt/mirrors/none.list stable main\n")
        self.make("srv/b.list", "https://unseen.example.test/\n")
        self.make("var/lib/dpkg/status", "")
        self.make("etc/apt/mirrors/a.list", "# own\n\nhttps://deb.debian.org/debian\tpriority:1\n"
                  "https://user:secret@mirror.example.test/debian?k=1\n")
        rows = software.collect_software(self.root)["data"]["sources"]
        self.assertEqual([[a["url"] for a in r["addresses"]] for r in rows], [
            ["https://deb.debian.org/debian", "https://mirror.example.test/debian"],
            ["mirror+file:/etc/apt/../shadow"], ["mirror+file:/srv/b.list"],
            ["mirror+file:/etc/apt/mirrors/none.list"]])
        self.assertEqual([r["mirror_list"] for r in rows],
                         ["/etc/apt/mirrors/a.list", None, None, None])
        self.make("etc/apt/mirrors/a.list", "nonsense\n")
        found = software.collect_software(self.root)
        self.assertIsNone(found["data"]["sources"])
        self.assertIn("/etc/apt/mirrors/a.list (1 line(s) not read)", found["reason"])

    def test_a_line_that_is_not_read_leaves_no_list_of_sources(self):
        """A source that was not read could be the one that matters."""
        self.make("etc/yum.repos.d/a.repo", REPO)
        self.assertEqual(len(software.collect_software(self.root)["data"]["sources"]), 3)
        self.make("etc/yum.repos.d/b.repo", "[x]\nnonsense\n")
        found = software.collect_software(self.root)
        self.assertIsNone(found["data"]["sources"])
        self.assertIn("b.repo", found["reason"])

    def test_no_package_manager(self):
        self.assertEqual(software.collect_software(self.root)["collection_status"],
                         model.NOT_TESTED)

    def test_a_list_cut_at_the_limit_is_not_a_list(self):
        line = "p\t1\tall\tii \tT\n"
        cut = hostio.Outcome(value=line * (hostio.OUTPUT_LIMIT // len(line) + 1))
        kept, software.run = software.run, lambda argv, timeout: cut
        self.addCleanup(setattr, software, "run", kept)
        self.assertIn("longer than", software._packages("dpkg", True)[1])
        software.run = lambda argv, timeout: hostio.Outcome(value=line)
        self.assertEqual(len(software._packages("dpkg", True)[0]), 1)

    def test_name_files(self):
        self.make("run/stub", "")
        self.make("etc/hosts", "")
        os.symlink("../run/stub", os.path.join(self.root, "etc/resolv.conf"))
        os.chmod(os.path.join(self.root, "run/stub"), 0o640)
        found = dict((f["path"], f) for f in collectors._dns_files(self.root))
        self.assertEqual(found["/etc/resolv.conf"]["mode_octal"], "0640")
        self.assertTrue(found["/etc/resolv.conf"]["leads_to"].endswith("/run/stub"))
        self.assertIsNone(found["/etc/hosts"]["leads_to"])
        self.assertFalse(found["/etc/nsswitch.conf"]["exists"])


def inventory(os_id="ubuntu", sources=(), dns=None):
    return {"section": "inventory", "schema_version": criteria.SECTION_SCHEMA_VERSION,
            "collection_status": "COLLECTED", "reason": None, "evidence": {"subdomains": {
                "platform": {"collection_status": "COLLECTED", "data": {"id": os_id}},
                "software": {"collection_status": "COLLECTED", "reason": None,
                             "data": {"sources": None if sources is None else list(sources)}},
                "dns": {"collection_status": "COLLECTED", "data": dns or {}}}}}


def source(url, enabled=True, kind="deb"):
    return software._source("s", "/etc/x", kind, [url], enabled, "DEFAULT")


class Judged(unittest.TestCase):
    def check(self, cid, want, section):
        found = criteria.EVALUATORS[cid][0](section, catalog.criterion(REGISTRY, cid), DIGESTS)
        self.assertEqual(found[:2], want, found[2])
        rules = catalog.criterion(REGISTRY, cid)["evaluation_semantics"]
        self.assertIn(found[0], [r["result"] for r in rules["rules"]])
        self.assertNotIn(found[0], rules["never_produced"])
        for item in found[4]:
            if item["artifact"] != "manifest.json":
                criteria.resolve(section, item["pointer"])
        return found

    def test_package_sources(self):
        def check(want, *sources, **more):
            return self.check("ISE-SW-001", want, inventory(sources=sources, **more))
        own, other = (source("http://gr.archive.ubuntu.com/ubuntu"),
                      source("https://packages.example.test/apt"))
        check(("PASS", "DISTRIBUTION_SOURCES_ONLY"), own)
        found = check(("MANUAL_REVIEW", "OTHER_SOURCE_IN_USE"), own, other)
        self.assertEqual([o["address"] for o in found[3]], ["https://packages.example.test/apt"])
        check(("PASS", "DISTRIBUTION_SOURCES_ONLY"), own,
              source("https://packages.example.test/apt", enabled=False),
              source("https://packages.example.test/apt", kind="deb-src"))
        for url in ("http://archive.ubuntu.com.example.test/ubuntu", "file:/srv/x",
                    "https://people.ubuntu.com/x", "http://archive.ubuntu.com@example.test/ubuntu"):
            check(("MANUAL_REVIEW", "OTHER_SOURCE_IN_USE"), source(url))
        check(("MANUAL_REVIEW", "DISTRIBUTION_HOSTS_NOT_KNOWN"), own, os_id="other")
        check(("NOT_APPLICABLE", "NO_SOURCE_IN_USE"))
        self.check("ISE-SW-001", ("NOT_EVALUATED", "SOURCES_NOT_READ"), inventory(sources=None))
        older = inventory()
        del older["evidence"]["subdomains"]["software"]
        self.check("ISE-SW-001", ("NOT_EVALUATED", "NOT_IN_RUN"), older)

    def test_dnssec(self):
        def check(want, resolver="SYSTEMD_RESOLVED", *values):
            return self.check("ISE-NET-001", want, inventory(dns={
                "servers": ["192.0.2.53"], "resolver": resolver, "settings": [
                    {"setting": "dnssec", "scope": "Link %d" % i, "value": v}
                    for i, v in enumerate(values)] + [
                        {"setting": "llmnr", "scope": "Global", "value": "yes"}]}))
        on = "SYSTEMD_RESOLVED"
        check(("PASS", "DNSSEC_CHECKED"), on, "yes", "yes/supported")
        check(("FAIL", "DNSSEC_OFF"), on, "yes", "no")
        check(("MANUAL_REVIEW", "DNSSEC_CAN_BE_SWITCHED_OFF"), on, "yes", "allow-downgrade/supported")
        check(("NOT_EVALUATED", "DNSSEC_SETTING_NOT_READ"), on)
        check(("NOT_EVALUATED", "DNSSEC_SETTING_NOT_KNOWN"), on, "perhaps")
        found = check(("FAIL", "ANSWERS_NOT_CHECKED"), "REMOTE")
        self.assertEqual(found[3][0]["dns_servers"], "192.0.2.53")
        check(("MANUAL_REVIEW", "LOCAL_RESOLVER_NOT_READ"), "LOCAL")
        check(("NOT_EVALUATED", "NO_DNS_SERVER_READ"), None)
        self.check("ISE-NET-001", ("NOT_EVALUATED", "NOT_IN_RUN"),
                   inventory(dns={"servers": ["192.0.2.53"]}))

    def test_name_files(self):
        def entry(path, uid=0, gid=0, mode="0644", leads_to=None, exists=True):
            return {"path": path, "leads_to": leads_to, "exists": exists, "uid": uid, "gid": gid,
                    "mode_octal": mode}

        def check(want, *files):
            return self.check("ISE-NET-002", want, inventory(dns={"files": list(files)}))
        good, stub = entry("/etc/hosts"), "/run/systemd/resolve/stub-resolv.conf"
        check(("PASS", "NAME_FILES_PROTECTED"), good,
              entry("/etc/resolv.conf", uid=991, gid=991, leads_to=stub))
        check(("PASS", "NAME_FILES_PROTECTED"), entry("/etc/hosts", mode="0664"))    # root's group
        for bad in (entry("/etc/hosts", uid=1000), entry("/etc/hosts", mode="0646"),
                    entry("/etc/hosts", gid=100, mode="0664"),
                    entry("/etc/resolv.conf", uid=991, gid=991, mode="0666", leads_to=stub)):
            check(("FAIL", "NAME_FILE_NOT_PROTECTED"), good, bad)
        check(("NOT_EVALUATED", "NAME_FILE_NOT_OBSERVED"), good,
              entry("/etc/hosts", uid=None, gid=None, mode=None, exists=False))
        self.check("ISE-NET-002", ("NOT_EVALUATED", "FILES_NOT_IN_RUN"), inventory(dns={"files": None}))


if __name__ == "__main__":
    unittest.main()
