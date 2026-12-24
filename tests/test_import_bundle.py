# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Every way a bundle can be refused, with a hostile bundle for each, and the limits at their edge.
# Implements: D-136, NORM-034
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
"""D-136 bundle ingestion: refusals."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import offline_fixtures as fx                                          # noqa: E402
from isedraf.importer import bundle                                    # noqa: E402
from isedraf.offline import definitions, reduction, script             # noqa: E402

COVERED = set()


@unittest.skipUnless(os.geteuid() != 0, "the script is run as an ordinary user")
class Refusals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host = fx.Host()
        cls.path = cls.host.run()[2]
        cls.good = fx.raw(cls.path)

    @classmethod
    def tearDownClass(cls):
        cls.host.close()

    def refused(self, reason, data):
        with self.assertRaises(bundle.BundleRefused) as caught:
            bundle.parse(data)
        self.assertEqual(caught.exception.reason, reason, str(caught.exception))
        COVERED.add(reason)

    def change(self, reason, change):
        self.refused(reason, fx.edited(self.good, change))

    def test_the_good_bundle_is_accepted(self):
        found = bundle.parse(self.good)
        self.assertEqual(len(found.items), len(definitions.ITEMS))
        bundle.parse(fx.edited(self.good, lambda m: None))

    def test_the_file_itself(self):
        base = self.host.base
        link = os.path.join(base, "link")
        os.symlink(self.path, link)
        fifo = os.path.join(base, "fifo")
        os.mkfifo(fifo)
        for path in (link, fifo, base, os.path.join(base, "none")):
            with self.assertRaises(bundle.BundleRefused) as caught:
                bundle.load(path)
            self.assertEqual(caught.exception.reason, bundle.PATH_REJECTED)
        COVERED.add(bundle.PATH_REJECTED)
        real = bundle.MAX_FILE
        try:
            bundle.MAX_FILE = len(self.good)
            bundle.load(self.path)
            bundle.MAX_FILE = len(self.good) - 1
            self.assertRaisesRegex(bundle.BundleRefused, bundle.TOO_LARGE, bundle.load, self.path)
            self.refused(bundle.TOO_LARGE, self.good)
        finally:
            bundle.MAX_FILE = real

    def test_framing(self):
        text = self.good
        first = text.index(b"\n", text.index(b"MEMBER")) + 1
        magic = script.MAGIC.encode("ascii")
        for data in (b"", b"PK\x03\x04", text[:-1], text[:len(text) // 2],
                     text[:text.rindex(b"END")], text + b"x\n", text + b"\n",
                     text.replace(b"\nEND ", b"\nEND 1", 1), text.replace(b"\n", b"\r\n"),
                     text[:first] + b"*" + text[first + 1:],
                     text[:first] + b"\xff" + text[first + 1:],
                     magic + b"\nMEMBER items/OFF-NSS-001.out 1 4\nYQ==\nEND 2\n",
                     magic + b"\nMEMBER items/OFF-NSS-001.out 1 4\nYR==\nEND 1\n",
                     magic + b"\nMEMBER items/OFF-NSS-001.out 2 4\nYQ==\nEND 1\n"):
            self.refused(bundle.FRAMING_INVALID, data)

    def test_names(self):
        for name in ("/etc/passwd", "../x", "items/../../x", "items/OFF-NSS-001.out/", "x",
                     "items/OFF-NSS-001.out%00", "items/OFF-NSS-001.sh", "items//x"):
            self.refused(bundle.PATH_INVALID, fx.pack({name: b"a"}, manifest=False))
        body = fx.member("items/OFF-NSS-001.out", b"a")
        self.refused(bundle.DUPLICATE_MEMBER,
                     (script.MAGIC + "\n" + body + body + "END 2\n").encode("ascii"))

    def test_bounds_at_their_edge(self):
        saved = bundle.MAX_MEMBERS, bundle.MAX_DECODED
        found = bundle.members(self.good)
        try:
            bundle.MAX_MEMBERS = len(found)
            bundle.parse(self.good)
            bundle.MAX_MEMBERS = len(found) - 1
            self.refused(bundle.BOUND_EXCEEDED, self.good)
            bundle.MAX_MEMBERS = saved[0]
            bundle.MAX_DECODED = sum(len(d) for d in found.values())
            bundle.parse(self.good)
            bundle.MAX_DECODED -= 1
            self.refused(bundle.BOUND_EXCEEDED, self.good)
        finally:
            bundle.MAX_MEMBERS, bundle.MAX_DECODED = saved
        magic = script.MAGIC.encode("ascii")
        self.refused(bundle.BOUND_EXCEEDED, magic + b"\n" + b"A" * 161 + b"\n")
        # The declared size alone is enough: nothing of that size is read or allocated.
        self.refused(bundle.BOUND_EXCEEDED,
                     magic + b"\nMEMBER BUNDLE.json 999999999 4\nYQ==\nEND 1\n")

    def test_the_member_list(self):
        found = bundle.members(self.good)
        name = "items/%s.out" % fx.item("etc/passwd")
        self.refused(bundle.DIGEST_MISMATCH, fx.pack(dict(found, **{name: found[name] + b"x"}),
                                                     manifest=False))
        for gone in (name, bundle.MANIFEST_JSON):
            left = dict(found)
            del left[gone]
            self.refused(bundle.MEMBER_MISSING, fx.pack(left, manifest=False))
        self.refused(bundle.MEMBER_UNKNOWN, fx.pack(
            dict(found, **{"items/OFF-NSS-001.0009.out": b"a"}), manifest=False))
        self.change(bundle.MEMBER_UNKNOWN, lambda m: m.update({"items/OFF-NSS-001.0009.out": b"a"}))
        for path in (bundle.BUNDLE_JSON, "items/OFF-NSS-001.json"):
            self.change(bundle.MEMBER_MISSING, lambda m, p=path: m.pop(p))

    def test_json(self):
        found = bundle.members(self.good)
        for data in (b"", b"{", b'{"a":1,"a":2}', b"[" * 50 + b"]" * 50, b'{"a":NaN}', b"\xff",
                     json.dumps({"a": "x" * (bundle.MAX_STRING + 1)}).encode("ascii")):
            self.refused(bundle.JSON_INVALID, fx.pack(dict(found, **{bundle.BUNDLE_JSON: data})))

    def test_schema_and_versions(self):
        header, nss = bundle.BUNDLE_JSON, "items/OFF-NSS-001.json"
        for path, key, value in (
                (header, "extra", 1), (header, "format", "OTHER"), (header, "started", "yesterday"),
                (header, "host_id", "web01"), (header, "collection_method", "GUESSED"),
                (header, "collected_as_root", 1), (header, "register_version", -1),
                (header, "collector_version", "1.0; id"), (nss, "outcome", "fine"),
                (nss, "reason", "because"), (nss, "exit_code", 256), (nss, "seconds", "1"),
                (nss, "data", "../x"), (nss, "item_id", "OFF-SSH-001"), (nss, "seconds", -1),
                (nss, "lstat", {"mode": 0, "uid": 0, "gid": 0, "size": 0})):
            self.change(bundle.SCHEMA_INVALID, lambda m: m[path].update({key: value}))
        self.change(bundle.SCHEMA_INVALID, lambda m: m[nss].pop("reason"))
        self.change(bundle.VERSION_UNSUPPORTED, lambda m: m[header].update(schema_version=2))
        self.refused(bundle.VERSION_UNSUPPORTED, self.good.replace(b"BUNDLE 1\n", b"BUNDLE 2\n", 1))
        self.change(bundle.REGISTER_UNKNOWN, lambda m: m[header].update(
            register_digest="sha256:" + "0" * 64))

    def test_mixed_hosts(self):
        other, nss = "sha256:" + "1" * 64, "items/OFF-NSS-001.json"
        self.change(bundle.MIXED_HOSTS, lambda m: m[nss].update(host_id=other))
        self.change(bundle.MIXED_HOSTS, lambda m: m[nss].update(run_id="1" * 32))
        self.change(bundle.MIXED_HOSTS, lambda m: m[bundle.BUNDLE_JSON].update(host_id=other))
        self.change(bundle.MIXED_HOSTS, lambda m: m.update({
            "items/OFF-IDENTITY-001.out": other.encode("ascii")}))

    def test_meaning(self):
        nss, shadow = "items/OFF-NSS-001.json", "items/%s.json" % fx.item("etc/shadow")
        folder = "items/%s.json" % fx.item("etc/sudoers.d")
        for path, change in (
                (nss, {"outcome": "absent"}), (nss, {"bytes": 1}),
                (nss, {"program": "/usr/bin/ip"}), (nss, {"entries": []}), (nss, {"lstat": None}),
                (nss, {"data": shadow.replace(".json", ".out")}), (folder, {"entries": None}),
                (nss, {"started": "2020-01-01T00:00:00Z"})):
            self.change(bundle.SEMANTICS_INVALID, lambda m: m[path].update(change))
        self.change(bundle.SEMANTICS_INVALID,
                    lambda m: m[bundle.BUNDLE_JSON]["counts"].update(collected=1))
        self.change(bundle.SEMANTICS_INVALID,
                    lambda m: m[bundle.BUNDLE_JSON].update(finished="2020-01-01T00:00:00Z"))
        for name in ("..", ".", "a/b", "a\0b"):
            self.change(bundle.PATH_INVALID, lambda m: m[folder]["entries"][0].update(
                name=name.encode("ascii").hex()))
        self.change(bundle.DUPLICATE_MEMBER, lambda m: m[folder]["entries"].append(
            dict(m[folder]["entries"][0], outcome="listed", data=None, bytes=0)))

    def test_content_that_must_not_leave_the_host(self):
        def put(path, text):
            ident = fx.item(path)

            def change(members):
                members["items/%s.out" % ident] = text.encode("ascii")
                members["items/%s.json" % ident]["bytes"] = len(text)
            return change
        for path, text in (
                ("etc/shadow", "root:" + fx.SECRET + ":1:0:9:7:::\n"),
                ("etc/shadow", fx.SECRET + "\n"), ("etc/passwd", "root:hunter2:0:0::/:/bin/sh\n"),
                ("etc/group", "root:" + fx.SECRET + ":0:\n"), ("etc/shadow", "a:*:hunter2::::::\n"),
                ("etc/os-release", "SECRET=1\n"), ("etc/resolv.conf", "search corp\n"),
                ("proc/cpuinfo", "Serial : 1\n"), ("etc/fstab", "//n/s /m cifs password=x 0 0\n"),
                ("etc/nsswitch.conf", "# a note\n"), ("etc/sudoers", "al ALL=/x --token x\n"),
                ("proc/self/mounts", "//al:x@n/s /m cifs rw 0 0\n")):
            self.change(bundle.NOT_REDUCED, put(path, text))

        # The marker the script writes is accepted, and the option is there.
        text = "//n/s /m cifs password=%s 0 0\n" % reduction.MARKER
        found = bundle.parse(fx.edited(self.good, put("etc/fstab", text)))
        self.assertEqual(found.data["items/%s.out" % fx.item("etc/fstab")], text.encode("ascii"))

        def raw_identity(members):
            members["items/OFF-IDENTITY-001.out"] = fx.MACHINE_ID.encode("ascii")
            members["items/OFF-IDENTITY-001.json"]["bytes"] = 32
        self.change(bundle.NOT_REDUCED, raw_identity)

    def test_the_text_of_a_link(self):
        """A NUL in it raised an error with a trace and left the store behind."""
        zone = "items/%s" % fx.item("etc/localtime")
        for text in (b"zoneinfo/Europe\0Athens", b"zoneinfo/../../etc", b"/etc/shadow", b"", b"\xff"):
            def change(members):
                members[zone + ".out"] = text
                item = members[zone + ".json"]
                members["BUNDLE.json"]["counts"][item["outcome"]] -= 1
                members["BUNDLE.json"]["counts"]["collected"] += 1
                item.update(outcome="collected", reason=None, bytes=len(text),
                            data=zone + ".out",
                            lstat={"mode": 0o120777, "uid": 0, "gid": 0, "size": 9})
            self.change(bundle.NOT_REDUCED, change)

    def test_an_exit_status_that_is_an_answer(self):
        name = "items/%s" % fx.item("systemd-detect-virt")

        def answer(status, text):
            def change(members):
                item = members[name + ".json"]
                members["BUNDLE.json"]["counts"][item["outcome"]] -= 1
                members["BUNDLE.json"]["counts"]["collected"] += 1
                members[name + ".out"] = text
                item.update(outcome="collected", reason=None, exit_code=status, bytes=len(text),
                            data=name + ".out", program="/usr/bin/systemd-detect-virt")
            return change
        bundle.parse(fx.edited(self.good, answer(1, b"none\n")))
        for status, text in ((2, b"none\n"), (1, b"kvm\n"), (1, b"")):
            self.change(bundle.SEMANTICS_INVALID, answer(status, text))

    def test_a_masked_file_is_a_link_of_an_item_that_knows_masks(self):
        for path in ("etc/nsswitch.conf", "etc/fstab"):
            self.change(bundle.SEMANTICS_INVALID, lambda m, p=path: m[
                "items/%s.json" % fx.item(p)].update(reason="MASKED"))

    def test_z_every_reason_has_a_hostile_bundle(self):
        # The last two need a store and a clock: tests/test_import_store.py.
        self.assertEqual(COVERED | {bundle.ALREADY_IMPORTED, bundle.TIME_EXCEEDED},
                         set(bundle.REASONS))


if __name__ == "__main__":
    unittest.main()
