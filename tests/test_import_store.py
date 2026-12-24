# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: From the script to the report: imported evidence is evaluated by the native rules and stays IMPORTED.
# Implements: D-136, D-50, BASE-003, STORE-026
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
"""D-136 imported runs."""
import json
import tempfile
import time
from unittest import mock
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import offline_fixtures as fx                                          # noqa: E402
from isedraf import audit, ledger, report, snapshot, stateroot, verify  # noqa: E402
from isedraf.baseline import revision                                  # noqa: E402
from isedraf.evaluate import run as evaluate_run                       # noqa: E402
from isedraf.importer import bundle, replay, store                     # noqa: E402

SAME_AS_NATIVE = ("accounts", "hostname", "loginpolicy", "nss", "pam", "ssh", "sudo")


@unittest.skipUnless(os.geteuid() != 0, "an import is refused under root")
class Imported(unittest.TestCase):
    def setUp(self):
        self.host = fx.Host()
        self.addCleanup(self.host.close)
        self.store = os.path.join(self.host.base, "state")
        patches = [mock.patch.dict(os.environ), mock.patch.object(
            stateroot, "storage_suitability", return_value=(True, None))]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("SUDO_USER", None)

    def bring(self, path=None, **kwargs):
        return store.import_bundle(path or self.host.run()[2], self.store,
                                   stateroot.USER_PRODUCTION, **kwargs)

    def results(self, snapshot_id):
        return dict((r["criterion_id"], r["result"])
                    for r in store.evaluate(self.store, snapshot_id)[1])

    def test_the_same_sections_as_a_direct_collection(self):
        """The replayed parsers see what the native ones saw: same host, same evidence."""
        self.same_as_direct()

    def test_a_refused_file_reads_as_refused_and_never_as_absent(self):
        """The same reason codes as a direct collection by the same user."""
        for name in ("etc/shadow", "etc/login.defs", "etc/sudoers", "etc/ssh/sshd_config",
                     "etc/resolv.conf"):
            os.chmod(self.host.path(name), 0)
        self.same_as_direct()

    def same_as_direct(self):
        native, _status = audit.collect(self.host.root)
        text = json.dumps(native).replace(self.host.root + "/", "/").replace(self.host.root, "/")
        native = json.loads(text)
        sections = json.loads(json.dumps(self.bring()[3]))
        for name in SAME_AS_NATIVE:
            self.assertEqual(self.comparable(sections[name]), self.comparable(native[name]), name)

    def test_the_journal_statement_of_a_direct_run(self):
        """D-76: every place the direct run reads for the journal is in the bundle."""
        mask = "etc/systemd/journald.conf.d/20-a.conf"
        for files, links, folder, kept in (
                ({}, {}, None, "VOLATILE"), ({}, {}, "var/log/journal", "PERSISTENT"),
                ({"etc/systemd/journald.conf": "[Journal]\nStorage=none\n"}, {},
                 "var/log/journal", "NOT_STORED"),
                ({"usr/lib/systemd/journald.conf.d/20-a.conf": "[Journal]\nStorage=volatile\n"},
                 {}, "var/log/journal", "VOLATILE"),
                ({"usr/lib/systemd/journald.conf.d/20-a.conf": "[Journal]\nStorage=volatile\n"},
                 {mask: "/dev/null"}, "var/log/journal", "PERSISTENT"),
                ({"etc/systemd/journald.conf": "[Journal]\nStorage=none\n"},
                 {mask: "../elsewhere.conf"}, None, "NOT_ESTABLISHED"),
                ({"run/systemd/journald.conf": "[Journal]\nStorage=none\n"},
                 {"etc/systemd/journald.conf": "/dev/null"}, None, "VOLATILE")):
            host = fx.Host(files=files)
            self.addCleanup(host.close)
            for name, target in links.items():
                os.makedirs(os.path.dirname(host.path(name)), exist_ok=True)
                os.symlink(target, host.path(name))
            if folder:
                os.makedirs(host.path(folder))
            native = audit.collect(host.root)[0]["auditsys"]["evidence"]["journal"]
            code, text, path = host.run()
            imported = self.bring(path)[3]["auditsys"]["evidence"]["journal"]
            self.assertEqual(imported, native, (files, links))
            self.assertEqual(native["persistence"], kept, (files, links))
            self.assertEqual(code, 0 if kept != "NOT_ESTABLISHED" else 2, text)

    def test_one_object_that_two_items_see(self):
        """/etc/audit is listed by one item and its files are read by others: imported when they
        agree, refused when they do not."""
        path = self.host.run()[2]

        def disagree(members):
            members["items/%s.json" % fx.item("etc/audit")]["entries"][0]["lstat"]["mode"] = 0o10644
        bad = fx.write(self.host.base, fx.edited(fx.raw(path), disagree), "bad.isedraf")
        self.assertRaisesRegex(bundle.BundleRefused, bundle.SEMANTICS_INVALID, self.bring, bad)
        sections = self.bring(path)[3]
        self.assertEqual(sections["auditsys"]["evidence"]["levels"]["declared"]
                         ["collection_status"], "COLLECTED")

    def comparable(self, node):
        """Without the numbers of the filesystem the file lay on, which are not collected."""
        if isinstance(node, dict):
            return dict((k, self.comparable(v)) for k, v in node.items()
                        if k not in ("device", "inode", "nlink"))
        return [self.comparable(v) for v in node] if isinstance(node, list) else node

    def test_the_run_is_imported_everywhere(self):
        root, sid, found, sections, _status = self.bring(transferred_by="A. Courier")
        core, _hash, _data = store.load(self.store, sid)
        origin = core["import_provenance"]
        self.assertEqual((core["state_root"], core["run_mode"]), ("IMPORTED", "OFFLINE_COLLECTION"))
        self.assertEqual(origin["bundle_digest"], found.digest)
        self.assertEqual(origin["transferred_by"], "A. Courier")
        self.assertEqual(set(origin), set(snapshot.IMPORT_PROVENANCE_FIELDS))
        self.assertEqual(verify.verify_store(root), [])
        self.assertEqual(sections["authorizedkeys"]["collection_status"], "NOT_TESTED")
        self.results(sid)
        committed = report.committed_run(root, sid)
        model = report.build(root, committed["sections"]["inventory"]["evidence"],
                             audit_sections=committed["sections"],
                             audit_digests=committed["digests"], snapshot_id=sid,
                             coverage_manifest=committed["evidence_limits"])
        self.assertEqual(model["inventory"]["collected_at"], origin["collection_finished_claimed"])
        self.assertEqual(model["scope"]["collection_method"], "OFFLINE_SCRIPTED")
        for name, render in (("json", report.render.to_json), ("html", report.render.to_html),
                             ("csv", report.render.to_csv), ("md", report.render.to_markdown)):
            text = render(model)
            self.assertIn("IMPORTED", text, name)
            self.assertNotIn("replay-", text, name)
            if name != "csv":
                self.assertIn(origin["collection_finished_claimed"], text, name)

    def test_the_native_criteria_judge_it(self):
        results = self.results(self.bring()[1])
        self.assertEqual(results["ISE-ACCOUNT-001"], "PASS")
        self.assertEqual(results["ISE-ACCOUNT-002"], "PASS")
        self.assertIn("NOT_EVALUATED", results.values())         # the kernel was not asked

    def test_missing_evidence_never_passes(self):
        """Each denied source takes results away and adds none."""
        full = self.results(self.bring()[1])
        for name in ("etc/shadow", "etc/passwd", "etc/ssh/sshd_config", "etc/sudoers"):
            os.chmod(self.host.path(name), 0)
        denied = self.results(self.bring()[1])
        for cid, result in denied.items():
            self.assertTrue(result == full[cid] or result == "NOT_EVALUATED", (cid, result))
        self.assertEqual(denied["ISE-ACCOUNT-001"], "NOT_EVALUATED")
        self.assertEqual(denied["ISE-ACCOUNT-002"], "NOT_EVALUATED")

    def test_no_state_of_one_item_makes_a_pass(self):
        """Every item, one at a time, turned into each state that is not an observation."""
        good = fx.raw(self.host.run()[2])
        full = self.evaluate_only(bundle.parse(good))
        paths = [n for n in bundle.members(good) if n.startswith("items/") and n.endswith(".json")
                 and n != "items/OFF-IDENTITY-001.json"]
        for path in paths:
            for state in ("not_run", "timed_out"):
                def change(found, path=path, state=state):
                    item = found[path]
                    was = item["outcome"]
                    if state == "timed_out" and was == "absent":
                        return
                    for held in [item["data"]] + [e["data"] for e in item["entries"] or ()]:
                        found.pop(held, None)
                    item.update(outcome=state, data=None, bytes=0, entries=None, exit_code=None,
                                lstat=None if state == "not_run" else item["lstat"],
                                program=None if state == "not_run" else item["program"])
                    counts = found["BUNDLE.json"]["counts"]
                    counts[was] -= 1
                    counts[state] += 1
                got = self.evaluate_only(bundle.parse(fx.edited(good, change)))
                for cid, result in got.items():
                    if result != "NOT_EVALUATED":
                        self.assertEqual(result, full[cid], (path, state, cid))

    def evaluate_only(self, found):
        """The criteria over replayed sections, in a store of its own."""
        work = os.path.join(tempfile.mkdtemp(dir=self.host.base), "s")
        with mock.patch.object(bundle, "load", return_value=found):
            root, sid = store.import_bundle("unused", work, stateroot.USER_PRODUCTION)[:2]
        _evl, _raw, results = evaluate_run.build(root, stateroot.IMPORTED, "0.0.0",
                                                 snapshot_id=sid)
        return dict((r["criterion_id"], r["result"]) for r in results)

    def test_a_refused_bundle_writes_nothing(self):
        path = self.host.run()[2]
        data = fx.raw(path)
        for bad in (data[:-9], fx.edited(data, lambda m: m["items/OFF-NSS-001.json"].update(
                outcome="absent"))):
            self.assertRaises(bundle.BundleRefused, self.bring,
                              fx.write(self.host.base, bad, "bad.isedraf"))
            self.assertFalse(os.path.exists(self.store))
        for error in (OSError, ValueError("embedded null byte")):
            with mock.patch.object(replay, "_build", side_effect=error):
                self.assertRaisesRegex(bundle.BundleRefused, bundle.SEMANTICS_INVALID,
                                       self.bring, path)
        self.assertFalse(os.path.exists(self.store))
        root = self.bring(path)[0]
        before = sorted(os.listdir(os.path.join(root, "snapshots")))
        self.assertRaisesRegex(bundle.BundleRefused, bundle.ALREADY_IMPORTED, self.bring, path)
        self.assertEqual(sorted(os.listdir(os.path.join(root, "snapshots"))), before)
        self.assertEqual(len(ledger.snapshot_records(root)), 1)
        self.assertEqual(os.listdir(os.path.join(root, "tmp")), [])

    def test_a_slow_import_is_stopped(self):
        path = self.host.run()[2]
        real = bundle.members

        def slow(raw):
            time.sleep(3)
            return real(raw)
        with mock.patch.object(bundle, "members", slow):
            self.assertRaisesRegex(bundle.BundleRefused, bundle.TIME_EXCEEDED, self.bring, path,
                                   seconds=1)
        self.assertFalse(os.path.exists(self.store))

    def test_who_and_where(self):
        path = self.host.run()[2]
        for who in ("", " ", "x" * 121, "a\nb", "\x1b[31m"):
            self.assertRaises(store.ImportFailed, self.bring, path, transferred_by=who)
        self.assertRaises(store.ImportFailed, store.import_bundle, path, self.store, stateroot.DEV)
        with mock.patch.dict(os.environ, SUDO_USER="jdoe"):
            self.assertRaises(stateroot.PrivilegeRefused, self.bring, path)
        self.assertFalse(os.path.exists(self.store))

    def test_two_imports_of_one_host_and_the_loader_for_a_comparison(self):
        first = self.bring()
        second = self.bring()
        self.assertEqual(first[0], second[0])
        self.assertNotEqual(first[1], second[1])
        runs = store.imported_runs(self.store)
        self.assertEqual([r["snapshot_id"] for r in runs], [first[1], second[1]])
        one, two = store.load(self.store, first[1]), store.load(self.store, second[1])
        self.assertEqual(one[0]["host_id"], two[0]["host_id"])
        self.assertRaises(store.ImportFailed, store.load, self.store,
                          "SDS-20260101T000000Z-" + "0" * 16)

    def test_it_never_becomes_a_baseline(self):
        core, _hash, data = store.load(self.store, self.bring()[1])
        for claimed in (stateroot.IMPORTED,) + revision.ADMITTED_CLASSES:
            with self.assertRaises(revision.ApprovalRefused) as caught:
                revision.build("SDS-x", "sha256:0", core, data, claimed)
            self.assertIn("IMPORTED evidence", " ".join(str(a) for a in caught.exception.args))

    def test_the_manifest_cannot_drop_or_borrow_the_provenance(self):
        ident = replay.host_identity(bundle.load(self.host.run()[2]))
        base = (ident, "SDS-x", "RUN-x", "2026-01-01T00:00:00Z")
        self.assertRaises(ValueError, snapshot.manifest_core, *(base + ("IMPORTED", "0.9.0")))
        self.assertRaises(ValueError, snapshot.manifest_core,
                          *(base + ("USER_PRODUCTION", "0.9.0")),
                          provenance={"evidence_origin": "IMPORTED"})

    def test_a_refused_directory_inside_a_refused_one_is_closed_and_removed(self):
        for order in ((b"etc", b"etc/ssh"), (b"etc/ssh", b"etc")):
            base = os.path.join(self.host.base, "tree-%d" % len(order[0]))
            os.mkdir(base, 0o700)
            tree = replay._Tree(base)
            for relative in order:
                tree.lock(relative)
            tree.locked = list(order)                   # a set has no order of its own
            tree.close()
            tree.remove()
            self.assertFalse(os.path.exists(base), order)


if __name__ == "__main__":
    unittest.main()
