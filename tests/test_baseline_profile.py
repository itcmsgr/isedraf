# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: v0.9-default-1: what a new baseline tracks, and that an earlier baseline keeps its profile.
# Implements: BASE-021, BASE-027, DELTA-007, SCOPE-073, EVAL-006, D-140
#
# Five parts are required, three are tracked when the approved run holds them. Each one that does
# not join is named with its reason, is never adopted later, and a tracked one that is missing later
# is NOT_COMPARABLE and never REMOVED. Stores that 0.4.0 to 0.7.1 wrote (test-vectors/v09) keep
# their profile, their four sections and the identity of their evaluations. Unprivileged, on
# fixture hosts.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tests"))

from isedraf import audit, canonical, exitcodes, ledger, verify               # noqa: E402
from isedraf.baseline import profile, revision                                # noqa: E402
from isedraf.evaluate import record as evaluation_record                      # noqa: E402
from isedraf.evaluate import run as evaluate_run                              # noqa: E402
from isedraf.report import model as report_model                              # noqa: E402
import test_baseline as baseline_                                             # noqa: E402

SUDOERS = "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n"
FSTAB = "UUID=1111-2222 / ext4 defaults 0 1\nUUID=3333-4444 /home ext4 defaults,nodev 0 2\n"
RULES = "-w /etc/passwd -p wa -k identity\n-w /etc/group -p wa -k identity\n"
OPTIONAL = {"etc/sudoers": SUDOERS, "etc/fstab": FSTAB, "etc/audit/audit.rules": RULES,
            "etc/audit/auditd.conf": "log_format = RAW\n"}
REQUIRED = ["accounts", "host_identity", "loginpolicy", "pam", "ssh"]
ALL = ["accounts", "auditsys.declared", "host_identity", "loginpolicy", "mounts.declared", "pam",
       "ssh", "sudo"]


class Tracked(baseline_.Store):

    def wide(self):
        """An approved run that holds every optional part."""
        sid = self.audit(**OPTIONAL)
        out, _err = self.approve(sid)
        return sid, out

    def remove(self, *paths):
        for rel in paths:
            del self.files[rel]
            os.unlink(os.path.join(self.host, rel))

    def changed(self):
        return [(r["section"], r["primitive"]) for r in self.rows()]

    def test_every_optional_part_that_was_collected_is_tracked(self):
        _sid, out = self.wide()
        obj = baseline_.read_json(self.bl_path())
        self.assertEqual((obj["tracked_sections"], sorted(obj["sections"])), (ALL, ALL))
        self.assertEqual(obj["required_sections"], REQUIRED)
        self.assertEqual(obj["profile"]["object"], profile.lookup("v0.9-default-1", 1))
        self.assertIn("also tracked: auditsys.declared, mounts.declared, sudo", out)
        self.assertNotIn("not tracked by this baseline", out)
        self.audit()
        self.evaluate()
        changes = self.latest_changes()
        self.assertEqual((changes["changes"], changes["not_tracked"]), ([], []))
        self.assertEqual(sorted(changes["sections"]), ALL)

    def test_a_change_of_each_added_part_is_one_row(self):
        self.wide()
        for section, path, text in (
                ("sudo", "etc/sudoers", SUDOERS + "bob ALL=(ALL) ALL\n"),
                ("mounts.declared", "etc/fstab", FSTAB.replace("defaults,nodev", "defaults")),
                ("auditsys.declared", "etc/audit/audit.rules", RULES + "-w /etc/shadow -p wa\n"),
                ("pam", "etc/pam.d/sshd", "auth required pam_permit.so\n")):
            kept = self.files[path]
            self.audit(**{path: text})
            self.evaluate()
            self.assertEqual(self.changed(), [(section, "MODIFIED")])
            self.write_host(**{path: kept})

    def test_a_part_that_was_not_collected_is_named_with_its_reason(self):
        sid = self.audit(**{"etc/sudoers": SUDOERS})
        out, _err = self.approve(sid)
        self.assertEqual(baseline_.read_json(self.bl_path())["tracked_sections"],
                         sorted(REQUIRED + ["sudo"]))
        self.assertIn("also tracked: sudo", out)
        for name, reason in (("mounts.declared", "SOURCE_ABSENT"),
                             ("auditsys.declared", "AUDIT_CONFIGURATION_ABSENT")):
            self.assertIn("not tracked by this baseline: %s is NOT_TESTED" % name,
                          " ".join(out.split()))
            self.assertIn(reason, out)
        shown, _err = self.evaluate()
        self.assertIn("not tracked by this baseline: mounts.declared is NOT_TESTED",
                      " ".join(shown.split()))
        lines = shown.splitlines()
        start = [i for i, l in enumerate(lines) if "not tracked by this baseline" in l][0]
        self.assertLessEqual(max(len(l) for l in lines[start:start + 5]), 79)
        rows = self.latest_changes()["not_tracked"]
        self.assertEqual([(r["section"], r["status"]) for r in rows],
                         [("auditsys.declared", "NOT_TESTED"), ("mounts.declared", "NOT_TESTED")])
        for text in (self.report(), self.report("--html")):
            self.assertIn("Not tracked by this baseline", text)
            self.assertIn("mounts.declared is NOT_TESTED", text)
        m = json.loads(self.report("--json"))
        self.assertEqual(m["baseline_comparison"]["not_tracked"], rows)

    report = baseline_.Comparison.report

    @baseline_.NOT_ROOT
    def test_a_part_that_could_not_be_read_is_not_tracked(self):
        self.write_host(**OPTIONAL)
        os.chmod(os.path.join(self.host, "etc/sudoers"), 0)
        self.run_cli(["audit", "--root", self.host])
        sid = ledger.snapshot_records(self.store)[-1]["snapshot_id"]
        out, _err = self.approve(sid)
        self.assertNotIn("sudo", baseline_.read_json(self.bl_path())["sections"])
        self.assertIn("not tracked by this baseline: sudo is ", out)

    def test_a_part_whose_state_cannot_be_stated_is_not_tracked(self):
        sid = self.audit(**OPTIONAL)
        real = revision.section_facts

        def facts(name, core, data):
            found = real(name, core, data)
            return found[:3] + (None, "UNCLASSIFIED_FIELD: x") if name == "sudo" else found
        with mock.patch.object(revision, "section_facts", facts):
            out, _err = self.approve(sid)
        self.assertNotIn("sudo", baseline_.read_json(self.bl_path())["sections"])
        self.assertIn("its state cannot be stated: UNCLASSIFIED_FIELD", " ".join(out.split()))

    def test_a_required_part_is_still_required(self):
        self.write_host()
        self.remove("etc/pam.d/sshd")
        os.rmdir(os.path.join(self.host, "etc/pam.d"))
        sid = self.audit()
        _out, err = self.approve(sid, exitcodes.APPROVAL_REFUSED)
        self.assertIn("pam is NOT_TESTED", err)

    def test_a_tracked_part_that_is_missing_later_is_not_comparable(self):
        self.wide()
        self.remove("etc/sudoers", "etc/fstab")
        self.audit()
        self.evaluate()
        self.assertEqual(sorted(self.changed()),
                         [("mounts.declared", "NOT_COMPARABLE"), ("sudo", "NOT_COMPARABLE")])
        for row in self.rows():
            self.assertNotIn("interpretation", row)
            self.assertIn("never REMOVED and never an improvement", row["reason"])

    def test_a_part_that_appears_later_is_never_adopted(self):
        self.approve(self.audit())
        before = pathlib.Path(self.bl_path()).read_bytes()
        self.audit(**OPTIONAL)
        self.evaluate()
        changes = self.latest_changes()
        self.assertEqual(changes["changes"], [])
        self.assertEqual(sorted(changes["sections"]), REQUIRED)
        self.assertEqual([r["section"] for r in changes["not_tracked"]],
                         profile.default()["optional_sections"])
        self.assertEqual(pathlib.Path(self.bl_path()).read_bytes(), before)

    def test_another_method_with_the_same_state_is_silent(self):
        self.wide()
        methods = dict(audit.METHODS)
        methods["sudo"] = dict(methods["sudo"], collector_version="99")
        with mock.patch.object(audit, "METHODS", methods):
            self.audit()
        self.evaluate()
        self.assertEqual(self.rows(), [])
        self.assertTrue(self.latest_changes()["sections"]["sudo"]["method_changed"])

    # -- BASE-011: the tracked set is derived from the approved run, not read from the artifact --

    def forge(self, change):
        """The artifact, its ledger record and its pointer, all rewritten to agree."""
        obj = baseline_.read_json(self.bl_path())
        change(obj)
        raw = canonical.canonical_bytes(obj)
        pathlib.Path(self.bl_path()).write_bytes(raw)
        rows = ledger.read_records(self.store)
        for i, row in enumerate(rows):
            core = dict(row["record_core"])
            if core["event"] == "baseline_approved":
                core["artifact_digest"] = revision.digest(raw)
            if i:
                core["previous_record_hash"] = rows[i - 1]["record_hash"]
            _core, _bytes, found = ledger._sealed(core)
            rows[i] = {"record_core": core, "record_hash": found}
        pathlib.Path(ledger.segment_path(self.store)).write_bytes(
            b"".join(canonical.canonical_bytes(r) for r in rows))
        pathlib.Path(self.current()).write_bytes(revision.current_bytes(obj, revision.digest(raw)))
        self.assertEqual(verify.verify_ledger(self.store), [])
        _out, err = self.evaluate(exitcodes.TOOL_INTEGRITY_FAILURE)
        self.assertIn("BASELINE_ARTIFACT_INVALID", err)

    def test_an_artifact_that_leaves_a_part_out_is_exit_5(self):
        self.wide()

        def drop(obj):
            del obj["sections"]["sudo"]
            obj["tracked_sections"].remove("sudo")
        self.forge(drop)

    def test_an_artifact_that_adds_a_part_is_exit_5(self):
        self.approve(self.audit())

        def add(obj):
            obj["sections"]["sudo"] = dict(obj["sections"]["pam"])
            obj["tracked_sections"] = sorted(obj["tracked_sections"] + ["sudo"])
        self.forge(add)


class EarlierReleases(baseline_.Store):
    """Baselines that the released versions approved (scripts/vectors/old_baseline_stores.py)."""

    @classmethod
    def setUpClass(cls):
        with open(str(ROOT / "test-vectors" / "v09" / "v1" / "old-stores.json"),
                  encoding="utf-8") as fh:
            cls.vectors = json.load(fh)
        cls.v04 = profile.lookup("v0.4-default-1", 1)

    def test_the_five_releases_are_here(self):
        self.assertEqual([r["version"] for r in self.vectors["releases"]],
                         ["0.4.0", "0.5.0", "0.6.0", "0.7.0", "0.7.1"])
        self.assertEqual([r["version"] for r in self.vectors["releases"] if "store" in r],
                         ["0.4.0", "0.7.1"])

    def test_the_evaluation_identity_is_the_one_the_release_wrote(self):
        for release in self.vectors["releases"]:
            stored = release["evaluation"]
            found, packaged = evaluation_record.baseline_key(release["ledger_record"])
            self.assertEqual(found, stored["key"]["baseline_revision"], release["version"])
            self.assertEqual(packaged, stored["key"]["profile"], release["version"])
            self.assertEqual(packaged["profile_id"], "v0.4-default-1")
            key = evaluation_record.key(
                stored["snapshot_id"], stored["snapshot"]["manifest_hash"],
                stored["engine_version"], stored["key"]["catalog_digest"], found, packaged)
            stamp = stored["evaluation_id"].split("-")[1]
            created = "%s-%s-%sT%s:%s:%sZ" % (stamp[:4], stamp[4:6], stamp[6:8], stamp[9:11],
                                              stamp[11:13], stamp[13:15])
            self.assertEqual(evaluation_record.evaluation_id(created, key),
                             stored["evaluation_id"], release["version"])

    def test_a_profile_this_version_does_not_ship_is_not_guessed(self):
        record = dict(self.vectors["releases"][0]["ledger_record"])
        for value in ("sha256:" + "ab" * 32, None, "x", 7):
            record["revision_hash"] = value
            self.assertIsNone(evaluation_record.baseline_key(record)[1])
        record["manifest_hash"] = None
        self.assertIsNone(evaluation_record.baseline_key(record)[1])
        self.assertEqual(evaluation_record.baseline_key(None), (None, None))

    def restore(self, release):
        for rel, text in release["store"].items():
            path = os.path.join(self.store, rel)
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(path, 0o600)
        for base, _dirs, _names in os.walk(self.store):
            os.chmod(base, 0o700)
        self.files = dict(self.vectors["host"])

    def use(self, release):
        self.restore(release)
        self.assertEqual(verify.verify_store(self.store), [])
        obj, _more = revision.verify(self.store, "DEV",
                                     lambda sid: evaluate_run.verified_run(self.store, sid))
        self.assertEqual(obj["profile"]["object"], self.v04)
        before = pathlib.Path(self.bl_path()).read_bytes()
        stored = release["evaluation"]
        self.assertEqual(evaluation_record.load(self.store, stored["evaluation_id"])[2], [])
        # The same host as the approved one, but for sudo and mounts, which v0.4 does not track.
        self.audit(**{"etc/sudoers": SUDOERS + "bob ALL=(ALL) ALL\n", "etc/fstab": FSTAB})
        self.evaluate()
        changes = self.latest_changes()
        self.assertEqual(sorted(changes["sections"]), self.v04["tracked_sections"])
        self.assertEqual(changes["profile"]["profile_id"], "v0.4-default-1")
        self.assertNotIn("not_tracked", changes)
        self.assertEqual(changes["changes"], [])
        self.audit(**{"etc/ssh/sshd_config": "PermitRootLogin yes\n"})
        self.evaluate()
        self.assertEqual([(r["section"], r["primitive"]) for r in self.rows()],
                         [("ssh", "MODIFIED")])
        native = report_model.native_results(
            self.store, ledger.snapshot_records(self.store)[-1]["snapshot_id"])
        self.assertEqual(native["status"], "EVALUATED", native)
        self.assertEqual(pathlib.Path(self.bl_path()).read_bytes(), before)

    def test_a_store_of_0_4_0_keeps_its_baseline(self):
        self.use(self.vectors["releases"][0])

    def test_a_store_of_0_7_1_keeps_its_baseline(self):
        self.use(self.vectors["releases"][-1])

    def test_a_baseline_of_an_unknown_profile_is_named_in_the_report(self):
        self.restore(self.vectors["releases"][-1])
        with mock.patch.dict(profile.PROFILES, clear=True):
            native = report_model.native_results(
                self.store, self.vectors["releases"][-1]["evaluation"]["snapshot_id"])
            self.evaluate(exitcodes.TOOL_INTEGRITY_FAILURE)
        self.assertEqual((native["status"], native["reason"]),
                         ("UNAVAILABLE", report_model.BASELINE_NOT_KNOWN))


if __name__ == "__main__":
    unittest.main(verbosity=0)
