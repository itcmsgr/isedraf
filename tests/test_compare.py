# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Two committed runs compared: host, coverage and result changes, previous run, history.
# Implements: CMP-021, CMP-030, CMP-031, SCOPE-045, SNAP-013, OUT-013, BASE-021
#
# Invented fixture hosts only. The sequence of four runs has the shape of a real one: three runs
# each read an audit source that the one before did not, and the fourth repeats the third.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temporary directories only"
# meta:binaries=""
# =============================================================================
"""v0.9: isedraf.compare."""
import base64
import copy
import io
import json
import os
import pathlib
import shutil
import struct
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tests"))

from isedraf import audit, catalog, cli, commands, evaluate, exitcodes       # noqa: E402
from isedraf.auditsys import acquire as audit_acquire                         # noqa: E402
from isedraf.baseline import coverage, parts, profile, revision               # noqa: E402
from isedraf.compare import (command, delta, evidence, evolution, findings,   # noqa: E402
                             loss, runs)
from isedraf.report import layout, overview, render, views, workbook          # noqa: E402
import test_auditsys_kernel as kernel_                                        # noqa: E402
import test_baseline as baseline_                                             # noqa: E402
import test_report_model_v2 as v2                                             # noqa: E402

SUDOERS = "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%admins ALL=(ALL) ALL\n"
PAM = ("auth required pam_env.so\nauth sufficient pam_unix.so try_first_pass\n"
       "auth required pam_deny.so\naccount required pam_unix.so\n")
FSTAB = ("UUID=1111-2222 / ext4 defaults 0 1\nUUID=3333-4444 /home ext4 defaults,nodev 0 2\n"
         "//192.0.2.30/share /mnt/share cifs username=u,password=hunter2 0 0\n")
RULES = "-D\n-b 8192\n-w /etc/passwd -p wa -k identity\n-w /etc/group -p wa -k identity\n"
EXTRA = {"etc/sudoers": SUDOERS, "etc/pam.d/sshd": PAM, "etc/fstab": FSTAB,
         "etc/audit/rules.d/10-base.rules": RULES, "etc/audit/auditd.conf": "log_format = RAW\n",
         "run/chrony/x": "", "etc/chrony.conf": "server 192.0.2.10 iburst\n"}


def mountinfo(shift, home="rw,nodev,relatime", more=""):
    return ("%d 1 8:%d / / rw,relatime shared:%d - ext4 /dev/sda1 rw\n"
            "%d %d 8:9 / /home %s shared:%d - ext4 /dev/sda2 rw\n"
            "%d %d 0:%d / /run/user/1000 rw - tmpfs tmpfs rw,size=%dk\n%s"
            % (20 + shift, shift, shift, 30 + shift, 20 + shift, home, shift + 1,
               40 + shift, 20 + shift, shift, 1000 + shift, more))


NOT_READ = {"status": "NOT_TESTED", "reason": "LEVEL_NOT_COLLECTED: not asked.", "text": None}
SERVICE = "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"


class Runs(baseline_.Store):
    """A fixture host whose audit sources can be read or not, run by run."""

    def setUp(self):
        super(Runs, self).setUp()
        self.files.update(EXTRA)
        self.kernel, self.count = None, 0
        self.audit_files = True
        patch = mock.patch.dict(audit.COLLECTORS, {"auditsys": self.auditsys})
        patch.start()
        self.addCleanup(patch.stop)

    def auditsys(self, root, done):
        ev = audit_acquire.collect(root, mac=lambda: False, kernel=self.kernel)
        if not self.audit_files:
            why = "PERMISSION_DENIED: /etc/audit could not be read."
            ev["levels"]["declared"] = {"collection_status": "NOT_TESTED", "reason": why}
            for name in ("files", "daemon_settings", "rules"):
                ev[name] = []
        return ev

    def run_once(self, evaluate=True, **changes):
        self.count += 1
        changes.setdefault("proc/self/mountinfo", mountinfo(self.count))
        changes.setdefault("proc/uptime", "%d.0 1.0\n" % (1000 * self.count))
        sid = self.audit(**changes)
        if evaluate:
            self.evaluate()
        return sid

    def compared(self, **ends):
        found = runs.compare(self.store, **ends)
        self.assertEqual(found["status"], runs.COMPARED, found["reason"])
        return found

    def part(self, found, name):
        return [p for p in found["parts"] if p["part"] == name][0]

    def changed(self, found):
        return sorted(set((r["part"], r["change"], r["entity"]) for r in found["host_changes"]))

    def core(self, sid):
        record = [r for r in evidence.records(self.store) if r["snapshot_id"] == sid][0]
        return record, evidence.header(self.store, record)


class FourRuns(Runs):
    """Runs 1, 2 and 3 each read one audit source more; run 4 repeats run 3."""

    def sequence(self):
        given = kernel_.given(rules=RULES.replace("-D\n-b 8192\n", ""))
        self.audit_files = False
        one = self.run_once()
        self.audit_files = True
        two = self.run_once()
        self.kernel = given
        three = self.run_once()
        self.kernel = dict(given, status=dict(given["status"], text=given["status"]["text"]
                                              .replace("backlog 0", "backlog 7")))
        four = self.run_once()
        return one, two, three, four

    def test_evidence_gained_is_coverage_and_never_a_host_change(self):
        one, two, three, four = self.sequence()
        for a, b, gained in ((one, two, ["auditsys.declared"]),
                             (two, three, ["auditsys.kernel_settings",
                                           "auditsys.loaded_rules"]),
                             (one, three, ["auditsys.declared", "auditsys.kernel_settings",
                                           "auditsys.loaded_rules"])):
            found = self.compared(from_id=a, to_id=b)
            self.assertEqual(found["host_changes"], [])
            self.assertEqual([(c["part"], c["change"]) for c in found["coverage_changes"]],
                             [(p, "GAINED") for p in gained])
        self.assertTrue(found["results"]["changes"])
        self.assertEqual(set((r["old_result"], r["category"])
                             for r in found["results"]["changes"]),
                         {("NOT_EVALUATED", "NEWLY_EVALUATED")})

        # Run 4 repeats run 3: identifiers, times, counters, uptime, mount numbers and digests
        # differ, and nothing is reported.
        same = self.compared(to_id=four)
        self.assertEqual(same["from"]["snapshot_id"], three)
        self.assertEqual((same["host_changes"], same["coverage_changes"],
                          same["results"]["changes"]), ([], [], []))
        self.assertEqual((same["counts"]["host_changes"], same["counts"]["result_changes"]),
                         (0, 0))
        hashes = [self.core(s)[0]["manifest_hash"] for s in (three, four)]
        self.assertNotEqual(hashes[0], hashes[1])

    def test_evidence_lost_is_never_removed(self):
        one, _two, _three, four = self.sequence()
        self.audit_files, self.kernel = False, None
        last = self.run_once()
        found = self.compared(from_id=four, to_id=last)
        self.assertEqual(found["host_changes"], [])
        self.assertEqual(set(c["change"] for c in found["coverage_changes"]), {"LOST"})
        for part in ("auditsys.declared", "auditsys.loaded_rules"):
            entry = self.part(found, part)
            self.assertEqual(entry["result"], "NOT_COMPARABLE")
            self.assertTrue(entry["reason"].startswith("EVIDENCE_LOST"), entry)
        self.assertEqual(set(r["category"] for r in found["results"]["changes"]),
                         {"NO_LONGER_EVALUATED"})
        # Read again: what was known before the gap is named, and is not called new.
        self.audit_files, self.kernel = True, kernel_.given(rules="")
        self.run_once()
        again = self.compared()["results"]["changes"]
        self.assertTrue([r for r in again if r["last_known_result"]], again)

    def test_history_counts_come_from_the_evidence(self):
        ids = self.sequence()
        found = runs.history(self.store)
        self.assertEqual([r["snapshot_id"] for r in found["runs"]], list(ids))
        for row in found["runs"]:
            self.assertEqual(sum(row["collection_counts"].values()), len(parts.AREAS))
            self.assertGreater(sum(row["result_counts"].values()), 0)
            self.assertIsNone(row["problem"])
        self.assertEqual(runs.history(self.store, newest=2)["shown"], 2)
        self.assertEqual(runs.history(self.store, up_to=ids[1])["total"], 2)


class HostChanges(Runs):

    def change(self, **files):
        self.run_once()
        self.run_once(**files)
        return self.compared()

    def test_a_sudo_rule(self):
        found = self.change(**{"etc/sudoers": SUDOERS.replace(
            "%admins ALL=(ALL) ALL", "%admins ALL=(ALL) NOPASSWD: ALL") + "bob ALL=(ALL) ALL\n"})
        changes = self.changed(found)
        self.assertEqual([c[:2] for c in changes], [("sudo", "ADDED"), ("sudo", "MODIFIED")])
        self.assertIn("bob", changes[0][2])
        row = [r for r in found["host_changes"] if r["change"] == "MODIFIED"][0]
        self.assertIn("admins", row["entity"])
        self.assertIn("NOPASSWD", json.dumps(row))
        self.assertNotIn(delta.WITHHELD, json.dumps(row))

    def test_a_pam_line_and_its_order(self):
        found = self.change(**{"etc/pam.d/sshd": PAM.replace("pam_unix.so try_first_pass",
                                                             "pam_unix.so nullok")})
        self.assertEqual([c[:2] for c in self.changed(found)], [("pam", "MODIFIED")])
        lines = PAM.splitlines(True)
        self.run_once(**{"etc/pam.d/sshd": "".join([lines[0], lines[2], lines[1], lines[3]])})
        self.run_once(**{"etc/pam.d/sshd": "".join(lines)})
        self.assertEqual([c[:2] for c in self.changed(self.compared())],
                         [("pam", "ORDER_CHANGED")])

    def test_mounts_declared_and_active(self):
        found = self.change(**{"etc/fstab": FSTAB.replace("defaults,nodev", "defaults"),
                               "proc/self/mountinfo": mountinfo(9, home="rw,relatime")})
        self.assertEqual(self.changed(found), [("mounts.active", "MODIFIED", "/home"),
                                               ("mounts.declared", "MODIFIED", "/home")])
        self.assertEqual([f["field"] for r in found["host_changes"] for f in r["fields"]],
                         ["options", "mount_options"])
        self.assertEqual(self.part(found, "mounts.active")["left_out"], 1)

    def test_audit_rules(self):
        found = self.change(**{"etc/audit/rules.d/10-base.rules": RULES.replace(
            "-w /etc/group -p wa", "-w /etc/shadow -p wa -k x\n-w /etc/group -p rwa")})
        changes = [c for c in self.changed(found) if c[0] == "auditsys.declared"]
        self.assertEqual([(c[1], c[2].split()[-1]) for c in changes],
                         [("ADDED", "/etc/shadow"), ("MODIFIED", "/etc/group")])

    def test_an_account_and_a_time_server(self):
        found = self.change(**{
            "etc/passwd": baseline_.FILES["etc/passwd"] + "eve:x:0:0::/root:/bin/sh\n",
            "etc/chrony.conf": "server 192.0.2.20 iburst\n"})
        changes = self.changed(found)
        self.assertIn(("accounts.passwd", "ADDED", "eve"), changes)
        self.assertEqual([c[1] for c in changes if c[0] == "time.declared"],
                         ["ADDED", "REMOVED"])

    def test_an_authorized_key(self):
        def key(byte):
            blob = b"".join(struct.pack(">I", len(x)) + x for x in (b"ssh-ed25519", byte * 32))
            return "ssh-ed25519 %s note\n" % base64.b64encode(blob).decode("ascii")
        name = "home/alice/.ssh/authorized_keys"
        self.run_once(**{name: key(b"a"), "root/.ssh/authorized_keys": key(b"r"),
                         "etc/ssh/sshd_config": "AuthorizedKeysFile .ssh/authorized_keys\n"
                                                + baseline_.SSHD})
        self.run_once(**{name: "no-pty " + key(b"a") + key(b"b")})
        found = self.compared()
        self.assertEqual(self.part(found, "authorizedkeys")["result"], "MODIFIED",
                         self.part(found, "authorizedkeys"))
        changes = self.changed(found)
        self.assertEqual([c[:2] for c in changes], [("authorizedkeys", "ADDED"),
                                                    ("authorizedkeys", "MODIFIED")])
        self.assertTrue(all(c[2].startswith("alice SHA256:") for c in changes), changes)

    def test_an_effective_sshd_value(self):
        old = evidence.sections(self.store, self.core(self.run_once())[1])
        ssh = old["ssh"]["evidence"]
        ssh["provenance"]["resolved"] = {"status": "COLLECTED", "reason": None}
        ssh["records"] += [
            {"kind": "RESOLVED_SETTING", "keyword": k, "value": v, "occurrence": n, "ordinal": i}
            for i, (k, v, n) in enumerate((("port", "22", 0),
                                           ("listenaddress", "192.0.2.1:22", 0),
                                           ("listenaddress", "192.0.2.2:22", 1)))]
        new = copy.deepcopy(old)
        new["ssh"]["evidence"]["records"][-3]["value"] = "2222"
        _p, changes, _c = delta.compare_sections(old, new)
        self.assertEqual([(r["part"], r["entity"], r["fields"]) for r in changes], [
            ("ssh.effective", "port", [{"field": "value", "old": "22", "new": "2222",
                                        "withheld": False}])])
        rows = new["ssh"]["evidence"]["records"]
        rows[-3]["value"] = "22"
        rows[-2]["value"], rows[-1]["value"] = rows[-1]["value"], rows[-2]["value"]
        _p, changes, _c = delta.compare_sections(old, new)
        self.assertEqual([r["change"] for r in changes], ["ORDER_CHANGED"])

    def test_a_credential_is_compared_and_not_shown(self):
        found = self.change(**{"etc/fstab": FSTAB.replace("hunter2", "hunter3")})
        self.assertEqual(self.changed(found), [("mounts.declared", "MODIFIED", "/mnt/share")])
        text = json.dumps(found) + command.comparison_text(found)
        self.assertNotIn("hunter", text)
        self.assertTrue(found["host_changes"][0]["fields"][0]["withheld"])

    @baseline_.NOT_ROOT
    def test_an_unread_shadow_file_hides_no_account(self):
        self.run_once()
        path = os.path.join(self.host, "etc/shadow")
        real = baseline_.Store.write_host

        def unreadable(store, **changes):
            real(store, **changes)
            os.chmod(path, 0)
        with mock.patch.object(baseline_.Store, "write_host", unreadable):
            self.run_once(**{"etc/group": "root:x:0:\nalice:x:1000:\nops:x:1001:alice\n"})
        found = self.compared()
        self.assertEqual(self.changed(found), [("accounts.groups", "ADDED", "ops")])
        self.assertEqual([(c["part"], c["change"]) for c in found["coverage_changes"]],
                         [("accounts.shadow", "LOST")])


class AuditLoss(Runs):
    """v0.10: records lost between two runs of one boot, from numbers both runs hold."""

    def between(self, lost, up=(5000, 5090), seconds=90, status=("COLLECTED", "COLLECTED")):
        ends = []
        for i in (0, 1):
            at = "2026-12-30T10:%02d:%02dZ" % divmod(i * seconds, 60)
            ends.append(({"created_at": at}, {
                "auditsys": {"evidence": {"kernel_sources": {"status": {"status": status[i]}},
                                          "kernel_counters": {"lost": lost[i]}}},
                "time": {"evidence": {"uptime_seconds": up[i]}}}))
        found = loss.between(*ends)
        self.assertEqual(found["lost"] is None, found["status"] == loss.NOT_MEASURED)
        return found["lost"], found["window_seconds"], (found["reason"] or "").split(":")[0]

    def test_a_stable_and_a_growing_counter(self):
        self.assertEqual(self.between((400, 400)), (0, 90, ""))
        self.assertEqual(self.between((400, 405)), (5, 90, ""))

    def test_what_gives_no_number(self):
        for want, given in (
                ("WINDOW_TOO_SHORT", dict(lost=(400, 400), up=(5000, 5030), seconds=30)),
                ("COUNTER_RESET", dict(lost=(400, 3))),
                ("SYSTEM_STARTED_BETWEEN", dict(lost=(400, 400), up=(5000, 80))),
                # The later uptime is higher, and still no longer than the time between the runs.
                ("SYSTEM_STARTED_BETWEEN", dict(lost=(0, 400), up=(10, 580), seconds=590)),
                ("CLOCK_CHANGED", dict(lost=(400, 400), up=(5000, 9000))),
                ("BOOT_NOT_ESTABLISHED", dict(lost=(400, 400), up=(None, 5090))),
                ("READING_MISSING", dict(lost=(400, None))),
                ("READING_MISSING", dict(lost=(400, 400), status=("COLLECTED", "ERROR"))),
                ("READING_MISSING", dict(lost=(400, True)))):
            self.assertEqual(self.between(**given), (None, None, want))

    def test_the_command_and_the_report_say_the_same(self):
        given = kernel_.given(rules=RULES.replace("-D\n-b 8192\n", ""))
        self.kernel = given
        self.run_once(**{"proc/uptime": "90000.0 1.0\n"})
        self.kernel = dict(given, status=dict(given["status"], text=given["status"]["text"]
                                              .replace("lost 0", "lost 12")))
        with mock.patch.object(loss, "SHORTEST_WINDOW", 0):
            self.run_once(**{"proc/uptime": "90010.0 1.0\n"})
            found = self.compared()
        self.assertEqual((found["audit_loss"]["lost"], found["audit_loss"]["before"]), (12, 0))
        self.assertEqual(found["host_changes"], [])        # a counter is never a host change
        words = loss.text(found["audit_loss"])
        self.assertTrue(words.startswith("12 in 10 seconds. The counter stood at 0 before"))
        said = " ".join(command.comparison_text(found).split())
        self.assertIn("Audit records lost between the runs: " + words, said)
        blocks = layout._run_comparison({"run_comparison": found})
        self.assertIn(words, repr(blocks))
        del found["audit_loss"]                            # a report of an earlier version
        self.assertNotIn("Audit records lost", repr(layout._run_comparison(
            {"run_comparison": found})))


class NotComparable(Runs):

    def two(self):
        return self.run_once(), self.run_once()

    def sections_of(self, sid):
        return evidence.sections(self.store, self.core(sid)[1])

    def test_a_method_or_schema_change_is_named(self):
        one, two = self.two()
        old, new = self.sections_of(one), self.sections_of(two)
        moved = copy.deepcopy(new)
        moved["sudo"]["method"]["parser_version"] = "9"
        results, changes, _c = delta.compare_sections(old, moved)
        entry = [p for p in results if p["part"] == "sudo"][0]
        self.assertEqual((entry["result"], entry["method_changed"], changes),
                         ("UNCHANGED", True, []))
        moved["sudo"]["evidence"]["records"].pop()
        results, changes, _c = delta.compare_sections(old, moved)
        entry = [p for p in results if p["part"] == "sudo"][0]
        self.assertEqual((entry["result"], entry["interpretation"], changes),
                         ("NOT_COMPARABLE", "REVIEW_REQUIRED", []))
        self.assertTrue(entry["reason"].startswith("METHOD_CHANGED"))
        moved["sudo"]["schema_version"] = 3
        results, _h, _c = delta.compare_sections(old, moved)
        entry = [p for p in results if p["part"] == "sudo"][0]
        self.assertTrue(entry["reason"].startswith("SCHEMA_VERSION_CHANGED"))

    def test_an_unclassified_or_malformed_field_stops_its_part_only(self):
        one, two = self.two()
        old, new = self.sections_of(one), self.sections_of(two)
        new["pam"]["evidence"]["records"][0]["surprise"] = 1
        new["loginpolicy"]["evidence"] = []
        new["ssh"] = None
        results, changes, coverage = delta.compare_sections(old, new)
        by = dict((p["part"], p) for p in results)
        for name in ("pam", "loginpolicy"):
            self.assertTrue(by[name]["reason"].startswith("STATE_NOT_ESTABLISHED"), by[name])
        self.assertTrue(by["ssh.declared"]["reason"].startswith("EVIDENCE_LOST"))
        self.assertEqual((changes, by["sudo"]["result"]), ([], "UNCHANGED"))
        self.assertEqual([(c["part"], c["new_status"]) for c in coverage
                          if c["change"] == "LOST"], [("ssh.declared", "NOT_RECORDED")])

    def test_every_area_has_a_decision(self):
        _one, two = self.two()
        results, _h, _c = delta.compare_sections({}, self.sections_of(two))
        self.assertEqual(sorted(set(p["area"] for p in results)), sorted(audit.SECTIONS))
        text = (ROOT / "docs/development/V0_9_COMPARABILITY_DECISIONS.md").read_text("utf-8")
        for p in results:
            self.assertIn("`%s`" % p["part"], text)
        for name in ("inventory", "nss", "auditsys.observed"):
            entry = [p for p in results if p["part"] == name][0]
            self.assertTrue(entry["reason"].startswith("AREA_NOT_COMPARABLE"))

    def test_another_host_is_not_compared_and_is_passed_over(self):
        one = self.run_once()
        other = self.run_once(**{"etc/machine-id": "0" * 31 + "1\n"})
        back = self.run_once(**{"etc/machine-id": baseline_.FILES["etc/machine-id"]})
        found = runs.compare(self.store, from_id=other, to_id=back)
        self.assertEqual((found["status"], found["host_changes"]), ("NOT_COMPARABLE", []))
        self.assertTrue(found["reason"].startswith("HOST_MISMATCH"))
        found = self.compared()
        self.assertEqual(found["from"]["snapshot_id"], one)
        self.assertEqual(found["skipped"], [{"snapshot_id": other, "reason": "HOST_MISMATCH"}])

    def test_a_damaged_or_missing_run_is_passed_over_and_never_used(self):
        one, two = self.two()
        last = self.run_once()
        path = os.path.join(self.store, "snapshots", two, "sections", "sudo.json")
        os.chmod(path, 0o600)
        with open(path, "ab") as fh:
            fh.write(b" ")
        found = self.compared()
        self.assertEqual((found["from"]["snapshot_id"], found["skipped"][0]["reason"]),
                         (one, "DOES_NOT_VERIFY"))
        self.assertEqual(runs.compare(self.store, from_id=two)["status"], "NOT_COMPARABLE")
        shutil.rmtree(os.path.join(self.store, "snapshots", one))
        found = runs.compare(self.store)
        self.assertEqual((found["status"], [s["reason"] for s in found["skipped"]]),
                         ("NO_EARLIER_RUN", ["DOES_NOT_VERIFY", "FILES_NOT_PRESENT"]))
        shutil.rmtree(os.path.join(self.store, "snapshots", two))
        found = runs.compare(self.store)
        self.assertEqual((found["status"], found["to"]["snapshot_id"]), ("NOT_SHOWN", last))
        self.assertTrue(found["reason"].startswith("EARLIER_RUNS_NOT_CARRIED"))

    def test_run_mode_and_store_class(self):
        core = self.core(self.run_once())[1]
        self.assertIsNone(runs._difference(core, dict(core)))
        self.assertEqual(runs._difference(core, dict(core, run_mode="FULL_AUDIT")),
                         "OTHER_RUN_MODE")
        self.assertEqual(runs._difference(core, dict(core, state_root="USER_PRODUCTION")),
                         "OTHER_STORE_CLASS")

    def test_requests_that_name_no_pair(self):
        self.assertEqual(runs.compare(self.store)["status"], "NO_EARLIER_RUN")
        one, two = self.two()
        self.assertEqual(runs.compare(self.store, to_id=one)["status"], "NO_EARLIER_RUN")
        for ends in ({"from_id": two, "to_id": one}, {"from_id": one, "to_id": one},
                     {"from_id": "../../etc"}, {"to_id": "SDS-20260101T000000Z-" + "0" * 16}):
            with self.assertRaises(runs.Refused):
                runs.compare(self.store, **ends)

    def test_a_run_without_an_evaluation(self):
        self.run_once(evaluate=False)
        self.run_once()
        found = self.compared()
        self.assertTrue(found["results"]["reason"].startswith("RUN_NOT_EVALUATED"))
        self.assertIsNone(found["counts"]["result_changes"])

    def test_nothing_is_written_and_no_baseline_is_needed(self):
        self.two()
        def tree():
            return sorted((str(p), p.stat().st_mtime_ns) for p in pathlib.Path(self.store)
                          .rglob("*"))
        before = tree()
        self.compared()
        runs.history(self.store)
        self.assertEqual(tree(), before)
        self.assertFalse(os.path.exists(os.path.join(self.store, "baselines")))


class Lifecycle(unittest.TestCase):

    @staticmethod
    def rows(**results):
        return dict((cid, {"criterion_id": cid, "criterion_version": v, "result": r,
                           "reason_code": None}) for cid, (r, v) in results.items())

    def test_each_category(self):
        old = self.rows(a=("PASS", 1), b=("FAIL", 1), c=("FAIL", 1), d=("PASS", 1),
                        e=("NOT_EVALUATED", 1), f=("FAIL", 1), g=("FAIL", 1), h=("PASS", 1),
                        i=("PASS", 1), j=("PASS", 1), l=("MANUAL_REVIEW", 1))
        new = self.rows(a=("FAIL", 1), b=("PASS", 1), c=("FAIL", 1), d=("FAIL", 1),
                        e=("FAIL", 1), f=("NOT_EVALUATED", 1), g=("NOT_APPLICABLE", 1),
                        h=("FAIL", 2), i=("PASS", 1), k=("FAIL", 1), l=("PASS", 1))
        earlier = [{"snapshot_id": "S2", "results": self.rows(d=("PASS", 1), h=("FAIL", 1))},
                   {"snapshot_id": "S1", "results": self.rows(d=("FAIL", 1), e=("PASS", 1))}]
        changes, persistent = findings.compare_results(old, new, earlier)
        self.assertEqual(dict((r["criterion_id"], r["category"]) for r in changes), {
            "a": "NEW", "b": "RESOLVED", "d": "REOPENED", "e": "NEWLY_EVALUATED",
            "f": "NO_LONGER_EVALUATED", "g": "NO_LONGER_APPLICABLE",
            "h": "CRITERION_VERSION_CHANGED", "j": "CRITERION_NOT_IN_LATER_RUN",
            "k": "CRITERION_ADDED", "l": "RESULT_CHANGED"})
        self.assertEqual([r["criterion_id"] for r in persistent], ["c"])
        e = [r for r in changes if r["criterion_id"] == "e"][0]
        self.assertEqual((e["last_known_result"], e["last_known_snapshot_id"]), ("PASS", "S1"))
        self.assertEqual(set(r["category"] for r in changes), set(findings.CATEGORIES))

    def test_the_extent_of_a_finding(self):
        """D-143: things are compared, not only counted; a finding that improved still fails."""
        def sudo(*names, **more):
            seen = [{"kind": "UNAUTHENTICATED_ALL_AS_ROOT", "principals": [n],
                     "source_line": 7, "source_path": "/etc/sudoers"} for n in names]
            seen += [{"kind": "UNRESOLVED_CANDIDATE", "principals": [n]}
                     for n in more.get("undecided", ())]
            return {"ISE-PRIV-001": {
                "criterion_id": "ISE-PRIV-001", "criterion_version": 1, "result": "FAIL",
                "reason_code": more.get("code", "UNAUTHENTICATED_ALL_AS_ROOT"),
                "observations": more.get("observations", seen)}}

        def found(old, new):
            changes, persistent = findings.compare_results(old, new)
            self.assertEqual((changes, len(persistent)), ([], 1))
            return persistent[0]["evolution"]
        two = sudo("a", "b")
        for old, new, state, counts, added, removed in (
                (two, sudo("b", "a"), "UNCHANGED", (2, 2), [], []),
                (two, sudo("a", "b", "c"), "WORSENED", (2, 3), ["c"], []),
                (two, sudo("a", "b", "b"), "WORSENED", (2, 3), ["b"], []),
                (sudo("a", "b", "c"), two, "IMPROVED", (3, 2), [], ["c"]),
                # More than before, and still not only worse: one went away.
                (two, sudo("a", "c", "d"), "CHANGED", (2, 3), ["c", "d"], ["b"]),
                (two, sudo("a", "c"), "CHANGED", (2, 2), ["c"], ["b"]),
                # What went away stands now where the evidence does not decide it.
                (two, sudo("a", undecided=["b"]), "CHANGED", (2, 1), [], ["b"]),
                (two, sudo("a", "b", undecided=["c"]), "CHANGED", (2, 2), [], [])):
            e = found(old, new)
            self.assertEqual((e["state"], (e["before"], e["after"]), e["added"], e["removed"]),
                             (state, counts, added, removed))
        self.assertEqual(found(two, sudo("a", code="OTHER"))["state"], "CHANGED")
        for broken in ([], [{"kind": "UNAUTHENTICATED_ALL_AS_ROOT"}], ["x"]):
            e = found(two, sudo(observations=broken))
            self.assertEqual((e["state"], e["after"]), ("UNKNOWN", None))
        changes, _persistent = findings.compare_results(two, {"ISE-PRIV-001": dict(
            two["ISE-PRIV-001"], result="NOT_EVALUATED", observations=[])})
        self.assertEqual((changes[0]["evolution"]["state"], changes[0]["evolution"]["before"]),
                         ("UNKNOWN", 2))
        changes, _persistent = findings.compare_results({"ISE-PRIV-001": dict(
            two["ISE-PRIV-001"], result="PASS", observations=[])}, two)
        self.assertEqual((changes[0]["evolution"]["state"], changes[0]["evolution"]["after"]),
                         ("INITIAL", 2))
        self.assertEqual(evolution.text(found(two, sudo("a", "b", "c"))),
                         "worsened, 2 to 3 sudo declarations")

    def test_a_partly_read_area_is_never_an_improvement(self):
        def row(*names):
            return {"ISE-ACCOUNT-006": {
                "criterion_id": "ISE-ACCOUNT-006", "criterion_version": 1, "result": "FAIL",
                "reason_code": "MIN_AGE_ABOVE_MAX_AGE",
                "observations": [{"name": n, "ageing": "MIN_ABOVE_MAX"} for n in names]}}
        for collected, state in (((), "UNKNOWN"), (("sudo",), "UNKNOWN"),
                                 (("accounts",), "IMPROVED")):
            _changes, (found,) = findings.compare_results(row("a", "b"), row("a"), (), collected)
            self.assertEqual(found["evolution"]["state"], state)

    def test_every_rule_names_a_criterion_and_a_reason_it_fails_with(self):
        registry = catalog.load()[0]
        source = ""
        for name in ("criteria.py", "criteria_v09.py", "criteria_v10.py"):
            with open(os.path.join(os.path.dirname(evaluate.__file__), name)) as fh:
                source += fh.read()
        for cid, (code, counted, _read) in evolution.RULES.items():
            self.assertIsNotNone(catalog.criterion(registry, cid), cid)
            self.assertTrue(counted)
            if code.endswith("_WEAK"):          # the code is put together of these two
                self.assertIn('"%s",' % code[:-len("_WEAK")], source)
                self.assertIn('"FAIL", "_WEAK"', source)
            else:
                self.assertIn('"%s", ' % code, source)
        self.assertLessEqual(set(evolution.WHOLE_AREA), set(evolution.RULES))
        self.assertEqual(set(evolution.WORDS), set(evolution.STATES))

    def test_mapping_versions_are_their_own_answer(self):
        self.assertEqual(findings.compare_mappings(None, None)["status"], "NOT_COMPARED")
        found = findings.compare_mappings({"P": "1", "Q": "1"}, {"P": "2", "Q": "1"})
        self.assertEqual(found["changes"], [{"mapping": "P", "old_version": "1",
                                             "new_version": "2"}])


class Values(unittest.TestCase):

    def test_what_is_withheld_and_what_is_not(self):
        for text, hidden in (("bindpw=s3cret", True), ("--password s3cret", True),
                             ("//user:s3cret" + "@192.0.2.30/x", True),
                             ("nullok try_first_pass retry=3", False),
                             ("passwd_tries=3", False), ("NOPASSWD: ALL", False),
                             ("secret=/etc/ldap.secret", False), ("PASS_MAX_DAYS 90", False)):
            out, withheld = delta.shown(text)
            self.assertEqual((withheld, "s3cret" in out), (hidden, False), text)

    def test_duplicates_and_inserts_are_one_change(self):
        pl = parts.PartList("x", lambda e: (e["k"],), positions=("n",))
        old = [{"k": "a", "v": 1, "n": 0}, {"k": "a", "v": 1, "n": 1}, {"k": "b", "v": 1, "n": 2}]
        new = [{"k": "c", "v": 1, "n": 0}] + [dict(e, n=e["n"] + 1) for e in old]
        self.assertEqual([r["change"] for r in delta.compare_list(pl, old, new)], ["ADDED"])
        self.assertEqual([r["change"] for r in delta.compare_list(pl, old, old[1:])], ["REMOVED"])
        moved = [dict(old[0], n=7)] + old[1:]
        self.assertEqual([r["change"] for r in delta.compare_list(pl, old, moved)],
                         ["ORDER_CHANGED"])


class WiderProfile(Runs):

    def test_exactly_two_profiles_and_the_wider_one_is_for_new_approvals(self):
        self.assertEqual(sorted(profile.PROFILES), [("v0.4-default-1", 1), ("v0.9-default-1", 1)])
        self.assertEqual(profile.default()["profile_id"], "v0.9-default-1")
        for packaged in profile.PROFILES.values():
            for name in ("required_sections", "optional_sections", "tracked_sections"):
                self.assertEqual(sorted(packaged[name]), packaged[name])

    def test_the_coverage_matrix_names_every_part_field_and_reason(self):
        """D-140: the matrix comes from the tables of the comparison, so nothing can be missing."""
        def standing(block):
            return dict((r["part"], r["baseline"]) for r in block["rows"])
        block = coverage.matrix({}, None, None)
        self.assertEqual((block["about"], block["profile_id"]), ("NEW_APPROVAL", "v0.9-default-1"))
        names = [p.name for p in parts.PARTS] + [n[0] for n in parts.NOT_COMPARED]
        self.assertEqual(sorted(r["part"] for r in block["rows"]), sorted(names + ["host_identity"]))
        self.assertEqual(set(r["area"] for r in block["rows"]), set(parts.AREAS) | {"host_identity"})
        for area in parts.AREAS:                # no field of a compared area is passed over
            of_area = [p for p in parts.PARTS if p.area == area]
            for spec in dict((id(p.spec), p.spec) for p in of_area).values():
                named = set(f for r in block["rows"] if r["part"] in [
                    p.name for p in of_area if p.spec is spec] for f in r["compared_fields"] + sum(
                        r["excluded_fields"].values(), []))
                self.assertEqual(named, set(spec["table"]), area)
        for r in block["rows"]:
            self.assertTrue(r["reason"].endswith("."), r)
            self.assertIsNone(r["collected_now"])
        self.assertEqual((standing(block)["sudo"], standing(block)["pam"]), ("OPTIONAL", "TRACKED"))

        self.audit_files = False                # the sudo policy is there, the audit files are not
        self.approve(self.run_once())
        self.audit_files = True
        self.run_once()
        m = v2.build_committed(self.store)
        block, rows = m["baseline_coverage"], m["baseline_comparison"]
        self.assertEqual(block["about"], "BASELINE_IN_FORCE")
        for part, area, whole in ((p.name, p.area, p.area in rows["sections"]) for p in parts.PARTS):
            self.assertEqual(standing(block)[part] == "TRACKED", whole or part in rows["sections"],
                             part)
        self.assertEqual(sorted(p for p, s in standing(block).items()
                                if s == "NOT_HELD_BY_THE_APPROVED_RUN"),
                         sorted(r["section"] for r in rows["not_tracked"]))
        self.assertEqual(standing(block)["mounts.active"], "OUTSIDE_THE_PROFILE")
        # A baseline of another host: nothing is compared, and the approved run held what it held.
        gaps = standing(block)
        self.run_once(**{"etc/machine-id": "0" * 31 + "1\n"})
        m = v2.build_committed(self.store)
        self.assertEqual((m["baseline_comparison"]["applicability"],
                          m["baseline_comparison"]["sections"]), ("BASELINE_NOT_APPLICABLE", {}))
        self.assertEqual(standing(m["baseline_coverage"]), gaps)
        self.assertEqual(standing(coverage.matrix(
            {"profile": {"profile_id": "v0.4-default-1", "profile_version": 1},
             "sections": {"ssh": {}}}, {}, "COLLECTED"))["sudo"], "OUTSIDE_THE_PROFILE")

    def test_its_sections_can_be_stated_and_v0_4_keeps_its_meaning(self):
        sid = self.run_once()
        record, core = self.core(sid)
        base = os.path.join(self.store, "snapshots", sid)
        data = dict((p, pathlib.Path(base, p).read_bytes()) for p in core["auxiliary_artifacts"])
        narrow = revision.build(sid, record["manifest_hash"], core, data, "DEV",
                                profile.lookup("v0.4-default-1", 1))
        self.assertEqual(sorted(narrow["sections"]),
                         ["accounts", "host_identity", "loginpolicy", "ssh"])
        self.approve(sid)
        packaged = profile.default()
        self.assertEqual(sorted(baseline_.read_json(self.bl_path())["sections"]),
                         sorted(packaged["required_sections"] + packaged["optional_sections"]))
        # A sudo change is a change between runs and, since D-140, against the baseline.
        self.run_once(**{"etc/sudoers": SUDOERS + "bob ALL=(ALL) ALL\n"})
        self.assertEqual([(r["section"], r["primitive"]) for r in self.rows()],
                         [("sudo", "MODIFIED")])
        self.assertEqual(self.changed(self.compared())[0][:2], ("sudo", "ADDED"))


class Shown(Runs):

    def test_the_report_carries_both_blocks(self):
        first = self.run_once()
        m = v2.build_committed(self.store)
        self.assertEqual(m["run_comparison"]["status"], "NO_EARLIER_RUN")
        self.assertIn("There is no earlier run to compare with", render.to_markdown(m))
        self.run_once(**{"etc/sudoers": SUDOERS + "bob ALL=(ALL) ALL\n"})
        m = v2.build_committed(self.store)
        self.assertEqual(m["run_comparison"]["from"]["snapshot_id"], first)
        self.assertEqual((m["history"]["total"], m["baseline_comparison"]["status"]),
                         (2, "NO_BASELINE"))
        for text in (render.to_markdown(m), render.to_html(m)):
            self.assertIn("Changes since the previous run", text)
            self.assertIn("History of runs", text)
            self.assertIn("bob", text)

    def test_a_finding_that_worsened_is_on_the_first_page_and_in_every_format(self):
        """D-143: 1, 2 and 1 entries with UID 0 beside root; the last one improved and still fails."""
        def passwd(*names):
            return {"etc/passwd": baseline_.FILES["etc/passwd"] + "".join(
                "%s:x:0:0::/root:/bin/sh\n" % n for n in names)}

        def told(m):
            page = render.to_html(m)
            first = page.split('id="at-a-glance"')[1].split('id="attention"')[0]
            sheets = dict((s["name"], rows) for s, rows in workbook.tables(m))
            row = [r for r in render.to_csv(m).split("\r\n") if r.startswith('"ISE-ACCOUNT-001"')]
            return first, sheets, row[0]
        self.run_once(**passwd("toor"))
        first, _sheets, row = told(v2.build_committed(self.store))
        self.assertIn("ISE-ACCOUNT-001", first.split("Findings that worsened")[0])
        self.assertIn("not compared with an earlier run", first)
        self.run_once(**passwd("toor", "backup2"))
        m = v2.build_committed(self.store)
        # Names that share UID 0 are a finding of their own.
        rows = [views.resolve(m, ref) for ref in m["overview"]["material"]["worsened"]]
        self.assertEqual([r["criterion_id"] for r in rows], ["ISE-ACCOUNT-001", "ISE-ACCOUNT-003"])
        self.assertEqual(m["worklist"]["items"]["criterion:ISE-ACCOUNT-001"]["since_ref"],
                         m["overview"]["material"]["worsened"][0])
        first, sheets, row = told(m)
        said = "worsened, 1 to 2 UID 0 entries other than root; added: backup2"
        self.assertIn(said, first.split("Findings that worsened")[1])
        self.assertIn('"WORSENED","1","2","backup2",""', row)
        cells = [r for r in sheets["04_History_Delta"] if r["section"] == "Finding evolution"
                 and r.get("status") == "WORSENED"]
        self.assertEqual([(r["before"], r["after"]) for r in cells], [("1", "2"), ("2", "3")])
        for name, column in (("00_Overview", "detail"), ("02_Security", "since"),
                             ("07_Actions", "detail")):
            self.assertTrue([r for r in sheets[name] if said in "%s" % (r.get(column),) or
                             said.capitalize().replace("uid", "UID") in "%s" % (r.get(column),)], name)
        self.run_once(**passwd("toor"))
        first, sheets, row = told(v2.build_committed(self.store))
        self.assertIn("none", first.split("Findings that worsened")[1])
        self.assertIn("mproved, still failing, 2 to 1 UID 0 entries other than root", first)
        self.assertIn('"FAIL"', row)
        self.assertIn('"IMPROVED","2","1","","backup2"', row)

    def test_a_finding_evaluated_before_the_earlier_run_is_not_called_new(self):
        row = {"criterion_id": "ISE-PRIV-001", "category": "NEWLY_EVALUATED",
               "last_known_result": "FAIL", "last_known_snapshot_id": "SDS-1", "evolution": None}
        self.assertEqual(layout.since_text(row),
                         "not evaluated in the earlier run; last known: FAIL in SDS-1")
        row.update(last_known_result=None, last_known_snapshot_id=None)
        self.assertEqual(layout.since_text(row), "not evaluated in the earlier run")

    def test_a_finding_of_both_runs_is_not_listed_as_new(self):
        """The criterion changed between two runs that both failed it: not compared, not new."""
        def row(cid, category, old):
            return {"criterion_id": cid, "category": category, "old_result": old,
                    "new_result": "FAIL", "evolution": None}
        report = {"run_comparison": {"results": {"status": "COMPARED", "persistent": [], "changes": [
            row("ISE-ACCOUNT-003", "CRITERION_VERSION_CHANGED", "FAIL"),
            row("ISE-ACCOUNT-001", "CRITERION_VERSION_CHANGED", "PASS"),
            row("ISE-ACCOUNT-002", "NEW", "PASS")]}}}
        said = overview._material(report)
        ref = "run_comparison.results.changes.%d"
        self.assertEqual((said["new"], said["unknown"]), ([ref % 1, ref % 2], [ref % 0]))

    def test_a_partly_read_area_says_so_beside_its_numbers(self):
        found = {"state": "UNKNOWN", "counted": "accounts", "before": 10, "after": 2, "added": [],
                 "removed": [], "reason": "NOT_COLLECTED_IN_BOTH: accounts was not read whole"}
        cells = layout._evolution_row({"criterion_id": "ISE-ACCOUNT-006", "evolution": found})
        self.assertIn("10 → 2 accounts: ", cells[2])
        self.assertIn("accounts was not read whole", cells[2])
        self.run_once()
        sid = self.run_once()
        held = {"ISE-ACCOUNT-006": {"criterion_id": "ISE-ACCOUNT-006", "result": "FAIL"},
                "ISE-ACCOUNT-001": {"criterion_id": "ISE-ACCOUNT-001", "result": "FAIL"}}
        for state, partly in (("PARTIAL", ["ISE-ACCOUNT-006"]), ("COLLECTED", [])):
            with mock.patch.object(evidence, "results", return_value=held), \
                    mock.patch.object(evidence, "sections", return_value={
                        "accounts": {"collection_status": state}}), \
                    mock.patch.object(evolution, "extent", return_value=2):
                past = runs.history(self.store)["runs"]
            self.assertEqual(past[-1]["snapshot_id"], sid)
            self.assertEqual(past[-1]["findings_partly_read"], partly)
            table = layout._findings_over_time(past)[1]
            self.assertEqual([r[-1] for r in table[2]],
                             ["FAIL, 2", "FAIL, at least 2" if partly else "FAIL, 2"])

    def test_the_history_listing(self):
        sid = self.run_once()
        code, out, err = self.run_cli(["list", "--history"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(sid, out)
        self.assertIn("results: ", out)
        self.assertLessEqual(max(len(l) for l in out.splitlines()
                                 if self.store not in l and "---" not in l), 79)
        path = os.path.join(self.store, "ledger", "segment-000001.jsonl")
        with open(path, "ab") as fh:
            fh.write(b"{")
        self.assertEqual(self.run_cli(["list", "--history"])[0], exitcodes.USAGE_OR_ENGINE)

    def test_the_compare_command(self):
        self.assertIn(("compare",), cli.HANDLERS)
        self.assertIn(("compare",), [c["path"] for c in commands.COMMANDS])
        one = self.run_once()
        two = self.run_once(**{"etc/sudoers": SUDOERS + "bob ALL=(ALL) ALL\n"})
        self.assertEqual(self.run_cli(["compare"])[0], exitcodes.OK)

        def call(**ends):
            out, err = io.StringIO(), io.StringIO()
            args = type("Args", (), {})()
            for name, value in ends.items():
                setattr(args, name, value)
            return command.cmd_compare(args, cli._refuse_unrecovered, out, err), out.getvalue(), \
                err.getvalue()
        code, out, err = call()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("ADDED sudo", out)
        self.assertLessEqual(max(len(l) for l in out.splitlines()), 79)
        self.assertEqual(call(**{"from": one, "to": two})[0], 0)
        code, _out, err = call(**{"from": two, "to": one})
        self.assertEqual(code, exitcodes.USAGE_OR_ENGINE)
        self.assertIn("RUNS_OUT_OF_ORDER", err)
        with mock.patch.object(os, "geteuid", return_value=0):
            self.assertEqual(call()[0], exitcodes.PRIVILEGE_REFUSED)


if __name__ == "__main__":
    unittest.main(verbosity=0)
