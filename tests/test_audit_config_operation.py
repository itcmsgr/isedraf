# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: read_audit_declared_config_v1 - the exact tree, no link followed, same evidence.
# Implements: D-135, AUTH-003, AUTH-006, AUTH-017, AUTH-024, AUTH-029, IQ-046
#
# Unprivileged and fixture-only: the supervisor's performer reads a temporary tree in place of
# the host, and this machine's /etc/audit is never opened. Tests of the time
# before its admission replace its status for the duration of the test.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""D-135: the declared audit configuration through the supervisor."""
import copy
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import audit, coverage, hostio                                # noqa: E402
from isedraf.auditsys import acquire                                       # noqa: E402
from isedraf.supervisor import contracts, frame, perform, protocol         # noqa: E402
import test_auditsys                                                       # noqa: E402

OPERATION = "read_audit_declared_config_v1"
WINDOW = "read_audit_log_window_v1"         # admitted too; closed where only this one is examined
NOT_ROOT = unittest.skipIf(os.geteuid() == 0, "root reads mode 000")
FILES = [b"/etc/audit/auditd.conf", b"/etc/audit/audit.rules"]


class Direct(object):
    """The channel, with the real performer behind it; or one scripted answer."""

    def __init__(self, answer=None):
        self.answer, self.requests = answer, []

    def request(self, operation_id):
        self.requests.append(operation_id)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer or perform.perform(operation_id)


class Supervised(test_auditsys.Tree):

    def setUp(self):
        super().setUp()
        table = copy.deepcopy(contracts.CONTRACTS)
        table[OPERATION]["status"] = contracts.IMPLEMENTED
        table[WINDOW]["status"] = contracts.PLANNED
        self.contract, self.table = table[OPERATION], table
        # The kernel queries of the probe are test_audit_probe's.
        for patch in (mock.patch.object(contracts, "CONTRACTS", table),
                      mock.patch.object(contracts, "probe_enabled", return_value=()),
                      mock.patch.object(contracts, "HOST_ROOT", self.root)):
            patch.start()
            self.addCleanup(patch.stop)

    def supervised(self, answer=None, mac=lambda: False):
        """The section, while any read of a declared file by the engine itself fails the test."""
        channel = Direct(answer)
        with mock.patch.object(hostio, "read_file_lossless",
                               side_effect=AssertionError("the engine read a file")), \
                mock.patch.object(acquire.os, "listdir", self.listdir):
            ev = acquire.collect(self.root, mac=mac, channel=channel)
        self.assertEqual(channel.requests, [OPERATION])
        for record in ev["coverage"]:
            coverage.entry(record, audit.METHODS["auditsys"], coverage.MODE_CURRENT_IDENTITY)
        return ev

    _real_listdir = staticmethod(os.listdir)

    def listdir(self, where):
        if not isinstance(where, int):              # the performer lists a descriptor
            raise AssertionError("the engine listed %s" % where)
        return self._real_listdir(where)

    def frame(self):
        res = perform.perform(OPERATION)
        self.assertEqual(res["status"], protocol.COMPLETED, res)
        return frame.check_directory(frame.decode(res["bytes"], 1 << 22, 1028), FILES,
                                     b"/etc/audit/rules.d", b"/etc/audit/plugins.d")


class TheTree(Supervised):

    def test_the_same_tree_gives_the_same_evidence_on_both_routes(self):
        self.configured()
        self.make("etc/audit/rules.d/README", "not a rule file\n")
        plain, ev = self.collect(), self.supervised()
        for key in sorted(set(plain) - {"coverage"}):
            self.assertEqual(ev[key], plain[key], key)
        self.assertEqual(ev["levels"]["declared"], {"collection_status": "COLLECTED",
                                                    "reason": None})

    def test_every_source_below_the_directory_names_the_operation(self):
        self.configured()
        ev = self.supervised()
        for c in ev["coverage"]:
            below = c["source"].startswith("/etc/audit/")
            self.assertEqual(c.get("operation_id"), OPERATION if below else None, c["source"])
        plain = [c["source"] for c in self.collect()["coverage"]]
        self.assertEqual([c["source"] for c in ev["coverage"]], plain)

    def test_exactly_the_fixed_tree_is_in_the_frame(self):
        self.configured()
        self.make("etc/audit/audit-stop.rules", "-D\n")            # beside it, not in it
        self.make("etc/audit/rules.d/more/deep.rules", "-D\n")
        self.make("etc/audit/plugins.d/secret.conf", "PLUGIN CONTENT\n")
        tree = self.frame()
        self.assertEqual([e["name"] for e in tree["entries"]],
                         [b"10-base.rules", b"30-identity.rules", b"40-exclude.rules",
                          b"99-final.rules", b"more"])
        self.assertEqual(tree["entries"][-1]["acquisition_outcome"], frame.NON_REGULAR)
        self.assertEqual(tree["names"], [b"secret.conf", b"syslog.conf"])
        data = perform.perform(OPERATION)["bytes"]
        for absent in (b"audit-stop", b"deep.rules", b"PLUGIN CONTENT", b"active = no"):
            self.assertNotIn(absent, data)

    def test_no_link_is_followed_at_any_level(self):
        self.configured()
        self.make("etc/outside", "-w /outside -p w\n")
        for rel in ("etc/audit/auditd.conf", "etc/audit/rules.d/30-identity.rules"):
            os.unlink(os.path.join(self.root, rel))
            os.symlink(os.path.join(self.root, "etc/outside"), os.path.join(self.root, rel))
        tree = self.frame()
        self.assertEqual(tree["files"][0]["acquisition_outcome"], frame.SYMLINK)
        self.assertEqual(tree["entries"][1]["acquisition_outcome"], frame.SYMLINK)
        ev = self.supervised()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertIn("SYMLINK_NOT_FOLLOWED", ev["levels"]["declared"]["reason"])
        self.assertNotIn("/outside", repr(ev["rules"]))
        for rel in ("etc/audit/rules.d", "etc/audit"):
            path = os.path.join(self.root, rel)
            os.rename(path, path + ".moved")
            os.symlink(path + ".moved", path)
            self.assertNotIn(b"arch=b64", perform.perform(OPERATION)["bytes"].split(
                b"/etc/audit/rules.d", 1)[1])
        tree = self.frame()
        self.assertEqual([i["acquisition_outcome"] for i in tree["files"]
                          + [tree["listing"], tree["names_listing"]]], [frame.SYMLINK] * 4)
        ev = self.supervised()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "NOT_TESTED")
        self.assertEqual(ev["rules"], [])

    def test_absent_things_stay_absent_and_are_not_failures(self):
        ev = self.supervised()
        self.assertIn("AUDIT_CONFIGURATION_ABSENT", ev["levels"]["declared"]["reason"])
        self.make("etc/audit/audit.rules", "-e 2\n")
        ev = self.supervised()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "COLLECTED")
        self.assertEqual(ev["load_order"]["status"], "NOT_PRESENT")

    @NOT_ROOT
    def test_a_refused_listing_is_never_an_empty_directory(self):
        self.configured()
        os.chmod(os.path.join(self.root, "etc/audit/rules.d"), 0)
        ev = self.supervised()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertIn("PERMISSION_DENIED", ev["levels"]["declared"]["reason"])
        self.assertEqual(ev["composite_consistency"]["result"], "NOT_ESTABLISHED")
        ev = self.supervised(mac=lambda: True)
        self.assertIn("POSSIBLE_MAC_DENIAL", ev["levels"]["declared"]["reason"])

    def test_bounds(self):
        self.configured()
        self.contract["member_bound_bytes"] = 64
        ev = self.supervised()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertIn("OUTPUT_TRUNCATED", ev["levels"]["declared"]["reason"])
        self.contract["max_entries"] = 2
        self.assertEqual(perform.perform(OPERATION)["status"], protocol.TRUNCATED)
        self.contract.update(max_entries=1024, output_bound_bytes=200)
        self.assertEqual(perform.perform(OPERATION)["status"], protocol.TRUNCATED)


class Failures(Supervised):

    def test_an_operation_that_failed_is_never_a_declared_fact(self):
        self.configured()
        good = perform.perform(OPERATION)["bytes"]

        def answer(status, data=b"", stderr=None):
            return protocol.result(OPERATION, status, data, stderr)
        for given, status, code in (
                (answer(protocol.REFUSED, stderr=b"NOT_ENABLED"), "NOT_TESTED",
                 "SUPERVISOR_REFUSED"),
                (answer(protocol.TRUNCATED), "NOT_TESTED", "BOUND_EXCEEDED"),
                (answer(protocol.FAILED, stderr=b"TIMEOUT"), "ERROR", "SUPERVISOR_FAILED"),
                (answer(protocol.COMPLETED, good + b"\0"), "ERROR", "SUPERVISOR_FRAME_INVALID"),
                (answer(protocol.COMPLETED), "ERROR", "SUPERVISOR_FRAME_INVALID"),
                (protocol.ProtocolError("x"), "ERROR", "SUPERVISOR_CHANNEL_FAILED"),
                (OSError(32, "x"), "ERROR", "SUPERVISOR_CHANNEL_FAILED")):
            ev = self.supervised(given)
            declared = ev["levels"]["declared"]
            self.assertEqual(declared["collection_status"], status, declared)
            self.assertTrue(declared["reason"].startswith(code + ": "), declared["reason"])
            self.assertEqual((ev["rules"], ev["daemon_settings"]), ([], []))
            self.assertEqual(set(a["answer"] for a in ev["answers"]), {"ANSWER_NOT_TESTED"})

    def test_a_frame_of_another_shape_is_refused(self):
        self.configured()
        items = frame.decode(perform.perform(OPERATION)["bytes"], 1 << 22, 1028)
        for changed in (items[1:], items[:-1], [items[1], items[0]] + items[2:],
                        items[:3] + items[4:], items[:4] + [items[3]] + items[4:],
                        items + [items[-1]]):
            with self.assertRaises(frame.FrameError):
                frame.check_directory(changed, FILES, b"/etc/audit/rules.d",
                                      b"/etc/audit/plugins.d")


class Completeness(Supervised):
    """D-135 item 10: what the operation read counts; nothing else of the section does."""

    def status(self, ev):
        return audit.completeness_status("auditsys", {
            "collection_status": ev["collection_status"], "evidence": ev})

    def test_a_complete_reading_leaves_the_run_complete(self):
        self.configured()
        ev = self.supervised()
        self.assertNotEqual(ev["collection_status"], "COLLECTED")       # the other levels
        self.assertEqual(self.status(ev), "COLLECTED")

    def test_what_the_operation_could_not_read_makes_the_run_incomplete(self):
        self.configured()
        failed = protocol.result(OPERATION, protocol.FAILED, stderr=b"EIO")
        self.assertEqual(self.status(self.supervised(failed)), "ERROR")
        refused = protocol.result(OPERATION, protocol.REFUSED, stderr=b"NOT_ENABLED")
        self.assertEqual(self.status(self.supervised(refused)), "NOT_TESTED")
        path = os.path.join(self.root, "etc/audit/auditd.conf")
        os.unlink(path)
        os.symlink("/nowhere", path)
        self.assertEqual(self.status(self.supervised()), "PARTIAL")

    def test_a_host_without_the_directory_is_not_incomplete(self):
        self.assertEqual(self.status(self.supervised()), "COLLECTED")

    def test_an_audit_log_that_was_not_read_does_not_make_the_run_incomplete(self):
        """D-135 item 13: a host may keep no local log; the level says so, the exit code does not."""
        self.configured()
        self.table[WINDOW]["status"] = contracts.IMPLEMENTED
        for status, stderr in ((protocol.REFUSED, b"NOT_ENABLED"), (protocol.FAILED, b"TIMEOUT"),
                               (protocol.TRUNCATED, b"")):
            channel = Direct()
            channel.request = lambda operation_id, s=status, e=stderr: (
                protocol.result(operation_id, s, stderr=e) if operation_id == WINDOW
                else perform.perform(operation_id))
            ev = acquire.collect(self.root, mac=lambda: False, channel=channel)
            self.assertNotEqual(ev["levels"]["observed"]["collection_status"], "COLLECTED")
            self.assertEqual(self.status(ev), "COLLECTED")

    def test_the_standard_route_is_not_concerned(self):
        self.configured()
        path = os.path.join(self.root, "etc/audit/auditd.conf")
        os.unlink(path)
        os.symlink("/nowhere", path)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertEqual(self.status(ev), "COLLECTED")

    def test_a_record_without_its_level_is_an_error_not_a_pass(self):
        self.assertEqual(self.status({"collection_status": "PARTIAL", "coverage": [
            {"operation_id": OPERATION}]}), "ERROR")


class Admission(test_auditsys.Tree):

    def test_it_is_admitted_with_exactly_its_contract(self):
        contract = contracts.CONTRACTS[OPERATION]
        self.assertEqual((contract["status"], contract["fixed_executable"],
                          contract["base_directory"], contract["root_files"],
                          contract["directory"], contract["names_directory"]),
                         ("IMPLEMENTED", None, "/etc/audit", ["auditd.conf", "audit.rules"],
                          "rules.d", "plugins.d"))

    def test_while_planned_it_is_refused_and_never_asked_for(self):
        self.configured()
        table = copy.deepcopy(contracts.CONTRACTS)
        table[OPERATION]["status"] = table[WINDOW]["status"] = contracts.PLANNED
        with mock.patch.object(contracts, "CONTRACTS", table), \
                mock.patch.object(contracts, "probe_enabled", return_value=()), \
                mock.patch.object(perform, "read_fixed_directory",
                                  side_effect=AssertionError("performed")):
            res = perform.perform(OPERATION)
            self.assertEqual((res["status"], res["stderr_bytes"]),
                             (protocol.REFUSED, b"NOT_ENABLED"))
            channel = Direct(AssertionError("requested"))
            self.assertEqual(acquire.collect(self.root, mac=lambda: False, channel=channel),
                             self.collect())
        self.assertEqual(channel.requests, [])

    def test_the_standard_route_never_asks_even_when_admitted(self):
        self.configured()
        plain = self.collect()
        table = copy.deepcopy(contracts.CONTRACTS)
        table[OPERATION]["status"] = contracts.IMPLEMENTED
        with mock.patch.object(contracts, "CONTRACTS", table), \
                mock.patch.object(perform, "perform", side_effect=AssertionError("performed")):
            self.assertEqual(self.collect(), plain)
        self.assertNotIn("operation_id", repr(plain["coverage"]))


if __name__ == "__main__":
    unittest.main()
