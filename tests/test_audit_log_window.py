#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The bounded audit log window: the performer, the frame check, the parser and the
#          OBSERVED and OPERATIONAL HEALTH levels, over log directories made for the test.
# Implements: D-135, EVID-030, EVID-031, EVID-032, AUTH-006, D-137
#
# Every record here is invented. No file outside a temporary directory is read.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Audit log window tests."""
import copy
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import audit, coverage, hostio                               # noqa: E402
from isedraf.auditsys import acquire, journal, logwindow, model, observe  # noqa: E402
from isedraf.supervisor import contracts, frame, perform, protocol        # noqa: E402
import test_auditsys                                                      # noqa: E402
import test_auditsys_kernel as kernel_                                    # noqa: E402

OPERATION = "read_audit_log_window_v1"
DECLARED = "read_audit_declared_config_v1"
NOT_ROOT = unittest.skipIf(os.geteuid() == 0, "root reads mode 000")
LOG = "var/log/audit"
SECRETS = ("alice-example", "192.0.2.77", "/opt/secret-tool", "secret-key", "node-example",
           "SECRETTYPE")


def user(kind, serial, exe, second=1700000000, extra=""):
    return ("type=%s msg=audit(%d.123:%d): pid=9 uid=0 auid=1000 ses=1 msg='op=x "
            "acct=\"alice-example\" exe=\"%s\" hostname=192.0.2.77 addr=192.0.2.77 terminal=ssh "
            "res=success'%s\n" % (kind, second, serial, exe, extra))


def call(serial, arch="c000003e", number=227, second=1700000000, enriched=""):
    return ("type=SYSCALL msg=audit(%d.123:%d): arch=%s syscall=%d success=yes exit=0 a0=0 "
            "comm=\"x\" exe=\"/opt/secret-tool\" key=\"secret-key\"%s\n"
            % (second, serial, arch, number, enriched))


def parsed(*datas, **more):
    """logwindow.read over whole files, newest first."""
    files = []
    for data in datas:
        data = data if isinstance(data, bytes) else data.encode("utf-8")
        files.append({"name": b"audit.log", "head": None, "tail": {
            "acquisition_outcome": frame.READ_OK, "content": data,
            "lstat": {"mode": 0o100600, "uid": 0, "gid": 0, "size": len(data)}}})
    return logwindow.read(files, more.pop("clock", lambda: 0.0), **more)


def seen(found):
    return dict((c["event_class"].lower(), c["events"]) for c in found["event_classes"] if c["events"])


class Parser(unittest.TestCase):

    def test_programs_write_their_records_without_a_rule(self):
        found = parsed(user("USER_AUTH", 1, "/usr/sbin/sshd") + user("USER_LOGIN", 2, "/usr/sbin/sshd")
                       + user("USER_CMD", 3, "/usr/bin/sudo") + user("USER_START", 4, "/usr/bin/su")
                       + user("ADD_USER", 5, "/usr/sbin/useradd") + user("USER_ACCT", 6, "/usr/bin/x"))
        self.assertEqual(seen(found), {"authentication": 2, "ssh_session": 2, "privilege_use": 2,
                                       "account_change": 1})
        self.assertEqual((found["records"], found["unclassified_records"]), (6, 1))

    def test_kernel_records(self):
        found = parsed("type=CONFIG_CHANGE msg=audit(1700000000.001:1): op=set\n"
                       + call(2) + call(3, number=313) + call(4, "40000003", 25)
                       + call(5, "c00000b7", 105) + call(6, number=159) + call(7, number=59)
                       + "type=DAEMON_START msg=audit(1700000001.001:8): op=start\n")
        self.assertEqual(seen(found), {"audit_config_change": 1, "time_change": 2,
                                       "module_loading": 2, "daemon_state": 1})

    def test_a_module_record_of_an_unloading_call_is_not_a_loading(self):
        text = "type=KERN_MODULE msg=audit(1700000000.123:%d): name=\"m\"\n"
        self.assertEqual(seen(parsed(call(1, number=176) + text % 1)), {})
        self.assertEqual(seen(parsed(call(2, number=313) + text % 2)), {"module_loading": 1})

    def test_the_records_of_one_event_may_be_interleaved(self):
        text = "type=KERN_MODULE msg=audit(1700000000.123:%d): name=\"m\"\n"
        found = parsed(call(1, number=313) + call(2, number=313) + text % 1 + text % 2)
        self.assertEqual(seen(found), {"module_loading": 2})
        one = [c for c in found["event_classes"] if c["event_class"] == "MODULE_LOADING"][0]
        self.assertEqual(one["records"], 4)

    def test_the_enriched_format(self):
        found = parsed(user("USER_AUTH", 1, "/usr/sbin/sshd", extra="\x1dUID=\"root\" AUID=\"alice-example\"")
                       + call(2, "deadbeef", 1, enriched="\x1dARCH=other SYSCALL=clock_settime AUID=\"a\"")
                       + "node=node-example " + call(3))
        self.assertEqual(seen(found), {"authentication": 1, "ssh_session": 1, "time_change": 2})
        self.assertEqual(found["node_count"], 1)

    def test_malformed_truncated_long_and_undecodable_lines(self):
        long_ = user("USER_AUTH", 3, "/usr/sbin/sshd", extra=" " + "x" * 40000)
        found = parsed(b"garbage\n\x00\x00\x00\ntype=USER_AUTH msg=audit(bad): x\n"
                       + long_.encode() + b"type=USER_LOGIN msg=audit(1700000000.123:4): \xff\xfe\n"
                       + b"type=USER_AUTH msg=audit(17000")
        self.assertEqual((found["malformed_lines"], found["overlong_lines"],
                          found["undecodable_lines"], found["truncated_last_lines"],
                          found["records"]), (3, 1, 1, 1, 2))
        self.assertEqual(seen(found), {"authentication": 2, "ssh_session": 1})

    def test_an_empty_log(self):
        found = parsed("")
        self.assertEqual((found["records"], found["oldest_ms"], seen(found)), (0, None, {}))
        self.assertEqual(set(c["status"] for c in found["event_classes"]), {"NOT_OBSERVED"})

    def test_times_do_not_depend_on_the_order_of_lines(self):
        found = parsed(call(2, second=1700000500), call(1, second=1700000100))
        self.assertEqual((found["oldest_ms"], found["newest_ms"]), (1700000100123, 1700000500123))

    def test_bounds_on_lines_and_time(self):
        self.assertEqual(parsed(call(1) * 50, lines_limit=10)["stopped_by"], "LINES")
        ticks = iter([0.0] + [100.0] * 9)
        self.assertEqual(parsed(call(1) * 50, clock=lambda: next(ticks))["stopped_by"], "TIME")

    def test_nothing_of_a_record_is_in_the_result(self):
        found = parsed("node=node-example " + user("USER_AUTH", 1, "/opt/secret-tool") + call(2)
                       + "type=SECRETTYPE msg=audit(1700000000.1:1): x\n"
                       + "type=SECRETTYPE msg=audit(1700000000.123:1): x\n")
        self.assertEqual((found["records"], found["malformed_lines"]), (3, 1))
        for word in SECRETS:
            self.assertNotIn(word, json.dumps(found))


class Host(test_auditsys.Tree):

    def setUp(self):
        super().setUp()
        table = copy.deepcopy(contracts.CONTRACTS)
        table[OPERATION]["status"] = contracts.IMPLEMENTED
        self.contract = table[OPERATION]
        # The kernel queries of the probe are test_audit_probe's.
        for patch in (mock.patch.object(contracts, "CONTRACTS", table),
                      mock.patch.object(contracts, "probe_enabled", return_value=()),
                      mock.patch.object(contracts, "HOST_ROOT", self.root)):
            patch.start()
            self.addCleanup(patch.stop)

    def request(self, operation_id):
        if operation_id == DECLARED:                # admitted before the window; read as it is
            return perform.perform(operation_id)
        self.assertEqual(operation_id, OPERATION)
        return self.answer or perform.perform(operation_id)

    answer = None

    def log(self, name, text):
        self.make("%s/%s" % (LOG, name), text)
        return os.path.join(self.root, LOG, name)

    def window(self):
        res = perform.perform(OPERATION)
        self.assertEqual(res["status"], protocol.COMPLETED, res)
        return self.check(frame.decode(res["bytes"], 1 << 24, 200))

    def check(self, items):
        c = self.contract
        return frame.check_window(items, b"/var/log/audit", b"audit.log", c["max_files"],
                                  c["tail_bound_bytes"], c["head_bound_bytes"])

    def section(self, mac=lambda: False, **more):
        ev = acquire.collect(self.root, mac=mac, channel=self, **more)
        for record in ev["coverage"]:
            coverage.entry(record, audit.METHODS["auditsys"], coverage.MODE_CURRENT_IDENTITY)
        return ev


class Performer(Host):

    def test_only_the_fixed_names_are_read_newest_first(self):
        for name in ("audit.log", "audit.log.2", "audit.log.10", "audit.log.1"):
            self.log(name, call(1))
        for name in ("audit.log.3.gz", "audit.log.01", "audit.log.x", "other.log", "audit.logs"):
            self.log(name, "NEVER READ\n")
        found = self.window()
        self.assertEqual([f["name"] for f in found["files"]],
                         [b"audit.log", b"audit.log.1", b"audit.log.2", b"audit.log.10"])
        self.assertNotIn(b"NEVER READ", perform.perform(OPERATION)["bytes"])

    def test_the_tail_budget_is_spent_from_the_newest_file(self):
        self.contract.update(tail_bound_bytes=15, head_bound_bytes=4)
        self.log("audit.log", "0123456789")
        self.log("audit.log.1", "abcdefghij")
        self.log("audit.log.2", "ABCDEFGHIJ")
        got = [(f["tail"]["content"], f["head"] and f["head"]["content"])
               for f in self.window()["files"]]
        self.assertEqual(got, [(b"0123456789", None), (b"fghij", b"abcd"), (b"", b"ABCD")])

    def test_no_link_and_no_special_file_is_opened(self):
        self.log("elsewhere", "OUTSIDE\n")
        os.symlink("elsewhere", os.path.join(self.root, LOG, "audit.log"))
        os.mkfifo(os.path.join(self.root, LOG, "audit.log.1"))
        self.assertEqual([f["tail"]["acquisition_outcome"] for f in self.window()["files"]],
                         [frame.SYMLINK, frame.NON_REGULAR])
        base = os.path.join(self.root, LOG)
        os.rename(base, base + ".moved")
        os.symlink(base + ".moved", base)
        found = self.window()
        self.assertEqual((found["listing"]["acquisition_outcome"], found["files"]),
                         (frame.SYMLINK, []))

    def test_a_rotation_while_opening_is_noticed_and_repeated(self):
        path = self.log("audit.log", "old\n")
        real, done = perform._open_member, []

        def rotate(name, dir_fd):
            out = real(name, dir_fd)
            if not done:
                done.append(1)
                os.rename(path, path + ".1")
                self.log("audit.log", "new\n")
            return out
        with mock.patch.object(perform, "_open_member", rotate):
            found = self.window()
        self.assertEqual([f["tail"]["content"] for f in found["files"]], [b"new\n", b"old\n"])

    def test_a_directory_that_never_rests_is_a_failure(self):
        path = self.log("audit.log", "x\n")
        real = perform._open_member

        def always(name, dir_fd):
            out = real(name, dir_fd)
            os.rename(path, path + ".keep")
            with open(path, "w") as fh:
                fh.write("y\n")
            return out
        with mock.patch.object(perform, "_open_member", always):
            res = perform.perform(OPERATION)
        self.assertEqual((res["status"], res["stderr_bytes"]),
                         (protocol.FAILED, b"CHANGED_DURING_READ"))

    def test_growth_is_left_out_and_shrinking_is_said(self):
        path = self.log("audit.log", "0123456789")
        real = perform._window_items
        for change, outcome, content in (("grow", frame.READ_OK, b"0123456789"),
                                         ("shrink", frame.IO_ERROR, None)):
            def later(opened, contract, deadline, how=change):
                with open(path, "r+") as fh:
                    if how == "grow":
                        fh.seek(0, 2)
                        fh.write("MORE")
                    else:
                        fh.truncate(3)
                return real(opened, contract, deadline)
            with mock.patch.object(perform, "_window_items", later):
                tail = self.window()["files"][0]["tail"]
            self.assertEqual(tail["acquisition_outcome"], outcome)
            if content is not None:
                self.assertEqual(tail["content"], content)
            self.log("audit.log", "0123456789")

    def test_bounds(self):
        self.log("audit.log", call(1))
        self.contract["max_entries"] = 0
        self.assertEqual(perform.perform(OPERATION)["status"], protocol.TRUNCATED)
        self.contract.update(max_entries=1024, timeout_seconds=-1)
        res = perform.perform(OPERATION)
        self.assertEqual((res["status"], res["stderr_bytes"]), (protocol.FAILED, b"TIMEOUT"))

    def test_a_frame_of_another_shape_is_refused(self):
        self.contract.update(tail_bound_bytes=5, head_bound_bytes=2)
        self.log("audit.log", "0123456789")
        self.log("audit.log.1", "abc")
        items = frame.decode(perform.perform(OPERATION)["bytes"], 1 << 24, 200)
        self.assertEqual(len(items), 5)
        self.check(items)
        for changed in (items[1:], items[:-1], items[:2] + items[3:], items + [items[-1]],
                        [items[0]] + items[3:] + items[1:3], []):
            with self.assertRaises(frame.FrameError):
                self.check(changed)

    def test_no_descriptor_is_left_open(self):
        self.log("audit.log", call(1))
        before = len(os.listdir("/proc/self/fd"))
        self.window()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class Levels(Host):

    def test_a_window_is_counts_and_times_only(self):
        self.configured()
        self.log("audit.log", user("USER_AUTH", 1, "/opt/secret-tool"))
        ev = self.section()
        self.assertEqual(ev["levels"]["observed"], {"collection_status": "COLLECTED",
                                                    "reason": None})
        content = ev["log_window"]["content"]
        self.assertEqual((content["records"], content["files"][0]["extent"]), (1, "WHOLE"))
        for word in SECRETS:
            self.assertNotIn(word, json.dumps(ev))
        self.assertIn("bounded window", ev["limitation"])
        self.assertEqual([c.get("operation_id") for c in ev["coverage"]
                          if c["source"] == "audit log window"], [OPERATION])

    def test_what_was_not_read_is_never_not_observed(self):
        self.configured()
        ev = self.section()
        self.assertEqual(ev["levels"]["observed"]["collection_status"], "NOT_TESTED")
        self.assertTrue(ev["levels"]["observed"]["reason"].startswith("SOURCE_ABSENT: "))
        self.assertIsNone(ev["log_window"]["content"])
        os.makedirs(os.path.join(self.root, LOG))
        ev = self.section()
        self.assertIn("no numbered log file", ev["levels"]["observed"]["reason"])

    @NOT_ROOT
    def test_a_refusal(self):
        self.configured()
        path = self.log("audit.log", call(1))
        self.log("audit.log.1", call(2))
        os.chmod(path, 0)
        ev = self.section()
        self.assertEqual(ev["levels"]["observed"]["collection_status"], "PARTIAL")
        self.assertIn("PERMISSION_DENIED", ev["levels"]["observed"]["reason"])
        self.assertIn("POSSIBLE_MAC_DENIAL",
                      self.section(mac=lambda: True)["levels"]["observed"]["reason"])
        os.chmod(os.path.join(self.root, LOG), 0)
        try:
            ev = self.section()
        finally:
            os.chmod(os.path.join(self.root, LOG), 0o700)
        self.assertEqual(ev["levels"]["observed"]["collection_status"], "NOT_TESTED")

    def test_gaps_are_named(self):
        self.configured()
        self.make("etc/audit/auditd.conf", "log_file = /srv/audit/a.log\n")
        self.log("audit.log", call(1))
        self.log("audit.log.1.gz", "x")
        level = self.section()["levels"]["observed"]
        self.assertEqual(level["collection_status"], "PARTIAL")
        for code in ("ROTATED_FORMAT_NOT_READ", "LOG_LOCATION_NOT_FIXED_TARGET"):
            self.assertIn(code, level["reason"])
        self.assertNotIn("/srv/audit", level["reason"])

    def test_a_failure_says_nothing_that_was_read(self):
        self.configured()
        self.log("audit.log", call(1))
        with mock.patch.object(logwindow, "read", side_effect=ValueError("alice-example")):
            level = self.section()["levels"]["observed"]
        self.assertEqual(level["collection_status"], "ERROR")
        self.assertIn("PARSER_FAILED", level["reason"])
        self.assertNotIn("alice", level["reason"])

        def answer(status, data=b"", stderr=None):
            return protocol.result(OPERATION, status, data, stderr)
        for given, status, code in (
                (answer(protocol.REFUSED, stderr=b"NOT_ENABLED"), "NOT_TESTED",
                 "SUPERVISOR_REFUSED"),
                (answer(protocol.TRUNCATED), "NOT_TESTED", "BOUND_EXCEEDED"),
                (answer(protocol.FAILED, stderr=b"CHANGED_DURING_READ"), "ERROR",
                 "SUPERVISOR_FAILED"),
                (answer(protocol.COMPLETED, b"alice-example"), "ERROR",
                 "SUPERVISOR_FRAME_INVALID")):
            self.answer = given
            level = self.section()["levels"]["observed"]
            self.assertEqual(level["collection_status"], status)
            self.assertTrue(level["reason"].startswith(code + ": "), level["reason"])
            self.assertNotIn("alice", level["reason"])

    def test_health_is_complete_only_with_every_part(self):
        self.configured()
        self.log("audit.log", call(1))
        runner = lambda argv: hostio.Outcome(value="LoadState=loaded\nActiveState=active\n"
                                                   "SubState=running\nUnitFileState=enabled\n")
        ev = self.section(runner=runner, kernel=kernel_.given())
        self.assertEqual(ev["levels"]["health"], {"collection_status": "COLLECTED",
                                                  "reason": None})
        self.assertGreater(ev["log_space"]["total_bytes"], 0)
        health = self.section(runner=runner)["levels"]["health"]
        self.assertEqual(health["collection_status"], "PARTIAL")
        self.assertIn("loss and backlog", health["reason"])

    def test_the_section_says_a_level_is_missing_only_when_one_is(self):
        """v0.9: a section with every level COLLECTED still said LEVEL_NOT_COLLECTED."""
        self.configured()
        self.log("audit.log", call(1))
        runner = lambda argv: hostio.Outcome(value="LoadState=loaded\nActiveState=active\n"
                                                   "SubState=running\nUnitFileState=enabled\n")
        ev = self.section(runner=runner, kernel=kernel_.given())
        self.assertEqual(set(lv["collection_status"] for lv in ev["levels"].values()),
                         {"COLLECTED"})
        self.assertEqual((ev["collection_status"], ev["reason"]), ("COLLECTED", None))
        ev = self.section(kernel=kernel_.given())
        self.assertIn("fully collected: HEALTH ", ev["reason"])
        with mock.patch.object(acquire, "_declared_status",
                               return_value=("PARTIAL", "PERMISSION_DENIED: one file.")):
            ev = self.section(runner=runner, kernel=kernel_.given())
        self.assertEqual(ev["collection_status"], "PARTIAL")
        self.assertEqual(ev["reason"], "PERMISSION_DENIED: one file; LEVEL_NOT_COLLECTED: the "
                         "declared configuration is at level PARTIAL; every other level was "
                         "collected.")

    def test_every_new_evidence_key_has_a_class_and_none_is_compared(self):
        self.configured()
        ev = self.section()
        self.assertEqual(set(ev) - set(k for k, _p in model.LISTS) - set(model.OUTSIDE), set())
        for key in ("log_window", "log_space", "journal"):
            self.assertEqual(model.OUTSIDE[key], model.OBSERVATION)


class FreeSpace(test_auditsys.Tree):

    def test_a_link_and_an_absent_directory(self):
        path = os.path.join(self.root, "d")
        self.assertIn("SOURCE_ABSENT", observe.free_space(True, path)["reason"])
        os.symlink(self.root, path)
        self.assertEqual(observe.free_space(True, path)["status"], "NOT_TESTED")
        self.assertEqual(observe.free_space(False, self.root)["status"], "NOT_TESTED")
        self.assertEqual(observe.free_space(True, self.root)["status"], "COLLECTED")


class Admission(test_auditsys.Tree):

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(contracts, "probe_enabled", return_value=())
        patch.start()                   # the kernel queries of the probe are test_audit_probe's
        self.addCleanup(patch.stop)

    def withdrawn(self):
        """The same package with the operation PLANNED: the gate must still hold it closed."""
        table = copy.deepcopy(contracts.CONTRACTS)
        table[OPERATION]["status"] = contracts.PLANNED
        return mock.patch.object(contracts, "CONTRACTS", table)

    def test_it_is_admitted_with_its_fixed_target(self):
        contract = contracts.CONTRACTS[OPERATION]
        self.assertEqual((contract["status"], contract["fixed_executable"], contract["directory"],
                          contract["base_name"]),
                         ("IMPLEMENTED", None, "/var/log/audit", "audit.log"))

    def test_a_planned_operation_is_refused(self):
        with self.withdrawn(), mock.patch.object(perform, "read_log_window",
                                                 side_effect=AssertionError("performed")):
            res = perform.perform(OPERATION)
        self.assertEqual((res["status"], res["stderr_bytes"]), (protocol.REFUSED, b"NOT_ENABLED"))

    def test_a_full_audit_asks_only_while_it_is_admitted(self):
        self.configured()
        asked = []

        def request(operation_id):
            asked.append(operation_id)
            return protocol.result(operation_id, protocol.REFUSED, stderr=b"NOT_ENABLED")
        channel = mock.Mock(request=request)
        ev = acquire.collect(self.root, mac=lambda: False, channel=channel)
        self.assertEqual(asked, [DECLARED, OPERATION])
        self.assertTrue(ev["log_window"]["asked"])
        self.assertIn("SUPERVISOR_REFUSED", ev["levels"]["observed"]["reason"])
        del asked[:]
        with self.withdrawn():
            ev = acquire.collect(self.root, mac=lambda: False, channel=channel)
        self.assertEqual(asked, [DECLARED])
        self.assertFalse(ev["log_window"]["asked"])
        self.assertTrue(ev["levels"]["observed"]["reason"].startswith("LEVEL_NOT_COLLECTED: "))

    def test_the_standard_audit_never_asks(self):
        self.configured()
        self.make(LOG + "/audit.log", call(1))
        ev = self.collect()
        self.assertIsNone(ev["log_window"]["content"])
        self.assertIn("only a Full Audit", ev["levels"]["observed"]["reason"])


class Journal(test_auditsys.Tree):

    def state(self):
        return self.collect()["journal"]

    def test_defaults_and_the_directory(self):
        self.assertEqual(self.state()["persistence"], journal.VOLATILE)
        self.make("var/log/journal/0123456789abcdef0123456789abcdef/system.journal", "x")
        state = self.state()
        self.assertEqual((state["persistence"], state["collection_status"]),
                         (journal.PERSISTENT, "COLLECTED"))
        self.assertNotIn("0123456789abcdef", json.dumps(self.collect()))

    def test_drop_ins_apply_by_name_and_the_first_directory_wins(self):
        self.make("etc/systemd/journald.conf", "[Journal]\nStorage=persistent\n")
        self.make("usr/lib/systemd/journald.conf.d/20-a.conf", "[Journal]\nStorage=none\n")
        self.assertEqual(self.state()["persistence"], journal.NOT_STORED)
        self.make("etc/systemd/journald.conf.d/20-a.conf", "[Journal]\nStorage=volatile\n")
        self.assertEqual(self.state()["persistence"], journal.VOLATILE)
        self.make("etc/systemd/journald.conf.d/90-z.conf", "[Journal]\nStorage=\n[Other]\nStorage=none\n")
        self.assertIn("auto applies", self.state()["basis"])

    def test_a_masked_drop_in_and_a_bad_file(self):
        self.make("usr/lib/systemd/journald.conf.d/20-a.conf", "[Journal]\nStorage=none\n")
        os.makedirs(os.path.join(self.root, "etc/systemd/journald.conf.d"))
        path = os.path.join(self.root, "etc/systemd/journald.conf.d/20-a.conf")
        os.symlink("/dev/null", path)
        self.assertEqual(self.state()["persistence"], journal.VOLATILE)
        os.unlink(path)
        os.symlink("elsewhere", path)
        state = self.state()
        self.assertEqual((state["persistence"], state["collection_status"]),
                         (journal.NOT_ESTABLISHED, "PARTIAL"))
        self.assertEqual(journal.parse("no section=1\n[Journal]\nbroken\n"), ([], 2))
        self.assertEqual(journal.persistence({"Storage": "odd"}, True, True)[0],
                         journal.NOT_ESTABLISHED)

    @NOT_ROOT
    def test_a_file_that_is_refused(self):
        self.make("etc/systemd/journald.conf", "[Journal]\nStorage=none\n")
        os.chmod(os.path.join(self.root, "etc/systemd/journald.conf"), 0)
        self.assertEqual(self.state()["persistence"], journal.NOT_ESTABLISHED)


if __name__ == "__main__":
    unittest.main(verbosity=0)
