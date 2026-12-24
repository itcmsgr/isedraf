# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The audit-control probe - constant unit, every failure, hand-over, main unit untouched.
# Implements: D-135, D-137, AUTH-003, AUTH-006, AUTH-014, AUTH-017, AUTH-028, PRIV-021
#
# Fakes only: systemd-run is a script that records its arguments and plays a part, the two
# executables are empty files, and /run is a temporary directory. No unit is started, no audit
# tool is run and this machine's /run is never opened. A test that needs a query admitted or
# closed replaces its status for the duration of the test.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""D-135: the isolated audit-control probe."""
import ast
import copy
import json
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "lib")
sys.path.insert(0, LIB)
sys.path.insert(0, os.path.join(HERE, "..", "scripts", "ci"))
sys.path.insert(0, HERE)

from isedraf import audit, coverage, fixedop                              # noqa: E402
from isedraf.auditsys import acquire, model                               # noqa: E402
from isedraf.launcher import outer, probe, unit                           # noqa: E402
from isedraf.report import sections                                       # noqa: E402
from isedraf.supervisor import contracts, perform, protocol, serve        # noqa: E402
import check_privileged_operations as gate                                # noqa: E402
import test_auditsys                                                      # noqa: E402
from test_auditsys_kernel import LISTING, STATUS                          # noqa: E402

RUN_ID = "RUN-20261222T000000Z-" + "a" * 16
STATUS_OP, RULES_OP = "read_audit_kernel_status_v1", "read_audit_kernel_rules_v1"

PROBE_PROPERTIES = [
    "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes", "ProtectControlGroups=yes", "ProtectClock=yes",
    "CapabilityBoundingSet=CAP_AUDIT_CONTROL", "AmbientCapabilities=", "NoNewPrivileges=yes",
    "SystemCallFilter=~@mount @module @reboot @swap @raw-io @clock @cpu-emulation @obsolete",
    "RestrictAddressFamilies=AF_NETLINK", "IPAddressDeny=any", "WorkingDirectory=/",
    "UnsetEnvironment=LANG LANGUAGE HOME USER LOGNAME SHELL INVOCATION_ID JOURNAL_STREAM "
    "SYSTEMD_EXEC_PID MEMORY_PRESSURE_WATCH MEMORY_PRESSURE_WRITE",
    "UMask=0077", "RuntimeMaxSec=20", "TimeoutStopSec=5", "KillSignal=SIGUSR2"]
# The audit unit as it was before the probe existed, written out: D-135 item 4.
MAIN_PROPERTIES = [
    "ProtectSystem=strict", "ProtectHome=read-only", "ReadWritePaths=-/var/lib/isedraf",
    "PrivateTmp=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
    "ProtectControlGroups=yes", "ProtectClock=yes",
    "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SETGID CAP_SETPCAP CAP_SETUID",
    "AmbientCapabilities=",
    "SystemCallFilter=~@mount @module @reboot @swap @raw-io @clock @cpu-emulation @obsolete",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK", "IPAddressDeny=any", "UMask=0077",
    "RuntimeMaxSec=900", "KillSignal=SIGUSR2"]

FAKE = r'''#!%(python)s
import os, sys, time
with open(%(log)r, "a") as fh:
    fh.write("\x1f".join(sys.argv[1:]) + "\n")
query = sys.argv[-1]
mode = open(%(mode)r).read()
if mode == "slow":
    time.sleep(60)
if mode == "flood":
    while True:
        os.write(1, b"x" * 65536)
if mode.startswith("exit "):
    _, code, text = mode.split(" ", 2)
    sys.stderr.write(text + "\n")
    sys.exit(int(code))
if mode == "killed":
    os.kill(os.getpid(), 9)
if mode == "environment":
    sys.stdout.write(repr((sorted(os.environ), os.getcwd(), sys.stdin.read())))
    sys.exit(0)
sys.stdout.write(open(%(texts)r + query).read())
'''


def command(properties, unit_name, tail):
    argv = ["/usr/bin/systemd-run", "--wait", "--pipe", "--quiet", "--collect",
            "--unit=" + unit_name]
    for prop in properties:
        argv += ["--property", prop]
    return argv + ["--setenv", "LC_ALL=C", "--setenv",
                   "PATH=/usr/sbin:/usr/bin:/sbin:/bin"] + tail


def admitted(*operations):
    """Exactly these queries are admitted; every other one is PLANNED."""
    table = copy.deepcopy(contracts.PROBE_CONTRACTS)
    for operation_id, contract in table.items():
        contract["status"] = (contracts.IMPLEMENTED if operation_id in operations
                              else contracts.PLANNED)
    return mock.patch.object(contracts, "PROBE_CONTRACTS", table)


class TheUnitIsConstant(unittest.TestCase):

    def test_the_exact_command_of_each_query(self):
        for operation_id, name, option in (
                (STATUS_OP, "isedraf-audit-control-status-", "-s"),
                (RULES_OP, "isedraf-audit-control-rules-", "-l")):
            self.assertEqual(
                probe.unit_argv(operation_id, RUN_ID),
                command(PROBE_PROPERTIES, name + RUN_ID,
                        ["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all",
                         "--no-new-privs", "/usr/sbin/auditctl", option]))

    def test_the_audit_unit_is_what_it_was(self):
        self.assertEqual(outer.unit_argv(RUN_ID),
                         command(MAIN_PROPERTIES, "isedraf-audit-" + RUN_ID,
                                 ["/usr/bin/python3", "-IB", "-c", outer.UNIT_ENTRY, RUN_ID]))
        for argv in (outer.unit_argv(RUN_ID), outer.report_unit_argv(RUN_ID, "json"),
                     outer.evaluate_unit_argv(RUN_ID), outer.baseline_unit_argv(RUN_ID),
                     outer.list_unit_argv(RUN_ID, "all")):
            self.assertNotIn("AUDIT_CONTROL", " ".join(argv))

    def test_near_misses_are_refused(self):
        for operation_id in ("read_audit_kernel_status_v2", "read_audit_kernel_status", "-s",
                             "auditctl -s", "read_audit_declared_config_v1", "", None):
            with self.assertRaises(ValueError):
                probe.unit_argv(operation_id, RUN_ID)
        for run_id in ("../../etc", "RUN-x", "SDS-20261222T000000Z-" + "a" * 16, "", None):
            for call in (lambda r: probe.unit_argv(STATUS_OP, r), probe.discard,
                         lambda r: probe.deliver(r, [])):
                with self.assertRaises(ValueError):
                    call(run_id)

    def test_each_probe_unit_has_its_fixed_stop(self):
        self.assertEqual(sorted(probe.PREFIXES.values()), sorted(outer.PROBE_PREFIXES))
        for prefix in outer.PROBE_PREFIXES:
            self.assertEqual(outer.stop_argv(RUN_ID, prefix)[-1], prefix + RUN_ID + ".service")

    def test_no_other_audit_tool_argument_exists_in_the_package(self):
        """Every string of the runtime that names the tool as a command, and every argument
        vector it is given."""
        self.assertEqual(sorted((c["fixed_executable"], c["fixed_argv"])
                                for c in contracts.PROBE_CONTRACTS.values()),
                         [("/usr/sbin/auditctl", ["-l"]), ("/usr/sbin/auditctl", ["-s"])])
        naming = []
        for folder in ("launcher", "supervisor"):
            for name in sorted(os.listdir(os.path.join(LIB, "isedraf", folder))):
                if not name.endswith(".py"):
                    continue
                with open(os.path.join(LIB, "isedraf", folder, name), encoding="utf-8") as fh:
                    tree = ast.parse(fh.read())
                naming += [(folder + "/" + name, n.value) for n in ast.walk(tree)
                           if isinstance(n, ast.Constant) and isinstance(n.value, str)
                           and n.value.endswith("auditctl")]
        self.assertEqual(naming, [("supervisor/contracts.py", "/usr/sbin/auditctl")])


class Admission(unittest.TestCase):
    """While a query is PLANNED nothing starts, nothing is opened, nothing is requested."""

    def test_the_registry_and_the_code_agree_on_what_is_admitted(self):
        registry = gate.json.loads(gate.REGISTRY.read_text(encoding="utf-8"))
        self.assertEqual(gate.check_probe(registry, contracts.PROBE_CONTRACTS,
                                          contracts.CONTRACTS, probe.PROPERTIES), [])
        self.assertEqual(contracts.probe_enabled(), (RULES_OP, STATUS_OP))
        with admitted():
            self.assertEqual(contracts.probe_enabled(), ())

    def test_the_gate_refuses_a_changed_query_or_unit(self):
        registry = gate.json.loads(gate.REGISTRY.read_text(encoding="utf-8"))

        def problems(change=None, properties=probe.PROPERTIES, supervised=None):
            code = copy.deepcopy(contracts.PROBE_CONTRACTS)
            if change:
                change(code)
            return gate.check_probe(registry, code, supervised or contracts.CONTRACTS,
                                    properties)
        for change in (lambda c: c[STATUS_OP].update(fixed_argv=["-e", "0"]),
                       lambda c: c[STATUS_OP].update(fixed_argv=["-s", "-l"]),
                       lambda c: c[RULES_OP].update(fixed_executable="/sbin/auditctl"),
                       lambda c: c[RULES_OP].update(status="PLANNED"),
                       lambda c: c[RULES_OP].update(output_bound_bytes=1),
                       lambda c: c.update(read_audit_kernel_all_v1=c[RULES_OP]),
                       lambda c: c.pop(RULES_OP)):
            self.assertTrue(problems(change))
        self.assertTrue(problems(supervised={STATUS_OP: {}}))
        for old, new in (("CapabilityBoundingSet=CAP_AUDIT_CONTROL",
                          "CapabilityBoundingSet=CAP_AUDIT_CONTROL CAP_SETPCAP"),
                         ("AmbientCapabilities=", "AmbientCapabilities=CAP_AUDIT_CONTROL"),
                         ("NoNewPrivileges=yes", "NoNewPrivileges=no")):
            changed = tuple(new if p == old else p for p in probe.PROPERTIES)
            self.assertTrue(problems(properties=changed), new)

    def test_the_gate_admits_the_capability_name_in_one_place(self):
        """AUTH-028 as amended: the probe's own property, that exact text, that one file."""
        vocab = gate.vocabulary()
        self.assertIn("CAP_AUDIT_CONTROL", vocab["capability_excluded"])
        self.assertEqual(gate.check_capabilities(vocab, gate.LAUNCHER), [])
        base = tempfile.mkdtemp(prefix="isedraf-gate-")
        self.addCleanup(shutil.rmtree, base, True)
        for name, text in (("outer.py", "CapabilityBoundingSet=CAP_AUDIT_CONTROL"),
                           ("probe.py", "CapabilityBoundingSet=CAP_AUDIT_CONTROL CAP_SETUID"),
                           ("probe.py", "AmbientCapabilities=CAP_AUDIT_CONTROL"),
                           ("sub/probe.py", "CapabilityBoundingSet=CAP_AUDIT_CONTROL")):
            launcher = pathlib.Path(tempfile.mkdtemp(dir=base))
            (launcher / name).parent.mkdir(exist_ok=True)
            (launcher / name).write_text("X = %r\n" % text, encoding="utf-8")
            with mock.patch.object(gate, "ROOT", launcher):
                self.assertEqual(len([p for p in gate.check_capabilities(vocab, launcher)
                                      if "names CAP_AUDIT_CONTROL" in p]), 1, (name, text))

    def test_a_full_audit_starts_no_probe_while_none_is_admitted(self):
        with admitted(), mock.patch.object(outer, "relay", return_value=0) as relay, \
                mock.patch.object(probe, "before", side_effect=AssertionError("started")), \
                mock.patch.object(probe, "discard", side_effect=AssertionError("opened")):
            self.assertEqual(outer._audit(RUN_ID), 0)
        self.assertEqual(relay.call_args[0][0], outer.unit_argv(RUN_ID))

    def test_the_main_unit_opens_no_file(self):
        with admitted(), mock.patch.object(probe.os, "open",
                                           side_effect=AssertionError("opened")):
            self.assertEqual(probe.receive(RUN_ID), {})

    def test_the_supervisor_has_no_performer_for_them_admitted_or_not(self):
        for patch in (admitted(), admitted(STATUS_OP, RULES_OP)):
            with patch, mock.patch.object(perform.subprocess, "Popen",
                                          side_effect=AssertionError("ran")):
                for operation_id in (STATUS_OP, RULES_OP):
                    res = perform.perform(operation_id)
                    self.assertEqual((res["status"], res["stderr_bytes"]),
                                     (protocol.REFUSED, b"UNKNOWN_OPERATION"))


class Fake(unittest.TestCase):

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="isedraf-probe-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.run_directory = self.path("run")
        os.mkdir(self.run_directory, 0o755)
        os.chmod(self.run_directory, 0o755)
        self.write("text-s", STATUS)
        self.write("text-l", LISTING)
        self.mode("answer")
        self.write("systemd-run", FAKE % {
            "python": sys.executable, "log": self.path("log"), "mode": self.path("mode"),
            "texts": self.path("text")}, 0o755)
        for name in ("auditctl", "setpriv"):
            self.write(name, "", 0o755)
        table = copy.deepcopy(contracts.PROBE_CONTRACTS)
        for contract in table.values():
            contract["status"] = contracts.IMPLEMENTED
            contract["fixed_executable"] = self.path("auditctl")
        self.table = table
        self.stops = []
        # The declared configuration operation is admitted; it reads no file of this machine.
        for patch in (mock.patch.object(contracts, "HOST_ROOT", self.base),
                      mock.patch.object(contracts, "PROBE_CONTRACTS", table),
                      mock.patch.object(contracts, "EXECUTABLE_OWNER_UID", os.geteuid()),
                      mock.patch.object(probe, "OWNER_UID", os.geteuid()),
                      mock.patch.object(probe, "RUN_DIRECTORY", self.run_directory),
                      mock.patch.object(probe, "SETPRIV", self.path("setpriv")),
                      mock.patch.object(probe, "STOP_WAIT_SECONDS", 0.2),
                      mock.patch.object(outer, "SYSTEMD_RUN", self.path("systemd-run")),
                      mock.patch.object(outer, "stop_unit", self.stop)):
            patch.start()
            self.addCleanup(patch.stop)

    def path(self, name):
        return os.path.join(self.base, name)

    def write(self, name, text, mode=0o600):
        with open(self.path(name), "w") as fh:
            fh.write(text)
        os.chmod(self.path(name), mode)

    def mode(self, text):
        self.write("mode", text)

    def stop(self, run_id, prefix):
        self.stops.append(prefix + run_id)
        return True

    def handover(self):
        return os.path.join(self.run_directory, probe.HANDOVER_PREFIX + RUN_ID)

    def started(self):
        if not os.path.exists(self.path("log")):
            return []
        with open(self.path("log")) as fh:
            return [line.rstrip("\n").split("\x1f") for line in fh]

    def engine(self, held):
        """The section as the engine builds it, over a real channel to a real serve loop."""
        req_r, req_w = os.pipe()
        resp_r, resp_w = os.pipe()
        server = threading.Thread(target=serve.answer_requests,
                                  args=(req_r, resp_w, probe.held_first(held)))
        server.start()
        try:
            root = tempfile.mkdtemp(dir=self.base)
            ev = acquire.collect(root, mac=lambda: False, channel=fixedop.Channel(req_w, resp_r))
        finally:
            os.close(req_w)
            server.join()
            for fd in (req_r, resp_r, resp_w):
                os.close(fd)
        return ev

    def section(self, **contract):
        """The whole way: probe, hand-over, launcher, supervisor loop, collector."""
        for one in self.table.values():
            one.update(contract)
        self.assertIsNone(probe.before(RUN_ID))
        try:
            return self.engine(probe.receive(RUN_ID))
        finally:
            probe.discard(RUN_ID)
            self.assertEqual(os.listdir(self.run_directory), [])


class TheWholeWay(Fake):

    def test_the_raw_text_reaches_the_collector_and_says_how_it_was_acquired(self):
        ev = self.section()
        self.assertEqual(ev["levels"]["active"], {"collection_status": "COLLECTED",
                                                  "reason": None})
        self.assertEqual(ev["kernel_settings"][0]["enabled"], 1)
        self.assertEqual(len(ev["loaded_rules"]), len(LISTING.splitlines()))
        found = dict((c["source"], c) for c in ev["coverage"])
        for source, operation_id in (("kernel audit status", STATUS_OP),
                                     ("kernel audit rules", RULES_OP)):
            self.assertEqual((found[source]["acquisition_mode"], found[source]["operation_id"],
                              found[source]["status"]),
                             (coverage.MODE_SUPERVISOR_FIXED_OPERATION, operation_id,
                              "COLLECTED"))
            coverage.entry(found[source], audit.METHODS["auditsys"],
                           coverage.MODE_CURRENT_IDENTITY)

    def test_the_report_discloses_the_probe_and_the_single_reading(self):
        def said(ev):
            return dict(sections._auditsys(ev)).get("How the kernel was asked")
        ev = self.section()
        self.assertEqual(said(ev), model.KERNEL_ACQUISITION)
        for words in ("before the audit starts", "CAP_AUDIT_CONTROL", "permits changes too",
                      "a change during the run is not detected"):
            self.assertIn(words, said(ev))
        self.assertEqual(ev["limitation"], model.LIMITATION_WITH_KERNEL)
        self.mode("exit 1 Operation not permitted")
        refused = self.section()
        self.assertEqual(said(refused), model.KERNEL_ACQUISITION)
        self.assertEqual(refused["limitation"], model.LIMITATION)
        self.assertNotIn("CHANGED_DURING_RUN", json.dumps([ev, refused]))
        never = acquire.collect(tempfile.mkdtemp(dir=self.base), mac=lambda: False)
        self.assertIsNone(said(never))

    def test_one_admitted_query_does_not_speak_for_the_other(self):
        self.table[RULES_OP]["status"] = contracts.PLANNED
        ev = self.section()
        self.assertEqual(ev["kernel_sources"]["status"]["status"], "COLLECTED")
        self.assertEqual(ev["kernel_sources"]["rules"],
                         {"status": "NOT_TESTED", "reason": model.KERNEL_QUERY_NOT_ADMITTED})
        self.assertEqual(ev["levels"]["active"]["collection_status"], "PARTIAL")

    def test_each_query_is_started_once_with_exactly_its_command(self):
        self.section()
        self.assertEqual(self.started(), [probe.unit_argv(op, RUN_ID)[1:]
                                          for op in (RULES_OP, STATUS_OP)])
        self.assertEqual(self.stops, [])

    def test_the_text_is_handed_over_byte_for_byte_and_never_parsed_on_the_way(self):
        raw = b"\xff\x00 not a status\n" * 3
        with open(self.path("text-s"), "wb") as fh:
            fh.write(b"plain, and not an audit status\n")
        probe.before(RUN_ID)
        self.assertEqual(probe.receive(RUN_ID)[STATUS_OP]["bytes"],
                         b"plain, and not an audit status\n")
        probe.discard(RUN_ID)
        self.assertTrue(probe.deliver(RUN_ID, [
            protocol.result(RULES_OP, protocol.COMPLETED, raw, b"", 0),
            protocol.result(STATUS_OP, protocol.COMPLETED, raw, b"", 0)]))
        self.assertEqual(probe.receive(RUN_ID)[RULES_OP]["bytes"], raw)

    def test_only_an_admitted_query_runs_and_the_other_says_nothing_was_attempted(self):
        self.table[RULES_OP]["status"] = contracts.PLANNED
        ev = self.section()
        self.assertEqual([argv[-1] for argv in self.started()], ["-s"])
        self.assertEqual(ev["levels"]["active"]["collection_status"], "PARTIAL")
        self.assertEqual(ev["kernel_sources"]["rules"]["status"], "NOT_TESTED")

    def test_the_client_gets_the_fixed_environment_no_input_and_cwd_root(self):
        self.mode("environment")
        with mock.patch.dict(os.environ, {"LD_PRELOAD": "/x.so", "ISEDRAF_EVIL": "1"}):
            res = probe.query(STATUS_OP, RUN_ID)
        names, cwd, given = ast.literal_eval(res["bytes"].decode())
        self.assertEqual((set(names) - {"LC_CTYPE"}, cwd, given), ({"LC_ALL", "PATH"}, "/", ""))


class EveryFailure(Fake):
    """D-135 item 7: a reason, never a value, never an exception."""

    def check(self, status, code, **contract):
        ev = self.section(**contract)
        for name in ("status", "rules"):
            got = ev["kernel_sources"][name]
            self.assertEqual(got["status"], status, got)
            self.assertTrue(got["reason"].startswith(code + ": "), got["reason"])
        self.assertEqual(ev["levels"]["active"]["collection_status"], status)
        self.assertEqual((ev["kernel_settings"], ev["kernel_counters"], ev["loaded_rules"],
                          ev["loaded_comparison"]["result"]), ([], None, [], "NOT_TESTED"))
        for record in ev["coverage"]:
            coverage.entry(record, audit.METHODS["auditsys"], coverage.MODE_CURRENT_IDENTITY)
        return ev

    def test_a_missing_tool(self):
        os.unlink(self.path("auditctl"))
        self.check("NOT_TESTED", "TOOL_ABSENT")
        self.assertEqual(self.started(), [])

    def test_a_tool_another_account_could_change_is_not_run(self):
        os.chmod(self.path("auditctl"), 0o777)
        self.check("NOT_TESTED", "UNTRUSTED_EXECUTABLE")
        self.assertEqual(self.started(), [])

    def test_a_missing_reduction_tool_starts_nothing(self):
        os.unlink(self.path("setpriv"))
        self.check("ERROR", "PROBE_FAILED")
        self.assertEqual(self.started(), [])

    def test_a_refused_capability(self):
        for text in ("Error sending status request (Operation not permitted)",
                     "You must be root to run this program."):
            self.mode("exit 1 " + text)
            ev = self.check("NOT_TESTED", "CAPABILITY_DENIED")
            record = [c for c in ev["coverage"] if c["source"] == "kernel audit status"][0]
            self.assertEqual((record["access_outcome"], record["required_access"]),
                             ("PERMISSION_DENIED", "ACCESS_KERNEL_INTERFACE"))

    def test_a_refusal_under_an_enforcing_mac_is_a_possible_mac_denial(self):
        res = protocol.result(STATUS_OP, protocol.FAILED, stderr=b"Permission denied",
                              exit_code=1)
        status, outcome, reason = acquire._query_failure(res, "auditctl -s", lambda: True)
        self.assertEqual((status, outcome), ("NOT_TESTED", coverage.PERMISSION_DENIED))
        self.assertTrue(reason.startswith("POSSIBLE_MAC_DENIAL: "))

    def test_a_kernel_that_does_not_answer(self):
        self.mode("exit 1 Error - audit support not in kernel (Protocol not supported)")
        self.check("NOT_TESTED", "KERNEL_INTERFACE_UNAVAILABLE")

    def test_a_failed_tool_and_a_program_in_front_of_it(self):
        self.mode("exit 3 something else")
        self.check("ERROR", "TOOL_FAILED")
        for text in ("setpriv: apply capabilities: Operation not permitted",
                     "Failed to start transient service unit: Permission denied"):
            self.mode("exit 1 " + text)
            self.check("ERROR", "PROBE_FAILED")

    def test_a_probe_that_was_killed(self):
        self.mode("killed")
        self.check("ERROR", "TOOL_FAILED")

    def test_a_timeout_stops_the_unit(self):
        self.mode("slow")
        self.check("ERROR", "PROBE_FAILED", timeout_seconds=1)
        self.assertEqual(self.stops, [probe.PREFIXES[op] + RUN_ID
                                      for op in (RULES_OP, STATUS_OP)])

    def test_a_stop_that_systemd_refuses_still_ends(self):
        self.mode("slow")
        with mock.patch.object(outer, "stop_unit", return_value=False):
            self.check("ERROR", "PROBE_FAILED", timeout_seconds=1)

    def test_an_oversized_output(self):
        self.mode("flood")
        self.check("ERROR", "OUTPUT_TRUNCATED")
        self.assertEqual(len(self.stops), 2)

    def test_an_output_nobody_knows(self):
        self.write("text-s", "")
        self.write("text-l", "")
        ev = self.section()
        for name in ("status", "rules"):
            self.assertEqual(ev["kernel_sources"][name]["status"], "ERROR")

    def test_systemd_run_cannot_be_started(self):
        os.unlink(self.path("systemd-run"))
        self.check("ERROR", "PROBE_FAILED")

    def test_a_hand_over_that_could_not_be_written(self):
        os.chmod(self.run_directory, 0o775)
        self.assertIsNone(probe.before(RUN_ID))
        self.assertEqual(os.listdir(self.run_directory), [])
        os.chmod(self.run_directory, 0o755)
        ev = self.engine(probe.receive(RUN_ID))
        self.assertIn("HANDOVER_MISSING", ev["kernel_sources"]["status"]["reason"])
        self.assertEqual(ev["levels"]["active"]["collection_status"], "ERROR")

    def test_no_failure_makes_the_run_incomplete(self):
        self.mode("exit 1 Operation not permitted")
        ev = self.section()
        self.assertEqual(audit.completeness_status("auditsys", {
            "collection_status": ev["collection_status"], "evidence": ev}), "COLLECTED")


class HandOver(Fake):
    """D-137 items 2 to 4: relative to a checked descriptor, refused and never repaired."""

    def results(self):
        return [protocol.result(op, protocol.COMPLETED, b"text", b"", 0)
                for op in (RULES_OP, STATUS_OP)]

    def token(self):
        held = probe.receive(RUN_ID)
        self.assertEqual(sorted(held), [RULES_OP, STATUS_OP])
        self.assertEqual(set((r["status"], r["bytes"]) for r in held.values()),
                         {(protocol.FAILED, b"")})
        return held[STATUS_OP]["stderr_bytes"]

    def test_the_file_is_private_whatever_the_umask(self):
        for umask in (0, 0o777):
            previous = os.umask(umask)
            try:
                self.assertTrue(probe.deliver(RUN_ID, self.results()))
            finally:
                os.umask(previous)
            st = os.lstat(self.handover())
            self.assertEqual((stat.S_IMODE(st.st_mode), st.st_nlink), (0o600, 1))
            probe.discard(RUN_ID)

    def test_a_file_that_is_already_there_is_neither_used_nor_changed(self):
        target = self.path("target")
        self.write("target", "keep")
        for plant in (lambda p: os.symlink(target, p), lambda p: os.link(target, p)):
            plant(self.handover())
            self.assertFalse(probe.deliver(RUN_ID, self.results()))
            with open(target) as fh:
                self.assertEqual(fh.read(), "keep")
            self.assertTrue(os.path.lexists(self.handover()))
            os.unlink(self.handover())

    def test_an_unsafe_parent_is_refused_and_not_repaired(self):
        self.assertTrue(probe.deliver(RUN_ID, self.results()))
        for mode in (0o775, 0o757, 0o1777):
            os.chmod(self.run_directory, mode)
            self.assertFalse(probe.deliver(RUN_ID, self.results()))
            self.assertEqual(self.token(), b"HANDOVER_PARENT_UNSAFE")
            self.assertEqual(stat.S_IMODE(os.stat(self.run_directory).st_mode), mode)
        os.chmod(self.run_directory, 0o755)
        with mock.patch.object(probe, "OWNER_UID", os.geteuid() + 1):
            self.assertFalse(probe.deliver(RUN_ID, self.results()))
        with mock.patch.object(probe.os, "listxattr",
                               return_value=["system.posix_acl_access"]):
            self.assertFalse(probe.deliver(RUN_ID, self.results()))
            self.assertEqual(self.token(), b"HANDOVER_PARENT_HAS_ACL")
        real = self.path("real")
        os.rename(self.run_directory, real)
        os.symlink(real, self.run_directory)
        self.assertFalse(probe.deliver(RUN_ID, self.results()))
        self.assertTrue(self.token().startswith(b"HANDOVER_UNREADABLE"))

    def test_a_file_that_is_not_the_launchers_is_refused(self):
        def make():
            self.assertTrue(probe.deliver(RUN_ID, self.results()))

        def linked():
            make()
            os.link(self.handover(), self.path("second"))

        def opened():
            make()
            os.chmod(self.handover(), 0o640)

        def pipe():
            os.mkfifo(self.handover(), 0o600)
        for prepare in (linked, opened, pipe):
            prepare()
            self.assertEqual(self.token(), b"HANDOVER_UNSAFE", prepare.__name__)
            os.unlink(self.handover())
        os.symlink(self.path("second"), self.handover())
        self.assertTrue(self.token().startswith(b"HANDOVER_UNREADABLE"))

    def test_anything_but_the_exact_results_is_invalid(self):
        good = [protocol.encode_response(r) for r in self.results()]
        for data in (b"", good[0], b"".join(good) + b"\0", b"".join(reversed(good)),
                     b"".join(good)[:-1], b"\xff" * 64):
            with open(self.handover(), "wb") as fh:
                fh.write(data)
            os.chmod(self.handover(), 0o600)
            self.assertEqual(self.token(), b"HANDOVER_INVALID", data)
            os.unlink(self.handover())
        self.assertEqual(self.token(), b"HANDOVER_MISSING")

    def test_a_full_disk_leaves_no_file(self):
        with mock.patch.object(probe.os, "write", side_effect=OSError(28, "ENOSPC")):
            self.assertFalse(probe.deliver(RUN_ID, self.results()))
        self.assertEqual(os.listdir(self.run_directory), [])


class TheOuterEntry(Fake):

    def test_the_probe_runs_before_the_unchanged_unit_and_its_file_goes_after_it(self):
        seen = []

        def relay(argv, env, out_fd, err_fd, stop=None):
            seen.append((argv, env, os.path.exists(self.handover()), len(self.started())))
            return 2
        with mock.patch.object(outer, "relay", relay):
            self.assertEqual(outer._audit(RUN_ID), 2)
        self.assertEqual(seen, [(outer.unit_argv(RUN_ID), outer.EXEC_ENVIRONMENT, True, 2)])
        self.assertEqual(os.listdir(self.run_directory), [])

    def test_the_audits_exit_code_is_the_audits_whatever_the_probe_did(self):
        for mode in ("answer", "exit 1 Operation not permitted", "killed"):
            self.mode(mode)
            for code in (0, 2, 64, 66):
                with mock.patch.object(outer, "relay", return_value=code):
                    self.assertEqual(outer._audit(RUN_ID), code)

    def test_the_file_is_removed_when_the_relay_raises(self):
        with mock.patch.object(outer, "relay", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                outer._audit(RUN_ID)
        self.assertEqual(os.listdir(self.run_directory), [])

    def test_a_stop_during_the_probe_stops_it_and_starts_no_audit(self):
        self.mode("slow")
        before = [signal.getsignal(s) for s in outer.STOP_SIGNALS]
        for signum in (signal.SIGTERM, signal.SIGINT):
            del self.stops[:]
            timer = threading.Timer(0.5, os.kill, (os.getpid(), signum))
            timer.start()
            with mock.patch.object(outer, "relay", side_effect=AssertionError("started")), \
                    mock.patch.object(outer, "_write_all") as said:
                self.assertEqual(outer._audit(RUN_ID), 128 + signum)
            timer.join()
            self.assertIn(b"nothing was committed", said.call_args[0][1])
            self.assertEqual(len(self.stops), 1)            # the second query never started
        self.assertEqual(os.listdir(self.run_directory), [])
        self.assertEqual([signal.getsignal(s) for s in outer.STOP_SIGNALS], before)


class TheStandardRoute(test_auditsys.Tree):

    def test_it_never_requests_or_starts_a_query_even_when_admitted(self):
        self.configured()
        with admitted():
            plain = self.collect()
        with admitted(STATUS_OP, RULES_OP), \
                mock.patch.object(probe, "before", side_effect=AssertionError("started")), \
                mock.patch.object(perform, "run_bounded", side_effect=AssertionError("ran")):
            asked = self.collect()
        # Only the words change: once a query is admitted, a Full Audit is what is missing.
        self.assertIn(model.KERNEL_NEEDS_FULL_AUDIT, asked["levels"]["active"]["reason"])
        words = json.dumps(asked, sort_keys=True)
        words = words.replace(model.KERNEL_NEEDS_FULL_AUDIT.rstrip("."),
                              model.LEVEL_REASONS[model.ACTIVE].rstrip("."))
        self.assertEqual(words, json.dumps(plain, sort_keys=True))
        self.assertEqual(plain["levels"]["active"]["collection_status"], "NOT_TESTED")
        self.assertNotIn("operation_id", repr(plain["coverage"]))

    def test_the_user_route_does_not_load_the_launcher(self):
        code = ("import sys; sys.path.insert(0, %r); import isedraf.cli; "
                "print([m for m in sys.modules if m.startswith('isedraf.launcher')])" % LIB)
        out = subprocess.check_output([sys.executable, "-IB", "-c", code],
                                      universal_newlines=True)
        self.assertEqual(out.strip(), "[]")


class TheMainUnit(Fake):

    def test_the_launcher_hands_the_held_results_to_the_supervisor_loop(self):
        probe.before(RUN_ID)
        held = probe.receive(RUN_ID)
        with mock.patch.object(unit.engine, "start") as start, \
                mock.patch.object(unit.serve, "answer_requests") as loop:
            start.return_value.wait.return_value = 0
            self.assertEqual(unit._serve_engine("/nowhere", held), 0)
        answer = loop.call_args[0][2]
        self.assertEqual(answer(STATUS_OP)["bytes"], STATUS.encode())
        self.assertEqual(answer("read_audit_kernel_status_v2")["status"], protocol.REFUSED)

    def test_without_held_results_the_loop_is_the_supervisors_own(self):
        with mock.patch.object(unit.engine, "start") as start, \
                mock.patch.object(unit.serve, "serve") as loop:
            start.return_value.wait.return_value = 0
            self.assertEqual(unit._serve_engine("/nowhere", {}), 0)
        self.assertEqual(len(loop.call_args[0]), 2)


if __name__ == "__main__":
    unittest.main()
