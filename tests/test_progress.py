# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The closed vocabulary, the numbered steps, the unit markers and the relay.
# Implements: D-129, AUTH-020
#
# v0.9. Only temporary directories and stand-in programs; the owner gates are opened here by
# replacing the module constants, and each closed gate has its own test.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Progress: nothing outside the vocabulary, measured facts only, markers strictly checked."""
import json
import os
import pathlib
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import audit, hostio, progress, runlog, stateroot        # noqa: E402
from isedraf.launcher import outer                                     # noqa: E402
from isedraf.supervisor import contracts                              # noqa: E402

UTC = "2026-12-22T10:00:00Z"
CANARIES = ("alice", "/etc/shadow", "canaryhost", "192.0.2.7", "root:x:0:0", "PATH=/bin",
            "type=SYSCALL msg=audit(1:2)", "COLLECTED\n", "", "accounts ", 7, True, 1.5,
            ["accounts"], {"a": 1}, b"accounts")


class MemoryLog(object):
    """A run log in memory, for the tests only."""
    path = "/nowhere/RUNLOG"

    def __init__(self):
        self.lines, self.limited, self.failure, self.closed = [], False, None, False

    def fits(self, _line):
        return True

    def write(self, line):
        self.lines.append(line)
        return True

    def close(self):
        self.closed = True

    def events(self):
        return [json.loads(l.decode("ascii")) for l in self.lines]


class Case(unittest.TestCase):

    def setUp(self):
        self.now = 1000.0
        self.screen = tempfile.TemporaryFile()
        self.notice = tempfile.TemporaryFile()
        self.log = MemoryLog()
        for item in (self.screen, self.notice):
            self.addCleanup(item.close)
        patch = mock.patch.object(progress, "clock", lambda: self.now)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.clear)

    def clear(self):
        progress._run = hostio.observer = None

    def start(self, operation="audit", plan=None, **options):
        options.setdefault("screen", self.screen.fileno())
        options.setdefault("opener", lambda: self.log)
        progress.start(operation, plan or progress.user_plan(operation),
                       command="isedraf " + operation, notice=self.notice.fileno(), **options)

    def shown(self, stream=None):
        stream = stream or self.screen
        stream.seek(0)
        return stream.read().decode("ascii")


class Vocabulary(unittest.TestCase):

    def test_the_section_steps_are_the_audit_sections_in_order(self):
        self.assertEqual(progress.SECTION_STEPS, audit.SECTIONS)

    def test_every_plan_uses_titled_steps_once(self):
        with mock.patch.object(progress, "UNIT_MARKERS_ADMITTED", True):
            opened = [progress.root_plan(o, True) for o in progress.OPERATIONS]
        plans = opened + [progress.root_plan(o, p) for o in progress.OPERATIONS
                          for p in (False, True)]
        plans += [progress.user_plan(o, s) for o in progress.OPERATIONS for s in (False, True)]
        for plan in plans:
            self.assertEqual(len(plan), len(set(plan)))
            self.assertFalse(set(plan) - set(progress.TITLES), plan)

    def test_every_tool_the_collectors_run_is_named(self):
        # The commands are named constants (*_QUERY), or written at the call. The import only
        # asks its record, so nothing it names runs.
        used, base = set(), ROOT / "lib" / "isedraf"
        for path in base.rglob("*.py"):
            if path.relative_to(base).parts[0] != "importer":
                text = path.read_text(encoding="utf-8")
                used |= set(re.findall(r'\brun\(\["([^"]+)"', text))
                used |= set(re.findall(r'^[A-Z0-9_]+_QUERY = \("([^"]+)"', text, re.M))
        self.assertEqual(used, set(progress.TOOLS))

    def test_no_field_takes_a_value_from_outside(self):
        fine = dict(utc=UTC, elapsed_ms=1, operation="audit", event="STEP_ENDED",
                    step="accounts", position=1, total=2, status="DONE", duration_ms=3,
                    activity="ip", exit_code=0, signum=signal.SIGINT)
        self.assertTrue(progress.record(**fine))
        for field in fine:
            for value in CANARIES:
                if value == 7 and field in ("elapsed_ms", "position", "total", "duration_ms",
                                            "exit_code"):
                    continue
                with self.assertRaises(progress.OutsideVocabulary, msg=(field, value)) as raised:
                    progress.record(**dict(fine, **{field: value}))
                if isinstance(value, str) and value.strip():
                    self.assertNotIn(value.strip(), str(raised.exception))
        for field in ("elapsed_ms", "duration_ms", "position", "total", "exit_code"):
            for value in (-1, 10 ** 12):
                with self.assertRaises(progress.OutsideVocabulary):
                    progress.record(**dict(fine, **{field: value}))

    def test_a_line_is_one_ascii_json_object_with_fixed_keys(self):
        line = progress.record(UTC, 5, "audit", "RUN_STARTED")
        self.assertEqual(line.count(b"\n"), 1)
        self.assertEqual(list(json.loads(line.decode("ascii"))), [
            "utc", "elapsed_ms", "operation", "event", "step", "position", "total", "status",
            "duration_ms", "activity", "exit_code", "signal"])


class Steps(Case):

    def test_steps_are_numbered_with_status_and_both_times(self):
        self.start()
        progress.begin("store")
        self.now += 1.25
        progress.begin("ledger")
        self.now += 2
        progress.end("NOT_TESTED")
        self.assertEqual(self.shown().splitlines(), [
            "isedraf audit: 17 steps",
            "[ 1/17] running     check the evidence store",
            "[ 1/17] done        check the evidence store, 1.2 s (total 1.2 s)",
            "[ 2/17] running     lock and check the ledger",
            "[ 2/17] NOT_TESTED  lock and check the ledger, 2.0 s (total 3.2 s)"])

    def test_a_silent_step_gets_a_line_of_measured_facts(self):
        self.start()
        progress.begin("inventory")
        progress.activity_started("ip")
        self.now += 9.9
        progress.tick()
        self.assertNotIn("so far", self.shown())
        self.now += 0.2
        progress.tick()
        progress.tick()                         # not again before the next silence
        self.assertEqual(self.shown().splitlines()[-2:], [
            "[ 4/17] running     collect the host inventory, 10.1 s so far",
            "        total 10.1 s; now: ip, 10.1 s"])
        self.assertEqual([e["event"] for e in self.log.events()].count("STILL_RUNNING"), 1)
        self.assertNotIn("%", self.shown())

    def test_every_line_fits_79_columns_without_control_characters(self):
        for operation, plan in [("audit", progress.user_plan("audit")),
                                ("audit", ("start", "host", "probe", "unit")),
                                ("evaluate", progress.user_plan("evaluate")),
                                ("report", progress.user_plan("report", True))]:
            self.start(operation, plan)
            for step in plan:
                progress.begin(step)
                progress.activity_started(max(progress.ACTIVITIES, key=len))
                self.now += 11111.1
                progress.tick()
                progress.end("NOT_TESTED")
            progress.interrupted(signal.SIGTERM)
            progress.finish(143)
        for text in (self.shown(), self.shown(self.notice)):
            for line in text.splitlines():
                self.assertLessEqual(len(line), 79, line)
            self.assertFalse(re.search(r"[^\x20-\x7e\n]", text))

    def test_an_unknown_tool_is_logged_without_its_name(self):
        self.start()
        progress.begin("inventory")
        with mock.patch.object(hostio, "which", return_value=None):
            hostio.run(["/opt/canary/tool", "--secret=x"])
        joined = b"".join(self.log.lines)
        self.assertIn(b"other-tool", joined)
        self.assertNotIn(b"canary", joined)
        self.assertNotIn(b"secret", joined)

    def test_the_result_is_the_last_line_and_says_what_happened(self):
        for operation, code, commit, word in (
                ("audit", 0, True, "completed; exit 0"),
                ("audit", 2, True, "completed with incomplete areas; exit 2"),
                ("audit", 2, False, "failed; exit 2"),      # SNAP-018 commits nothing
                ("audit", 67, False, "failed; exit 67"),
                ("report", 2, False, "completed with incomplete areas; exit 2"),
                ("evaluate", 64, False, "failed; exit 64")):
            self.log = MemoryLog()
            self.start(operation)
            progress.begin(progress.user_plan(operation)[0])
            if commit:
                progress.committed()
            progress.finish(code)
            self.assertEqual(self.shown().splitlines()[-1], "Result: %s; total 0.0 s" % word)
            last = self.log.events()[-1]
            self.assertEqual((last["event"], last["exit_code"]), ("RUN_ENDED", code))
            self.assertTrue(self.log.closed)

    def test_a_refusal_closes_its_step_as_failed(self):
        self.start()
        progress.begin("ledger")
        progress.finish(66)
        self.assertIn("[ 2/17] failed ", self.shown())

    def test_without_a_run_nothing_happens(self):
        for call in (progress.tick, progress.end, progress.committed, progress.hold):
            call()
        progress.begin("store")
        progress.finish(0)
        with progress.uninterrupted():
            pass
        self.assertEqual(progress.filters(1, 2), {})
        self.assertIsNone(hostio.observer)

    def test_a_closed_screen_does_not_end_the_run(self):
        read, write = os.pipe()
        os.close(read)
        self.addCleanup(os.close, write)
        self.start(screen=write)
        progress.begin("store")
        progress.finish(0)
        self.assertEqual(self.log.events()[-1]["status"], "COMPLETED")

    def test_a_log_that_cannot_be_made_is_said_once(self):
        def refuse():
            raise OSError(28, "canaryhost is full")
        self.start(opener=refuse)
        for step in progress.user_plan("audit"):
            progress.begin(step)
        progress.finish(0)
        said = self.shown(self.notice)
        self.assertEqual(said.count("run log could not be written"), 1)
        self.assertNotIn("canaryhost", said)

    def test_the_log_is_told_after_the_store_exists(self):
        answers = [None, None, self.log]
        self.start(opener=lambda: answers.pop(0))
        progress.begin("store")
        progress.begin("ledger")
        self.assertEqual(self.log.events()[0]["event"], "STEP_ENDED")


class Markers(Case):

    GOOD = (b"@isedraf-progress 1 STEP_STARTED accounts RUNNING -\n",
            b"@isedraf-progress 1 STEP_ENDED accounts PARTIAL -\n",
            b"@isedraf-progress 1 ACTIVITY_STARTED accounts - read_shadow_v1\n",
            b"@isedraf-progress 1 ACTIVITY_ENDED accounts DONE read_shadow_v1\n")

    def test_only_the_exact_closed_forms_are_markers(self):
        for line in self.GOOD:
            self.assertIsNotNone(progress.parse_marker(line), line)
        for line in (b"", b"\n", self.GOOD[0][:-1], self.GOOD[0] + b"\n", b" " + self.GOOD[0],
                     self.GOOD[0].replace(b" 1 ", b" 2 "),
                     self.GOOD[0].replace(b"accounts", b"alice"),
                     self.GOOD[0].replace(b"RUNNING", b"DONE"),
                     self.GOOD[0].replace(b"RUNNING -", b"RUNNING ip"),
                     self.GOOD[0].replace(b"STEP_STARTED", b"RUN_ENDED"),
                     self.GOOD[1].replace(b"PARTIAL", b"COMPLETED"),
                     self.GOOD[2].replace(b"read_shadow_v1", b"read_everything_v1"),
                     self.GOOD[2].replace(b"read_shadow_v1", b"\x1b[31m"),
                     self.GOOD[0].replace(b"-\n", b"- extra\n"),
                     self.GOOD[0].replace(b"\n", b"\r\n")):
            self.assertIsNone(progress.parse_marker(line), line)

    def test_a_marker_is_built_from_the_vocabulary_only(self):
        self.assertEqual(progress.marker("STEP_STARTED", "accounts", "RUNNING"), self.GOOD[0])
        for args in (("STEP_STARTED", "alice", "RUNNING"), ("STEP_STARTED", "accounts", "x y"),
                     ("ACTIVITY_STARTED", "accounts", None, "alice")):
            with self.assertRaises(progress.OutsideVocabulary):
                progress.marker(*args)

    def filtered(self, data, size):
        run = progress._run
        relay = progress.MarkerFilter(run)
        out = [relay(data[i:i + size]) for i in range(0, len(data), size)]
        return b"".join(out + [relay(b"")])

    def test_accepted_markers_leave_the_stream_and_every_other_byte_stays(self):
        other = [b"isedraf: a line\n", b"@isedraf-progress 1 STEP_STARTED alice RUNNING -\n",
                 b"@isedraf", b"-other\n", b"\x00\xff\n", b"text " + self.GOOD[0],
                 b"@isedraf-progress 1 " + b"A" * 500 + b"\n", b"no newline at the end"]
        data = (other[0] + self.GOOD[0] + self.GOOD[2] + other[1] + self.GOOD[3] + other[2]
                + other[3] + self.GOOD[1] + b"".join(other[4:]))
        for size in (1, 2, 7, 64, 4096):
            self.clear()
            self.start(plan=("start", "accounts", "sudo"), relayed=True)
            progress.begin("start")
            self.assertEqual(self.filtered(data, size), b"".join(other), size)
        self.assertIn("PARTIAL", self.shown())
        self.assertNotIn("alice", self.shown())

    def test_a_marker_out_of_order_is_not_accepted(self):
        self.start(plan=("start", "accounts", "sudo"), relayed=True)
        run = progress._run
        progress.begin("start")
        self.assertFalse(progress.accept(run, self.GOOD[1]))           # not running
        self.assertFalse(progress.accept(run, self.GOOD[2]))
        self.assertFalse(progress.accept(
            run, b"@isedraf-progress 1 STEP_STARTED mounts RUNNING -\n"))  # not in the plan
        self.assertTrue(progress.accept(run, self.GOOD[0]))
        self.assertFalse(progress.accept(run, self.GOOD[0]))           # repeated
        self.assertTrue(progress.accept(run, self.GOOD[1]))
        self.assertFalse(progress.accept(run, self.GOOD[0]))           # backwards

    def test_the_markers_are_admitted(self):
        self.assertIs(progress.UNIT_MARKERS_ADMITTED, True)
        self.assertEqual(progress.root_plan("audit"),
                         ("host", "start", "store", "ledger") + progress.SECTION_STEPS
                         + ("identity", "commit", "verify"))
        self.assertEqual(progress.root_plan("report"), ("host", "unit"))

    def test_a_closed_gate_writes_and_reads_no_marker(self):
        patch = mock.patch.object(progress, "UNIT_MARKERS_ADMITTED", False)
        patch.start()
        self.addCleanup(patch.stop)
        progress.start_unit(self.screen.fileno())
        self.assertIsNone(progress._run)
        self.start(plan=progress.root_plan("audit"), relayed=True)
        self.assertEqual(sorted(progress.filters(10, 11)), [10])
        self.assertEqual(progress.root_plan("audit"), ("host", "unit"))

    def test_the_unit_and_the_outer_entry_agree(self):
        with tempfile.TemporaryFile() as pipe:
            progress.start_unit(pipe.fileno())
            progress.begin("store")
            progress.begin("ledger")
            progress.end()
            for name in progress.SECTION_STEPS:
                progress.begin(name)
                progress.end("COLLECTED")
            progress.begin("identity")
            progress.end()
            progress.begin("commit")
            progress.begin("verify")
            progress.end()
            pipe.seek(0)
            sent = pipe.read()
        self.clear()
        self.start(plan=progress.root_plan("audit"), relayed=True)
        progress.begin("host")
        progress.begin("start")
        self.assertEqual(self.filtered(sent, 50), b"")
        progress.finish(0)
        shown = self.shown()
        self.assertIn("[19/19] done        verify the store", shown)
        self.assertEqual(shown.count(" running "), 19)


class Relay(Case):
    """The outer entry's relay with progress: the unit's bytes are unchanged."""

    PROGRAM = ("import sys\nsys.stdout.write(%r)\nsys.stdout.flush()\n"
               "sys.stderr.write(%r)\nsys.exit(%d)\n")
    SDS = "Committed: SDS-20261222T100000Z-0123456789abcdef\n  in the store.\n"

    def setUp(self):                    # the relay alone; RootRoute has the markers too
        super(Relay, self).setUp()
        patch = mock.patch.object(progress, "UNIT_MARKERS_ADMITTED", False)
        patch.start()
        self.addCleanup(patch.stop)

    def relay(self, out_text, err_text, code):
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            got = outer.relay([sys.executable, "-IB", "-c", self.PROGRAM
                               % (out_text, err_text, code)], {"LC_ALL": "C"},
                              out.fileno(), err.fileno())
            texts = []
            for handle in (out, err):
                handle.seek(0)
                texts.append(handle.read().decode("ascii"))
        return got, texts[0], texts[1]

    def test_the_bytes_and_the_code_are_the_same_with_and_without_progress(self):
        err_text = "isedraf: note\n" + Markers.GOOD[0].decode("ascii")
        plain = self.relay("{}\n" + self.SDS, err_text, 2)
        self.start(plan=progress.root_plan("audit"), relayed=True)
        progress.begin("host")
        progress.begin("unit")
        self.assertEqual(self.relay("{}\n" + self.SDS, err_text, 2), plain)
        self.assertEqual(plain, (2, "{}\n" + self.SDS, err_text))
        progress.finish(2)
        self.assertIn("Result: completed with incomplete areas; exit 2", self.shown())

    def test_exit_2_without_a_commit_is_not_called_completed(self):
        self.start(plan=progress.root_plan("audit"), relayed=True)
        progress.begin("unit")
        self.relay("nothing\n", "", 2)
        progress.finish(2)
        self.assertIn("Result: failed; exit 2", self.shown())

    def test_the_commit_line_is_seen_across_reads(self):
        self.start(plan=progress.root_plan("audit"), relayed=True)
        watch = progress.CommitWatch(progress._run)
        for byte in self.SDS.encode("ascii"):
            self.assertEqual(watch(bytes([byte])), bytes([byte]))
        self.assertTrue(progress._run.committed)

    def test_a_silent_unit_gets_a_line_from_the_relay(self):
        self.start(plan=progress.root_plan("audit"), relayed=True)
        progress.begin("unit")
        times = iter(range(2000, 10 ** 6, 11))
        with mock.patch.object(progress, "clock", lambda: float(next(times))):
            self.relay("", "", 0)
        self.assertIn("s so far", self.shown())

    def test_the_outer_entry_follows_only_its_three_operations(self):
        for argv, followed in ((["audit"], True), (["report", "--json"], True),
                               (["evaluate"], True), (["list"], False),
                               (["baseline", "approve"], False)):
            with mock.patch.object(os, "geteuid", return_value=0), \
                    mock.patch.object(progress, "start") as start, \
                    mock.patch.object(outer, "_admitted", return_value=0):
                self.assertEqual(outer.main(argv), 0)
            self.assertEqual(start.called, followed, argv)
            if followed:
                self.assertIs(start.call_args[1]["opener"], runlog.system_opener)

    def test_the_registry_operations_are_activities(self):
        for name in list(contracts.CONTRACTS) + list(contracts.PROBE_CONTRACTS):
            self.assertIn(name, progress.ACTIVITIES)


class RootRoute(Case):
    """D-141 parts C and D: the outer entry's log in a stand-in store, a stand-in unit, and the
    relay between them."""

    UNIT = ("import sys, time\nsys.stderr.write(%r)\nsys.stderr.flush()\n"
            "open(%r, 'w').close()\ntime.sleep(%d)\nsys.stdout.write(%r)\nsys.exit(2)\n")
    STDOUT = '{"schema": 9}\n' + Relay.SDS
    NOTE = "isedraf: canaryacct on canaryhost\n"

    def setUp(self):
        super(RootRoute, self).setUp()
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.root = os.path.join(self.base, "store")
        os.mkdir(self.root, 0o700)
        self.ready = os.path.join(self.base, "ready")
        create = runlog.create

        def as_root(root, uid, gid=None):
            self.assertEqual((root, uid, gid), (self.root, 0, 0))
            return create(root, os.getuid(), None)
        for target, name, value in (
                (contracts, "probe_enabled", tuple),
                (stateroot, "PRODUCTION_ROOT", self.root), (runlog, "create", as_root),
                (os, "geteuid", lambda: 0), (outer, "_admitted", self.admitted)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def admitted(self, argv, _err):
        progress.begin("host")
        progress.begin(progress.unit_step(argv[0]))
        sent = (progress.marker("STEP_STARTED", "accounts", "RUNNING")
                + progress.marker("ACTIVITY_STARTED", "accounts", None, "read_shadow_v1")
                + progress.marker("ACTIVITY_ENDED", "accounts", "DONE", "read_shadow_v1")
                + progress.marker("STEP_ENDED", "accounts", "PARTIAL")).decode("ascii")
        program = self.UNIT % (sent + self.NOTE, self.ready, self.sleep, self.STDOUT)
        return outer.relay([sys.executable, "-IB", "-c", program], {"LC_ALL": "C"},
                           self.out.fileno(), self.err.fileno(),
                           stop=lambda proc: proc.terminate() or True)

    def run_root(self, operation="audit", sleep=0):
        self.sleep = sleep
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        self.addCleanup(self.out.close)
        self.addCleanup(self.err.close)
        # The notice goes to descriptor 2 of the process; here it is caught.
        with mock.patch.object(progress.Run, "tell", lambda _run, *lines: self.told.extend(lines)):
            self.told = []
            code = outer.main([operation])
        return code, self.shown(self.out), self.shown(self.err)

    def logged(self):
        logs = os.path.join(self.root, "logs")
        name, = os.listdir(logs)
        with open(os.path.join(logs, name)) as fh:
            text = fh.read()
        return text, [json.loads(line) for line in text.splitlines()]

    def test_the_steps_of_the_unit_reach_the_log_and_the_streams_stay(self):
        code, out, err = self.run_root()
        self.assertEqual((code, out, err), (2, self.STDOUT, self.NOTE))
        text, events = self.logged()
        self.assertEqual([e["step"] for e in events if e["event"] == "STEP_STARTED"],
                         ["host", "start", "accounts"])
        self.assertIn("read_shadow_v1", [e["activity"] for e in events])
        self.assertEqual((events[-1]["event"], events[-1]["status"], events[-1]["exit_code"]),
                         ("RUN_ENDED", "COMPLETED_INCOMPLETE", 2))
        for value in ("canary", self.base, "SDS-"):
            self.assertNotIn(value, text)
        self.assertEqual(os.listdir(self.root), ["logs"])

    def test_report_and_evaluate_have_a_log_too(self):
        for operation in ("report", "evaluate"):
            self.assertEqual(self.run_root(operation)[:2], (2, self.STDOUT))
        self.assertEqual(len(os.listdir(os.path.join(self.root, "logs"))), 2)

    def test_a_refused_place_is_said_once_and_the_run_is_the_same(self):
        elsewhere = os.path.join(self.base, "elsewhere")
        os.mkdir(elsewhere, 0o700)
        os.symlink(elsewhere, os.path.join(self.root, "logs"))
        code, out, err = self.run_root()
        self.assertEqual((code, out, err), (2, self.STDOUT, self.NOTE))
        self.assertEqual(len([l for l in self.told if "could not be written" in l]), 1)
        self.assertEqual(os.listdir(elsewhere), [])

    def test_a_stop_is_in_the_log_with_its_signal(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            shutil.rmtree(os.path.join(self.root, "logs"), True)
            if os.path.exists(self.ready):
                os.unlink(self.ready)

            def stop():
                deadline = time.monotonic() + 30
                while not os.path.exists(self.ready) and time.monotonic() < deadline:
                    time.sleep(0.02)
                os.kill(os.getpid(), signum)
            sender = threading.Thread(target=stop)
            sender.start()
            code, _out, _err = self.run_root(sleep=60)
            sender.join()
            self.assertEqual(code, 128 + signum)
            _text, events = self.logged()
            self.assertEqual([(e["event"], e["signal"], e["status"]) for e in events[-2:]],
                             [("SIGNAL_RECEIVED", signal.Signals(signum).name, None),
                              ("RUN_ENDED", None, "INTERRUPTED")])


if __name__ == "__main__":
    unittest.main()
