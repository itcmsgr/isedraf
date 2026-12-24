# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The user route end to end: same output, signals, slow step, log content.
# Implements: D-129, D-141, SCOPE-077, D-137
#
# v0.9. Only temporary directories and stand-in programs. CLOSED takes the run log away, to compare
# a run with and without it and to make a store as an earlier version left it.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""audit, evaluate and report as processes, followed step by step."""
import json
import os
import pathlib
import pty
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import ledger, stateroot, verify                         # noqa: E402

CANARY = "canaryacct"
HOST = {"etc/machine-id": "0123456789abcdef0123456789abcdef\n",
        "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n%s:x:1000:1000:Canary Gecos:/home/%s:"
                      "/bin/sh\n" % (CANARY, CANARY),
        "etc/group": "root:x:0:\n%s:x:1000:\n" % CANARY, "etc/hostname": "canaryhost\n",
        "etc/ssh/sshd_config": "Banner /etc/canarybanner\n"}

# The real cli.main, with fixed identifiers and times so that two runs can be compared, and
# whatever a test replaces.
DRIVER = r'''
import os, signal, sys, time
sys.path.insert(0, %(lib)r)
from isedraf import audit, cli, hostio, ids, ledger, progress, runlog
hostio.SEARCH_DIRS = ()                 # no program of this machine runs
count = [0]
def new_id(prefix, ts):
    count[0] += 1
    return "%%s-20261222T100000Z-%%016x" %% (prefix, count[0])
if %(fixed)r:
    ids.new_id = new_id
    ids.now_utc = lambda: "2026-12-22T10:00:00Z"
%(patch)s
sys.exit(cli.main(sys.argv[1:]))
'''
CLOSED = "runlog.ADMITTED_CLASSES = ()\n"
SLOW = ("progress.SILENCE_SECONDS, progress.TICK_SECONDS = 0.3, 0.05\n"
        "real = audit.COLLECTORS['nss']\n"
        "def slow(root, done):\n    time.sleep(1.2)\n    return real(root, done)\n"
        "audit.COLLECTORS['nss'] = slow\n")
STUCK = ("def stuck(root, done):\n    open(%r, 'w').close()\n    time.sleep(60)\n"
         "audit.COLLECTORS['nss'] = stuck\n")


class Followed(unittest.TestCase):

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.host = os.path.join(self.base, "host")
        for rel, text in HOST.items():
            path = os.path.join(self.host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        self.store = os.path.join(self.base, "store")

    def popen(self, argv, patch="", fixed=True, **options):
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
        env.update(options.pop("env", None) or {"ISEDRAF_STATE_ROOT": self.store})
        options.setdefault("stderr", subprocess.PIPE)
        return subprocess.Popen(
            [sys.executable, "-B", "-c", DRIVER % {"lib": str(ROOT / "lib"), "patch": patch,
                                                   "fixed": fixed}] + argv,
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, **options)

    def run_(self, argv, patch="", fixed=True, **options):
        proc = self.popen(argv, patch, fixed, **options)
        out, err = proc.communicate(timeout=120)
        return proc.returncode, out, err.decode("utf-8")

    def audit(self, *options, **more):
        return self.run_(["audit", "--root", self.host] + list(options), **more)

    def log_files(self):
        base = os.path.join(self.store, "logs")
        return sorted((os.path.join(base, n) for n in os.listdir(base)),
                      key=lambda p: os.stat(p).st_mtime_ns)

    def events(self, path):
        with open(path) as fh:
            return [json.loads(line) for line in fh]

    # --- the output is the same ---------------------------------------------------------------
    def test_standard_output_is_byte_identical_with_and_without_progress(self):
        seen = []
        for options, patch in (((), ""), (("--quiet",), ""), (("--progress",), ""),
                               ((), CLOSED), (("--progress",), CLOSED)):
            shutil.rmtree(self.store, ignore_errors=True)
            code, out, err = self.audit(*options, patch=patch)
            self.assertIn(code, (0, 2), err)
            seen.append((code, out))
            self.assertEqual("Result: " in err, "--progress" in options, err)
        self.assertEqual(len(set(seen)), 1)

    def test_every_report_form_is_byte_identical(self):
        self.audit()
        self.run_(["evaluate"])
        for form in ([], ["--json"], ["--html"], ["--csv"]):
            plain = self.run_(["report"] + form)
            told = self.run_(["report", "--progress"] + form)
            self.assertEqual(plain[:2], told[:2], form)
            self.assertTrue(plain[1], form)
            self.assertNotIn("Result: ", plain[2])
            self.assertIn("[3/3] done", told[2])

    def test_evaluate_and_a_saved_report_are_followed(self):
        self.audit()
        code, _out, err = self.run_(["evaluate", "--progress"])
        self.assertEqual(code, 0, err)
        self.assertIn("[3/3] done        commit", err)
        self.assertTrue(err.splitlines()[-1].startswith("Result: completed; exit 0; total "))
        _code, _out, err = self.run_(["report", "--save", "--progress"])
        self.assertIn("[4/4] done        save the report", err)

    # --- where it is shown -------------------------------------------------------------------
    def on_terminal(self, *options):
        shutil.rmtree(self.store, ignore_errors=True)      # the identifiers are the same again
        master, slave = pty.openpty()
        proc = self.popen(["audit", "--root", self.host] + list(options), stderr=slave)
        os.close(slave)
        text = b""
        while True:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            text += chunk
        os.close(master)
        proc.stdout.close()
        proc.wait()
        return text.decode("ascii").replace("\r\n", "\n")

    def test_a_terminal_shows_it_and_quiet_or_a_pipe_does_not(self):
        shown = self.on_terminal()
        self.assertIn("isedraf audit: 17 steps\n[ 1/17] running     check", shown)
        self.assertIn("[17/17] done        verify the store", shown)
        self.assertNotIn("\x1b", shown)
        self.assertEqual(self.on_terminal("--quiet"), "")
        self.assertEqual(self.audit(fixed=False)[2], "")

    def test_a_slow_step_is_heard_from(self):
        _code, _out, err = self.audit("--progress", patch=SLOW)
        self.assertRegex(err, r"\[ 5/17\] running     collect name service sources, 0\.\d s so far")

    # --- interruption ------------------------------------------------------------------------
    def interrupt(self, signum, *options, **more):
        ready = os.path.join(self.base, "ready")
        proc = self.popen(["audit", "--root", self.host] + list(options),
                          more.get("patch", "") + STUCK % ready)
        deadline = time.monotonic() + 60
        while not os.path.exists(ready) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(os.path.exists(ready))
        os.unlink(ready)
        proc.send_signal(signum)
        out, err = proc.communicate(timeout=60)
        return proc.returncode, out, err.decode("utf-8")

    def test_each_signal_names_the_step_and_ends_by_that_signal(self):
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            code, out, err = self.interrupt(signum, "--progress")
            self.assertEqual((code, out), (-signum, b""))
            self.assertIn("Interrupted by %s in step 5/17: collect name service sources.\n"
                          "Nothing was committed.\n" % signal.Signals(signum).name, err)
            self.assertNotIn("Traceback", err)
            self.assertRegex(err.splitlines()[-1], r"^Result: interrupted; exit %d; total "
                             % (128 + signum))
            self.assertEqual(os.listdir(os.path.join(self.store, "snapshots")), [])
            self.assertEqual(os.listdir(os.path.join(self.store, "tmp")), [])
            last = self.events(self.log_files()[-1])[-3:]
            self.assertEqual([e["event"] for e in last],
                             ["STEP_ENDED", "SIGNAL_RECEIVED", "RUN_ENDED"])
            self.assertEqual((last[0]["step"], last[1]["signal"]),
                             ("nss", signal.Signals(signum).name))
        self.assertIn(self.audit()[0], (0, 2))       # the lock is free, the store usable

    def test_an_interruption_is_said_without_progress_too(self):
        _code, _out, err = self.interrupt(signal.SIGTERM, "--quiet")
        self.assertEqual(err, "Interrupted by SIGTERM in step 5/17: collect name service "
                              "sources.\nNothing was committed.\n")

    def test_a_signal_during_the_commit_is_acted_on_after_it(self):
        patch = ("real = ledger.append\n"
                 "def append(*a):\n    os.kill(os.getpid(), signal.SIGTERM)\n"
                 "    time.sleep(0.1)\n    return real(*a)\nledger.append = append\n")
        code, _out, err = self.audit("--progress", patch=patch)
        self.assertEqual(code, -signal.SIGTERM)
        self.assertIn("What was committed before the signal is kept.", err)
        self.assertNotIn("Nothing was committed", err)
        self.assertEqual(verify.verify_store(self.store), [])
        self.assertEqual(len(ledger.snapshot_records(self.store)), 1)

    def test_a_signal_the_caller_ignores_stays_ignored(self):
        proc = self.popen(["audit", "--root", self.host],
                          "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
                          "real = audit.COLLECTORS['nss']\n"
                          "def hup(root, done):\n    os.kill(os.getpid(), signal.SIGHUP)\n"
                          "    return real(root, done)\naudit.COLLECTORS['nss'] = hup\n")
        proc.communicate(timeout=60)
        self.assertIn(proc.returncode, (0, 2))

    # --- the log ------------------------------------------------------------------------------
    def test_no_log_is_made_in_a_class_that_is_not_admitted(self):
        code, _out, err = self.audit("--progress", patch=CLOSED)
        self.assertIn(code, (0, 2))
        self.assertNotIn("Run log", err)
        self.assertFalse(os.path.lexists(os.path.join(self.store, "logs")))

    def test_the_end_of_a_run_says_in_one_line_where_its_log_is(self):
        for argv in (["audit", "--root", self.host], ["evaluate"], ["report"]):
            _code, _out, err = self.run_(argv + ["--progress"])
            lines = err.splitlines()
            self.assertEqual([l for l in lines if "Run log" in l], [lines[-2]])
            self.assertEqual(lines[-2], "Run log: " + self.log_files()[-1])
            self.assertTrue(lines[-1].startswith("Result: "))
        self.assertIn("Run log: " + self.store, self.on_terminal())

    def test_the_personal_store_gets_a_private_log(self):
        home = os.path.join(self.base, "home")
        os.mkdir(home, 0o700)
        env = {"HOME": home}
        self.store = os.path.join(home, ".local", "state", "isedraf")
        code, _out, err = self.audit("--progress", env=env)
        self.assertIn(code, (0, 2), err)
        path, = self.log_files()
        self.assertIn("Run log: " + path, err)
        self.assertEqual([os.lstat(p).st_mode & 0o7777 for p in (os.path.dirname(path), path)],
                         [0o700, 0o600])
        code, out, _err = self.run_(["verify"], env=env)
        self.assertEqual(code, 0, out)

    def test_a_store_of_an_earlier_version_gains_a_log_and_no_problem(self):
        self.audit(patch=CLOSED, fixed=False)
        self.assertFalse(os.path.lexists(os.path.join(self.store, "logs")))
        before = [self.run_([name], fixed=False) for name in ("verify", "list")]
        self.run_(["report"], fixed=False)
        self.assertEqual(len(self.log_files()), 1)
        with open(os.path.join(self.store, "logs", "notes.txt"), "w"):
            pass                                        # not ours: kept, and no problem either
        after = [self.run_([name], fixed=False) for name in ("verify", "list")]
        self.assertEqual(after[0], before[0])
        self.assertEqual((after[0][0], after[1][0], after[1][2]), (0, 0, ""))
        added = "\nLast run log (not evidence):\n  %s\n" % self.log_files()[0]
        self.assertEqual(after[1][1].decode("utf-8"),
                         before[1][1].decode("utf-8") + added)
        self.assertEqual(verify.verify_store(self.store), [])
        self.assertIn(self.audit(fixed=False)[0], (0, 2))       # and the next run commits
        self.assertEqual(len(ledger.snapshot_records(self.store)), 2)

    def test_only_the_newest_twenty_logs_are_kept(self):
        self.audit(patch=CLOSED)
        logs = os.path.join(self.store, "logs")
        os.mkdir(logs, 0o700)
        for number in range(24):
            with open(os.path.join(logs, "RUNLOG-20200101T0000%02dZ-%016x.jsonl"
                                   % (number, number)), "w"):
                pass
        self.run_(["report"], fixed=False)
        self.assertEqual(len(self.log_files()), 20)
        self.assertIn("RUN_ENDED", [e["event"] for e in self.events(self.log_files()[-1])])

    def test_a_report_converted_from_a_file_leaves_no_log(self):
        self.audit(patch=CLOSED)
        saved = os.path.join(self.base, "report.json")
        with open(saved, "wb") as fh:
            fh.write(self.run_(["report", "--json"], patch=CLOSED)[1])
        _code, out, _err = self.run_(["report", "--xlsx", "--from-json", saved])
        self.assertTrue(out.startswith(b"PK"))
        self.assertFalse(os.path.lexists(os.path.join(self.store, "logs")))

    def test_the_log_holds_the_steps_and_no_collected_value(self):
        self.audit(fixed=False)                         # makes the store
        code, _out, _err = self.audit(fixed=False)
        self.run_(["evaluate"], fixed=False)
        self.run_(["report"], fixed=False)
        files = self.log_files()
        self.assertEqual(len(files), 4)
        events = self.events(files[1])
        self.assertEqual(events[0]["event"], "RUN_STARTED")
        self.assertEqual(events[-1]["event"], "RUN_ENDED")
        self.assertEqual(events[-1]["exit_code"], code)
        self.assertEqual([e["step"] for e in events if e["event"] == "STEP_STARTED"][3:-2],
                         list(__import__("isedraf.audit", fromlist=["x"]).SECTIONS))
        text = ""
        for name in files:
            with open(name) as fh:
                text += fh.read()
        for value in (CANARY, "Canary Gecos", "canaryhost", "canarybanner", self.base, "SDS-",
                      "0123456789abcdef", "/etc", "root"):
            self.assertNotIn(value, text)
        self.assertEqual(verify.verify_store(self.store), [])

    def test_a_log_that_cannot_be_written_changes_nothing_else(self):
        plain = self.audit()
        shutil.rmtree(self.store)
        os.mkdir(self.store, 0o700)
        with open(os.path.join(self.store, "logs"), "w"):
            pass
        code, out, err = self.audit()
        self.assertEqual((code, out), plain[:2])
        self.assertEqual(err, "isedraf: the run log could not be written (ENOTDIR).\n"
                              "  This changes neither the run's result nor its exit code.\n")
        self.assertEqual(self.run_(["verify"])[0], 0)
        self.assertEqual(self.run_(["list"])[0], 0)

    def test_list_names_the_last_log(self):
        self.audit()
        _code, out, _err = self.run_(["list"])
        self.assertIn(self.log_files()[-1], out.decode("utf-8"))
        self.assertNotIn(b"run log", self.run_(["list"], patch=CLOSED)[1])
        self.assertEqual(stateroot.W1A_DIRECTORIES, ("snapshots", "tmp", "ledger"))


if __name__ == "__main__":
    unittest.main()
