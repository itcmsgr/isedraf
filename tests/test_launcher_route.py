# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The Full Audit route: outer refusals, constant unit, and the in-unit launcher.
# Implements: AUTH-019, AUTH-020, AUTH-021, AUTH-022, AUTH-023, AUTH-026, AUTH-027, EXEC-010,
#             IQ-063, D-129
#
# v0.2 P5b-3. Unprivileged. The outer entry is exercised with euid replaced and its relay
# captured (IQ-062); the in-unit launcher runs end to end in a temporary store whose owner
# constants are this test's uid, with stand-in programs in place of the reduced engine and its cleanup
# that use exactly the same descriptor placement. The stand-in engine asks the supervisor
# for read_shadow_v1 over fds 3 and 4 and must be refused: the channel is served, and
# nothing is enabled. Root, setpriv and systemd themselves are proven on the lab corpus (P6).
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3,true,false"
# =============================================================================
"""v0.2 P5b-3: outer entry refusals, the constant systemd-run command, the unit launcher."""
import fcntl
import io
import os
import shutil
import signal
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

from isedraf import commands, ledger, snapshot, stateroot, verify    # noqa: E402
from isedraf.launcher import engine, outer, reportforms, reportunit, store, unit  # noqa: E402
from isedraf.supervisor import contracts                             # noqa: E402
import check_privileged_operations as gate                           # noqa: E402
import test_evidence_limits as fixtures                              # noqa: E402

UID, GID = os.getuid(), os.getgid()

EARLIER = "SDS-20261222T000000Z-0123456789abcdef"
ENGINE = r'''
import os, sys
sys.path.insert(0, %(lib)r)
from isedraf import fixedop, identity, snapshot
from isedraf.supervisor import protocol
mode = %(mode)r
channel = fixedop.Channel(3, 4)
res = channel.request("read_shadow_v1")
if res["status"] != protocol.COMPLETED or res["bytes"] != %(shadow)r:
    sys.exit(3)
os.close(3); os.close(4)
run_id = os.path.basename(os.getcwd())
ident = identity.collect(%(host)r + "/etc/machine-id")
created_at, sid, _r, _e = snapshot.new_ids()
built = snapshot.build(ident, sid, run_id, created_at, "SYSTEM_PRODUCTION", "0.0.0",
                       run_mode="FULL_AUDIT")
os.umask(0o077)
snapshot.write_bundle(".", built)
if mode == "fail":
    sys.exit(64)              # a complete, valid bundle - and a failed engine
if mode == "slow":
    import time
    time.sleep(30)            # IQ-063: still running when the stop arrives
if mode == "extra":
    with open("notes.txt", "w") as fh:
        fh.write("x")
sys.exit(0)
'''

CLEAN = ("import os, shutil\nfor n in os.listdir('.'):\n"
         "    shutil.rmtree(n) if os.path.isdir(n) and not os.path.islink(n) else os.unlink(n)\n")


def euid0():
    return mock.patch.object(os, "geteuid", return_value=0)


class RootHelp(unittest.TestCase):
    """D-129 (AUTH-019 as amended for v0.5): the help forms are answered under root before
    any other check, from the installed command definitions, and touch nothing else."""

    def answer(self, argv, euid=0):
        out, err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        self.addCleanup(out.close)
        self.addCleanup(err.close)
        forbidden = mock.Mock(side_effect=AssertionError("help started something"))
        with mock.patch.object(os, "geteuid", return_value=euid), \
                mock.patch.object(outer, "relay", forbidden), \
                mock.patch.object(outer, "unsafe_install", forbidden), \
                mock.patch.object(outer.subprocess, "run", forbidden), \
                mock.patch.object(outer.subprocess, "Popen", forbidden), \
                mock.patch.object(outer.ids, "new_id", forbidden), \
                mock.patch("builtins.open", forbidden):
            code = outer.answer_help(argv, out.fileno(), err.fileno())
        texts = []
        for handle in (out, err):
            handle.seek(0)
            texts.append(handle.read().decode("utf-8"))
        return code, texts[0], texts[1]

    def test_every_help_form_is_answered_with_the_shared_text(self):
        for form in commands.help_forms():
            for euid in (0, 1000):          # root, and a sudo-entered user (SUDO_USER set)
                code, out, err = self.answer(list(form), euid)
                self.assertEqual((code, out, err), commands.answer(form), form)
                self.assertEqual(code, 0, form)
                self.assertTrue(out, form)

    def test_bare_isedraf_under_root_is_the_start_page(self):
        code, out, err = self.answer([])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("sudo isedraf baseline approve", out)
        self.assertIn("never an automatic next step", out)

    def test_the_version_is_the_installed_version(self):
        from isedraf import ENGINE_VERSION
        self.assertEqual(self.answer(["--version"]), (0, "isedraf %s\n" % ENGINE_VERSION, ""))

    def test_an_unknown_help_topic_exits_64_and_lists_the_commands(self):
        code, out, err = self.answer(["help", "prune"])
        self.assertEqual((code, out), (64, ""))
        self.assertIn("unknown command 'prune'", err)
        self.assertIn("baseline approve", err)

    def test_main_answers_help_before_the_privilege_check(self):
        # A sudo-entered non-root user (geteuid != 0) gets help, never the refusal.
        err = io.StringIO()
        with mock.patch.object(outer, "answer_help", return_value=0) as helped, \
                mock.patch.object(os, "geteuid", return_value=1000):
            self.assertEqual(outer.main(["--help"], err), 0)
        helped.assert_called_once_with(["--help"])
        self.assertEqual(err.getvalue(), "")

    def test_an_operational_form_is_not_a_help_form(self):
        for form in (("audit",), ("report",), ("evaluate",), ("baseline", "approve")):
            self.assertIsNone(outer.answer_help(list(form)), form)


class OuterEntry(unittest.TestCase):

    def call(self, argv):
        err = io.StringIO()
        return outer.main(argv, err), err.getvalue()

    def test_anything_but_audit_and_report_is_refused_with_the_auth019_message(self):
        # AUTH-032: `report`, alone or with one format, is the one more root invocation;
        # nothing that writes into the store or names a path gets through.
        with euid0():
            for argv in (["audit", "--root", "/tmp"], ["identity"], ["audit", "audit"],
                         ["report", "--save"], ["report", "--profile", "/tmp/p.json"],
                         ["report", "--json", "--html"], ["report", "/var/lib/isedraf"],
                         ["report", "--json", "--save"], ["inventory"],
                         # D-65: the framework forms are fixed - one order, the literal `all`,
                         # nothing before, between or after.
                         ["report", "--framework", "all"], ["report", "--framework"],
                         ["report", "--framework", "all", "--csv"],
                         ["report", "--framework", "all", "--html"],
                         ["report", "--csv", "--framework"],
                         ["report", "--csv", "--framework", "NIST-CSF"],
                         ["report", "--html", "--framework", "NIST-CSF"],
                         ["report", "--html", "--framework", "ALL"],
                         ["report", "--html", "--framework", ""],
                         ["report", "--html", "--framework", "all,NIST-CSF"],
                         ["report", "--html", "--framework", "/tmp/pack.json"],
                         ["report", "--csv", "--framework", "../../../tmp/pack"],
                         ["report", "--csv", "--framework=all"],
                         ["report", "--csv", "--framework", "all", "--save"],
                         ["report", "--csv", "--framework", "all", "all"],
                         ["report", "--csv", "--framework", "all", "--framework", "all"],
                         ["report", "--csv", "--save"], ["report", "--save", "--csv"],
                         ["report", "--csv", "--csv"], ["report", "--html", "--html"],
                         ["report", "--csv", "--html"], ["report", "--csv", "x"],
                         ["report", "--html", "--csv", "--framework", "all"],
                         ["report", "--csv", "--profile", "/tmp/p.json"],
                         ["report", "--json", "--framework"], ["report", "--json", "--json"],
                         ["report", "--json", "--framework", "NIST-CSF"],
                         ["report", "--json", "--framework=all"],
                         ["report", "--framework", "all", "--json"],
                         ["report", "--json", "--framework", "all", "--save"],
                         ["report", "--json", "--framework", "all", "all"],
                         ["report", "--json", "--framework", "all",
                          "SDS-20261101T000000Z-0123456789abcdef"],
                         # AUTH-033 (D-126): evaluate takes no argument - never a snapshot or path.
                         ["evaluate", "--snapshot", "SDS-20261101T000000Z-0123456789abcdef"],
                         ["evaluate", "/var/lib/isedraf"], ["evaluate", "evaluate"],
                         ["explain", "ISE-ACCOUNT-001"],
                         # D-129: only the listed help forms are answered; these are not.
                         ["audit", "--help"], ["--version", "audit"], ["--all"], ["-V"],
                         # AUTH-034 (D-128): baseline approve names no snapshot.
                         ["baseline"], ["baseline", "approve", "SDS-20261111T000000Z-0123456789abcdef"]):
                code, err = self.call(argv)
                self.assertEqual(code, 70, argv)
                self.assertIn("isedraf: Under sudo or root, ISEDRAF runs only:\n"
                              "  sudo isedraf audit              Full Audit\n", err)
                self.assertIn("  sudo isedraf baseline approve   its baseline\n"
                              "  sudo isedraf list               what the system store holds", err)
                self.assertIn("Nothing was collected or written. Run every other ISEDRAF "
                              "command as your\nnormal user.", err)

    def test_a_report_invocation_runs_the_read_only_report_unit(self):
        self.environment()
        for argv, *form in ((["report"], "markdown"), (["report", "--json"], "json"),
                          (["report", "--html"], "html"), (["report", "--csv"], "csv"),
                          (["report", "--csv", "--framework", "all"], "csv-frameworks"),
                          (["report", "--html", "--framework", "all"], "html-frameworks"),
                          (["report", "--json", "--framework", "all"], "json-frameworks"),
                          (["report", "--since", EARLIER], "markdown", EARLIER),
                          (["report", "--html", "--sanitized"], "html", None, True),
                          (["report", "--json", "--framework", "all", "--since", EARLIER,
                            "--sanitized"], "json-frameworks", EARLIER, True)):
            with mock.patch.object(outer, "relay", return_value=0) as relay:
                self.call(argv)
            unit_argv, env = relay.call_args[0][:2]
            run_id = next(a for a in unit_argv if a.startswith("RUN-"))
            self.assertEqual(unit_argv[unit_argv.index(run_id) + 1:], reportforms.words(*form))
            self.assertEqual(unit_argv, outer.report_unit_argv(run_id, *form))
            self.assertTrue(unit_argv[5].startswith("--unit=isedraf-report-RUN-"))
            self.assertEqual(env, outer.EXEC_ENVIRONMENT)

    def test_a_non_root_caller_is_refused(self):
        code, _err = self.call(["audit"])
        self.assertEqual(code, 70)

    def test_a_package_outside_the_root_owned_install_root_is_unsafe(self):
        with euid0():
            code, err = self.call(["audit"])
        self.assertEqual(code, 64)
        self.assertIn("ENGINE_UNSAFE_INSTALL", err)

    def environment(self, release="ID=debian\nVERSION_ID=\"12\"\n", systemd=True,
                    getent="/bin/true"):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        path = os.path.join(base, "os-release")
        with open(path, "w") as fh:
            fh.write(release)
        runtime = base if systemd else os.path.join(base, "absent")
        patches = [euid0(), mock.patch.object(outer, "unsafe_install", return_value=None),
                   mock.patch.object(outer, "OS_RELEASE", path),
                   mock.patch.object(outer, "SYSTEMD_RUNTIME", runtime),
                   mock.patch.object(outer, "SYSTEMD_RUN", "/bin/true"),
                   mock.patch.object(outer, "GETENT", getent)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_an_unsupported_platform_is_refused(self):
        self.environment(release="ID=fedora\nVERSION_ID=44\n")
        code, err = self.call(["audit"])
        self.assertEqual(code, 70)
        self.assertIn("FULL_AUDIT_UNSUPPORTED", err)

    def test_a_host_without_systemd_is_refused(self):
        self.environment(systemd=False)
        code, err = self.call(["audit"])
        self.assertEqual(code, 70)
        self.assertIn("FULL_AUDIT_UNSUPPORTED", err)

    def test_a_missing_isedraf_account_is_refused(self):
        self.environment(getent="/bin/false")
        code, err = self.call(["audit"])
        self.assertEqual(code, 70)
        self.assertIn("ENGINE_IDENTITY_MISSING", err)

    def test_a_supported_host_runs_exactly_the_constant_unit_through_the_relay(self):
        self.environment()
        # The units of the audit-control probe come before it: test_audit_probe.
        with mock.patch.object(outer, "relay", return_value=0) as relay, \
                mock.patch.object(contracts, "probe_enabled", return_value=()), \
                mock.patch.object(os, "execve") as execve:
            self.call(["audit"])
        execve.assert_not_called()
        argv, env, out_fd, err_fd = relay.call_args[0]
        self.assertEqual(argv[0], "/bin/true")
        self.assertEqual(env, outer.EXEC_ENVIRONMENT)
        self.assertEqual((out_fd, err_fd), (1, 2))
        run_id = argv[-1]
        with mock.patch.object(outer, "SYSTEMD_RUN", "/bin/true"):
            self.assertEqual(argv, outer.unit_argv(run_id))

    def test_platform_reads_only_id_and_version(self):
        self.assertEqual(outer.platform('ID="rocky"\nVERSION_ID="9.4"\nNAME=x\n'), ("rocky", "9"))
        self.assertEqual(outer.platform("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), ("ubuntu", "24.04"))


class TheUnitIsConstant(unittest.TestCase):

    def argv(self):
        return outer.unit_argv("RUN-20261008T000000Z-" + "a" * 16)

    def properties(self):
        argv = self.argv()
        return [argv[i + 1] for i, a in enumerate(argv) if a == "--property"]

    def test_the_bounding_set_is_the_measured_route_set(self):
        vocab = gate.vocabulary()
        bounding = [p for p in self.properties() if p.startswith("CapabilityBoundingSet=")]
        self.assertEqual(len(bounding), 1)
        self.assertEqual(sorted(bounding[0].split("=", 1)[1].split()),
                         sorted(vocab["capability_measured_route"]))

    def test_no_state_directory_and_a_missing_root_is_not_created(self):
        props = self.properties()
        self.assertFalse([p for p in props if p.startswith("StateDirectory")])
        self.assertIn("ReadWritePaths=-/var/lib/isedraf", props)
        self.assertIn("ProtectSystem=strict", props)

    def test_every_stop_of_the_unit_uses_a_signal_systemd_does_not_count_as_clean(self):
        # IQ-063: a SIGTERM death is reported by systemd-run as 0, a complete audit.
        self.assertIn("KillSignal=SIGUSR2", self.properties())

    def test_ambient_is_explicitly_empty_and_the_run_is_time_bounded(self):
        props = self.properties()
        self.assertIn("AmbientCapabilities=", props)
        self.assertTrue([p for p in props if p.startswith("RuntimeMaxSec=")])
        for cap in ("CAP_KILL", "CAP_CHOWN", "CAP_SYS_ADMIN", "CAP_DAC_OVERRIDE"):
            self.assertNotIn(cap, " ".join(self.argv()))

    def test_the_report_unit_cannot_write_the_store(self):
        argv = outer.report_unit_argv("RUN-20261010T000000Z-" + "a" * 16, "markdown")
        props = [argv[i + 1] for i, a in enumerate(argv) if a == "--property"]
        self.assertFalse([p for p in props if p.startswith("ReadWritePaths=")])
        self.assertIn("ProtectSystem=strict", props)
        self.assertEqual(sorted(props), sorted(p for p in self.properties()
                                               if not p.startswith("ReadWritePaths=")))
        with self.assertRaises(ValueError):
            outer.report_unit_argv("RUN-20261010T000000Z-" + "a" * 16, "/etc/passwd")

    def test_the_report_route_admits_exactly_seven_forms_of_one_unit(self):
        # D-65: the added forms change the format word and nothing else of the unit.
        self.assertEqual(set(outer.REPORT_INVOCATIONS), {
            ("report",), ("report", "--json"), ("report", "--html"), ("report", "--csv"),
            ("report", "--html", "--framework", "all"),
            ("report", "--csv", "--framework", "all"),
            ("report", "--json", "--framework", "all")})
        self.assertEqual(sorted(outer.REPORT_INVOCATIONS.values()), sorted(reportforms.FORMATS))
        run_id = "RUN-20261222T000000Z-" + "a" * 16
        plain = outer.report_unit_argv(run_id, "markdown")
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SETGID CAP_SETPCAP "
                      "CAP_SETUID", plain)
        for fmt in reportunit.FORMATS:
            self.assertEqual(outer.report_unit_argv(run_id, fmt), plain[:-1] + [fmt])
            self.assertEqual(reportunit.render_argv(fmt),
                             reportunit.render_argv("markdown")[:-1] + [fmt])

    def test_a_named_run_and_a_sanitized_copy_are_fixed_forms(self):
        """D-140 items 7 and 8: an identifier and a word, in one order; nothing else gets in."""
        self.assertEqual(len(reportforms.FORMS), 20)
        run_id = "RUN-20261222T000000Z-" + "a" * 16
        plain = outer.report_unit_argv(run_id, "markdown")
        for argv, (fmt, since, sanitized) in reportforms.FORMS.items():
            given = [EARLIER if a == reportforms.RUN else a for a in argv]
            form = reportforms.admitted(given)
            self.assertEqual(form, (fmt, EARLIER if since else None, sanitized))
            words = reportforms.words(*form)
            self.assertEqual(reportforms.read(words), form)
            self.assertEqual(outer.report_unit_argv(run_id, *form), plain[:-1] + words)
            self.assertEqual(reportunit.render_argv(*form),
                             reportunit.render_argv("markdown")[:-1] + words)
        for argv in (["report", "--since"], ["report", "--since", "SDS-ID"],
                     ["report", "--since", "/var/lib/isedraf"], ["report", "--since", "../x"],
                     ["report", "--since", EARLIER + "/.."], ["report", "--since", EARLIER + "\n"],
                     ["report", "--since", run_id], ["report", "--since", EARLIER, "--json"],
                     ["report", "--since", EARLIER, "--since", EARLIER],
                     ["report", "--csv", "--since", EARLIER], ["report", "--sanitized"],
                     ["report", "--csv", "--sanitized"], ["report", "--sanitized", "--html"],
                     ["report", "--html", "--sanitized", "--sanitized"],
                     ["report", "--html", "--sanitized", "--save"],
                     ["report", "--html", "--sanitized", "--since", EARLIER],
                     ["compare"], ["compare", "--from", EARLIER], ["export", EARLIER, "--sanitized"]):
            self.assertIsNone(reportforms.admitted(argv), argv)
        for words in ([], ["markdown", "x"], ["csv", EARLIER], ["markdown", "sanitized"],
                      ["html", EARLIER, "x"], ["html", EARLIER, "sanitized", "sanitized"],
                      ["sanitized"], ["html", "sanitized", EARLIER], ["html", "--sanitized"]):
            self.assertIsNone(reportforms.read(words), words)

    def test_only_the_run_id_varies_and_it_is_never_a_path(self):
        a = outer.unit_argv("RUN-20261008T000000Z-" + "a" * 16)
        b = outer.unit_argv("RUN-20261008T000001Z-" + "b" * 16)
        self.assertEqual([x for x, y in zip(a, b) if x != y],
                         ["--unit=isedraf-audit-RUN-20261008T000000Z-" + "a" * 16,
                          "RUN-20261008T000000Z-" + "a" * 16])
        for bad in ("../../etc", "RUN-x", "SDS-20261008T000000Z-" + "a" * 16):
            with self.assertRaises(ValueError):
                outer.unit_argv(bad)


class InTheUnit(fixtures.Host):

    def setUp(self):
        super().setUp()
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        self.root = os.path.join(base, "isedraf")
        os.mkdir(self.root, 0o700)
        os.chmod(self.root, 0o700)
        self.script = os.path.join(base, "engine.py")
        self.mode("ok")
        patches = [mock.patch.object(store, "OWNER_UID", UID),
                   mock.patch.object(store, "OWNER_GID", GID),
                   mock.patch.object(engine, "ARGV", (sys.executable, "-IB", self.script)),
                   mock.patch.object(engine, "CLEAN_ARGV", (sys.executable, "-IB", "-c", CLEAN)),
                   mock.patch.object(unit, "engine_uid", return_value=UID),
                   mock.patch.object(unit, "remaining_processes", return_value=[]),
                   # The supervisor performs read_shadow_v1 against the fixture host.
                   mock.patch.object(contracts, "HOST_ROOT", self.host)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        _ts, _s, self.run_id, _e = snapshot.new_ids()

    def mode(self, mode):
        with open(self.script, "w") as fh:
            fh.write(ENGINE % {"lib": os.path.abspath(LIB), "host": self.host, "mode": mode,
                               "shadow": fixtures.FILES["etc/shadow"].encode()})

    def launch(self):
        err = io.StringIO()
        return unit.run(self.run_id, self.root, err), err.getvalue()

    def snapshots(self):
        path = os.path.join(self.root, "snapshots")
        return sorted(os.listdir(path)) if os.path.isdir(path) else []

    def test_a_run_is_promoted_ledgered_and_verified(self):
        code, err = self.launch()
        self.assertIn(code, (0, 2), err)
        self.assertEqual(len(self.snapshots()), 1)
        self.assertEqual(len(ledger.read_records(self.root)), 1)
        self.assertEqual(verify.verify_store(self.root), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    # -- IQ-063: a stopped run is never committed; a committed run is never undone ----------

    def interrupted(self, when):
        """Send the unit's stop (SIGUSR2, as `systemctl kill --kill-whom=all` does) to the
        launcher - and, mid-run, to the engine - at `when`."""
        started = []
        real_start, real_check, real_promote = engine.start, store.check_staged, store.promote

        def start(*a, **k):
            proc = real_start(*a, **k)
            started.append(proc)
            if when == "mid-run":
                def stop():
                    os.kill(proc.pid, signal.SIGUSR2)
                    os.kill(os.getpid(), signal.SIGUSR2)
                threading.Timer(1.0, stop).start()
            return proc

        def check_staged(*a, **k):
            if when == "before-commit":
                os.kill(os.getpid(), signal.SIGUSR2)
            return real_check(*a, **k)

        def promote(*a, **k):
            if when == "during-commit":
                os.kill(os.getpid(), signal.SIGUSR2)     # blocked: delivered after the commit
            return real_promote(*a, **k)
        previous = dict((s, signal.getsignal(s)) for s in unit.STOP_SIGNALS)
        self.addCleanup(lambda: [signal.signal(s, h) for s, h in previous.items()])
        self.addCleanup(lambda: unit._stop.clear())       # main() clears it in production
        unit.install_stop_handler()
        with mock.patch.object(engine, "start", start), \
                mock.patch.object(store, "check_staged", check_staged), \
                mock.patch.object(store, "promote", promote):
            return self.launch()

    def test_a_stop_mid_run_commits_nothing_and_leaves_no_staging(self):
        self.mode("slow")
        code, err = self.interrupted("mid-run")
        self.assertEqual(code, 128 + signal.SIGTERM, err)
        self.assertIn("INTERRUPTED", err)
        self.assertEqual(self.snapshots(), [])
        self.assertEqual(ledger.read_records(self.root), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_a_stop_just_before_the_commit_commits_nothing(self):
        code, err = self.interrupted("before-commit")
        self.assertEqual(code, 128 + signal.SIGTERM, err)
        self.assertEqual(self.snapshots(), [])
        self.assertEqual(ledger.read_records(self.root), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_a_stop_during_the_commit_lets_it_finish_and_the_snapshot_stays_valid(self):
        code, err = self.interrupted("during-commit")
        self.assertIn(code, (0, 2), err)
        self.assertEqual(len(self.snapshots()), 1)
        self.assertEqual(len(ledger.read_records(self.root)), 1)
        self.assertEqual(verify.verify_store(self.root), [])

    def test_once_the_run_has_returned_a_late_stop_cannot_change_its_end(self):
        before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, before)
        previous = dict((s, signal.getsignal(s)) for s in unit.STOP_SIGNALS)
        self.addCleanup(lambda: [signal.signal(s, h) for s, h in previous.items()])
        with mock.patch.object(unit, "run", return_value=2):
            self.assertEqual(unit.main([self.run_id]), 2)
        blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        self.assertTrue(set(unit.STOP_SIGNALS) <= set(blocked))

    def test_an_engine_that_dies_mid_response_never_crashes_the_launcher(self):
        # Both ways to serve the engine: a Full Audit that holds the answers of the audit probes
        # takes the second one.
        gone = mock.Mock(side_effect=BrokenPipeError(32, "EPIPE"))
        with mock.patch.object(unit.serve, "serve", gone), \
                mock.patch.object(unit.serve, "answer_requests", gone):
            self.mode("fail")
            code, err = self.launch()
        self.assertTrue(gone.called)
        self.assertEqual(code, 64, err)
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_a_missing_root_is_67_and_never_created(self):
        shutil.rmtree(self.root)
        code, err = self.launch()
        self.assertEqual(code, 67, err)
        self.assertFalse(os.path.lexists(self.root))

    def test_a_non_conforming_root_is_67_and_untouched(self):
        os.chmod(self.root, 0o755)
        code, _err = self.launch()
        self.assertEqual(code, 67)
        self.assertEqual(os.stat(self.root).st_mode & 0o777, 0o755)
        self.assertEqual(os.listdir(self.root), [])

    def test_a_held_lock_is_66_and_nothing_runs(self):
        store.prepare(self.root)
        fd = os.open(os.path.join(self.root, stateroot.LOCK_NAME), os.O_RDWR)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, _err = self.launch()
        self.assertEqual(code, 66)
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_a_failed_engine_is_never_promoted_and_its_staging_is_removed(self):
        self.mode("fail")
        code, err = self.launch()
        self.assertEqual(code, 64, err)
        self.assertEqual(self.snapshots(), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_an_undeclared_staged_file_is_refused_and_removed(self):
        self.mode("extra")
        code, err = self.launch()
        self.assertEqual(code, 64)
        self.assertIn("undeclared", err)
        self.assertEqual(self.snapshots(), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "tmp")), [])

    def test_a_remaining_engine_process_refuses_the_promotion(self):
        with mock.patch.object(unit, "remaining_processes", return_value=["4242"]):
            code, err = self.launch()
        self.assertEqual(code, 64)
        self.assertIn("ENGINE_PROCESS_REMAINS", err)
        self.assertEqual(self.snapshots(), [])

    def test_a_stale_staging_of_an_earlier_run_is_removed(self):
        store.prepare(self.root)
        _ts, _s, old, _e = snapshot.new_ids()
        stale = store.make_staging(self.root, old)
        os.mkdir(os.path.join(stale, "state"), 0o700)
        with open(os.path.join(stale, "state", "x.json"), "w") as fh:
            fh.write("{}")
        code, err = self.launch()
        self.assertIn(code, (0, 2), err)
        self.assertFalse(os.path.lexists(stale))

    def test_the_launcher_takes_exactly_one_run_id(self):
        self.assertEqual(unit.main([]), 64)
        self.assertEqual(unit.main(["RUN-x", "y"]), 64)
        err = io.StringIO()
        self.assertEqual(unit.run("../escape", self.root, err), 64)


if __name__ == "__main__":
    unittest.main()
