# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The time synchronization section: parsers, the three answers, the version boundary.
# Implements: REC-001, REC-002, REC-005, SCOPE-022, D-115
#
# The fixtures are the real outputs sampled on 2026-12-01 (Debian 12 and Ubuntu 24.04 with
# systemd-timesyncd, Rocky 9.7 and AlmaLinux 9.7 with chrony), right after boot and about a
# minute later; server addresses and pool names are replaced by documentation values (RFC 5737,
# .test). Design: docs/development/V0_7X_TIME_SYNCHRONIZATION_DESIGN.md.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Time synchronization section."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import audit, cli, hostio, snapshot, verify                   # noqa: E402
from isedraf.report import sections as report_sections                     # noqa: E402
from isedraf.timesync import acquire, sources                              # noqa: E402
import test_baseline                                                       # noqa: E402

SHOW_SYNCED = ("Timezone=UTC\nLocalRTC=no\nCanNTP=yes\nNTP=yes\nNTPSynchronized=yes\n"
               "TimeUSec=Tue 2026-12-01 13:41:20 UTC\n")
SHOW_NOT = SHOW_SYNCED.replace("NTPSynchronized=yes", "NTPSynchronized=no")

TRACKING_SYNCED = """Reference ID    : C000023C (192.0.2.60)
Stratum         : 4
Ref time (UTC)  : Tue Dec 01 13:40:28 2026
System time     : 0.000000559 seconds slow of NTP time
Last offset     : -0.000001460 seconds
RMS offset      : 0.000001460 seconds
Frequency       : 7.586 ppm fast
Residual freq   : -2.990 ppm
Skew            : 0.105 ppm
Root delay      : 0.049546786 seconds
Root dispersion : 0.000311093 seconds
Update interval : 2.0 seconds
Leap status     : Normal
"""
TRACKING_BOOT = """Reference ID    : 00000000 ()
Stratum         : 0
Ref time (UTC)  : Thu Jan 01 00:00:00 1970
System time     : 0.000000000 seconds fast of NTP time
Last offset     : +0.000000000 seconds
RMS offset      : 0.000000000 seconds
Frequency       : 7.586 ppm fast
Residual freq   : +0.000 ppm
Skew            : 0.000 ppm
Root delay      : 1.000000000 seconds
Root dispersion : 1.000000000 seconds
Update interval : 0.0 seconds
Leap status     : Not synchronised
"""
SOURCES_SYNCED = """MS Name/IP address         Stratum Poll Reach LastRx Last sample
===============================================================================
^+ 198.51.100.195                2   6    17    34   -302us[ -303us] +/-   69ms
^+ 198.51.100.1                  3   6    17    34   -395us[ -397us] +/-   35ms
^* 192.0.2.60                    3   6    17    34   +104us[ +103us] +/-   25ms
"""
SOURCES_BOOT = """MS Name/IP address         Stratum Poll Reach LastRx Last sample
===============================================================================
^? 198.51.100.195                2   6     7     0   -544ms[ -544ms] +/-   68ms
^? 198.51.100.1                  3   6     7     0   -544ms[ -544ms] +/-   35ms
^? 192.0.2.60                    3   6     3     2   -543ms[ -543ms] +/-   25ms
"""
TIMESYNC_SYNCED = """       Server: 203.0.113.195 (ntp-pool-2.example.test)
Poll interval: 32s (min: 32s; max 34min 8s)
         Leap: normal
      Version: 4
      Stratum: 2
    Reference: C15DA4C1
    Precision: 1us (-24)
Root distance: 22.071ms (max: 5s)
       Offset: +1.037693s
        Delay: 88.143ms
       Jitter: 0
 Packet count: 1
    Frequency: +0.000ppm
"""
TIMESYNC_BOOT = """       Server: n/a (ntp-pool-1.example.test)
Poll interval: 0 (min: 32s; max 34min 8s)
 Packet count: 0
"""
CHRONY_CONF = """# Use public servers
pool ntp-pool-2.example.test iburst
sourcedir /run/chrony-dhcp
driftfile /var/lib/chrony/drift
makestep 1.0 3
confdir /etc/chrony/conf.d
include /etc/chrony/extra/*.conf
"""


class Parsers(unittest.TestCase):

    def test_chrony_synced_offset_is_signed_local_minus_reference(self):
        t = sources.parse_chronyc_tracking(TRACKING_SYNCED)
        self.assertEqual((t["reference_id"], t["reference_name"], t["stratum"], t["leap_status"]),
                         ("C000023C", "192.0.2.60", 4, "Normal"))
        self.assertEqual(t["offset_ns"], -559)           # "slow of NTP time" is negative
        self.assertEqual(t["last_offset_ns"], -1460)     # a separate measurement
        self.assertEqual(t["root_dispersion_ns"], 311093)
        self.assertEqual(t["update_interval_ms"], 2000)
        self.assertEqual(t["malformed"], [])

    def test_chrony_fast_is_positive(self):
        t = sources.parse_chronyc_tracking(
            TRACKING_SYNCED.replace("0.000000559 seconds slow", "0.000001872 seconds fast"))
        self.assertEqual(t["offset_ns"], 1872)

    def test_chrony_after_boot(self):
        t = sources.parse_chronyc_tracking(TRACKING_BOOT)
        self.assertEqual((t["reference_id"], t["leap_status"]), ("00000000", "Not synchronised"))
        self.assertIsNone(t["reference_name"])

    def test_chrony_malformed_and_missing(self):
        t = sources.parse_chronyc_tracking("Stratum : four\nSystem time : soon\nno colon here\n")
        self.assertIsNone(t["stratum"])
        self.assertIsNone(t["offset_ns"])
        self.assertEqual(len(t["malformed"]), 3)
        empty = sources.parse_chronyc_tracking("")
        self.assertIsNone(empty["leap_status"])
        self.assertEqual(empty["malformed"], [])

    def test_sources_selected_and_none(self):
        rows, bad = sources.parse_chronyc_sources(SOURCES_SYNCED)
        self.assertEqual([r["state"] for r in rows], ["+", "+", "*"])
        self.assertEqual(bad, [])
        rows, _bad = sources.parse_chronyc_sources(SOURCES_BOOT)
        self.assertEqual([r["state"] for r in rows], ["?", "?", "?"])
        self.assertEqual([r["reach"] for r in rows], ["7", "7", "3"])
        _rows, bad = sources.parse_chronyc_sources("=====\nnot a source line\n")
        self.assertEqual(bad, ["not a source line"])

    def test_timesyncd_offset_is_negated_theta(self):
        s = sources.parse_timesync_status(TIMESYNC_SYNCED)
        self.assertEqual((s["server_address"], s["server_name"], s["stratum"], s["packet_count"]),
                         ("203.0.113.195", "ntp-pool-2.example.test", 2, 1))
        self.assertEqual(s["reported_offset_ns"], 1037693000)
        self.assertEqual(s["offset_ns"], -1037693000)
        self.assertEqual(s["root_distance_ns"], 22071000)
        b = sources.parse_timesync_status(TIMESYNC_BOOT)
        self.assertIsNone(b["server_address"])
        self.assertEqual(b["packet_count"], 0)

    def test_durations(self):
        for text, ns in (("+971.531ms", 971531000), ("785us", 785000), ("0", 0),
                         ("-1.5s", -1500000000), ("2min", 120000000000)):
            self.assertEqual(sources.duration_ns(text), ns, text)
        for text in ("soon", "12", "", None):
            self.assertIsNone(sources.duration_ns(text), text)

    def test_declared_configuration_supported_directives_only(self):
        parsed = sources.parse_chrony_conf(CHRONY_CONF)
        self.assertEqual([d for _n, d, _a in parsed], ["pool", "sourcedir", "confdir", "include"])
        conf = "[Time]\nNTP=192.0.2.1\n#FallbackNTP=x\n[Other]\nNTP=ignored\n"
        self.assertEqual(sources.parse_timesyncd_conf(conf), [(2, "NTP", "192.0.2.1")])


class Answers(unittest.TestCase):

    def test_three_answers_and_the_conflicts(self):
        cases = [
            ((True, True), sources.REPORTED_SYNCHRONIZED),
            ((False, False), sources.REPORTED_NOT_SYNCHRONIZED),
            ((False, None), sources.REPORTED_NOT_SYNCHRONIZED),
            ((None, False), sources.REPORTED_NOT_SYNCHRONIZED),
            ((True, False), sources.NOT_ESTABLISHED),       # conflicting signals
            ((False, True), sources.NOT_ESTABLISHED),       # conflicting signals
            ((True, None), sources.NOT_ESTABLISHED),        # the kernel flag alone
            ((None, None), sources.NOT_ESTABLISHED),
        ]
        for (kernel, mech), expected in cases:
            got, why = sources.answer(kernel, mech, "chrony")
            self.assertEqual(got, expected, (kernel, mech))
            if (kernel, mech) in ((True, False), (False, True)):
                self.assertIn("conflicting signals", why)

    def test_mechanism_views(self):
        synced = sources.parse_chronyc_tracking(TRACKING_SYNCED)
        rows, _ = sources.parse_chronyc_sources(SOURCES_SYNCED)
        self.assertTrue(sources.mechanism_synchronized(sources.CHRONY, synced, rows))
        boot = sources.parse_chronyc_tracking(TRACKING_BOOT)
        self.assertIs(sources.mechanism_synchronized(sources.CHRONY, boot, rows), False)
        none_selected, _ = sources.parse_chronyc_sources(SOURCES_BOOT)
        self.assertIsNone(sources.mechanism_synchronized(sources.CHRONY, synced, none_selected))
        ts = sources.parse_timesync_status(TIMESYNC_SYNCED)
        self.assertTrue(sources.mechanism_synchronized(sources.TIMESYNCD, timesyncd=ts,
                                                       flag_file=True))
        tb = sources.parse_timesync_status(TIMESYNC_BOOT)
        self.assertIs(sources.mechanism_synchronized(sources.TIMESYNCD, timesyncd=tb,
                                                     flag_file=False), False)


class Scripted(object):
    def __init__(self, results):
        self.results, self.calls = results, []

    def __call__(self, argv, timeout=None):
        self.calls.append(tuple(argv))
        return self.results.get(tuple(argv), hostio.Outcome(ok=False, reason="ERROR"))


class Collector(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="isedraf-timesync-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def make(self, rel, text=None):
        path = os.path.join(self.root, rel)
        if text is None:
            os.makedirs(path, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        return path

    def collect(self, results, installed=("timedatectl", "chronyc"), sandboxed=False):
        run = Scripted(results)
        with mock.patch.object(acquire.hostio, "which",
                               lambda name: "/usr/bin/" + name if name in installed else None):
            evidence = acquire.collect(self.root, sandboxed=sandboxed, runner=run, live=True)
        return evidence, run.calls

    def chrony_host(self):
        self.make("run/chrony")
        self.make("etc/chrony.conf", CHRONY_CONF)
        self.make("etc/chrony/conf.d/local.conf", "server 192.0.2.10 iburst\ninclude /x/*.conf\n")

    def test_chrony_synchronized(self):
        self.chrony_host()
        ev, calls = self.collect({
            ("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED),
            ("chronyc", "-n", "tracking"): hostio.Outcome(value=TRACKING_SYNCED),
            ("chronyc", "-n", "sources"): hostio.Outcome(value=SOURCES_SYNCED)})
        self.assertEqual(ev["answer"], sources.REPORTED_SYNCHRONIZED)
        self.assertEqual(ev["mechanism"]["name"], "chrony")
        self.assertEqual(ev["chrony"]["tracking"]["offset_ns"], -559)
        self.assertEqual(ev["chrony"]["sources"]["selected"], ["192.0.2.60"])
        declared = [(d["directive"], d["value"]) for d in ev["declared"]["sources"]]
        self.assertIn(("pool", "ntp-pool-2.example.test iburst"), declared)
        self.assertIn(("server", "192.0.2.10 iburst"), declared)         # from confdir, one level
        unresolved = [(u["directive"], u["reason"]) for u in ev["declared"]["unresolved"]]
        self.assertIn(("sourcedir", "directory absent or not readable"), unresolved)
        self.assertIn(("include", "directory absent or not readable"), unresolved)
        self.assertIn(("include", "nested: followed one level only"), unresolved)
        # unresolved configuration is stated, so the section is PARTIAL, never silently COLLECTED
        self.assertEqual(ev["collection_status"], "PARTIAL")
        self.assertIn("UNRESOLVED_CONFIGURATION", ev["reason"])
        self.assertNotIn(("chronyc", "-n", "sourcestats"), calls)

    def test_chrony_after_boot_is_reported_not_synchronized(self):
        self.make("run/chrony")
        ev, _ = self.collect({
            ("timedatectl", "show"): hostio.Outcome(value=SHOW_NOT),
            ("chronyc", "-n", "tracking"): hostio.Outcome(value=TRACKING_BOOT),
            ("chronyc", "-n", "sources"): hostio.Outcome(value=SOURCES_BOOT)})
        self.assertEqual(ev["answer"], sources.REPORTED_NOT_SYNCHRONIZED)
        self.assertEqual(ev["collection_status"], "COLLECTED")

    def test_full_audit_on_selinux_el9_does_not_run_chronyc(self):
        self.make("run/chrony")
        with mock.patch.object(acquire.inventory_collectors, "selinux_enforcing", lambda: True), \
                mock.patch.object(acquire.inventory_collectors, "selinux_label",
                                  lambda p: "system_u:object_r:chronyc_exec_t:s0"):
            ev, calls = self.collect({("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED)},
                                     sandboxed=True)
        self.assertNotIn(("chronyc", "-n", "tracking"), calls)
        self.assertEqual(ev["queries"]["chronyc -n tracking"]["status"], acquire.NOT_EXECUTED)
        self.assertEqual(ev["answer"], sources.NOT_ESTABLISHED)       # the kernel flag alone
        self.assertEqual(ev["collection_status"], "PARTIAL")
        self.assertIn("MAC_DOMAIN_TRANSITION_UNAVAILABLE", ev["reason"])

    def blocked(self, kernel, rtcsync=True, unit="chronyd.service", pid="663",
                command="/usr/sbin/chronyd\0-F\0002\0"):
        """A Full Audit on EL9: chronyc is not run; the service is seen in the kernel's list."""
        root, self.root = self.root, tempfile.mkdtemp(prefix="isedraf-timesync-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.make("run/chrony")
        self.make("etc/chrony.conf", "pool ntp.example.test iburst\n"
                  + ("rtcsync\n" if rtcsync else "#rtcsync\n"))
        self.make("sys/fs/cgroup/system.slice")
        if unit:
            self.make("sys/fs/cgroup/system.slice/%s/cgroup.procs" % unit, pid + "\n")
            self.make("proc/%s/cmdline" % pid, command)
        with mock.patch.object(acquire.inventory_collectors, "selinux_enforcing", lambda: True), \
                mock.patch.object(acquire.inventory_collectors, "selinux_label",
                                  lambda p: "system_u:object_r:chronyc_exec_t:s0"):
            ev, calls = self.collect({("timedatectl", "show"): hostio.Outcome(value=kernel)},
                                     sandboxed=True)
        self.root = root
        self.assertEqual(calls, [("timedatectl", "show")])                 # nothing more is run
        self.assertEqual(ev["collection_status"], "PARTIAL")      # source and offset not observed
        return ev

    def test_the_kernel_flag_of_a_running_chronyd_with_rtcsync_answers(self):
        """ISE-TIME-001 on EL9: chronyd itself clears the flag, so no question to it is needed."""
        for unit in acquire.CHRONY_UNITS:
            ev = self.blocked(SHOW_SYNCED, unit=unit)
            self.assertEqual(ev["answer"], sources.REPORTED_SYNCHRONIZED)
            self.assertEqual(ev["chrony"]["kernel_flag"], {
                "service_unit": unit, "service_running": True, "controls_clock": True,
                "rtcsync_at": "/etc/chrony.conf:2"})
            self.assertIn("The source and the offset were not read", ev["answer_explanation"])
        self.assertEqual(self.blocked(SHOW_NOT)["answer"], sources.REPORTED_NOT_SYNCHRONIZED)

    def test_the_kernel_flag_alone_never_answers_for_chrony(self):
        for case in ({"rtcsync": False}, {"unit": None}, {"command": ""},
                     {"command": "/usr/sbin/chronyd\0-x\0"},
                     {"command": "/usr/sbin/chronyd\0-4x\0"}, {"pid": "none"}):
            ev = self.blocked(SHOW_SYNCED, **case)
            self.assertEqual(ev["answer"], sources.NOT_ESTABLISHED, case)

    def test_a_flag_chronyd_never_clears_is_no_failure(self):
        """Without rtcsync the flag stays at not synchronized on a clock that follows a source."""
        ev = self.blocked(SHOW_NOT, rtcsync=False)
        self.assertEqual(ev["answer"], sources.NOT_ESTABLISHED)
        self.assertIn("rtcsync", ev["answer_explanation"])
        self.assertEqual(self.blocked(SHOW_NOT, rtcsync=False, unit=None)["answer"],
                         sources.REPORTED_NOT_SYNCHRONIZED)      # nothing keeps the clock

    def test_a_process_named_chronyd_outside_the_service_is_not_the_service(self):
        self.make("proc/4242/comm", "chronyd\n")
        self.make("proc/4242/cmdline", "chronyd\0")
        self.assertFalse(self.blocked(SHOW_SYNCED, unit=None)["chrony"]["kernel_flag"][
            "service_running"])

    def test_timesyncd_synced_and_after_boot(self):
        self.make("run/systemd/timesync")
        self.make("run/systemd/timesync/synchronized", "")
        self.make("etc/systemd/timesyncd.conf", "[Time]\n")
        ev, _ = self.collect({
            ("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED),
            ("timedatectl", "timesync-status"): hostio.Outcome(value=TIMESYNC_SYNCED)},
            installed=("timedatectl",))
        self.assertEqual(ev["mechanism"]["name"], "systemd-timesyncd")
        self.assertEqual(ev["answer"], sources.REPORTED_SYNCHRONIZED)
        self.assertEqual(ev["timesyncd"]["status"]["offset_ns"], -1037693000)
        os.remove(os.path.join(self.root, "run/systemd/timesync/synchronized"))
        ev, _ = self.collect({
            ("timedatectl", "show"): hostio.Outcome(value=SHOW_NOT),
            ("timedatectl", "timesync-status"): hostio.Outcome(value=TIMESYNC_BOOT)},
            installed=("timedatectl",))
        self.assertEqual(ev["answer"], sources.REPORTED_NOT_SYNCHRONIZED)
        self.assertIs(ev["timesyncd"]["synchronized_flag_file"], False)

    def test_a_failing_helper_is_recorded_never_silently_collected(self):
        self.make("run/chrony")
        ev, _ = self.collect({("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED)})
        self.assertEqual(ev["collection_status"], "PARTIAL")
        self.assertIn("HELPER_FAILED", ev["reason"])
        self.assertEqual(ev["answer"], sources.NOT_ESTABLISHED)

    def test_in_the_full_audit_sandbox_a_failing_chronyc_names_the_sandbox(self):
        """The unit has no IP sockets and its account cannot use the daemon's local socket: the
        failure is not evidence about the time service, on any SELinux mode."""
        self.make("run/chrony")
        with mock.patch.object(acquire.inventory_collectors, "selinux_enforcing", lambda: False):
            ev, calls = self.collect({("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED)},
                                     sandboxed=True)
        self.assertIn(("chronyc", "-n", "tracking"), calls)
        self.assertEqual(ev["collection_status"], "PARTIAL")
        self.assertIn("HELPER_FAILED: chronyc -n tracking", ev["reason"])
        self.assertIn("no IP sockets", ev["reason"])
        self.assertNotIn("service not running", ev["reason"])
        self.assertEqual(ev["answer"], sources.NOT_ESTABLISHED)

    def test_no_mechanism_and_nothing_readable(self):
        ev, _ = self.collect({}, installed=())
        self.assertEqual(ev["mechanism"]["name"], "none")
        self.assertEqual(ev["collection_status"], "NOT_TESTED")
        self.assertEqual(ev["answer"], sources.NOT_ESTABLISHED)

    @unittest.skipIf(os.geteuid() == 0, "permission fixtures need an unprivileged user")
    def test_an_unreadable_configuration_file_is_recorded(self):
        self.make("run/chrony")
        path = self.make("etc/chrony.conf", CHRONY_CONF)
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        ev, _ = self.collect({("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED)})
        self.assertEqual(ev["declared"]["files"], [{"path": "/etc/chrony.conf", "read": False}])

    def test_a_linked_configuration_file_is_not_followed(self):
        self.make("run/chrony")
        target = self.make("elsewhere.conf", "server 192.0.2.99\n")
        os.makedirs(os.path.join(self.root, "etc"), exist_ok=True)
        os.symlink(target, os.path.join(self.root, "etc/chrony.conf"))
        ev, _ = self.collect({("timedatectl", "show"): hostio.Outcome(value=SHOW_SYNCED)})
        self.assertEqual(ev["declared"]["sources"], [])
        self.assertEqual(ev["declared"]["files"], [{"path": "/etc/chrony.conf", "read": False}])


class ReportRows(unittest.TestCase):

    def test_three_states(self):
        synced = {"answer": sources.REPORTED_SYNCHRONIZED, "answer_explanation": "x",
                  "mechanism": {"name": "chrony"}, "kernel": {"synchronized": True},
                  "chrony": {"tracking": sources.parse_chronyc_tracking(TRACKING_SYNCED),
                             "sources": {"selected": ["192.0.2.60"]}},
                  "declared": {"sources": [{}], "unresolved": []}}
        rows = dict(report_sections.summarize("time", {"evidence": synced}))
        self.assertIn("192.0.2.60 (reference C000023C)", rows["Selected source"])
        self.assertEqual(rows["Offset (measurement, local - reference)"], "-559 ns")
        self.assertNotIn("Event times", rows)
        boot = dict(synced, answer=sources.REPORTED_NOT_SYNCHRONIZED, kernel={"synchronized": False})
        rows = dict(report_sections.summarize("time", {"evidence": boot}))
        self.assertEqual(rows["Event times"], report_sections.CLOCK_RESERVATION)
        unknown = dict(synced, answer=sources.NOT_ESTABLISHED, chrony=None)
        rows = dict(report_sections.summarize("time", {"evidence": unknown}))
        self.assertTrue(rows["Answer"].startswith("NOT_ESTABLISHED"))
        self.assertNotIn("Selected source", rows)


def without_time(real_sections):
    return tuple(n for n in real_sections if n != "time")


class Boundary(test_baseline.Store):
    """Owner decision A: sections/time.json is required per audit run from 0.7.1-dev."""

    def test_the_threshold(self):
        for v in ("0.7.0-dev", "0.7.0-rc2", "0.7.0", "0.6.0"):
            self.assertFalse(snapshot.time_section_required(v), v)
        for v in ("0.7.1-dev", "0.7.1", "0.8.0", "not-a-version"):
            self.assertTrue(snapshot.time_section_required(v), v)

    def test_a_new_audit_run_binds_the_time_section_and_verifies(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.1-dev"):
            self.audit()
        self.assertEqual(verify.verify_store(self.store), [])
        sid = sorted(os.listdir(os.path.join(self.store, "snapshots")))[-1]
        self.assertTrue(os.path.isfile(os.path.join(self.store, "snapshots", sid,
                                                    snapshot.TIME_SECTION)))

    def test_an_older_audit_run_without_it_still_verifies(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0"), \
                mock.patch.object(audit, "SECTIONS", without_time(audit.SECTIONS)):
            self.audit()
        self.assertEqual(verify.verify_store(self.store), [])

    def test_a_writer_that_omits_it_fails_verification(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.1-dev"), \
                mock.patch.object(audit, "SECTIONS", without_time(audit.SECTIONS)):
            self.write_host()
            self.run_cli(["audit", "--root", self.host])
        problems = verify.verify_store(self.store)
        self.assertTrue(any("sections/time.json is required for an audit run" in p
                            for p in problems), problems)


if __name__ == "__main__":
    unittest.main(verbosity=0)
