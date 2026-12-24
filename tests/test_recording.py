#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The recording view, the operational observations, their place in the report and the
#          closed command.
# Implements: D-76, D-135, REC-001, REC-003, REC-005, EVID-031
#
# The evidence is made by the section's own collector over trees and log directories made for
# the test; every record is invented.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Recording view tests."""
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import cli, commands, recordingtext, summary                 # noqa: E402
from isedraf.auditsys import sources                                      # noqa: E402
from isedraf.recording import observations, rules, view                   # noqa: E402
from isedraf.report import overview, render                                 # noqa: E402
import test_audit_log_window as window_                                   # noqa: E402
import test_auditsys_kernel as kernel_                                    # noqa: E402
import test_evaluate as slice_                                            # noqa: E402
import test_report_model_v2 as v2                                         # noqa: E402

TIME = ("settimeofday", "clock_settime", "adjtimex")
BOTH = "".join("-a always,exit -F arch=%s -S adjtimex,settimeofday,clock_settime%s -F key=t\n"
               % (arch, extra) for arch, extra in (("b64", ""), ("b32", "")))


def records(text):
    return [r for _n, r in sources.parse_rules_text(text)]


class Rules(unittest.TestCase):

    def calls(self, text):
        return rules.by_system_call(records(text), TIME)[0]

    def test_calls_need_a_rule(self):
        self.assertEqual(self.calls(""), rules.NOT_CONFIGURED)
        self.assertEqual(self.calls("-w /etc/passwd -p wa\n"), rules.NOT_CONFIGURED)
        self.assertEqual(self.calls(BOTH), rules.RECORDS)
        self.assertEqual(self.calls(BOTH.splitlines()[0]), rules.RECORDS_IN_PART)
        self.assertEqual(self.calls("-a always,exit -S all -F path=/usr/bin/sudo -F perm=x\n"),
                         rules.NOT_CONFIGURED)
        self.assertEqual(self.calls("-a always,exit -F arch=b64 -S adjtimex -F auid>=1000\n"),
                         rules.RECORDS_IN_PART)

    def test_what_stops_a_record(self):
        self.assertEqual(self.calls("-a never,task\n" + BOTH), rules.NOT_CONFIGURED)
        self.assertEqual(self.calls(BOTH + "-a never,exclude -F msgtype=SYSCALL\n"),
                         rules.NOT_CONFIGURED)
        self.assertEqual(self.calls("-a never,exit -S adjtimex\n" + BOTH), rules.NOT_ESTABLISHED)
        self.assertEqual(self.calls(BOTH + "-D\n"), rules.NOT_CONFIGURED)
        self.assertEqual(self.calls("-w /a -Z\n"), rules.NOT_ESTABLISHED)

    def test_programs_need_none(self):
        def ask(text):
            return rules.written_by_programs(records(text), ("USER_AUTH", "USER_LOGIN"))[0]
        self.assertEqual(ask(""), rules.NO_RULE_NEEDED)
        self.assertEqual(ask("-a always,exclude -F msgtype=CWD\n"), rules.NO_RULE_NEEDED)
        self.assertEqual(ask("-a always,exclude -F msgtype=USER_AUTH\n"), rules.RECORDS_IN_PART)
        self.assertEqual(ask("-a never,user\n"), rules.NOT_CONFIGURED)
        self.assertEqual(ask("-a never,user -F uid=1000\n"), rules.RECORDS_IN_PART)
        self.assertEqual(ask("-a never,exclude -F msgtype>1100\n"), rules.NOT_ESTABLISHED)


class ViewBase(window_.Host):

    def block(self, status=kernel_.STATUS, loaded="No rules\n", log=None, channel=True, time=None):
        self.configured()
        if log is not None:
            self.log("audit.log", log)
        given = kernel_.given(status, loaded) if status else None
        ev = self.section(kernel=given) if channel else self.collect()
        self.sections = {"auditsys": {"collection_status": "PARTIAL", "evidence": ev}}
        if time:
            self.sections["time"] = {"evidence": {"answer": time}}
        block = view.derive(self.sections)
        for entry in block["classes"]:
            self.assertIn(entry["answer"], view.ANSWERS)
        return block

    def answers(self, block):
        return dict((c["event_class"].lower(), c["answer"]) for c in block["classes"])


class View(ViewBase):

    def test_no_loaded_rules_is_not_nothing_recorded(self):
        block = self.block(log=window_.user("USER_AUTH", 1, "/usr/sbin/sshd"))
        got = self.answers(block)
        self.assertEqual((got["authentication"], got["ssh_session"], got["account_change"],
                          got["audit_config_change"], got["time_change"], got["module_loading"]),
                         ("OBSERVED", "OBSERVED", "NOT_OBSERVED_IN_WINDOW",
                          "NOT_OBSERVED_IN_WINDOW", "NOT_CONFIGURED", "NOT_CONFIGURED"))

    def test_configured_without_a_window(self):
        got = self.answers(self.block(loaded=BOTH))
        self.assertEqual((got["time_change"], got["module_loading"], got["authentication"],
                          got["audit_config_change"]),
                         ("CONFIGURED", "NOT_CONFIGURED", "NOT_ESTABLISHED", "CONFIGURED"))

    def test_nothing_read_is_not_tested(self):
        got = self.answers(self.block(status=None, channel=False))
        for name in ("authentication", "time_change", "audit_config_change"):
            self.assertEqual(got[name], "NOT_TESTED")
        self.assertEqual(set(self.answers(view.derive({})).values()), {"NOT_TESTED"})
        self.assertEqual(view.derive(None)["collection_status"], "NOT_TESTED")

    def test_disabled_and_without_a_daemon(self):
        off = self.answers(self.block(kernel_.STATUS.replace("enabled 1", "enabled 0"), BOTH))
        self.assertEqual((off["authentication"], off["time_change"]), ("NOT_CONFIGURED",) * 2)
        alone = self.answers(self.block(kernel_.STATUS.replace("pid 733", "pid 0"), BOTH))
        self.assertEqual(alone["time_change"], "NOT_ESTABLISHED")

    def test_an_old_log_does_not_say_not_observed(self):
        self.configured()
        self.make("etc/audit/auditd.conf", "log_file = /srv/a.log\n")
        self.log("audit.log", window_.call(1))
        ev = self.section(kernel=kernel_.given(kernel_.STATUS, BOTH))
        got = self.answers(view.derive({"auditsys": {"evidence": ev}}))
        self.assertNotIn("NOT_OBSERVED_IN_WINDOW", got.values())

    def test_the_clock_limits_the_order(self):
        text = window_.call(1)
        limits = lambda b: " ".join(b["classes"][0]["limits"])
        self.assertIn("CLOCK_UNSYNCHRONIZED", limits(self.block(log=text)))
        block = self.block(log=text, time="REPORTED_SYNCHRONIZED")
        self.assertNotIn("CLOCK_UNSYNCHRONIZED", limits(block))
        self.assertEqual(self.answers(block)["time_synchronization"], "REPORTED_SYNCHRONIZED")

    def test_health_and_the_never_claimed(self):
        block = self.block(log=window_.call(1))
        health = dict((p["item"], p) for p in block["health"])
        self.assertEqual(health["lost"]["status"], "COLLECTED")
        self.assertIn("2023-11-14T22:13:20Z", health["oldest_record"]["text"])
        self.assertEqual(health["free_space"]["status"], "NOT_TESTED")
        self.assertTrue(block["forwarding"].startswith("NOT_ASSESSED"))
        text = json.dumps(block)
        for word in window_.SECRETS + ("%",):
            self.assertNotIn(word, text)

    def test_zero_loaded_rules_that_were_read_are_an_observation(self):
        self.block()
        (item,) = observations.derive(self.sections)
        self.assertEqual(tuple(item), observations.FIELDS)
        self.assertEqual(item["kind"], "AUDIT_NO_RULES_LOADED")
        self.assertIn("need no rule", item["unknown"])
        self.block(loaded=BOTH)
        self.assertEqual(observations.derive(self.sections), [])
        self.block(status=None)
        self.assertEqual(observations.derive(self.sections), [])
        self.assertEqual(observations.derive(None), [])

    def test_the_terminal_text(self):
        for block in (self.block(log=window_.user("USER_CMD", 1, "/usr/bin/sudo")), view.derive({})):
            text = recordingtext.render(block, observations.derive(self.sections))
            for line in text.splitlines():
                self.assertLessEqual(len(line), 79, line)
            for word in ("compliant", "guaranteed", "PASS", "FAIL"):
                self.assertNotIn(word, text)


class ReportWithWindow(ViewBase):
    """The section of a report over a window that was read."""

    def test_the_window_and_its_counts_are_rendered(self):
        block = self.block(log=window_.user("USER_CMD", 1, "/usr/bin/sudo"))
        m = v2.sample_model()
        m["recording"], m["observations"] = block, observations.derive(self.sections)
        m["overview"] = overview.build(m)
        for text in (render.to_markdown(m), render.to_html(m)):
            for words in ("Records counted", "the whole local log", "observed in the log window",
                          "No audit rules are loaded", "2023-11-14T22:13:20Z"):
                self.assertIn(words, text)
            for word in window_.SECRETS:
                self.assertNotIn(word, text)


class Report(v2.Checks, slice_.Slice):

    def test_the_block_is_in_every_format(self):
        self.audit(**v2.AUDIT_DECLARED)
        m = v2.build_committed(self.store)
        self.assert_v2(m)
        self.assertEqual(m["observations"], [])
        self.assertEqual(len(m["recording"]["classes"]), 9)
        for text in (render.to_markdown(m), render.to_html(m)):
            self.assertIn("What this host records", text)
            self.assertIn("Kernel module loading", text)

    def test_an_observation_is_shown_and_is_no_finding(self):
        self.audit(**v2.AUDIT_DECLARED)
        m = v2.build_committed(self.store)
        before = json.dumps(m["posture"], sort_keys=True)
        sections = {"auditsys": {"evidence": {"kernel_sources": {"rules": {"status": "COLLECTED"}},
                                              "loaded_rules": []}}}
        m["observations"] = observations.derive(sections)
        m["overview"] = overview.build(m)
        self.assert_references_resolve(m)
        self.assertIn("No audit rules are loaded", render.to_markdown(m))
        self.assertEqual(json.dumps(m["posture"], sort_keys=True), before)


class Command(slice_.Slice):

    def run_it(self):
        out, err = io.StringIO(), io.StringIO()
        return cli.cmd_recording(None, out, err), out.getvalue(), err.getvalue()

    def test_it_is_in_the_command_table(self):
        self.assertIs(cli.HANDLERS[("recording",)], cli.cmd_recording)
        self.assertIn(recordingtext.COMMAND, commands.COMMANDS)
        (listed,) = [c for c in commands.COMMANDS if c["path"] == ("list",)]
        self.assertEqual(set(recordingtext.COMMAND), set(listed))

    def test_it_shows_the_latest_run_and_writes_nothing(self):
        code, out, err = self.run_it()
        self.assertEqual((code, out), (64, ""))
        self.assertIn("isedraf audit", err)
        self.audit(**v2.AUDIT_DECLARED)
        listing = sorted(os.walk(self.store))
        code, out, err = self.run_it()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("isedraf recording", out)
        self.assertTrue(all(summary.within_terminal(line) for line in out.splitlines()))
        self.assertEqual(sorted(os.walk(self.store)), listing)


if __name__ == "__main__":
    unittest.main(verbosity=0)
