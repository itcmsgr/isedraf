# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The kernel level of the audit subsystem: status, loaded rules, comparison, service.
# Implements: REC-003, SCOPE-022, SCOPE-045, D-34, D-135
#
# STATUS and LISTING are the output of auditctl 3.1.2 on a lab host on 2026-12-22, with
# rules written for this test. No audit tool is run here.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Audit subsystem, kernel level (v0.8)."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import hostio                                               # noqa: E402
from isedraf.auditsys import acquire, kernel, model, sources             # noqa: E402
from isedraf.report import sections as report_sections                   # noqa: E402
import test_auditsys                                                     # noqa: E402

STATUS = """enabled 1
failure 1
pid 733
rate_limit 0
backlog_limit 8192
lost 0
backlog 0
backlog_wait_time 60000
backlog_wait_time_actual 0
loginuid_immutable 0 unlocked
"""
DECLARED = """-D
-b 8192
-w /etc/passwd -p wa -k identity
-w /etc/sudoers.d/ -p wa -k scope
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -F key=time-change
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k priv
-a never,exclude -F msgtype=CWD
-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=unset -k p
-a never,user -F uid=1000
-A always,exit -F arch=b64 -S openat -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -S all -F pid=1005
"""
LISTING = """-a never,user -F uid=1000
-a always,exit -F arch=b64 -S openat -F exit=-EACCES -F auid>=1000 -F auid!=-1 -F key=access
-w /etc/passwd -p wa -k identity
-w /etc/sudoers.d -p wa -k scope
-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=time-change
-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -F key=time-change
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F key=priv
-a always,exit -S all -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=-1 -F key=p
-a always,exit -S all -F pid=1005
-a never,exclude -F msgtype=CWD
"""
READ = "COLLECTED"


def given(status=STATUS, rules=LISTING):
    return {"status": {"status": READ, "reason": None, "text": status},
            "rules": {"status": READ, "reason": None, "text": rules}}


def compared(declared, listing):
    return kernel.compare([r for _n, r in sources.parse_rules_text(declared)],
                          kernel.parse_loaded(listing))


class Status(unittest.TestCase):
    def test_the_measured_output(self):
        settings, counters, other = kernel.parse_status(STATUS)
        self.assertEqual((settings["enabled"], settings["failure"], counters["lost"],
                          counters["pid"], other), (1, 1, 0, 733, []))

    def test_an_unknown_layout_is_refused_and_never_a_zero(self):
        for text in ("", "enabled 1\n", STATUS.replace("lost 0\n", ""), STATUS + "lost 3\n",
                     STATUS.replace("enabled 1", "enabled 7"),
                     STATUS.replace("failure 1", "failure silent"),
                     "AUDIT_STATUS: enabled=1 flag=1 pid=1 lost=0\n"):
            with self.assertRaises(ValueError):
                kernel.parse_status(text)

    def test_an_unknown_name_is_kept_by_name(self):
        self.assertEqual(kernel.parse_status(STATUS + "new_counter 4\n")[2], ["new_counter"])


class Loaded(unittest.TestCase):
    def test_only_the_tool_s_own_words_mean_no_rules(self):
        self.assertEqual(kernel.parse_loaded("No rules\n"), [])
        for text in ("", "\n", "-b 8192\n", "-e 1\n"):
            with self.assertRaises(ValueError):
                kernel.parse_loaded(text)

    def test_the_kernel_s_own_form_and_order_are_the_same_rules(self):
        found = compared(DECLARED, LISTING)
        self.assertEqual((found["result"], found["declared_only"], found["loaded_only"]),
                         (kernel.SAME, [], []), found)

    def test_missing_added_and_reordered_rules_differ(self):
        lines = LISTING.splitlines(True)
        missing = compared(DECLARED, "".join(lines[:2] + lines[3:]))
        self.assertEqual((missing["result"], missing["declared_only"]),
                         (kernel.DIFFERS, ["-w /etc/passwd -p wa -k identity"]))
        added = compared(DECLARED, LISTING + "-w /etc/shadow -p wa\n")
        self.assertEqual((added["result"], added["loaded_only"]),
                         (kernel.DIFFERS, ["-w /etc/shadow -p wa"]))
        lines[2], lines[3] = lines[3], lines[2]
        moved = compared(DECLARED, "".join(lines))
        self.assertEqual((moved["result"], moved["order_differs"]), (kernel.DIFFERS, True))
        self.assertEqual(compared(DECLARED, "No rules\n")["result"], kernel.DIFFERS)
        self.assertEqual(compared("-D\n", LISTING)["result"], kernel.DIFFERS)

    def test_a_possible_second_spelling_is_not_called_a_difference(self):
        for declared, listing in (
                ("-a always,exit -F uid=root -S execve\n", "-a always,exit -S execve -F uid=0\n"),
                ("-a always,exit -F arch=b64 -S 59\n", "-a always,exit -F arch=b64 -S execve\n"),
                ("-a always,exit -S open -F exit=-13\n", "-a always,exit -S open -F exit=-EACCES\n")):
            self.assertEqual(compared(declared, listing)["result"], kernel.NOT_ESTABLISHED, declared)

    def test_a_watch_and_its_field_form_are_one_rule(self):
        self.assertEqual(compared("-a always,exit -F path=/etc/group -F perm=aw -k g\n",
                                  "-w /etc/group -p wa -k g\n")["result"], kernel.SAME)
        self.assertEqual(compared("-w /etc/group -k g\n",
                                  "-w /etc/group -p rwxa -k g\n")["result"], kernel.SAME)

    def test_steps_that_are_not_reproduced_are_said(self):
        for text in ("-w /a -p w\n-W /a -p w\n", "-w /a -p w -k x\n-D -k x\n", "-w /a -Z\n"):
            self.assertEqual(compared(text, "-w /a -p w\n")["result"], kernel.NOT_ESTABLISHED, text)
        self.assertEqual(compared("-w /a -p w\n-D\n", "No rules\n")["result"], kernel.NO_RULES)
        self.assertEqual(compared("-w /a -p w\n-w /a -p w\n", "-w /a -p w\n")["result"], kernel.SAME)


class Section(test_auditsys.Tree):
    def evidence(self, **more):
        self.configured()
        self.make("etc/audit/audit.rules", DECLARED)
        return acquire.collect(self.root, mac=lambda: False, **more)

    def test_without_the_kernel_s_text_nothing_is_claimed(self):
        ev = self.evidence()
        self.assertEqual(ev["levels"]["active"]["collection_status"], "NOT_TESTED")
        self.assertEqual((ev["kernel_settings"], ev["kernel_counters"], ev["loaded_rules"],
                          ev["loaded_comparison"]["result"], ev["service"]),
                         ([], None, [], "NOT_TESTED", []))

    def test_with_it_the_level_is_collected_and_every_field_has_a_class(self):
        ev = self.evidence(kernel=given())
        self.assertEqual(ev["levels"]["active"], {"collection_status": READ, "reason": None})
        self.assertEqual((ev["loaded_comparison"]["result"], ev["loaded_comparison"]["against"]),
                         ("SAME", "composite"))
        for key, prefix in model.LISTS:
            for entity in ev[key]:
                for field in entity:
                    self.assertIn(prefix + field, model.CLASSIFICATION)
        self.assertEqual(set(ev) - set(k for k, _p in model.LISTS) - set(model.OUTSIDE), set())
        self.assertNotIn("lost", " ".join(model.CLASSIFICATION))
        rows = dict(report_sections.summarize("auditsys", {"evidence": ev}))
        self.assertIn("enabled 1", rows["Kernel auditing (loaded state)"])
        self.assertTrue(rows["Declared rules vs loaded rules"].startswith("SAME"))

    def test_one_source_alone_is_partial_and_a_bad_output_is_an_error(self):
        one = given()
        one["rules"] = {"status": "NOT_TESTED", "reason": "CAPABILITY_DENIED: refused.", "text": None}
        ev = self.evidence(kernel=one)
        self.assertEqual(ev["levels"]["active"]["collection_status"], "PARTIAL")
        self.assertEqual(ev["loaded_comparison"]["result"], "NOT_TESTED")
        ev = self.evidence(kernel=given(status="garbage\n"))
        self.assertEqual(ev["kernel_sources"]["status"]["status"], "ERROR")
        self.assertEqual((ev["kernel_settings"], ev["kernel_counters"]), ([], None))

    def test_the_service_state(self):
        asked = []
        def runner(argv):
            asked.append(argv)
            return hostio.Outcome(value="LoadState=loaded\nActiveState=active\nSubState=running\n"
                                        "UnitFileState=enabled\n")
        ev = self.evidence(runner=runner)
        self.assertEqual(asked, [acquire.SERVICE_QUERY])
        self.assertEqual(ev["service"], [{"load_state": "loaded", "active_state": "active",
                                          "sub_state": "running", "unit_file_state": "enabled"}])
        self.assertEqual(ev["levels"]["health"]["collection_status"], "PARTIAL")
        for outcome, status in ((hostio.Outcome(ok=False, reason="NOT_TESTED"), "NOT_TESTED"),
                                (hostio.Outcome(ok=False, reason="ERROR"), "ERROR"),
                                (hostio.Outcome(value="nothing"), "ERROR")):
            ev = self.evidence(runner=lambda argv, o=outcome: o)
            self.assertEqual((ev["levels"]["health"]["collection_status"], ev["service"]),
                             (status, []))

    def test_no_audit_tool_is_named_as_a_command(self):
        with open(acquire.__file__, encoding="utf-8") as fh:
            self.assertNotIn('["auditctl', fh.read())


if __name__ == "__main__":
    unittest.main()
