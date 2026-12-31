# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: ISE-LOG-007 to ISE-LOG-015 and ISE-PRIV-005, where the audit trail of a host is blind (v0.10).
# Implements: D-121, D-125, D-135, EVAL-004
#
# The sections are built by the collector from fixture files and from invented rule listings in
# the measured format (tests/test_auditsys_kernel.py). No audit tool is run.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Native criteria introduced in 0.10.0."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import catalog                                              # noqa: E402
from isedraf.evaluate import criteria, criteria_v10                      # noqa: E402
import test_auditsys                                                     # noqa: E402
import test_auditsys_kernel as measured                                  # noqa: E402
import test_criteria_log as log                                          # noqa: E402
import test_criteria_priv as priv                                        # noqa: E402

IDS = ["ISE-LOG-%03d" % n for n in range(7, 13)]
LATER = ["ISE-LOG-013", "ISE-LOG-014", "ISE-LOG-015", "ISE-PRIV-005", "ISE-SW-001", "ISE-NET-001",
         "ISE-NET-002"]                      # the last three: tests/test_software.py
NO_RULES = "No rules\n"
EVERY_START = "".join("-a always,exit -F arch=%s -S execve,execveat -F key=run\n" % a
                      for a in ("b64", "b32"))
WATCHES = "".join("-w %s -p wa -k id\n" % p for p, _below in criteria_v10.SENSITIVE)
NEVER_TASK = "-a never,task\n"
CWD = "-a never,exclude -F msgtype=CWD\n"


class Blindness(test_auditsys.Tree):
    section, result, check = log.Results.section, log.Results.result, log.Results.check

    def test_a_healthy_host_passes_every_criterion(self):
        locked = measured.STATUS.replace("immutable 0 unlocked", "immutable 1 locked")
        section = self.section(rules=EVERY_START + WATCHES, declared=WATCHES, status=locked)
        self.assertEqual([self.result(c, section)[0] for c in IDS], ["PASS"] * 6)

    def test_no_result_without_the_kernel_s_own_answer(self):
        section = self.section(kernel=False)
        for cid in IDS[:-1]:
            self.assertEqual(self.result(cid, section)[0], "NOT_EVALUATED", cid)
        for cid in IDS:
            self.assertEqual(self.result(cid, None)[:2], ("NOT_EVALUATED", "SECTION_NOT_IN_RUN"))

    def test_the_record_lists_what_the_code_reads(self):
        self.assertEqual(set(criteria_v10.EVALUATORS), set(IDS + LATER))
        for cid in IDS + LATER:
            self.assertTrue(criteria.pointers_match(catalog.criterion(log.REGISTRY, cid),
                                                    criteria_v10.EVALUATORS[cid][1]), cid)

    def test_no_rule_is_not_a_failed_query(self):
        """No rule, a query that failed and a rule that cannot be read are three answers."""
        self.check("ISE-LOG-007", ("MANUAL_REVIEW", "NO_RULES_LOADED"), rules=NO_RULES)
        for cid in IDS[:2] + IDS[3:5]:
            found = self.check(cid, ("NOT_EVALUATED", "LOADED_RULES_ERROR"), rules="")
            self.assertEqual(found[3], [])
            self.check(cid, ("NOT_EVALUATED", "LOADED_RULE_NOT_READ"),
                       rules=EVERY_START + "-a always,exit -S open -F path='/a b'\n")
            self.check(cid, ("NOT_EVALUATED", "LOADED_RULE_NOT_READ"),
                       rules="-a always,exit -F arch=c000003e -S execve\n")
        self.check("ISE-LOG-007", ("MANUAL_REVIEW", "NO_RECORDING_RULE"), rules=CWD)
        self.check("ISE-LOG-007", ("MANUAL_REVIEW", "RECORDING_RULES_DEFEATED"),
                   rules=NEVER_TASK + WATCHES)
        self.check("ISE-LOG-007", ("PASS", "RECORDING_RULES_LOADED"))

    def test_program_starts(self):
        def state(want, rules):
            found = self.check("ISE-LOG-008", want, rules=rules)
            return [o["recorded"] for o in found[3][:4]]
        none, partly = (("MANUAL_REVIEW", "EXECUTION_NOT_RECORDED"),
                        ("MANUAL_REVIEW", "EXECUTION_PARTLY_RECORDED"))
        self.assertEqual(state(("PASS", "EXECUTION_RECORDED"), EVERY_START), ["YES"] * 4)
        self.assertEqual(state(("PASS", "EXECUTION_RECORDED"), "-a always,exit -S all\n"),
                         ["YES"] * 4)
        self.assertEqual(state(none, NO_RULES), ["NO"] * 4)
        self.assertEqual(state(none, WATCHES), ["NO"] * 4)          # a watch for writes only
        self.assertEqual(state(none, NEVER_TASK + EVERY_START), ["NO"] * 4)
        self.assertEqual(state(none, "-a always,exit -S all -F path=/etc/x -F perm=wa\n"),
                         ["NO"] * 4)
        self.assertEqual(state(partly, "-w /usr/bin/sudo -p x\n"), ["PARTLY"] * 4)
        self.assertEqual(state(partly, "-a always,exit -F arch=b64 -S execve\n"),
                         ["YES", "NO", "NO", "NO"])
        # A call without an architecture is for the native one only.
        self.assertEqual(state(partly, "-a always,exit -S execve,execveat\n"),
                         ["YES", "YES", "NO", "NO"])
        self.assertEqual(state(partly, EVERY_START.replace("-F key", "-F auid>=1000 -F key")),
                         ["PARTLY"] * 4)
        self.assertEqual(state(partly, EVERY_START + CWD), ["YES"] * 4)
        self.check("ISE-LOG-008", ("NOT_EVALUATED", "CALL_NOT_NAMED"),
                   rules="-a always,exit -F arch=b64 -S 59\n")
        words = self.check("ISE-LOG-008", none, rules=NO_RULES)[2]
        self.assertIn("does not show that nothing ran", words)

    def test_login_identity(self):
        status = measured.STATUS
        self.check("ISE-LOG-009", ("MANUAL_REVIEW", "LOGIN_IDENTITY_NOT_LOCKED"))
        self.check("ISE-LOG-009", ("PASS", "LOGIN_IDENTITY_LOCKED"),
                   status=status.replace("immutable 0 unlocked", "immutable 1 locked"))
        self.check("ISE-LOG-009", ("NOT_EVALUATED", "LOGIN_IDENTITY_LOCK_NOT_REPORTED"),
                   status=status.replace("loginuid_immutable 0 unlocked\n", ""))

    def test_suppression(self):
        self.check("ISE-LOG-010", ("PASS", "NOTHING_SUPPRESSED"), rules=WATCHES)
        self.check("ISE-LOG-010", ("PASS", "NOTHING_SUPPRESSED"), rules=NO_RULES)
        self.check("ISE-LOG-010", ("FAIL", "RECORDING_RULES_DEFEATED"), rules=NEVER_TASK + WATCHES)
        self.check("ISE-LOG-010", ("MANUAL_REVIEW", "RECORDS_SUPPRESSED"), rules=NEVER_TASK)
        # A condition limits what never,task stops: that is a question, not a failure.
        self.check("ISE-LOG-010", ("MANUAL_REVIEW", "RECORDS_SUPPRESSED"),
                   rules="-a never,task -F uid=1000\n" + WATCHES)
        found = self.check("ISE-LOG-010", ("MANUAL_REVIEW", "RECORDS_SUPPRESSED"),
                           rules=CWD + WATCHES)
        self.assertEqual(found[3][0]["suppressing_rules"], [CWD.strip()])
        found = self.check("ISE-LOG-010", ("MANUAL_REVIEW", "RECORDS_SUPPRESSED"), rules=WATCHES,
                           status=measured.STATUS.replace("rate_limit 0", "rate_limit 50"))
        self.assertIn("above 50 in a second", found[2])

    def test_security_files(self):
        def states(want, rules):
            found = self.check("ISE-LOG-011", want, rules=rules)
            return dict((o["path"], o["changes_recorded"]) for o in found[3] if "path" in o)
        none, partly = (("MANUAL_REVIEW", "CHANGES_NOT_RECORDED"),
                        ("MANUAL_REVIEW", "CHANGES_PARTLY_RECORDED"))
        self.assertEqual(len(states(("PASS", "CHANGES_RECORDED"), WATCHES)), 9)
        states(("PASS", "CHANGES_RECORDED"), "-w /etc -p wa\n")
        states(("PASS", "CHANGES_RECORDED"), "-a always,exit -S all -F dir=/etc -F perm=wa\n")
        states(none, NO_RULES)
        states(none, NEVER_TASK + WATCHES)
        states(none, "-w /etc/s -p wa\n-w /etc/pass -p wa\n-w /etc -p r\n")
        states(partly, WATCHES + CWD)
        self.assertEqual(states(partly, "-w /etc/passwd -p wa\n-w /etc/group -p w\n"
                                "-a always,exit -F arch=b64 -S all -F path=/etc/shadow -F perm=wa\n"
                                "-a always,exit -S all -F path=/etc/pam.d -F perm=wa\n"
                                "-a always,exit -S all -F path=/etc/gshadow -F perm=wa -F uid=0\n"),
                         {"/etc/passwd": "YES", "/etc/group": "PARTLY", "/etc/shadow": "PARTLY",
                          "/etc/gshadow": "PARTLY", "/etc/sudoers": "NO", "/etc/sudoers.d": "NO",
                          "/etc/ssh/sshd_config": "NO", "/etc/pam.d": "NO", "/etc/audit": "NO"})

    def test_duplicates(self):
        """A rule declared twice is shown with both places."""
        line = "-w /etc/passwd -p wa -k id\n"
        found = self.check("ISE-LOG-012", ("MANUAL_REVIEW", "DUPLICATE_RULES"),
                           declared="-D\n" + line + "-w /etc/group -p wa\n" + line)
        where = "/etc/audit/rules.d/10-base.rules"
        self.assertEqual(found[3], [{"rule": line.strip(), "first": where + ":2",
                                     "again": where + ":4"}])
        self.assertIn("can stop there", found[2])
        found = self.check("ISE-LOG-012", ("MANUAL_REVIEW", "DUPLICATE_RULES"),
                           declared="-i\n" + line + line)
        self.assertIn("easily overlooked", found[2])
        added = "always,exit -S open -k a\n"
        self.check("ISE-LOG-012", ("MANUAL_REVIEW", "DUPLICATE_RULES"),
                   declared="-a " + added + "-A " + added)
        # Another key makes another rule, and the compiled file is not a second declaration.
        self.check("ISE-LOG-012", ("PASS", "NO_DUPLICATE_RULES"),
                   declared=line + line.replace("-k id", "-k other"))
        self.check("ISE-LOG-012", ("NOT_APPLICABLE", "NO_RULES_DECLARED"), declared="-D\n-b 8192\n")
        self.check("ISE-LOG-012", ("NOT_EVALUATED", "DECLARED_RULE_NOT_READ"),
                   declared=line + "-w '/a b' -p wa\n")
        self.check("ISE-LOG-012", ("PASS", "NO_DUPLICATE_RULES"), kernel=False)

    def test_duplicates_in_a_partial_read(self):
        """A declared file that was not read: a repetition may be missing, one found stays."""
        section = self.section(declared=WATCHES)
        level = section["evidence"]["levels"]["declared"]
        level["collection_status"] = "PARTIAL"
        self.assertEqual(self.result("ISE-LOG-012", section)[:2],
                         ("NOT_EVALUATED", "DECLARED_RULES_PARTIAL"))
        section["evidence"]["rules"] *= 2
        self.assertEqual(self.result("ISE-LOG-012", section)[0], "MANUAL_REVIEW")

    def test_a_value_outside_the_model_is_refused(self):
        for path, value in (("loaded_rules", None), ("rules", {})):
            section = self.section()
            section["evidence"][path] = value
            with self.assertRaises(criteria.MalformedEvidence):
                self.result("ISE-LOG-012" if path == "rules" else "ISE-LOG-007", section)

    def test_space_and_disk_errors(self):
        conf = test_auditsys.DAEMON_CONF
        base = "\n".join(l for l in conf.split("\n") if not l.startswith(
            ("space_left_action", "admin_space_left_action", "disk_error_action")))
        every = ("space_left_action = %s\nadmin_space_left_action = SUSPEND\n"
                 "disk_error_action = %s\n")

        def check(want, text):
            return self.check("ISE-LOG-013", want, daemon=base + "\n" + text)
        check(("PASS", "WARNING_OR_ACTION_SET"), every % ("email", "syslog"))
        check(("PASS", "WARNING_OR_ACTION_SET"), every % ("exec /usr/bin/true", "halt"))
        found = check(("FAIL", "WARNING_IGNORED"), every % ("syslog", "Ignore"))
        self.assertIn("disk_error_action", found[2])
        found = check(("MANUAL_REVIEW", "ACTION_NOT_SET"), "space_left_action = syslog\n")
        self.assertIn("admin_space_left_action and disk_error_action", found[2])
        check(("FAIL", "WARNING_IGNORED"), "space_left_action = ignore\n")
        check(("NOT_EVALUATED", "ACTION_NOT_KNOWN"), every % ("syslog", "perhaps"))
        check(("NOT_EVALUATED", "SETTING_DECLARED_TWICE"),
              every % ("syslog", "halt") + "disk_error_action = ignore\n")

    def test_old_logs(self):
        conf = test_auditsys.DAEMON_CONF

        def check(want, action, kept="5"):
            return self.check("ISE-LOG-014", want, daemon=conf.replace(
                "max_log_file_action = ROTATE", action).replace("num_logs = 5", kept and
                                                                "num_logs = " + kept))
        rotate = "max_log_file_action = ROTATE"
        self.assertIn("keeps 5 log files", check(("MANUAL_REVIEW", "OLDEST_LOGS_DELETED"), rotate)[2])
        check(("MANUAL_REVIEW", "OLDEST_LOGS_DELETED"), rotate, "")
        check(("MANUAL_REVIEW", "ROTATION_HAS_NO_EFFECT"), rotate, "1")
        check(("NOT_EVALUATED", "NUMBER_NOT_READ"), rotate, "many")
        check(("PASS", "OLD_LOGS_KEPT"), "max_log_file_action = keep_logs")
        check(("MANUAL_REVIEW", "SIZE_LIMIT_NOT_USED_TO_ROTATE"), "max_log_file_action = suspend")
        check(("MANUAL_REVIEW", "ACTION_NOT_SET"), "")
        check(("NOT_EVALUATED", "ACTION_NOT_KNOWN"), "max_log_file_action = perhaps")

    def test_the_journal(self):
        section = self.section()
        for word, want in (("PERSISTENT", ("PASS", "JOURNAL_KEPT")),
                           ("VOLATILE", ("MANUAL_REVIEW", "JOURNAL_LOST_AT_RESTART")),
                           ("NOT_STORED", ("MANUAL_REVIEW", "JOURNAL_NOT_STORED")),
                           ("NOT_ESTABLISHED",
                            ("NOT_EVALUATED", "JOURNAL_PERSISTENCE_NOT_ESTABLISHED"))):
            section["evidence"]["journal"]["persistence"] = word
            self.assertEqual(self.result("ISE-LOG-015", section)[:2], want)
        section["evidence"]["journal"]["persistence"] = "SOMETIMES"
        with self.assertRaises(criteria.MalformedEvidence):
            self.result("ISE-LOG-015", section)
        del section["evidence"]["journal"]
        self.assertEqual(self.result("ISE-LOG-015", section)[1], "JOURNAL_NOT_RECORDED")


class SudoFiles(unittest.TestCase):
    def judged(self, *files):
        section = priv.section(("/etc/sudoers", "root ALL=(ALL) ALL\n"))
        if files != (None,):
            section["evidence"]["provenance"]["files"] = [
                dict({"requested_path": "/etc/sudoers", "exists": True, "is_symlink": False,
                      "uid": 0, "gid": 0, "mode_octal": "0440"}, **f) for f in files]
        return priv.run("ISE-PRIV-005", section)

    def test_who_can_change_the_policy(self):
        for good in ({}, {"mode_octal": "0400"}, {"mode_octal": "0644"}, {"mode_octal": "0660"}):
            self.assertEqual(self.judged(good)[:2], ("PASS", "POLICY_FILES_PROTECTED"), good)
        for bad in ({"uid": 1000}, {"mode_octal": "0442"}, {"mode_octal": "0460", "gid": 27}):
            found = self.judged({}, bad)
            self.assertEqual(found[:2], ("FAIL", "POLICY_FILE_NOT_PROTECTED"), bad)
            self.assertEqual(len(found[3]), 1)
        self.assertEqual(self.judged({"exists": None, "uid": None})[1], "FILE_METADATA_INCOMPLETE")
        self.assertEqual(self.judged({"exists": None}, {"uid": 7})[0], "FAIL")
        self.assertEqual(self.judged(None)[1], "FILE_METADATA_NOT_RECORDED")
        with self.assertRaises(criteria.MalformedEvidence):
            self.judged({"mode_octal": None})


if __name__ == "__main__":
    unittest.main()
