# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The audit subsystem section, declared level: parsers, statuses, answers, boundary.
# Implements: REC-002, REC-003, SCOPE-022, SCOPE-045, SCOPE-046, PRIV-021, D-34, D-46, D-115
#
# The rule and daemon texts below are written for these tests in ISEDRAF's own words, in the
# Linux audit rule syntax; they are not copied from any distribution or published rule set.
# Each parser has normal, malformed, missing-data and permission/failure cases (CLAUDE.md 4).
# Design: docs/development/V0_8_AUDIT_SUBSYSTEM_DECLARED_DESIGN.md.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Linux audit subsystem section (declared configuration)."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import audit, canonical, cli, coverage, exitcodes, hostio  # noqa: E402
from isedraf import snapshot, status, summary, verify                    # noqa: E402
from isedraf.auditsys import acquire, answers, model, sources            # noqa: E402
from isedraf.baseline import projection                                  # noqa: E402
from isedraf.report import sections as report_sections                   # noqa: E402
import test_baseline                                                     # noqa: E402

NOT_ROOT = unittest.skipIf(os.geteuid() == 0, "file permissions do not bind root")

DAEMON_CONF = """#
# daemon configuration written for this test
#
local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = root
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 8
num_logs = 5
priority_boost = 4
name_format = NONE
max_log_file_action = ROTATE
space_left = 75
space_left_action = SYSLOG
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
tcp_listen_queue = 5
"""

BASE_RULES = """## written for this test
-D
-b 8192
-f 1
--backlog_wait_time 60000
"""
IDENTITY_RULES = """-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday -k time-change
"""
EXCLUDE_RULES = "-a always,exclude -F msgtype=CWD\n-a never,task\n"
FINAL_RULES = "--loginuid-immutable\n-e 2\n"
# What the rule compiler would write from the four files above, in its order.
COMPOSITE = """## generated from the rules directory
-D
-b 8192
-f 1
--backlog_wait_time 60000
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-a always,exit -F arch=b64 -S adjtimex,settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday -k time-change
-a always,exclude -F msgtype=CWD
-a never,task
--loginuid-immutable
-e 2
"""


def normalized(text):
    return [r["normalized"] for _n, r in sources.parse_rules_text(text)]


def by_id(evidence):
    return dict((a["id"], a) for a in evidence["answers"])


class RuleLines(unittest.TestCase):

    def test_watch_syscall_and_control_lines(self):
        watch = sources.parse_rule_line("-w /etc/passwd -p wa -k identity")
        self.assertEqual((watch["kind"], watch["operation"], watch["watch_path"],
                          watch["permissions"], watch["keys"], watch["parse_status"]),
                         ("WATCH", "WATCH", "/etc/passwd", "wa", ["identity"], "NORMALIZED"))
        rule = sources.parse_rule_line(
            "-a always,exit -F arch=b64 -F auid>=1000 -S adjtimex -S settimeofday -k t")
        self.assertEqual((rule["action"], rule["list"], rule["fields"], rule["syscalls"]),
                         ("always", "exit", ["arch=b64", "auid>=1000"],
                          ["adjtimex", "settimeofday"]))
        self.assertFalse(rule["exclusion"])
        for line, control, value in (("-e 2", "enabled", 2), ("-f 2", "failure_mode", 2),
                                     ("-b 8192", "backlog_limit", 8192),
                                     ("-r 100", "rate_limit", 100),
                                     ("--backlog_wait_time 60000", "backlog_wait_time", 60000),
                                     ("--loginuid-immutable", "loginuid_immutable", True),
                                     ("-D", "delete_all_rules", True)):
            parsed = sources.parse_rule_line(line)
            self.assertEqual((parsed["kind"], parsed["control"], parsed["value"]),
                             ("CONTROL", control, value), line)
        keyed = sources.parse_rule_line("-D -k identity")
        self.assertEqual((keyed["control"], keyed["keys"]), ("delete_rules_with_key",
                                                             ["identity"]))

    def test_exclusions_are_marked(self):
        for line in ("-a never,task", "-a always,exclude -F msgtype=CWD",
                     "-A never,exit -F auid=4294967295"):
            self.assertTrue(sources.parse_rule_line(line)["exclusion"], line)
        self.assertFalse(sources.parse_rule_line("-d never,task")["exclusion"])

    def test_only_provably_identical_spellings_are_made_one(self):
        canonical_form = "-a always,exit -F arch=b64 -S adjtimex -k time"
        for spelling in ("-a  exit,always   -F arch=b64 -S adjtimex -k time",
                         "-a always,exit -Farch=b64 -S adjtimex -ktime",
                         "\t-a always,exit -F arch=b64 -Sadjtimex -k time  "):
            self.assertEqual(sources.parse_rule_line(spelling)["normalized"], canonical_form,
                             spelling)
        self.assertEqual(sources.parse_rule_line("--backlog_wait_time=60000")["normalized"],
                         "--backlog_wait_time 60000")
        # Not provably the same rule: field order, syscall grouping and key spelling stay.
        self.assertNotEqual(sources.parse_rule_line("-a always,exit -F a=1 -F b=2")["normalized"],
                            sources.parse_rule_line("-a always,exit -F b=2 -F a=1")["normalized"])
        self.assertNotEqual(
            sources.parse_rule_line("-a always,exit -S a -S b")["normalized"],
            sources.parse_rule_line("-a always,exit -S a,b")["normalized"])
        self.assertNotEqual(sources.parse_rule_line("-w /x -k k")["normalized"],
                            sources.parse_rule_line("-w /x -F key=k")["normalized"])

    def test_order_is_meaning(self):
        a = "-a always,exit -S open -k one\n-a never,exit -S open\n"
        b = "-a never,exit -S open\n-a always,exit -S open -k one\n"
        self.assertNotEqual(normalized(a), normalized(b))
        self.assertEqual(sorted(normalized(a)), sorted(normalized(b)))

    def test_malformed_lines_are_kept_verbatim(self):
        for line in ("-z foo", "-w", "-a sometimes,exit", "-a always", "-e 3", "-f x",
                     "-w /etc/passwd -p rwz", "-a always,exit -F arch", "plain words",
                     "-a always,exit -p wa", "-e 2 -k x", "--loginuid-immutable=1",
                     "-b 99999999999999999999999"):
            parsed = sources.parse_rule_line(line)
            self.assertEqual(parsed["parse_status"], "MALFORMED", line)
            self.assertEqual((parsed["normalized"], parsed["raw"]), (line, line))
            self.assertTrue(parsed["parse_note"])
            self.assertFalse(parsed["exclusion"])

    def test_lines_that_cannot_be_rewritten_safely_are_unnormalized(self):
        for line, note in (('-w "/etc/my file" -k x', "quote"),
                           ("-w /etc/passwd -k identity\r", "carriage return"),
                           (b"-w /etc/caf\xe9 -k x".decode("utf-8", "surrogateescape"),
                            "undecodable")):
            parsed = sources.parse_rule_line(line)
            self.assertEqual(parsed["parse_status"], "UNNORMALIZED", line)
            self.assertIn(note, parsed["parse_note"])
        undecodable = sources.parse_rule_line(
            b"-w /etc/caf\xe9 -k x".decode("utf-8", "surrogateescape"))
        self.assertEqual(undecodable["normalized"], "-w /etc/caf\\xe9 -k x")
        canonical.canonical_bytes(undecodable)          # JSON-safe (NORM-035)

    def test_comments_blank_lines_and_empty_files(self):
        parsed = sources.parse_rules_text("# c\n\n   \n-e 1\n  # indented comment\n-f 1\n")
        self.assertEqual([n for n, _r in parsed], [4, 6])
        self.assertEqual(sources.parse_rules_text(""), [])
        self.assertEqual(sources.parse_rules_text("# only a comment\n"), [])


class DaemonConfiguration(unittest.TestCase):

    def test_normal(self):
        settings, malformed = sources.parse_daemon_conf(DAEMON_CONF)
        self.assertEqual(malformed, [])
        found = dict((s["key"], s) for s in settings)
        self.assertEqual(found["disk_full_action"]["value"], "SUSPEND")
        self.assertEqual(found["log_file"]["value"], "/var/log/audit/audit.log")
        self.assertEqual(found["space_left"]["value"], "75")
        # Not a deciding key: its value is not kept (it can name an account).
        self.assertIsNone(found["action_mail_acct"]["value"])
        self.assertFalse(found["action_mail_acct"]["recognized"])

    def test_malformed_and_duplicates(self):
        text = ("write_logs = yes\nnot a setting\n= value\nwrite_logs = no\n"
                + b"log_file = /var/log/a\xe9\n".decode("utf-8", "surrogateescape"))
        settings, malformed = sources.parse_daemon_conf(text)
        self.assertEqual([(s["key"], s["value"], s["occurrence"]) for s in settings],
                         [("write_logs", "yes", 1), ("write_logs", "no", 2)])
        self.assertEqual([m["line"] for m in malformed], [2, 3, 5])
        self.assertEqual(malformed[2]["text"], "log_file = /var/log/a\\xe9")

    def test_missing(self):
        self.assertEqual(sources.parse_daemon_conf(""), ([], []))
        self.assertEqual(sources.parse_daemon_conf("# comments only\n\n"), ([], []))


class LoadOrder(unittest.TestCase):

    def test_version_order_hidden_and_other_names(self):
        included, ignored = sources.load_order(
            ["99-finalize.rules", "10-base.rules", "9-early.rules", ".hidden.rules",
             "audit.rules.prev", "README", "11-loginuid.rules", "10-base.rules~"])
        self.assertEqual(included, ["9-early.rules", "10-base.rules", "11-loginuid.rules",
                                    "99-finalize.rules"])
        self.assertNotEqual(included, sorted(included))          # differs from byte order
        self.assertEqual([n for n, _why in ignored],
                         [".hidden.rules", "10-base.rules~", "README", "audit.rules.prev"])

    def test_names_the_compiler_would_split_or_expand(self):
        included, ignored = sources.load_order(["10-a.rules", "my rules.rules", "x*.rules"])
        self.assertEqual(included, ["10-a.rules"])
        self.assertEqual([why for _n, why in ignored], [sources.UNPREDICTABLE_NAME] * 2)

    def test_filevercmp_cases(self):
        self.assertLess(sources.filevercmp("a2.rules", "a10.rules"), 0)
        self.assertLess(sources.filevercmp("a.rules", "b.rules"), 0)
        self.assertGreater(sources.filevercmp("010.rules", "9.rules"), 0)
        self.assertEqual(sources.filevercmp("x.rules", "x.rules"), 0)
        self.assertEqual(sources.load_order([]), ([], []))

    def test_compiled_sequence(self):
        records = [r for _n, r in sources.parse_rules_text(
            "-w /a -k x\n-e 1\n-b 100\n-D\n-f 2\n-w /b\n-e 2\n-D -k x\n-b 200\n")]
        self.assertEqual(sources.compiled_sequence(records),
                         ["-D", "-b 200", "-f 2", "-w /a -k x", "-w /b", "-D -k x", "-e 2"])
        self.assertEqual(sources.declared_settings(records),
                         {"enabled": 2, "backlog_limit": 200, "delete_all_rules": True,
                          "failure_mode": 2, "delete_rules_with_key": True})


class Tree(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="isedraf-auditsys-")
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        # The permission fixtures set mode 0 on these two; restore them before the walk.
        for rel in ("etc/audit", "etc/audit/rules.d/30-identity.rules"):
            path = os.path.join(self.root, rel)
            if os.path.lexists(path) and not os.path.islink(path):
                os.chmod(path, 0o700)
        for base, dirs, _names in os.walk(self.root):
            for n in dirs:
                path = os.path.join(base, n)
                if not os.path.islink(path):
                    os.chmod(path, 0o700)
        shutil.rmtree(self.root, ignore_errors=True)

    def make(self, rel, text=None):
        path = os.path.join(self.root, rel)
        if text is None:
            os.makedirs(path, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        return path

    def configured(self, composite=COMPOSITE, daemon=DAEMON_CONF):
        self.make("etc/audit/plugins.d/syslog.conf", "active = no\n")
        if daemon is not None:
            self.make("etc/audit/auditd.conf", daemon)
        if composite is not None:
            self.make("etc/audit/audit.rules", composite)
        self.make("etc/audit/rules.d/10-base.rules", BASE_RULES)
        self.make("etc/audit/rules.d/30-identity.rules", IDENTITY_RULES)
        self.make("etc/audit/rules.d/40-exclude.rules", EXCLUDE_RULES)
        self.make("etc/audit/rules.d/99-final.rules", FINAL_RULES)

    def collect(self, mac=lambda: False):
        return acquire.collect(self.root, mac=mac)


class Collector(Tree):

    def test_absent_configuration_is_not_tested_never_no(self):
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "NOT_TESTED")
        self.assertIn("AUDIT_CONFIGURATION_ABSENT", ev["levels"]["declared"]["reason"])
        self.assertEqual(ev["collection_status"], "NOT_TESTED")
        self.assertEqual(set(a["answer"] for a in ev["answers"]), {"ANSWER_NOT_TESTED"})
        self.assertEqual(ev["rules"], [])
        absent = [c for c in ev["coverage"] if c["source"] == "/etc/audit"][0]
        self.assertEqual((absent["access_outcome"], absent["absence_claim_allowed"]),
                         ("NOT_FOUND", True))

    def test_a_readable_configuration(self):
        self.configured()
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"], {"collection_status": "COLLECTED",
                                                    "reason": None})
        for level in ("active", "observed", "health"):
            self.assertEqual(ev["levels"][level]["collection_status"], "NOT_TESTED")
            self.assertTrue(ev["levels"][level]["reason"].startswith("LEVEL_NOT_COLLECTED"))
        # AU-L1: the section is the worst of its four levels.
        self.assertEqual(ev["collection_status"], "NOT_TESTED")
        self.assertTrue(ev["reason"].startswith("LEVEL_NOT_COLLECTED"))
        self.assertEqual(ev["load_order"]["files"],
                         ["/etc/audit/rules.d/10-base.rules",
                          "/etc/audit/rules.d/30-identity.rules",
                          "/etc/audit/rules.d/40-exclude.rules",
                          "/etc/audit/rules.d/99-final.rules"])
        directory = [r for r in ev["rules"] if r["set"] == "rules.d"]
        self.assertEqual([r["position"] for r in directory], list(range(12)))
        self.assertEqual(directory[-1]["normalized"], "-e 2")
        self.assertEqual(ev["composite_consistency"]["result"], "SAME")
        found = by_id(ev)
        self.assertEqual(found[answers.IMMUTABLE]["answer"], "ANSWER_YES")
        self.assertEqual((found[answers.FAILURE_MODE]["answer"],
                          found[answers.FAILURE_MODE]["value"]), ("ANSWER_YES", 1))
        self.assertEqual(found[answers.BACKLOG_LIMIT]["value"], 8192)
        self.assertEqual(found[answers.LOGINUID_IMMUTABLE]["answer"], "ANSWER_YES")
        self.assertEqual((found[answers.EXCLUSIONS]["answer"],
                          found[answers.EXCLUSIONS]["value"]), ("ANSWER_YES", 4))
        self.assertEqual(found[answers.LOCAL_LOG]["answer"], "ANSWER_YES")
        for a in ev["answers"]:
            self.assertEqual(a["level"], "DECLARED")
            self.assertNotIn(a["answer"], ("PASS", "FAIL", "COLLECTED", "NOT_TESTED",
                                           "PARTIAL"))
        self.assertEqual(ev["plugins"]["names"], ["syslog.conf"])
        self.assertEqual(ev["daemon_unrecognized_keys"], ["action_mail_acct",
                                                          "tcp_listen_queue"])
        self.assertNotIn("root", [s["value"] for s in ev["daemon_settings"]
                                  if s["key"] == "action_mail_acct"])
        canonical.canonical_bytes(ev)

    def test_no_rules_and_no_lock_is_no(self):
        self.make("etc/audit/auditd.conf", "write_logs = no\n")
        self.make("etc/audit/rules.d")
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "COLLECTED")
        found = by_id(ev)
        self.assertEqual(found[answers.IMMUTABLE]["answer"], "ANSWER_NO")
        self.assertEqual(found[answers.EXCLUSIONS]["answer"], "ANSWER_NO")
        self.assertEqual(found[answers.LOCAL_LOG]["answer"], "ANSWER_NO")

    def test_daemon_answers_never_default(self):
        self.make("etc/audit/rules.d")
        self.make("etc/audit/auditd.conf", "log_file = /var/log/audit/audit.log\n")
        self.assertEqual(by_id(self.collect())[answers.LOCAL_LOG]["answer"], "ANSWER_UNKNOWN")
        self.make("etc/audit/auditd.conf", "write_logs = yes\nwrite_logs = no\n")
        self.assertEqual(by_id(self.collect())[answers.LOCAL_LOG]["answer"], "ANSWER_UNKNOWN")
        os.remove(os.path.join(self.root, "etc/audit/auditd.conf"))
        self.assertEqual(by_id(self.collect())[answers.LOCAL_LOG]["answer"], "ANSWER_UNKNOWN")

    def test_a_malformed_line_is_kept_and_makes_the_answer_unknown(self):
        self.configured(composite=None)
        self.make("etc/audit/rules.d/50-bad.rules", "-e two\n-w /etc/shadow -p wa\n")
        ev = self.collect()
        bad = [r for r in ev["rules"] if r["file"].endswith("50-bad.rules")]
        self.assertEqual([r["parse_status"] for r in bad], ["MALFORMED", "NORMALIZED"])
        self.assertEqual(bad[0]["normalized"], "-e two")
        self.assertEqual(by_id(ev)[answers.IMMUTABLE]["answer"], "ANSWER_UNKNOWN")

    def test_a_stale_composite_and_disagreeing_sets(self):
        self.configured(composite=COMPOSITE.replace("-e 2", "-e 1"))
        ev = self.collect()
        self.assertEqual(ev["composite_consistency"]["result"], "DIFFERS")
        self.assertEqual(by_id(ev)[answers.IMMUTABLE]["answer"], "ANSWER_UNKNOWN")
        self.assertIn("disagree", by_id(ev)[answers.IMMUTABLE]["basis"])

    def test_a_linked_or_special_member_is_recorded_not_followed(self):
        self.configured(composite=None)
        target = self.make("elsewhere.rules", "-e 0\n")
        os.symlink(target, os.path.join(self.root, "etc/audit/rules.d/50-link.rules"))
        self.make("etc/audit/rules.d/60-dir.rules")
        ev = self.collect()
        linked = [f for f in ev["files"] if f["path"].endswith("50-link.rules")][0]
        self.assertEqual(linked["status"], "NOT_REGULAR")
        self.assertIn("SYMLINK_NOT_FOLLOWED", linked["reason"])
        special = [f for f in ev["files"] if f["path"].endswith("60-dir.rules")][0]
        self.assertEqual(special["status"], "NOT_REGULAR")
        self.assertFalse(any(r["normalized"] == "-e 0" for r in ev["rules"]))
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        found = by_id(ev)
        self.assertEqual(found[answers.IMMUTABLE]["answer"], "ANSWER_NOT_TESTED")
        # A suppressing rule that WAS read is declared, whatever else was not read.
        self.assertEqual(found[answers.EXCLUSIONS]["answer"], "ANSWER_YES")

    def test_an_unpredictable_member_name_is_not_read_and_not_answered(self):
        self.configured(composite=None)
        self.make("etc/audit/rules.d/50 extra.rules", "-e 0\n")
        ev = self.collect()
        member = [f for f in ev["files"] if f["path"].endswith("50 extra.rules")][0]
        self.assertEqual(member["status"], "NOT_PREDICTED")
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertEqual(by_id(ev)[answers.IMMUTABLE]["answer"], "ANSWER_NOT_TESTED")
        self.assertFalse(any(r["normalized"] == "-e 0" for r in ev["rules"]))

    @NOT_ROOT
    def test_an_unreadable_directory_is_not_tested_never_no_rules(self):
        self.configured()
        os.chmod(os.path.join(self.root, "etc/audit"), 0)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "NOT_TESTED")
        self.assertIn("PERMISSION_DENIED", ev["levels"]["declared"]["reason"])
        self.assertEqual(ev["rules"], [])
        self.assertEqual(set(a["answer"] for a in ev["answers"]), {"ANSWER_NOT_TESTED"})
        self.assertNotIn("ANSWER_NO", [a["answer"] for a in ev["answers"]])
        denied = [c for c in ev["coverage"] if c["source"] == "/etc/audit"][0]
        self.assertEqual((denied["status"], denied["access_outcome"],
                          denied["absence_claim_allowed"], denied["required_access"]),
                         ("NOT_TESTED", "PERMISSION_DENIED", False,
                          "ACCESS_DIRECTORY_TRAVERSE"))

    @NOT_ROOT
    def test_one_unreadable_member_is_partial(self):
        self.configured()
        os.chmod(os.path.join(self.root, "etc/audit/rules.d/30-identity.rules"), 0)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertEqual(by_id(ev)[answers.IMMUTABLE]["answer"], "ANSWER_NOT_TESTED")
        self.assertEqual(ev["composite_consistency"]["result"], "NOT_ESTABLISHED")

    def test_a_refusal_the_file_mode_allows_is_a_possible_mac_denial(self):
        self.configured()
        real = hostio.read_file_lossless

        def refuse(path, limit=hostio.OUTPUT_LIMIT):
            if path.endswith("auditd.conf"):
                return hostio.Outcome(ok=False, reason="SOURCE_UNREADABLE", source=path,
                                      detail=hostio.PERMISSION_DENIED)
            return real(path, limit)
        with mock.patch.object(acquire.hostio, "read_file_lossless", refuse):
            ev = self.collect(mac=lambda: True)
        daemon = [f for f in ev["files"] if f["path"].endswith("auditd.conf")][0]
        self.assertEqual(daemon["status"], "POSSIBLE_MAC_DENIAL")
        self.assertIn("ausearch -m AVC", daemon["reason"])
        self.assertEqual(by_id(ev)[answers.LOCAL_LOG]["answer"], "ANSWER_NOT_TESTED")
        with mock.patch.object(acquire.hostio, "read_file_lossless", refuse):
            ev = self.collect(mac=lambda: False)
        daemon = [f for f in ev["files"] if f["path"].endswith("auditd.conf")][0]
        self.assertEqual(daemon["status"], "PERMISSION_DENIED")

    def test_an_io_error_is_error(self):
        self.configured()

        def broken(path, limit=hostio.OUTPUT_LIMIT):
            return hostio.Outcome(ok=False, reason="SOURCE_UNREADABLE", source=path,
                                  detail=hostio.IO_ERROR)
        with mock.patch.object(acquire.hostio, "read_file_lossless", broken):
            ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "ERROR")
        self.assertEqual(ev["collection_status"], "ERROR")

    def test_bounds(self):
        self.configured()
        with mock.patch.object(acquire, "FILE_LIMIT", 64):
            ev = self.collect()
        big = [f for f in ev["files"] if f["path"].endswith("audit.rules")][0]
        self.assertEqual(big["status"], "TRUNCATED")
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertFalse(any(r["set"] == "composite" for r in ev["rules"]))
        with mock.patch.object(acquire, "ENTRY_LIMIT", 2):
            ev = self.collect()
        self.assertEqual(ev["load_order"]["status"], "TRUNCATED")
        self.assertEqual(by_id(ev)[answers.IMMUTABLE]["answer"], "ANSWER_NOT_TESTED")

    def test_coverage_records_are_valid_evidence_limits_entries(self):
        self.configured()
        ev = self.collect()
        method = audit.METHODS["auditsys"]
        for record in ev["coverage"]:
            coverage.entry(record, method, coverage.MODE_CURRENT_IDENTITY)
        levels = [c for c in ev["coverage"] if c["source"].endswith(" level")]
        self.assertEqual(len(levels), 3)
        self.assertTrue(all(c["access_outcome"] == "NOT_SUPPORTED" and
                            c["required_access"] == "ACCESS_NONE" for c in levels))

    def test_nothing_is_executed(self):
        self.configured()
        with mock.patch.object(hostio, "run", side_effect=AssertionError("executed")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("executed")):
            self.collect()


class Classification(Tree):
    """SCOPE-045: every field has one class; only STATE would be hashed (C-4, C-7)."""

    def evidence(self):
        return self.collect()

    def test_every_key_is_classified(self):
        self.configured()
        ev = self.evidence()
        lists = dict(model.LISTS)
        for key in ev:
            self.assertTrue(key in lists or key in model.OUTSIDE, key)
        for key, prefix in model.LISTS:
            for item in ev[key]:
                for field in item:
                    self.assertIn(prefix + field, model.CLASSIFICATION, prefix + field)
        self.assertEqual(set(model.CLASSIFICATION.values()) | set(model.OUTSIDE.values()),
                         {"STATE", "OBSERVATION", "DERIVED", "PROVENANCE"})

    def state_hash(self):
        section = {"evidence": self.evidence()}
        with mock.patch.dict(projection.SECTIONS, {"auditsys": model.PROJECTION}):
            return projection.state_hash("auditsys", section)

    def test_whitespace_comments_and_line_numbers_are_not_state(self):
        self.configured()
        before = self.state_hash()
        self.make("etc/audit/rules.d/30-identity.rules",
                  "# a new comment\n\n" + IDENTITY_RULES.replace(" -p wa", "   -p wa"))
        self.make("etc/audit/auditd.conf", "# note\n" + DAEMON_CONF.replace(" = ", "="))
        self.assertEqual(self.state_hash(), before)

    def test_order_and_content_are_state(self):
        self.configured()
        before = self.state_hash()
        lines = IDENTITY_RULES.splitlines()
        self.make("etc/audit/rules.d/30-identity.rules",
                  "\n".join([lines[1], lines[0]] + lines[2:]) + "\n")
        reordered = self.state_hash()
        self.assertNotEqual(reordered, before)
        self.configured()
        self.make("etc/audit/rules.d/40-exclude.rules", "-a always,exclude -F msgtype=CWD\n")
        self.assertNotEqual(self.state_hash(), before)
        self.configured()
        self.make("etc/audit/auditd.conf", DAEMON_CONF.replace("disk_full_action = SUSPEND",
                                                               "disk_full_action = IGNORE"))
        self.assertNotEqual(self.state_hash(), before)

    def test_ten_unchanged_collections_are_byte_identical(self):
        self.configured()
        first = canonical.canonical_bytes(self.evidence())
        for _ in range(9):
            self.assertEqual(canonical.canonical_bytes(self.evidence()), first)


class Presentation(Tree):

    def test_report_rows_and_levels(self):
        self.configured()
        section = {"evidence": self.collect()}
        rows = dict(report_sections.summarize("auditsys", section))
        self.assertTrue(rows["Level of these answers"].startswith("DECLARED"))
        self.assertTrue(rows["Declared immutable (-e 2)"].startswith("yes"))
        self.assertEqual(rows["Rule files in load order"], 4)
        self.assertTrue(rows["Declared configuration (files on disk)"].startswith("COLLECTED"))
        for label in ("Active (loaded in the kernel)", "Observed (local audit log)",
                      "Operational health"):
            self.assertTrue(rows[label].startswith("NOT_TESTED - LEVEL_NOT_COLLECTED"), label)
        # Summary rows only: the report's dimension shape is unchanged by this section.
        self.assertEqual(report_sections.dimensions("auditsys", section), [])
        self.assertIn("auditsys", report_sections.ORDER)

    def test_the_cli_summary_shows_the_limit_apart(self):
        sections = {"auditsys": {"collection_status": "NOT_TESTED",
                                 "reason": "LEVEL_NOT_COLLECTED: not in this version",
                                 "evidence": {}},
                    "ssh": {"collection_status": "COLLECTED", "reason": None,
                            "evidence": {}}}
        text = summary.audit_summary(sections, ("ssh", "auditsys"), "COLLECTED", "DEV",
                                     "/x", True, "SDS-1")
        self.assertIn("Committed: one run, complete.", text)
        self.assertIn("Coverage limits (shown, not counted toward the exit code):", text)
        self.assertNotIn("Not fully collected", text)
        self.assertNotIn("Exit 2", text)


def reasons_of(ev):
    """Every reason text of a section: its own, each level's, and each file entry's."""
    out = [ev["reason"]] + [lv["reason"] for lv in ev["levels"].values()]
    out += [f["reason"] for f in ev["files"]]
    return [r for r in out if r]


class Wording(Tree):
    """D2 (v0.8 merge): joined reasons read "...none; LEVEL_NOT_COLLECTED: ...", never with a
    full stop followed by the separator ("none.;") or a doubled full stop."""

    def assert_punctuation(self, ev):
        texts = reasons_of(ev)
        self.assertTrue(texts)
        for text in texts:
            self.assertNotIn(".;", text)
            self.assertNotIn("..", text)
            self.assertTrue(text.endswith("."), text)

    def test_an_absent_configuration(self):
        ev = self.collect()
        self.assert_punctuation(ev)
        self.assertIn("at the fixed paths: none; LEVEL_NOT_COLLECTED:", ev["reason"])

    @NOT_ROOT
    def test_two_unreadable_members(self):
        self.configured()
        for rel in ("etc/audit/rules.d/30-identity.rules", "etc/audit/rules.d/40-exclude.rules"):
            os.chmod(os.path.join(self.root, rel), 0)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "PARTIAL")
        self.assertEqual(ev["levels"]["declared"]["reason"].count("PERMISSION_DENIED:"), 2)
        self.assert_punctuation(ev)


class Consistency(Tree):
    """D3 (v0.8 merge): the compiled rule file is compared with the rules directory only from
    what was read. NOT_APPLICABLE needs evidence that a side declares no rules; where nothing
    was read the comparison is NOT_TESTED, never NOT_APPLICABLE."""

    def result(self, ev):
        return ev["composite_consistency"]["result"], ev["composite_consistency"]["basis"]

    def test_an_absent_configuration_is_not_tested(self):
        ev = self.collect()
        result, basis = self.result(ev)
        self.assertEqual(result, "NOT_TESTED")
        self.assertIn("no declared rule source was read", basis)
        rows = dict(report_sections.summarize("auditsys", {"evidence": ev}))
        self.assertEqual(rows["Compiled rule file vs rules directory"], "NOT_TESTED")

    @NOT_ROOT
    def test_a_directory_that_could_not_be_examined_is_not_tested(self):
        # Traversable but not listable: every fixed path stats as absent, nothing is read.
        self.make("etc/audit")
        os.chmod(os.path.join(self.root, "etc/audit"), 0o100)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "NOT_TESTED")
        self.assertEqual(self.result(ev)[0], "NOT_TESTED")

    def test_a_compiled_file_without_a_rules_directory_is_not_applicable(self):
        self.make("etc/audit/auditd.conf", DAEMON_CONF)
        self.make("etc/audit/audit.rules", COMPOSITE)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "COLLECTED")
        result, basis = self.result(ev)
        self.assertEqual(result, "NOT_APPLICABLE")
        self.assertIn("only one of", basis)

    def test_no_rules_anywhere_is_not_applicable_and_says_so(self):
        self.make("etc/audit/auditd.conf", DAEMON_CONF)
        ev = self.collect()
        self.assertEqual(ev["levels"]["declared"]["collection_status"], "COLLECTED")
        result, basis = self.result(ev)
        self.assertEqual(result, "NOT_APPLICABLE")
        self.assertIn("neither", basis)


class Completeness(unittest.TestCase):
    """OD-V08-AU-11 at the unit level."""

    def test_only_a_collector_failure_counts(self):
        for value in ("NOT_TESTED", "PARTIAL", "ERROR"):
            self.assertEqual(status.completeness_status(
                "auditsys", {"collection_status": value, "evidence": {}}), "COLLECTED")
            self.assertEqual(status.completeness_status(
                "ssh", {"collection_status": value, "evidence": {}}), value)
        self.assertEqual(status.completeness_status(
            "auditsys", {"collection_status": "ERROR", "evidence": None}), "ERROR")


def without_auditsys(names):
    return tuple(n for n in names if n != "auditsys")


COMPLETE_ON_FIXTURE = ("inventory", "nss", "hostname", "accounts", "ssh", "loginpolicy", "time")
INVENTORY_SUBDOMAINS = ("host", "platform", "machine", "compute", "memory", "storage", "network",
                        "dns", "time")


class ExitCode(test_baseline.Store):
    """OD-V08-AU-11: adding the section changes no Standard Audit exit code."""

    def exit_of(self, sections=None, write=True):
        patches = [mock.patch.object(audit, "SECTIONS", sections)] if sections else []
        if sections and "auditsys" not in sections:
            # A run without the section is a run of the engine before it: from 0.8.0-dev a run
            # must bind sections/auditsys.json (D-115, A-075), as ShippedVersion proves, so the
            # "before" side is written as 0.7.1, the way Drift and Boundary write it.
            patches.append(mock.patch.object(cli, "ENGINE_VERSION", "0.7.1"))
        for p in patches:
            p.start()
        try:
            if write:
                self.write_host()
            code, out, err = self.run_cli(["audit", "--root", self.host])
        finally:
            for p in patches:
                p.stop()
        return code, out + err

    def compare(self, names):
        """(audit exit, report exit) without the section, then with it, over `names`."""
        before, text_before = self.exit_of(without_auditsys(names))
        report_before = self.run_cli(["report"])[0]
        after, text_after = self.exit_of(without_auditsys(names) + ("auditsys",))
        report_after = self.run_cli(["report"])[0]
        self.assertEqual((after, report_after), (before, report_before),
                         text_before + "\n----\n" + text_after)
        return before, report_before, text_after

    def test_a_run_that_exited_0_still_exits_0(self):
        # The fixture host completes exactly these areas; the others are absent there.
        # The time section must be bound from 0.7.1 and the report needs the inventory; off the
        # live host neither completes, so each is given a complete stand-in.
        stand_in = mock.patch.dict(audit.COLLECTORS, {
            "time": lambda root, done: {"collection_status": "COLLECTED", "reason": None},
            "inventory": lambda root, done: {
                "schema_version": 1, "collection_status": "COLLECTED", "reason": None,
                "subdomains": dict((n, {"collection_status": "COLLECTED", "data": {}})
                                   for n in INVENTORY_SUBDOMAINS)}})
        stand_in.start()
        self.addCleanup(stand_in.stop)
        for files in ({}, {"etc/audit/auditd.conf": DAEMON_CONF,
                           "etc/audit/rules.d/99-final.rules": FINAL_RULES}):
            self.files.update(files)
            before, report_before, text = self.compare(COMPLETE_ON_FIXTURE)
            self.assertEqual((before, report_before), (exitcodes.OK, exitcodes.OK), text)
            self.assertIn("Committed: one run, complete.", text)
            self.assertIn("Coverage limits", text)
            self.assertNotIn("Exit 2", text)

    def test_every_section_absent_and_readable_configuration(self):
        before, _report, text = self.compare(audit.SECTIONS)
        self.assertEqual(before, exitcodes.INCOMPLETE, text)   # unchanged: other areas
        self.files["etc/audit/auditd.conf"] = DAEMON_CONF
        self.compare(audit.SECTIONS)

    @NOT_ROOT
    def test_unreadable_configuration(self):
        self.files["etc/audit/auditd.conf"] = DAEMON_CONF
        self.write_host()
        os.chmod(os.path.join(self.host, "etc/audit"), 0)
        self.addCleanup(os.chmod, os.path.join(self.host, "etc/audit"), 0o700)
        before, _text = self.exit_of(without_auditsys(audit.SECTIONS), write=False)
        after, text = self.exit_of(write=False)
        self.assertEqual(after, before, text)
        self.assertIn("PERMISSION_DENIED", text)

    def test_a_collector_that_raises_still_counts(self):
        def boom(root, done):
            raise RuntimeError("engine bug")
        with mock.patch.dict(audit.COLLECTORS, {"auditsys": boom}):
            code, text = self.exit_of()
        self.assertEqual(code, exitcodes.INCOMPLETE, text)


class Drift(test_baseline.Store):
    """C-7: the new section never shows as security drift against an older snapshot."""

    def test_a_baseline_from_before_the_section_sees_no_change(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.1"), \
                mock.patch.object(audit, "SECTIONS", without_auditsys(audit.SECTIONS)):
            sid = self.audit()
        self.approve(sid)
        self.audit(**{"etc/audit/audit.rules": COMPOSITE,
                      "etc/audit/auditd.conf": DAEMON_CONF})
        self.evaluate()
        changes = self.latest_changes()
        self.assertTrue(changes["comparison_performed"])
        self.assertEqual(changes["changes"], [])
        self.assertEqual(set(s["result"] for s in changes["sections"].values()),
                         {"UNCHANGED"})
        self.assertNotIn("auditsys", changes["sections"])
        self.assertEqual(verify.verify_store(self.store), [])

    def test_the_section_is_not_tracked_when_the_approved_run_did_not_hold_it(self):
        # BASE-027: the approved run had no audit configuration, so its declared part is not
        # tracked, is named, and is never adopted from a later run.
        self.approved_store()
        self.audit(**{"etc/audit/audit.rules": COMPOSITE})
        self.evaluate()
        self.assertEqual(self.rows(), [])
        self.assertIn("auditsys.declared",
                      [r["section"] for r in self.latest_changes()["not_tracked"]])

    def test_a_method_change_of_the_section_is_silent(self):
        self.approved_store()
        methods = dict(audit.METHODS)
        methods["auditsys"] = dict(methods["auditsys"], parser_version="2")
        with mock.patch.object(audit, "METHODS", methods):
            self.audit()
        self.evaluate()
        self.assertEqual(self.rows(), [])


class Boundary(test_baseline.Store):
    """sections/auditsys.json: required per audit run from the first version that writes it."""

    def test_the_threshold(self):
        for v in ("0.7.1", "0.7.1-dev", "0.6.0"):
            self.assertFalse(snapshot.auditsys_section_required(v), v)
        for v in ("0.8.0-dev", "0.8.0", "0.9.0", "not-a-version"):
            self.assertTrue(snapshot.auditsys_section_required(v), v)

    def test_a_new_audit_run_binds_the_section_and_verifies(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.8.0-dev"):
            sid = self.audit()
        self.assertEqual(verify.verify_store(self.store), [])
        path = os.path.join(self.store, "snapshots", sid, snapshot.AUDITSYS_SECTION)
        with open(path, "rb") as fh:
            section = json.loads(fh.read().decode("utf-8"))
        self.assertEqual(section["method"], {"collector_id": "isedraf.auditsys",
                                             "collector_version": "1",
                                             "parser_version": "3"})

    def test_an_older_audit_run_without_it_still_verifies(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.1"), \
                mock.patch.object(audit, "SECTIONS", without_auditsys(audit.SECTIONS)):
            self.audit()
        self.assertEqual(verify.verify_store(self.store), [])

    def test_a_writer_that_omits_it_fails_verification(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.8.0-dev"), \
                mock.patch.object(audit, "SECTIONS", without_auditsys(audit.SECTIONS)):
            self.write_host()
            self.run_cli(["audit", "--root", self.host])
        problems = verify.verify_store(self.store)
        self.assertTrue(any("sections/auditsys.json is required for an audit run" in p
                            for p in problems), problems)


class ShippedVersion(test_baseline.Store):
    """D4 (v0.8 merge): the engine that writes sections/auditsys.json is itself at or past the
    version from which the section is required, so a run it writes is held to it. No version
    is patched here: these run as the shipped engine."""

    def test_the_engine_version_is_the_version_file_and_reaches_the_boundary(self):
        with open(os.path.join(HERE, "..", "VERSION"), "rb") as fh:
            version = fh.read().decode("ascii").strip()
        self.assertEqual(cli.ENGINE_VERSION, version)            # SNAP-020: verbatim
        self.assertTrue(snapshot.auditsys_section_required(version), version)
        self.assertTrue(snapshot.time_section_required(version), version)

    def test_a_run_of_this_engine_binds_the_section_and_verifies(self):
        sid = self.audit()
        self.assertTrue(os.path.isfile(os.path.join(self.store, "snapshots", sid,
                                                    snapshot.AUDITSYS_SECTION)))
        self.assertEqual(verify.verify_store(self.store), [])

    def test_a_run_of_this_engine_without_the_section_fails_verification(self):
        with mock.patch.object(audit, "SECTIONS", without_auditsys(audit.SECTIONS)):
            self.write_host()
            self.run_cli(["audit", "--root", self.host])
        problems = verify.verify_store(self.store)
        self.assertTrue(any("sections/auditsys.json is required for an audit run" in p
                            for p in problems), problems)

    def test_an_older_run_beside_a_new_one_still_verifies(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.1"), \
                mock.patch.object(audit, "SECTIONS", without_auditsys(audit.SECTIONS)):
            self.audit()
        self.audit()
        self.assertEqual(verify.verify_store(self.store), [])


if __name__ == "__main__":
    unittest.main(verbosity=0)
