# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Every outcome of the native criteria introduced in 0.9.0.
# Implements: D-111, D-125, EVAL-001, EVAL-004
#
# Each function gets a section of the shape the collectors write. The account, PAM and login.defs
# sections come from the collectors themselves, over invented files.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The v0.9 native criteria."""
import copy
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

from isedraf import audit, catalog, cli, hostio                          # noqa: E402
from isedraf.auditsys import acquire                                     # noqa: E402
from isedraf.evaluate import criteria, criteria_v09, run as evaluate_run  # noqa: E402
from isedraf.sudo import sources as sudo_sources                         # noqa: E402
import test_auditsys                                                     # noqa: E402
import test_baseline                                                     # noqa: E402

REGISTRY = catalog.load()[0]
VERSION = criteria.SECTION_SCHEMA_VERSION
DIGESTS = dict([("manifest.json", "m")] + [("sections/%s.json" % n, n) for n in (
    "ssh", "pam", "loginpolicy", "sudo", "mounts", "accounts", "time", "auditsys")])
IDS = sorted(criteria_v09.EVALUATORS)
WITHOUT_TIME = tuple(n for n in audit.SECTIONS if n not in ("time", "auditsys"))
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
    "etc/group": "root:x:0:\nalice:x:1000:\nproject:x:2000:alice,root\n",
    "etc/login.defs": "UMASK 022\n",
    "etc/pam.d/sshd": "auth substack password-auth\naccount required pam_unix.so\n",
    "etc/pam.d/passwd": "password include system-auth\n",
    "etc/pam.d/password-auth": "auth required pam_faillock.so preauth\nauth sufficient pam_unix.so\n",
    "etc/pam.d/system-auth": "password requisite pam_pwquality.so\npassword required pam_unix.so\n"}


def envelope(name, evidence, status="COLLECTED"):
    return {"section": name, "schema_version": VERSION, "collection_status": status, "reason": None,
            "evidence": evidence}


def ssh(keyword, *values, status="COLLECTED"):
    records = [{"kind": "RESOLVED_SETTING", "keyword": keyword, "value": v} for v in values]
    return envelope("ssh", {"records": records, "provenance": {"coverage": [
        {"operation_id": criteria.EFFECTIVE_OPERATION, "status": status}]}})


def sudo(*files, status="COLLECTED", root="COLLECTED"):
    records, bad = [], 0
    for path, text in files:
        parsed, n = sudo_sources.parse(text, path, len(records))
        records.extend(parsed)
        bad += n
    return envelope("sudo", {"records": records, "provenance": {
        "coverage": [{"source": "/etc/sudoers", "operation_id": criteria.SUDOERS_OPERATION,
                      "status": root, "access_outcome": "READ_OK"}],
        "include_status": "COLLECTED", "malformed_count": bad}}, status)


def mounts(*entries, source="/proc/1/mountinfo", complete=True, parsed="OK"):
    records = [{"mount_point": p, "fstype": "tmpfs", "mount_options": o, "parse_status": parsed,
                "source_path": source} for p, o in entries]
    return envelope("mounts", {"provenance": {"comparison": {"active_status": "COLLECTED"}, "active": {
        "universe_complete": complete, "records": records}}})


def clock(answer, status="COLLECTED"):
    return envelope("time", {"answer": answer, "mechanism": {"name": "chrony"}}, status)


class Case(unittest.TestCase):
    def result(self, cid, section):
        """One result; it is one the record names, and each reference is declared and resolves."""
        fn, pointers, needs = criteria.EVALUATORS[cid]
        record = catalog.criterion(REGISTRY, cid)
        found = fn(section, record, DIGESTS)
        semantics = record["evaluation_semantics"]
        self.assertIn(found[0], [r["result"] for r in semantics["rules"]])
        self.assertNotIn(found[0], semantics["never_produced"])
        allowed = set(pointers)
        for item in found[4]:
            general = "/".join("<i>" if p.isdigit() else p for p in item["pointer"].split("/"))
            self.assertIn((item["artifact"], general), allowed)
            if item["artifact"] != "manifest.json":
                self.assertEqual((item["artifact"],), needs)
                criteria.resolve(section, item["pointer"])
        return found

    def check(self, cid, section, want):
        found = self.result(cid, section)
        self.assertEqual(found[0:2], want, found[2])
        return found

    def host(self, **files):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        for rel, text in dict(FILES, **files).items():
            if text is None:
                continue
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        return json.loads(json.dumps(audit.collect(root)[0]))


class Every(Case):
    def test_the_records_and_the_evaluators_agree(self):
        self.assertEqual(len(IDS), 20)
        for cid in IDS:
            record = catalog.criterion(REGISTRY, cid)
            self.assertEqual(record["introduced_in"], "0.9.0")
            self.assertTrue(criteria.pointers_match(record, criteria.EVALUATORS[cid][1]), cid)

    def test_a_section_without_evidence_is_never_judged(self):
        for cid in IDS:
            name = criteria.EVALUATORS[cid][2][0][len("sections/"):-len(".json")]
            for status in ("NOT_TESTED", "ERROR", "PARTIAL"):
                found = self.result(cid, envelope(name, None, status))
                self.assertEqual(found[0], "NOT_EVALUATED", cid)
                self.assertIn(status, found[1])
            with self.assertRaises(criteria.MalformedEvidence):
                self.result(cid, envelope(name, None))
            for broken in ({}, envelope("other", {}), envelope(name, {}, "FINE"),
                           dict(envelope(name, {}), schema_version=99)):
                with self.assertRaises(criteria.MalformedEvidence):
                    self.result(cid, broken)

    def test_a_run_from_before_a_section_existed(self):
        for cid in ("ISE-TIME-001", "ISE-LOG-006"):
            self.check(cid, None, ("NOT_EVALUATED", "SECTION_NOT_IN_RUN"))


class Ssh(Case):
    def values(self, cid, keyword, table):
        for value, want in table:
            found = self.check(cid, ssh(keyword, value), want)
            self.assertIn("Global effective SSH configuration only", found[2])
        for section in (ssh(keyword), ssh(keyword, "no", "no"), ssh("other", "no")):
            self.check(cid, section, ("NOT_EVALUATED", "SETTING_NOT_REPORTED_ONCE"))
        self.check(cid, ssh(keyword, "no", status="NOT_TESTED"),
                   ("NOT_EVALUATED", "SOURCE_NOT_TESTED"))

    def test_user_environment(self):
        self.values("ISE-SSH-006", "permituserenvironment", [
            ("no", ("PASS", "USER_ENVIRONMENT_NO")), ("yes", ("FAIL", "USER_ENVIRONMENT_YES")),
            ("LANG,LC_*", ("MANUAL_REVIEW", "USER_ENVIRONMENT_PATTERN")),
            ("", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN"))])

    def test_login_time_limit(self):
        self.values("ISE-SSH-007", "logingracetime", [
            ("120", ("PASS", "LOGIN_TIME_LIMITED")), ("0", ("FAIL", "NO_LOGIN_TIME_LIMIT")),
            ("2m", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN")),
            ("", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN"))])

    def test_log_level(self):
        self.values("ISE-SSH-008", "loglevel", [
            ("INFO", ("PASS", "LOGINS_LOGGED")), ("VERBOSE", ("PASS", "LOGINS_LOGGED")),
            ("SILENT", ("FAIL", "LOGINS_NOT_LOGGED")),            # what sshd -T prints for QUIET
            ("QUIET", ("FAIL", "LOGINS_NOT_LOGGED")), ("FATAL", ("FAIL", "LOGINS_NOT_LOGGED")),
            ("ERROR", ("FAIL", "LOGINS_NOT_LOGGED")), ("DEBUG3", ("MANUAL_REVIEW", "DEBUG_LOGGING")),
            ("LOUD", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN"))])

    def test_password_login_is_a_decision_and_never_a_failure(self):
        self.values("ISE-SSH-009", "passwordauthentication", [
            ("no", ("PASS", "PASSWORD_METHOD_NO")), ("yes", ("MANUAL_REVIEW", "PASSWORD_METHOD_YES")),
            ("maybe", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN"))])
        self.assertIn("Keyboard-interactive",
                      self.result("ISE-SSH-009", ssh("passwordauthentication", "no"))[2])

    def test_algorithm_lists(self):
        for cid, keyword, code, good, old, weak in (
                ("ISE-SSH-010", "ciphers", "CIPHERS", "aes256-ctr", "aes128-cbc", "3des-cbc"),
                ("ISE-SSH-011", "macs", "MACS", "hmac-sha2-256", "hmac-sha1-96", "hmac-md5"),
                ("ISE-SSH-012", "kexalgorithms", "KEX", "curve25519-sha256",
                 "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1")):
            self.values(cid, keyword, [
                (good, ("PASS", code + "_NOT_WEAK")),
                (good + "," + old, ("MANUAL_REVIEW", code + "_OLD")),
                (",".join((good, old, weak)), ("FAIL", code + "_WEAK")),
                (good + ",new@example.com", ("NOT_EVALUATED", code + "_NOT_KNOWN")),
                (old + ",new@example.com", ("NOT_EVALUATED", code + "_NOT_KNOWN")),
                (weak + ",new@example.com", ("FAIL", code + "_WEAK")),
                (good + ",,", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN")),
                ("", ("NOT_EVALUATED", "SETTING_VALUE_UNKNOWN"))])
            found = self.result(cid, ssh(keyword, good + "," + weak))
            self.assertEqual(found[3][0]["weak"], [weak])

    def test_no_name_is_in_two_lists(self):
        for table in (criteria_v09.CIPHERS, criteria_v09.MACS, criteria_v09.KEX):
            names = table["weak"] + table["review"] + table["known"]
            self.assertEqual(len(names), len(set(names)))


class Pam(Case):
    def test_modules_are_found_through_the_includes(self):
        pam = self.host()["pam"]
        found = self.check("ISE-AUTH-002", pam, ("PASS", "LOCKOUT_MODULE_DECLARED"))
        self.assertEqual(found[3][0]["service"], "password-auth")
        self.check("ISE-AUTH-003", pam, ("PASS", "QUALITY_MODULE_DECLARED"))

    def test_a_whole_file_include_is_followed_where_the_platform_reads_it(self):
        files = {"etc/pam.d/sshd": "@include common-auth\n",
                 "etc/pam.d/common-auth": "auth required pam_faillock.so preauth\n"}
        debian = self.host(**dict(files, **{"etc/os-release": "ID=debian\n"}))["pam"]
        self.check("ISE-AUTH-002", debian, ("PASS", "LOCKOUT_MODULE_DECLARED"))
        other = self.host(**dict(files, **{"etc/os-release": "ID=fedora\n"}))["pam"]
        self.check("ISE-AUTH-002", other, ("NOT_EVALUATED", "SECTION_PARTIAL"))

    def test_absence_is_a_question_for_a_person(self):
        pam = self.host(**{"etc/pam.d/password-auth": "auth required pam_unix.so\n",
                           "etc/pam.d/system-auth": "password required pam_unix.so\n"})["pam"]
        self.check("ISE-AUTH-002", pam, ("MANUAL_REVIEW", "LOCKOUT_MODULE_NOT_DECLARED"))
        self.check("ISE-AUTH-003", pam, ("MANUAL_REVIEW", "QUALITY_MODULE_NOT_DECLARED"))

    def test_only_the_stack_and_the_type_in_question_count(self):
        pam = self.host(**{"etc/pam.d/password-auth": "auth required pam_unix.so\n",
                           "etc/pam.d/sshd": "auth substack password-auth\n"
                                             "account required pam_faillock.so\n",
                           "etc/pam.d/login": "auth required pam_faillock.so preauth\n"})["pam"]
        self.check("ISE-AUTH-002", pam, ("MANUAL_REVIEW", "LOCKOUT_MODULE_NOT_DECLARED"))

    def test_an_absolute_module_path_is_the_same_module(self):
        pam = self.host(**{"etc/pam.d/password-auth":
                           "auth required /usr/lib64/security/pam_faillock.so preauth\n"})["pam"]
        self.check("ISE-AUTH-002", pam, ("PASS", "LOCKOUT_MODULE_DECLARED"))

    def test_an_unread_stack_is_not_judged(self):
        self.check("ISE-AUTH-002", self.host(**{"etc/pam.d/password-auth": None})["pam"],
                   ("NOT_EVALUATED", "SECTION_PARTIAL"))
        self.check("ISE-AUTH-002", self.host(**{"etc/pam.d/sshd": "nonsense\n"})["pam"],
                   ("NOT_EVALUATED", "SECTION_PARTIAL"))
        self.check("ISE-AUTH-002", self.host(**{"etc/pam.d/sshd": None})["pam"],
                   ("NOT_EVALUATED", "PAM_SERVICE_NOT_DECLARED"))

    def test_a_contradiction_is_refused(self):
        pam = self.host()["pam"]
        pam["evidence"]["records"][0]["kind"] = "UNSUPPORTED"
        with self.assertRaises(criteria.MalformedEvidence):
            self.result("ISE-AUTH-002", pam)


class Umask(Case):
    def test_each_value(self):
        for text, want in (
                ("UMASK 022\n", ("PASS", "UMASK_NOT_WRITABLE")),
                ("UMASK 077\n", ("PASS", "UMASK_NOT_WRITABLE")),
                ("UMASK 0027\n", ("PASS", "UMASK_NOT_WRITABLE")),
                ("UMASK 002\n", ("MANUAL_REVIEW", "UMASK_GROUP_WRITABLE")),
                ("UMASK 000\n", ("FAIL", "UMASK_WORLD_WRITABLE")),
                ("UMASK 0\n", ("FAIL", "UMASK_WORLD_WRITABLE")),
                ("UMASK 020\n", ("FAIL", "UMASK_WORLD_WRITABLE")),
                ("UMASK 22\n", ("NOT_EVALUATED", "UMASK_NOT_READABLE")),
                ("UMASK u=rwx\n", ("NOT_EVALUATED", "UMASK_NOT_READABLE")),
                ("#UMASK 022\n", ("NOT_EVALUATED", "UMASK_NOT_DECLARED_ONCE")),
                ("UMASK 022\nUMASK 000\n", ("NOT_EVALUATED", "UMASK_NOT_DECLARED_ONCE"))):
            self.check("ISE-AUTH-004", self.host(**{"etc/login.defs": text})["loginpolicy"], want)

    def test_an_absent_file_is_not_judged(self):
        found = self.result("ISE-AUTH-004", self.host(**{"etc/login.defs": None})["loginpolicy"])
        self.assertEqual(found[0], "NOT_EVALUATED")


class Sudo(Case):
    def one(self, cid, text, want):
        return self.check(cid, sudo(("/etc/sudoers", text)), want)

    def test_everything_except(self):
        cid, bad = "ISE-PRIV-003", ("FAIL", "ALL_WITH_EXCLUSION")
        found = self.one(cid, "alice ALL=(ALL) ALL, !/usr/bin/su\n", bad)
        self.assertEqual(found[3][0]["excluded"], ["/usr/bin/su"])
        self.one(cid, "alice ALL=(ALL) !/usr/bin/su, ALL\n", bad)
        self.one(cid, "Cmnd_Alias SHELLS = /bin/sh\n%ops ALL=(ALL) ALL, !SHELLS\n", bad)
        good = ("PASS", "NO_ALL_WITH_EXCLUSION")
        self.one(cid, "root ALL=(ALL) ALL, !/usr/bin/su\nalice ALL=(ALL) ALL\n", good)
        self.one(cid, "alice ALL=(ALL) /usr/bin/id, !/usr/bin/su\n", good)
        self.one(cid, "alice ALL=(ALL) ALL, !ALL\n", good)
        self.one(cid, "", good)
        review = ("MANUAL_REVIEW", "EXCLUSION_NOT_RESOLVED")
        found = self.one(cid, "alice ALL=(ALL) !/usr/bin/su\n", review)
        self.assertEqual((found[3][0]["kind"], found[3][0]["excluded"]),
                         ("EXCLUSIONS_ONLY", ["/usr/bin/su"]))
        self.one(cid, "alice ALL=(ALL) !/usr/bin/su, !/usr/bin/sh\n", review)
        self.one(cid, "Cmnd_Alias NOSU = !/usr/bin/su\nalice ALL=(ALL) ALL, NOSU\n", review)
        self.one(cid, "alice ALL=(ALL) !ALL\n", review)
        self.one(cid, "root ALL=(ALL) !/usr/bin/su\n", good)
        self.one(cid, "alice ALL=(ALL) TOOLS, !/usr/bin/su\n", review)
        self.one(cid, "Cmnd_Alias MOST = ALL, !/usr/bin/su\n", review)

    def test_own_terminal(self):
        cid = "ISE-PRIV-004"
        self.one(cid, "Defaults use_pty\n", ("PASS", "USE_PTY_ON"))
        self.one(cid, "Defaults !use_pty\n", ("FAIL", "USE_PTY_OFF"))
        self.one(cid, "Defaults use_pty\nDefaults !use_pty\n", ("FAIL", "USE_PTY_OFF"))
        self.one(cid, "Defaults !use_pty\nDefaults use_pty\n", ("PASS", "USE_PTY_ON"))
        # Both on one line, and on lines that a backslash joins: the later one applies.
        self.one(cid, "Defaults use_pty, !use_pty\n", ("FAIL", "USE_PTY_OFF"))
        self.one(cid, "Defaults !use_pty, use_pty\n", ("PASS", "USE_PTY_ON"))
        self.one(cid, "Defaults use_pty, \\\n  !use_pty\n", ("FAIL", "USE_PTY_OFF"))
        self.one(cid, "Defaults env_reset\n", ("MANUAL_REVIEW", "USE_PTY_NOT_SET"))
        self.one(cid, "Defaults:alice !use_pty\n", ("MANUAL_REVIEW", "USE_PTY_NOT_DECIDED"))
        self.check(cid, sudo(("/etc/sudoers", "Defaults use_pty\n"),
                             ("/etc/sudoers.d/local", "Defaults !use_pty\n")),
                   ("MANUAL_REVIEW", "USE_PTY_NOT_DECIDED"))

    def test_an_unread_policy_is_not_judged(self):
        for cid in ("ISE-PRIV-003", "ISE-PRIV-004"):
            self.one(cid, "nonsense here\n", ("NOT_EVALUATED", "UNSUPPORTED_LINES"))
            self.check(cid, sudo(root="NOT_TESTED"), ("NOT_EVALUATED", "SOURCE_NOT_TESTED"))
            self.check(cid, sudo(status="PARTIAL"), ("NOT_EVALUATED", "SECTION_PARTIAL"))


class Mounts(Case):
    def test_every_outcome(self):
        for cid, point, option in (("ISE-STORAGE-003", "/tmp", "nosuid"),
                                   ("ISE-STORAGE-004", "/tmp", "nodev"),
                                   ("ISE-STORAGE-005", "/var/tmp", "nosuid"),
                                   ("ISE-STORAGE-006", "/var/tmp", "nodev")):
            code, root = option.upper(), ("/", ["rw"])
            other = "nodev" if option == "nosuid" else "nosuid"
            self.check(cid, mounts(root, (point, ["rw", option])), ("PASS", "MOUNTED_" + code))
            found = self.check(cid, mounts(root, (point, ["rw", other])),
                               ("FAIL", "MOUNTED_WITHOUT_" + code))
            self.assertEqual(found[3][0]["mount_options"], ["rw", other])
            self.check(cid, mounts(root), ("NOT_APPLICABLE", "NOT_A_SEPARATE_MOUNT"))
            unsure = lambda why: ("NOT_EVALUATED", why)                      # noqa: E731
            self.check(cid, mounts(root, (point, [option]), (point, [])),
                       unsure("MOUNTED_MORE_THAN_ONCE"))
            self.check(cid, mounts(root, source="/proc/self/mountinfo"),
                       unsure("HOST_NAMESPACE_NOT_ESTABLISHED"))
            self.check(cid, mounts(), unsure("HOST_NAMESPACE_NOT_ESTABLISHED"))
            self.check(cid, mounts(root, complete=False), unsure("ACTIVE_MOUNTS_NOT_COLLECTED"))
            self.check(cid, mounts(root, parsed="MALFORMED"), unsure("MOUNT_LINE_NOT_PARSED"))


class Accounts(Case):
    def test_consistent_files_pass(self):
        accounts = self.host()["accounts"]
        self.check("ISE-ACCOUNT-007", accounts, ("PASS", "PRIMARY_GIDS_NAMED"))
        self.check("ISE-ACCOUNT-008", accounts, ("PASS", "MEMBERS_HAVE_ACCOUNTS"))

    def test_a_missing_name_is_a_question_for_a_person(self):
        accounts = self.host(**{"etc/group": "root:x:0:\nproject:x:2000:alice,former\n"})["accounts"]
        found = self.check("ISE-ACCOUNT-007", accounts,
                           ("MANUAL_REVIEW", "PRIMARY_GID_WITHOUT_GROUP"))
        self.assertEqual(found[3], [{"name": "alice", "passwd_line": 2, "primary_gid": 1000}])
        found = self.check("ISE-ACCOUNT-008", accounts, ("MANUAL_REVIEW", "MEMBER_WITHOUT_ACCOUNT"))
        self.assertEqual(found[3], [{"group": "project", "group_line": 2, "members": ["former"]}])

    def test_an_unread_file_is_not_judged(self):
        for name in ("passwd", "group"):
            accounts = self.host()["accounts"]
            accounts["evidence"]["sources"]["etc/" + name]["status"] = "NOT_TESTED"
            widened = self.host()["accounts"]
            widened["evidence"]["remote_identity_inclusion"]["via_compat_directives_in"] = [
                "etc/" + name]
            for cid in ("ISE-ACCOUNT-007", "ISE-ACCOUNT-008"):
                for section in (accounts, widened):
                    self.check(cid, section, ("NOT_EVALUATED", "SOURCE_NOT_TESTED"))

    def test_malformed_evidence_is_refused(self):
        accounts = self.host()["accounts"]
        accounts["evidence"]["local_accounts"][1]["primary_gid"] = "1000"
        accounts["evidence"]["local_groups"][0]["explicit_members"] = "alice"
        for cid in ("ISE-ACCOUNT-007", "ISE-ACCOUNT-008"):
            with self.assertRaises(criteria.MalformedEvidence):
                self.result(cid, copy.deepcopy(accounts))


class Time(Case):
    def test_each_answer(self):
        cid = "ISE-TIME-001"
        self.check(cid, clock("REPORTED_SYNCHRONIZED"), ("PASS", "CLOCK_SYNCHRONIZED"))
        self.check(cid, clock("REPORTED_SYNCHRONIZED", "PARTIAL"), ("PASS", "CLOCK_SYNCHRONIZED"))
        self.check(cid, clock("REPORTED_NOT_SYNCHRONIZED"), ("FAIL", "CLOCK_NOT_SYNCHRONIZED"))
        self.check(cid, clock("NOT_ESTABLISHED", "PARTIAL"),
                   ("NOT_EVALUATED", "SYNCHRONIZATION_NOT_ESTABLISHED"))
        with self.assertRaises(criteria.MalformedEvidence):
            self.result(cid, clock("PROBABLY"))


class AuditDisk(test_auditsys.Tree, Case):
    def section(self, daemon):
        self.configured(daemon=daemon)
        evidence = acquire.collect(self.root, mac=lambda: False, kernel=None,
                                   runner=lambda argv: hostio.Outcome(value=""))
        return envelope("auditsys", evidence, evidence["collection_status"])

    def test_each_action(self):
        for value, want in (
                ("ignore", ("FAIL", "DISK_FULL_IGNORED")), ("IGNORE", ("FAIL", "DISK_FULL_IGNORED")),
                ("rotate", ("PASS", "DISK_FULL_HANDLED")), ("single", ("PASS", "DISK_FULL_HANDLED")),
                ("halt", ("PASS", "DISK_FULL_HANDLED")),
                ("SUSPEND", ("MANUAL_REVIEW", "DISK_FULL_STOPS_RECORDING")),
                ("syslog", ("MANUAL_REVIEW", "DISK_FULL_STOPS_RECORDING")),
                ("exec /usr/local/bin/tell", ("MANUAL_REVIEW", "DISK_FULL_STOPS_RECORDING")),
                ("other", ("NOT_EVALUATED", "ACTION_NOT_KNOWN")),
                ("", ("NOT_EVALUATED", "ACTION_NOT_KNOWN"))):
            self.check("ISE-LOG-006", self.section("disk_full_action = %s\n" % value), want)

    def test_missing_repeated_and_malformed(self):
        once = ("NOT_EVALUATED", "ACTION_NOT_DECLARED_ONCE")
        self.check("ISE-LOG-006", self.section("write_logs = yes\n"), once)
        self.check("ISE-LOG-006", self.section("disk_full_action = halt\ndisk_full_action = ignore\n"),
                   once)
        self.check("ISE-LOG-006", self.section("disk_full_action = halt\nnot a setting\n"),
                   ("NOT_EVALUATED", "DAEMON_CONFIGURATION_MALFORMED"))

    def test_an_unread_file_is_not_judged(self):
        section = self.section("disk_full_action = ignore\n")
        for entry in section["evidence"]["files"]:
            if entry["path"] == criteria_v09.DAEMON_FILE:
                entry["status"] = "PERMISSION_DENIED"
        self.check("ISE-LOG-006", section,
                   ("NOT_EVALUATED", "DAEMON_CONFIGURATION_PERMISSION_DENIED"))
        section["evidence"]["files"] = []
        self.check("ISE-LOG-006", section, ("NOT_EVALUATED", "DAEMON_CONFIGURATION_NOT_READ"))


class OlderRuns(test_baseline.Store):
    def test_a_run_from_before_the_time_section_is_still_evaluated(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0"), mock.patch.object(
                audit, "SECTIONS", WITHOUT_TIME):
            self.audit()
        evaluated = dict((r["criterion_id"], r) for r in evaluate_run.build(
            self.store, "DEV", "0.9.0-dev")[2])
        self.assertEqual(evaluated["ISE-TIME-001"]["reason_code"], "SECTION_NOT_IN_RUN")
        self.assertNotEqual(evaluated["ISE-ACCOUNT-007"]["reason_code"], "SECTION_NOT_IN_RUN")


if __name__ == "__main__":
    unittest.main()
