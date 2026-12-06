# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: ISE-STORAGE-002 and ISE-ACCOUNT-006, every rule of their definitions.
# Implements: D-134, D-111, EVAL-004, IDENT-060
#
# ISE-ACCOUNT-006 runs on the accounts section exactly as the collector writes it from fixture
# files, so an empty field, a literal -1 and a malformed field reach the evaluator as the
# shadow parser classifies them. The Debian 12 lab shape (22 numeric pairs, 9 accounts with
# both fields empty) is one of the cases.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""D-134: /dev/shm nodev and the minimum password age above the maximum."""
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import audit, catalog                   # noqa: E402
from isedraf.accounts import sources                 # noqa: E402
from isedraf.evaluate import criteria                # noqa: E402

DIGESTS = {"manifest.json": "m", "sections/accounts.json": "a", "sections/mounts.json": "t"}
HOST = {"etc/machine-id": "3f9a1c0b7d2e4a68b5c6d7e8f9a0b1c2\n",
        "etc/group": "root:x:0:\nalice:x:1000:\nbob:x:1001:\n",
        "etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\n",
        "etc/hostname": "fx\n", "proc/sys/kernel/hostname": "fx\n"}


def run(cid, section):
    registry, _raw = catalog.load()
    fn, _p, _n = criteria.EVALUATORS[cid]
    return fn(section, catalog.criterion(registry, cid), DIGESTS)


def mounts(entries, source="/proc/1/mountinfo", complete=True):
    records = [{"mount_point": mp, "fstype": "tmpfs", "mount_options": opts, "parse_status": "OK",
                "source_path": source} for mp, opts in entries]
    return {"section": "mounts", "schema_version": criteria.SECTION_SCHEMA_VERSION,
            "collection_status": "COLLECTED",
            "evidence": {"records": [], "provenance": {
                "comparison": {"active_status": "COLLECTED"},
                "active": {"universe_complete": complete, "records": records}}}}


class DevShmNodev(unittest.TestCase):

    def test_nodev_passes_and_its_absence_fails_with_the_options_shown(self):
        r = run("ISE-STORAGE-002", mounts([("/", ["rw"]), ("/dev/shm", ["rw", "nosuid", "nodev"])]))
        self.assertEqual(r[0:2], ("PASS", "DEV_SHM_NODEV"))
        r = run("ISE-STORAGE-002", mounts([("/dev/shm", ["rw", "nosuid"])]))
        self.assertEqual(r[0:2], ("FAIL", "DEV_SHM_DEVICES_ALLOWED"))
        self.assertEqual(r[3][0]["mount_options"], ["rw", "nosuid"])

    def test_the_two_options_are_judged_apart(self):
        section = mounts([("/dev/shm", ["rw", "nosuid"])])        # owner's example
        self.assertEqual(run("ISE-STORAGE-001", section)[0], "PASS")
        self.assertEqual(run("ISE-STORAGE-002", section)[0], "FAIL")
        section = mounts([("/dev/shm", ["rw", "nodev"])])
        self.assertEqual(run("ISE-STORAGE-001", section)[0], "FAIL")
        self.assertEqual(run("ISE-STORAGE-002", section)[0], "PASS")

    def test_the_sufficiency_rules_are_those_of_storage_001(self):
        cases = {
            "HOST_NAMESPACE_NOT_ESTABLISHED": mounts([("/dev/shm", ["nodev"])],
                                                     source="/proc/self/mountinfo"),
            "NO_DEV_SHM_MOUNT": mounts([("/", ["rw"])]),
            "DEV_SHM_MOUNTED_MORE_THAN_ONCE": mounts([("/dev/shm", ["nodev"]),
                                                      ("/dev/shm", ["rw"])]),
            "ACTIVE_MOUNTS_NOT_COLLECTED": mounts([("/dev/shm", ["nodev"])], complete=False),
        }
        for reason, section in cases.items():
            self.assertEqual(run("ISE-STORAGE-002", section)[0:2], ("NOT_EVALUATED", reason))
            self.assertEqual(run("ISE-STORAGE-001", section)[0:2], ("NOT_EVALUATED", reason))
        unparsed = mounts([("/dev/shm", ["nodev"])])
        unparsed["evidence"]["provenance"]["active"]["records"][0]["parse_status"] = "MALFORMED"
        self.assertEqual(run("ISE-STORAGE-002", unparsed)[0:2],
                         ("NOT_EVALUATED", "DEV_SHM_MOUNT_NOT_PARSED"))


def passwd(names):
    return "".join("%s:x:%d:%d::/home/%s:/bin/sh\n" % (n, 1000 + i, 1000 + i, n)
                   for i, n in enumerate(names))


def shadow(rows):
    """rows: (name, min field, max field) as written in /etc/shadow."""
    return "".join("%s:!:19000:%s:%s:7:::\n" % r for r in rows)


class LiteralMinusOne(unittest.TestCase):
    """Owner, D-134: show how the collector classifies a literal -1 before it means 'no limit'."""

    def test_empty_minus_one_and_malformed_are_kept_apart(self):
        parsed = sources.parse_shadow("a:!:19000::-1:7:::\nb:!:19000:5x:99999:7:::\n")
        a, b = parsed.records
        self.assertEqual((a["min_days"], a["min_days_source"]), (None, "UNSPECIFIED"))
        self.assertEqual((a["max_days"], a["max_days_source"]), (-1, "OBSERVED"))
        self.assertEqual((b["min_days"], b["min_days_source"]), (None, "MALFORMED"))
        self.assertEqual((b["max_days"], b["max_days_source"]), (99999, "OBSERVED"))


class MinAboveMax(unittest.TestCase):

    def section(self, rows, extra_passwd=()):
        host = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, host)
        names = [r[0] for r in rows] + list(extra_passwd)
        files = dict(HOST, **{"etc/passwd": passwd(names), "etc/shadow": shadow(rows)})
        for rel, text in files.items():
            path = os.path.join(host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        sections, _status = audit.collect(host)
        return json.loads(json.dumps(sections["accounts"]))

    def result(self, rows, **kw):
        return run("ISE-ACCOUNT-006", self.section(rows, **kw))

    def test_fail_names_the_account_and_both_values(self):
        r = self.result([("alice", "0", "99999"), ("bob", "30", "10")])
        self.assertEqual(r[0:2], ("FAIL", "MIN_AGE_ABOVE_MAX_AGE"))
        self.assertEqual(r[3], [{"passwd_line": 2, "name": "bob", "ageing": "MIN_ABOVE_MAX",
                                 "min_days": 30, "max_days": 10}])
        self.assertIn("2 numeric comparison(s)", r[2])

    def test_fail_lists_unresolved_accounts_as_observations(self):
        r = self.result([("bob", "30", "10"), ("carol", "5x", "10")])
        self.assertEqual(r[0], "FAIL")
        self.assertEqual([(o["name"], o["ageing"]) for o in r[3]],
                         [("bob", "MIN_ABOVE_MAX"), ("carol", "NOT_ESTABLISHED")])

    def test_equal_ages_99999_and_zero_are_consistent(self):
        r = self.result([("a", "7", "7"), ("b", "99999", "99999"), ("c", "0", "0"),
                         ("d", "0", "99999")])
        self.assertEqual(r[0:2], ("PASS", "NO_MIN_AGE_ABOVE_MAX_AGE"))
        self.assertIn("4 numeric comparison(s), 0 account(s) without a set limit", r[2])

    def test_empty_or_minus_one_is_no_limit_and_is_not_compared(self):
        r = self.result([("a", "", ""), ("b", "-1", "10"), ("c", "30", "-1"), ("d", "", "5")])
        self.assertEqual(r[0], "PASS")
        self.assertIn("0 numeric comparison(s), 4 account(s) without a set limit", r[2])

    def test_debian_12_shape(self):
        rows = [("s%02d" % i, "0", "99999") for i in range(22)] + \
            [("e%d" % i, "", "") for i in range(9)]
        r = self.result(rows)
        self.assertEqual(r[0], "PASS")
        self.assertIn("22 numeric comparison(s), 9 account(s) without a set limit", r[2])

    def test_a_malformed_field_or_other_negative_is_not_evaluated(self):
        # glibc rejects a line with a malformed field, so /etc/shadow is PARTIAL; the account
        # is still named.
        r = self.result([("a", "0", "99999"), ("b", "5x", "10")])
        self.assertEqual(r[0:2], ("NOT_EVALUATED", "SOURCE_PARTIAL"))
        self.assertEqual([(o["name"], o["ageing"]) for o in r[3]], [("b", "NOT_ESTABLISHED")])
        # A negative other than -1 is refused by the collector already (shadow ERROR) ...
        self.assertEqual(self.result([("a", "-2", "10")])[0:2], ("NOT_EVALUATED", "SOURCE_ERROR"))
        # ... and the evaluator does not read one as an age either.
        s = self.section([("a", "0", "99999")])
        s["evidence"]["local_accounts"][0]["shadow"]["min_days"] = -2
        r = run("ISE-ACCOUNT-006", s)
        self.assertEqual(r[0:2], ("NOT_EVALUATED", "AGEING_NOT_ESTABLISHED"))
        self.assertIn("not a defined age", r[3][0]["detail"])

    def test_an_account_without_a_shadow_record_is_not_evaluated(self):
        r = self.result([("a", "0", "99999")], extra_passwd=("nobody2",))
        self.assertEqual(r[0:2], ("NOT_EVALUATED", "AGEING_NOT_ESTABLISHED"))
        self.assertEqual(r[3], [{"passwd_line": 2, "name": "nobody2", "ageing": "NOT_ESTABLISHED",
                                 "detail": "ABSENT_FROM_COLLECTED_SOURCE"}])

    def test_shadow_not_collected_is_not_evaluated_without_listing_every_account(self):
        s = self.section([("a", "0", "99999")])
        s["evidence"]["sources"]["etc/shadow"]["status"] = "NOT_TESTED"
        for a in s["evidence"]["local_accounts"]:
            a["shadow_record"], a["shadow"] = "SOURCE_NOT_COLLECTED", None
        r = run("ISE-ACCOUNT-006", s)
        self.assertEqual(r[0:2], ("NOT_EVALUATED", "SOURCE_NOT_TESTED"))
        self.assertEqual(r[3], [])

    def test_an_undefined_ageing_source_is_refused(self):
        s = self.section([("a", "0", "99999")])
        s["evidence"]["local_accounts"][0]["shadow"]["min_days_source"] = "GUESSED"
        with self.assertRaises(criteria.MalformedEvidence):
            run("ISE-ACCOUNT-006", s)


class Registry(unittest.TestCase):

    def test_the_records_declare_exactly_what_the_evaluators_read(self):
        registry, _raw = catalog.load()
        for cid, severity in (("ISE-STORAGE-002", "medium"), ("ISE-ACCOUNT-006", "low")):
            record = catalog.criterion(registry, cid)
            self.assertTrue(criteria.pointers_match(record, criteria.EVALUATORS[cid][1]), cid)
            self.assertEqual(record["minimum_run"]["route"], "FULL_AUDIT")
            self.assertEqual(record["default_severity"], severity)      # owner, D-134


if __name__ == "__main__":
    unittest.main(verbosity=0)
