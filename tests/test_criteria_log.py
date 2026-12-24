# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: ISE-LOG-001 to ISE-LOG-005 over the audit subsystem section.
# Implements: D-121, D-125, D-135, D-138, EVAL-004
#
# The sections are built by the collector from fixture files and from the measured text of
# the two audit-control queries (tests/test_auditsys_kernel.py). No audit tool is run.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Native criteria for the Linux audit subsystem (v0.8)."""
import copy
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import audit, catalog, cli, hostio                          # noqa: E402
from isedraf.auditsys import acquire                                     # noqa: E402
from isedraf.evaluate import criteria, run as evaluate_run               # noqa: E402
import test_auditsys                                                     # noqa: E402
import test_auditsys_kernel as measured                                  # noqa: E402
import test_baseline                                                     # noqa: E402

DIGESTS = {"manifest.json": "m", "sections/auditsys.json": "s"}
IDS = ["ISE-LOG-00%d" % n for n in range(1, 6)]
REGISTRY = catalog.load()[0]
RUNNING = "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"


class Results(test_auditsys.Tree):
    def section(self, status=measured.STATUS, rules=measured.LISTING, declared=measured.DECLARED,
                service=RUNNING, kernel=True, daemon=test_auditsys.DAEMON_CONF, directory=False):
        self.configured(composite=declared, daemon=daemon)
        if not directory:                    # the directory declares what the compiled file does
            for name in ("10-base", "30-identity", "40-exclude", "99-final"):
                self.make("etc/audit/rules.d/%s.rules" % name, "")
            self.make("etc/audit/rules.d/10-base.rules", declared)
        ev = acquire.collect(self.root, mac=lambda: False,
                             kernel=measured.given(status, rules) if kernel else None,
                             runner=lambda argv: hostio.Outcome(value=service))
        return {"section": "auditsys", "schema_version": criteria.SECTION_SCHEMA_VERSION,
                "collection_status": ev["collection_status"], "reason": ev["reason"],
                "evidence": ev}

    def result(self, cid, section):
        found = criteria.EVALUATORS[cid][0](section, catalog.criterion(REGISTRY, cid), DIGESTS)
        for item in found[4]:                # every reference resolves in the section
            if item["artifact"] != "manifest.json":
                criteria.resolve(section, item["pointer"])
        return found

    def check(self, cid, want, **more):
        found = self.result(cid, self.section(**more))
        self.assertEqual(found[0:2], want, found[2])
        rules = catalog.criterion(REGISTRY, cid)["evaluation_semantics"]
        self.assertIn(found[0], [r["result"] for r in rules["rules"]])
        self.assertNotIn(found[0], rules["never_produced"])
        return found

    def test_a_healthy_host_passes_every_criterion(self):
        section = self.section()
        self.assertEqual([self.result(c, section)[0] for c in IDS], ["PASS"] * 5)

    def test_no_result_without_the_kernel_s_own_answer(self):
        plain, older = self.section(kernel=False), self.section(kernel=False)
        for key in list(older["evidence"]):
            if key.startswith("kernel_"):
                del older["evidence"][key]
        empty = {"section": "auditsys", "schema_version": criteria.SECTION_SCHEMA_VERSION,
                 "collection_status": "ERROR", "evidence": None}
        for section in (None, plain, older, empty):
            for cid in IDS:
                self.assertEqual(self.result(cid, section)[0], "NOT_EVALUATED")
        self.assertIn("NOT_TESTED, LEVEL_NOT_COLLECTED.", self.result("ISE-LOG-001", plain)[2])
        broken = self.section(status="nonsense\n", rules="")
        self.assertEqual(set(self.result(c, broken)[0] for c in IDS), {"NOT_EVALUATED"})

    def test_enabled(self):
        self.check("ISE-LOG-001", ("FAIL", "KERNEL_AUDIT_DISABLED"),
                   status=measured.STATUS.replace("enabled 1", "enabled 0"))
        locked = self.check("ISE-LOG-001", ("PASS", "KERNEL_AUDIT_ENABLED"),
                            status=measured.STATUS.replace("enabled 1", "enabled 2"))
        self.assertIn("locked until reboot", locked[2])

    def test_rules(self):
        found = self.check("ISE-LOG-002", ("FAIL", "RULES_DIFFER"), rules="No rules\n")
        self.assertEqual(len(found[3][0]["declared_only"]), 10)
        self.check("ISE-LOG-002", ("NOT_APPLICABLE", "NO_RULES_DECLARED"), rules="No rules\n",
                   declared="-D\n-b 8192\n")
        self.check("ISE-LOG-002", ("NOT_EVALUATED", "COMPARISON_NOT_ESTABLISHED"),
                   declared="-a always,exit -S open -F uid=root\n",
                   rules="-a always,exit -S open -F uid=0\n")
        self.check("ISE-LOG-002", ("MANUAL_REVIEW", "RULES_DIRECTORY_DIFFERS"), directory=True)
        lines = measured.LISTING.splitlines(True)
        lines[2], lines[3] = lines[3], lines[2]
        found = self.check("ISE-LOG-002", ("FAIL", "RULES_DIFFER"), rules="".join(lines))
        self.assertIn("another order", found[2])

    def test_failure_mode(self):
        self.check("ISE-LOG-003", ("FAIL", "FAILURE_MODE_SILENT"),
                   status=measured.STATUS.replace("failure 1", "failure 0"))
        self.check("ISE-LOG-003", ("PASS", "FAILURE_MODE_NOT_SILENT"),
                   status=measured.STATUS.replace("failure 1", "failure 2"))

    def test_daemon(self):
        self.check("ISE-LOG-004", ("FAIL", "NO_AUDIT_DAEMON"),
                   status=measured.STATUS.replace("pid 733", "pid 0"))
        conf = test_auditsys.DAEMON_CONF
        self.check("ISE-LOG-004", ("FAIL", "LOCAL_LOG_NOT_WRITTEN"),
                   daemon=conf.replace("write_logs = yes", "write_logs = no"))
        self.check("ISE-LOG-004", ("NOT_EVALUATED", "LOCAL_LOG_NOT_ESTABLISHED"),
                   daemon=conf.replace("write_logs = yes\n", ""))
        self.check("ISE-LOG-004", ("MANUAL_REVIEW", "OTHER_RECEIVER"),
                   service=RUNNING.replace("=active", "=inactive"))
        self.check("ISE-LOG-004", ("NOT_EVALUATED", "SERVICE_STATE_NOT_COLLECTED"), service="x")

    def test_loss(self):
        found = self.check("ISE-LOG-005", ("FAIL", "RECORDS_LOST"),
                           status=measured.STATUS.replace("lost 0", "lost 12"))
        self.assertIn("12 lost", found[2])
        off = measured.STATUS.replace("enabled 1", "enabled 0")
        self.check("ISE-LOG-005", ("NOT_EVALUATED", "KERNEL_AUDIT_DISABLED"), status=off)
        self.check("ISE-LOG-005", ("FAIL", "RECORDS_LOST"), status=off.replace("lost 0", "lost 1"))
        passed = self.check("ISE-LOG-005", ("PASS", "NO_LOSS_INDICATED"))
        self.assertIn("does not cover an earlier period", passed[2])

    def test_a_value_outside_the_model_is_refused(self):
        good = self.section()
        for path, value, cid in ((("kernel_settings", 0, "enabled"), 7, "ISE-LOG-001"),
                                 (("kernel_settings", 0, "failure"), None, "ISE-LOG-003"),
                                 (("kernel_counters", "lost"), -1, "ISE-LOG-005"),
                                 (("kernel_counters", "pid"), True, "ISE-LOG-004"),
                                 (("loaded_comparison", "result"), "EQUAL", "ISE-LOG-002"),
                                 (("kernel_sources", "status", "status"), "FINE", "ISE-LOG-001")):
            section = copy.deepcopy(good)
            node = section["evidence"]
            for step in path[:-1]:
                node = node[step]
            node[path[-1]] = value
            with self.assertRaises(criteria.MalformedEvidence):
                self.result(cid, section)


class OlderRuns(test_baseline.Store):
    def test_a_run_from_before_the_section_is_still_evaluated(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.1"), mock.patch.object(
                audit, "SECTIONS", test_auditsys.without_auditsys(audit.SECTIONS)):
            self.audit()
        evaluated = dict((r["criterion_id"], r) for r in evaluate_run.build(
            self.store, "DEV", "0.8.0-dev")[2])
        self.assertEqual(set(evaluated[c]["reason_code"] for c in IDS), {"SECTION_NOT_IN_RUN"})
        self.assertNotEqual(evaluated["ISE-ACCOUNT-001"]["reason_code"], "SECTION_NOT_IN_RUN")


if __name__ == "__main__":
    unittest.main()
