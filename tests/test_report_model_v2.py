# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Report model v2: one owner per figure, references that resolve, v1 keys unchanged.
# Implements: SCOPE-045, SCOPE-063, NORM-034, CMP-001, OUT-020, OUT-022
#
# The v2 blocks are derived once by the model builder. These tests hold the rules that make
# that worth having: every v1 key keeps its value; a v2 block refers to another block's value
# and never copies it; every reference resolves; a count that could not be made is None and
# never zero; nothing not observed becomes a result; and every field that can carry a host
# name, user name, home path, address or e-mail address is tagged in personal_data.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Report model v2 (v0.8): the page-owned blocks."""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, HERE)

from isedraf import report                                            # noqa: E402
from isedraf.report import knowledge, layout, personal, render, views, workbook   # noqa: E402
from isedraf.report import model as report_model                      # noqa: E402
from isedraf.report import sections as report_sections                # noqa: E402
import test_baseline as baseline_                                      # noqa: E402
import test_evaluate as slice_                                         # noqa: E402

VECTORS = os.path.join(REPO, "test-vectors", "report-v2", "v1")
SAMPLE = os.path.join(REPO, "docs", "reference", "samples", "evidence")
FIXED = {"generated_at": "2026-12-20T00:00:00Z", "report_id": "RPT-20261220T000000Z-0000"}

V2_BLOCKS = ("scope", "posture", "priorities", "criteria", "audit_visibility", "changes",
             "frameworks", "worklist", "evidence", "help_refs", "pages", "personal_data",
             "guidance_commands", "host_profile", "figures", "report_identity",
             "recording", "observations", "overview")
# v0.9: added beside baseline_comparison, built from the store and not from the v1 blocks.
RUN_BLOCKS = ("run_comparison", "history", "baseline_coverage")
# Fields that change with the release, not with the evidence.
RELEASE_FIELDS = (("report", "engine_version"), ("provenance", "engine_version"),
                  ("provenance", "report_schema_version"))
VOCABULARY = re.compile(r"^[A-Z][A-Z0-9_]*$")


def sample_model():
    """The model of the published sample run, as scripts/docs/sample_report.py builds it."""
    sys.path.insert(0, os.path.join(REPO, "scripts", "docs"))
    import sample_report
    cwd = os.getcwd()
    try:
        return sample_report.build()
    finally:
        os.chdir(cwd)


def build_committed(store, assessment=None):
    committed = report.committed_run(store)
    return report.build(store, committed["sections"]["inventory"]["evidence"],
                        assessment=assessment, audit_sections=committed["sections"],
                        audit_digests=committed["digests"],
                        coverage_manifest=committed.get("evidence_limits"),
                        snapshot_id=committed["snapshot_id"], **FIXED)


def leaves(node, path=()):
    """(path, value) for every scalar of a JSON value; dict keys are yielded as ("key", k)."""
    if isinstance(node, dict):
        for k in sorted(node):
            yield path + ("<key>",), k
            for item in leaves(node[k], path + (k,)):
                yield item
    elif isinstance(node, list):
        for i, v in enumerate(node):
            for item in leaves(v, path + (i,)):
                yield item
    else:
        yield path, node


def is_ref(model, value):
    if not isinstance(value, str) or value.split(".", 1)[0] not in model:
        return False
    views.resolve(model, value)                      # raises KeyError when it does not resolve
    return True


def articles():
    return set(a for a, _t, _x in knowledge.ARTICLES)


class Checks(object):
    """Assertions every model must satisfy, whatever run it describes."""

    def assert_v2(self, m):
        self.assertEqual(m["report_schema_version"], 9)
        for block in V2_BLOCKS:
            self.assertIn(block, m)
        self.assert_references_resolve(m)
        self.assert_no_copied_values(m)
        self.assert_unknown_is_never_zero(m)
        self.assert_worklist(m)

    def assert_references_resolve(self, m):
        """Every path-shaped string of a v2 block resolves (is_ref raises when it does not);
        every *_ref field is None, a resolving path or a Knowledge Centre article."""
        known = articles()
        named = 0
        for block in V2_BLOCKS:
            if block == "personal_data":
                continue
            for path, value in leaves(m[block]):
                if not isinstance(value, str) or path[-1] == "<key>":
                    continue
                if path and "%s" % path[-1] in ("help_ref", "guidance_ref"):
                    self.assertTrue(value in known or value.startswith("criterion:"), value)
                    continue
                last = "%s" % path[-1] if path else ""
                if is_ref(m, value):
                    named += 1
                elif last == "ref" or last.endswith("_ref") or "refs" in path:
                    self.fail("%s %s: %r is not a reference" % (block, path, value))
        self.assertGreater(named, 0)
        for ref, article in m["help_refs"]["items"].items():
            self.assertTrue(is_ref(m, ref), ref)
            self.assertTrue(article in known or article.startswith("criterion:"), article)
        self.assertEqual(m["help_refs"]["articles"], [a for a, _t, _x in knowledge.ARTICLES])

    def assert_no_copied_values(self, m):
        """AC: one owner per figure. A v2 block holds no string another block holds, except
        references (paths into the model), article ids and status vocabulary."""
        owned = {}
        for block in m:
            for path, value in leaves(m[block]):
                if block == "baseline_coverage" and set(path) & set((
                        "compared_fields", "excluded_fields")):
                    continue   # the name of a field, not a value of one
                if isinstance(value, str) and path[-1] != "<key>":
                    owned.setdefault(value, set()).add(block)
        for block in V2_BLOCKS:
            if block == "personal_data":
                continue
            for path, value in leaves(m[block]):
                if not isinstance(value, str) or path[-1] == "<key>":
                    continue
                if block == "pages" and path[-1] == "id":
                    continue   # a page or section anchor names a place, not a fact
                if VOCABULARY.match(value) or value in articles() or value.startswith(
                        "criterion:") or is_ref(m, value):
                    continue
                others = owned[value] - set([block])
                self.assertEqual(others, set(), "%s.%s copies %r from %s"
                                 % (block, ".".join(map(str, path)), value, sorted(others)))

    def assert_unknown_is_never_zero(self, m):
        native, posture = m["native_results"], m["posture"]
        if native.get("status") != "EVALUATED":
            self.assertIsNone(posture["results"]["total"])
            self.assertIsNone(posture["results"]["by_result"])
            self.assertIsNone(posture["findings"]["count"])
            self.assertEqual(m["criteria"]["items"], {})
        else:
            counts = dict((r["result"], r["count"]) for r in posture["results"]["by_result"])
            self.assertEqual(posture["results"]["total"], len(native["results"]))
            # The evaluation recorded its own counts; the report's must agree with them.
            for result, n in (native.get("result_counts") or {}).items():
                self.assertEqual(counts.get(result, 0), n, result)
        if m["baseline_comparison"]["status"] != "COMPARED":
            self.assertIsNone(posture["changes"]["rows"])
        if m["audit_sections"]:
            self.assertEqual(sum(g["count"] for g in posture["areas"]["groups"]),
                             len(m["audit_sections"]))
        self.assert_audit_levels(m)
        self.assertEqual((m["frameworks"]["status"], m["frameworks"]["packs"]), ("NOT_SHOWN", []))

    def assert_audit_levels(self, m):
        """D1 (v0.8 merge): page 3 shows the audit subsystem section's own four levels, each
        with its own collection status; a level the section does not hold is NOT_TESTED with a
        reason, and no level is ever a result (PASS) or NOT_PRESENTED."""
        audit = m["audit_visibility"]
        section = (m["audit_sections"] or {}).get(views.AUDIT_SECTION)
        self.assertIn(audit["status"], views.AREA_STATUSES)
        if audit["status"] != "COLLECTED":
            self.assertTrue(audit.get("reason") or views.resolve(m, audit["reason_ref"]))
        self.assertEqual([lv["level"] for lv in audit["levels"]], list(views.AUDIT_LEVELS))
        if section is not None:
            self.assertEqual(audit["status"], section["collection_status"])
            recorded = section.get("levels") or {}
            expected = [(recorded.get(k) or {}).get("collection_status") or "NOT_TESTED"
                        for k in ("declared", "active", "observed", "health")]
        else:
            expected = ["NOT_TESTED"] * 4
        self.assertEqual([lv["status"] for lv in audit["levels"]], expected)
        for lv in audit["levels"]:
            self.assertIn(lv["status"], views.AREA_STATUSES)
            if lv["status"] != "COLLECTED":
                reason = lv.get("reason") or (views.resolve(m, lv["ref"]) or {}).get("reason")
                self.assertTrue(reason, lv)

    def assert_worklist(self, m):
        work = m["worklist"]
        self.assertEqual(work["count"], len(work["order"]))
        self.assertEqual(sorted(work["order"]), sorted(work["items"]))
        for item in work["items"].values():
            self.assertIn(item["validity"], (views.OBSERVED, views.NEEDS_INVESTIGATION))
        subjects = set(i["subject_ref"] for i in work["items"].values())
        for cid, item in m["criteria"]["items"].items():
            result = views.resolve(m, item["result_ref"])["result"]
            if result in ("FAIL", "MANUAL_REVIEW", "NOT_EVALUATED"):
                self.assertIn("criteria.items.%s" % cid, subjects)
        for name, s in (m["audit_sections"] or {}).items():
            if s["collection_status"] != "COLLECTED":
                self.assertIn("audit_sections.%s" % name, subjects)
        for ref in m["priorities"]["items"]:
            self.assertIn(ref.split(".", 2)[2], work["items"])
        text = json.dumps(m).lower()
        for words in ("ready to implement", "safe to apply", "approved fix", "compliant"):
            self.assertNotIn(words, text)


class SampleRun(Checks, unittest.TestCase):
    """The published sample run: identity only, no audit sections, no evaluation."""

    def test_the_v2_rules_hold(self):
        self.assert_v2(sample_model())

    def test_every_v1_key_keeps_its_value(self):
        """C-5: a reader of schema 8 finds every key it knew, with the same value."""
        with open(os.path.join(VECTORS, "sample-model-schema8.json"), "rb") as fh:
            v1 = json.loads(fh.read().decode("utf-8"))
        m = sample_model()
        self.assertEqual(sorted(set(m) - set(V2_BLOCKS) - set(RUN_BLOCKS)), sorted(v1))
        for block, field in RELEASE_FIELDS:
            v1[block].pop(field)
            m[block].pop(field)
        v1.pop("report_schema_version")
        current = dict((k, v) for k, v in m.items() if k not in V2_BLOCKS + RUN_BLOCKS)
        current.pop("report_schema_version")
        self.assertEqual(current, v1)

    def test_scope_says_what_was_assessed(self):
        scope = sample_model()["scope"]
        self.assertEqual((scope["privilege_level"], scope["unprivileged"],
                          scope["development_evidence"]), ("UNPRIVILEGED", True, True))
        self.assertEqual(scope["collection_method"], "DIRECT_HOST_COLLECTION")


class EvaluatedRun(Checks, slice_.Slice):
    """An audited and evaluated DEV store with an additional UID 0 account (a FAIL)."""

    def model(self, **files):
        self.audit(**files)
        self.evaluate()
        return build_committed(self.store)

    def test_the_v2_rules_hold_with_a_failure(self):
        m = self.model(**{"etc/passwd": slice_.ROOT_ONLY + "toor:x:0:0::/root:/bin/sh\n"})
        self.assert_v2(m)
        failed = [k for k in m["worklist"]["order"] if m["worklist"]["items"][k]["kind"] == "FAIL"]
        self.assertTrue(failed)
        self.assertEqual(m["priorities"]["items"][:len(failed)],
                         ["worklist.items.%s" % k for k in failed])
        self.assertEqual(m["posture"]["findings"]["count"], len(failed))
        for key in failed:
            self.assertEqual(m["worklist"]["items"][key]["validity"], views.OBSERVED)

    def test_every_result_is_in_exactly_one_area(self):
        m = self.model()
        listed = [ref for area in m["criteria"]["areas"] for ref in area["criteria"]]
        self.assertEqual(sorted(listed), sorted("criteria.items.%s" % r["criterion_id"]
                                                for r in m["native_results"]["results"]))
        for area in m["criteria"]["areas"]:
            self.assertEqual(sum(x["count"] for x in area["by_result"]), len(area["criteria"]))

    def test_the_needs_full_audit_count_is_the_recorded_list(self):
        m = self.model()
        needs = m["native_results"]["not_evaluated"]["needs_full_audit"]
        self.assertEqual(m["posture"]["results"]["needs_full_audit"], len(needs))
        self.assertEqual(m["audit_visibility"]["needs_full_audit"],
                         ["criteria.items.%s" % c for c in needs])

    def test_a_stored_evaluation_that_fails_is_never_counted(self):
        self.audit()
        self.evaluate()
        (name,) = self.evaluations()
        path = os.path.join(self.store, "evaluations", name, "results.json")
        os.chmod(path, 0o600)
        with open(path, "ab") as fh:
            fh.write(b" ")
        m = build_committed(self.store)
        self.assert_v2(m)
        self.assertTrue(m["posture"]["changes"]["evaluation_does_not_verify"])
        self.assertEqual(m["worklist"]["items"]["evaluation"]["kind"],
                         "EVALUATION_DOES_NOT_VERIFY")

    def test_not_evaluated_counts_nothing(self):
        self.audit()
        m = build_committed(self.store)
        self.assert_v2(m)
        self.assertEqual(m["native_results"]["status"], "NO_EVALUATION")


# A declared audit configuration a fixture host can hold: the daemon file and the compiled rules.
AUDIT_DECLARED = {"etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\n"
                                           "write_logs = yes\n",
                  "etc/audit/audit.rules": "-D\n-b 8192\n-e 2\n"}


class AuditVisibility(Checks, slice_.Slice):
    """D1 (v0.8 merge): Audit & Visibility and the Overview read sections/auditsys.json; they
    never say NOT_PRESENTED for a section the run holds, and each level keeps its own status."""

    def model(self, **files):
        self.audit(**files)
        return build_committed(self.store)

    def levels(self, m):
        return [(lv["level"], lv["status"]) for lv in m["audit_visibility"]["levels"]]

    def test_a_declared_configuration_is_shown_at_its_own_level(self):
        m = self.model(**AUDIT_DECLARED)
        committed = report.committed_run(self.store)["sections"]["auditsys"]["evidence"]
        self.assertEqual(committed["levels"]["declared"]["collection_status"],
                         "COLLECTED")                                  # the fixture's premise
        section = m["audit_sections"]["auditsys"]
        self.assertEqual(section["levels"], dict(
            (k, {"collection_status": v["collection_status"], "reason": v["reason"]})
            for k, v in committed["levels"].items()))
        self.assertEqual(self.levels(m), [("DECLARED", "COLLECTED"), ("ACTIVE", "NOT_TESTED"),
                                          ("OBSERVED", "NOT_TESTED"),
                                          ("OPERATIONAL_HEALTH", "NOT_TESTED")])
        audit = m["audit_visibility"]
        self.assertEqual(audit["status"], section["collection_status"])
        self.assertEqual(views.resolve(m, audit["reason_ref"]), section["reason"])
        for lv, key in zip(audit["levels"], ("declared", "active", "observed", "health")):
            self.assertEqual(lv["ref"], "audit_sections.auditsys.levels.%s" % key)
        md, page = render.to_markdown(m), render.to_html(m)
        body = page.split("</style>", 1)[1]          # the style sheet names every badge class
        for text in (md, body):
            self.assertNotIn("NOT_PRESENTED", text)
        self.assertRegex(md, r"(?m)^\| DECLARED \| COLLECTED \|")
        self.assertRegex(md, r"(?m)^\| ACTIVE \| NOT_TESTED \| LEVEL_NOT_COLLECTED")
        self.assertRegex(md, r"(?m)^\| Audit subsystem \| %s " % audit["status"])
        self.assert_v2(m)

    def test_no_declared_configuration_stays_not_tested_with_its_reason(self):
        m = self.model()
        self.assertEqual(self.levels(m), [(lv, "NOT_TESTED") for lv in views.AUDIT_LEVELS])
        declared = views.resolve(m, m["audit_visibility"]["levels"][0]["ref"])
        self.assertIn("AUDIT_CONFIGURATION_ABSENT", declared["reason"])
        md = render.to_markdown(m)
        self.assertNotIn("NOT_PRESENTED", md)
        self.assertRegex(md, r"(?m)^\| DECLARED \| NOT_TESTED \| AUDIT_CONFIGURATION_ABSENT")
        self.assert_v2(m)

    def test_a_section_without_evidence_shows_every_level_not_tested(self):
        """A collector that raised leaves no evidence: the model carries no levels, and page 3
        says NOT_TESTED for each, with a reason, under the section's own ERROR."""
        raised = {"collection_status": "ERROR", "reason": "COLLECTOR_ERROR: the collector "
                  "raised", "evidence": None}
        self.assertEqual(report_sections.levels("auditsys", raised), {})
        sections = {"auditsys": {"title": "Linux audit subsystem", "collection_status": "ERROR",
                                 "reason": raised["reason"]}}
        audit = views.audit_visibility({"audit_sections": sections})
        self.assertEqual(audit["status"], "ERROR")
        self.assertEqual(audit["reason_ref"], "audit_sections.auditsys.reason")
        self.assertEqual([lv["status"] for lv in audit["levels"]], ["NOT_TESTED"] * 4)
        for lv in audit["levels"]:
            self.assertIsNone(lv["ref"])
            self.assertTrue(lv["reason"])

    def test_a_level_the_section_does_not_hold_is_not_tested(self):
        evidence = {"levels": {"declared": {"collection_status": "COLLECTED", "reason": None},
                               "active": {"collection_status": "PASS", "reason": None}}}
        levels = report_sections.levels("auditsys", {"evidence": evidence})
        self.assertEqual(sorted(levels), ["active", "declared"])
        sections = {"auditsys": {"collection_status": "NOT_TESTED", "reason": "r",
                                 "levels": levels}}
        audit = views.audit_visibility({"audit_sections": sections})
        # A word outside the collection vocabulary (here a result word) is never shown as a
        # level's status: the level is NOT_TESTED with a reason.
        self.assertEqual([lv["status"] for lv in audit["levels"]],
                         ["COLLECTED", "NOT_TESTED", "NOT_TESTED", "NOT_TESTED"])
        self.assertEqual([lv["ref"] for lv in audit["levels"]][1:], [None] * 3)
        self.assertTrue(all(lv["reason"] for lv in audit["levels"][1:]))


class ComparedRun(Checks, baseline_.Store):
    """A change against an approved baseline: categories by reference, counted once."""

    def test_a_change_is_counted_once_and_categorized(self):
        self.approved_store()
        self.audit(**{"etc/ssh/sshd_config": baseline_.SSHD.replace("PermitRootLogin no",
                                                                    "PermitRootLogin yes")})
        self.evaluate()
        m = build_committed(self.store)
        self.assert_v2(m)
        self.assertEqual(m["baseline_comparison"]["status"], "COMPARED")
        self.assertEqual(m["posture"]["changes"]["rows"], len(m["baseline_comparison"]["changes"]))
        cats = dict((views.resolve(m, r["ref"])["section"], r["category"])
                    for r in m["changes"]["rows"])
        self.assertEqual(cats["ssh"], "CHANGED")
        self.assertIn("worklist.items.change:ssh", m["priorities"]["items"])
        for row in m["changes"]["sections"]:
            self.assertIn(row["category"], ("CHANGED", "UNCHANGED", "CANNOT_BE_REASSESSED"))

    def test_a_change_of_a_part_named_with_a_dot_is_in_every_form(self):
        """mounts.declared and auditsys.declared (D-140): their references resolve, and each
        points to the area it belongs to."""
        self.files.update({"etc/fstab": "/dev/sda1 / ext4 defaults 0 1\n",
                           "etc/audit/auditd.conf": "disk_full_action = HALT\n",
                           "etc/audit/rules.d/10-base.rules": "-w /etc/passwd -p wa -k id\n"})
        self.approved_store()
        self.audit(**{"etc/fstab": "/dev/sda1 / ext4 ro 0 1\n",
                      "etc/audit/auditd.conf": "disk_full_action = SUSPEND\n"})
        self.evaluate()
        m = build_committed(self.store)
        self.assert_v2(m)
        items = m["worklist"]["items"]
        for area in ("mounts", "auditsys"):
            key = "change:%s.declared" % area
            self.assertIn("worklist.items.%s" % key, m["priorities"]["items"])
            self.assertEqual(views.resolve(m, "worklist.items.%s" % key), items[key])
            self.assertEqual(items[key]["support_refs"], ["audit_sections.%s" % area])
        for text in (render.to_html(m), render.to_markdown(m)):
            self.assertIn("mounts.declared", text)
            self.assertIn("auditsys.declared", text)
        self.assertTrue(workbook.to_xlsx(m))
        compared = [c["item"] for c in workbook._compared(m)]
        named = [row[0] for row in layout.section_categories(m)]
        for name in ("mounts.declared", "auditsys.declared"):
            self.assertIn(name, compared)
            self.assertIn(name, named)
        self.assertNotIn("declared", compared + named)


SENTINELS = {"host": "pdsentinelhost", "user": "pdsentineluser", "home": "pdsentinelhome",
             "email": "pd.sentinel@example.invalid", "person": "Pd Sentinel Person"}


class PersonalData(Checks, unittest.TestCase):
    """OUT-020: every field that can carry personal data is tagged, so a shared copy can
    replace it without guessing. Proven by planting identifiers and finding every one."""

    maxDiff = None

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix=SENTINELS["home"] + ".")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.host = os.path.join(self.base, "host")
        self.store = os.path.join(self.base, "home", SENTINELS["home"], "store")
        files = dict(slice_.FILES)
        files.update({
            "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n%s:x:0:0::/home/%s:/bin/sh\n"
                          % (SENTINELS["user"], SENTINELS["home"]),
            "etc/shadow": "root:*:19000:0:99999:7:::\n%s:!:19000::::::\n" % SENTINELS["user"],
            "etc/hostname": SENTINELS["host"] + "\n",
            "proc/sys/kernel/hostname": SENTINELS["host"] + "\n"})
        for rel, text in files.items():
            path = os.path.join(self.host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        runner = slice_.Slice("run_cli")
        with mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": self.store}):
            os.environ.pop("SUDO_USER", None)
            runner.run_cli(["audit", "--root", self.host])
            runner.run_cli(["evaluate"])
            self.model = build_committed(self.store, assessment={
                "prepared_by": SENTINELS["person"], "email": SENTINELS["email"]})

    def test_every_planted_identifier_sits_in_a_tagged_field(self):
        m = self.model
        planted = list(SENTINELS.values()) + [m["identity_evidence"]["host_id"]]
        patterns = [f["path"] for f in m["personal_data"]["fields"]]
        found, untagged = set(), []
        for block in m:
            if block == "personal_data":
                continue
            for path, value in leaves(m[block], (block,)):
                if not isinstance(value, str):
                    continue
                hits = [s for s in planted if s in value]
                if not hits:
                    continue
                found.update(hits)
                field = [p for p in path if p != "<key>"]
                if not any(personal.matches(p, field) for p in patterns):
                    untagged.append("%s: %r" % (".".join(map(str, path)), value))
        self.assertEqual(untagged, [], "untagged personal data")
        # The fixture planted every class where the model shows it.
        self.assertEqual(found, set(planted))

    def test_the_tags_name_known_classes(self):
        block = self.model["personal_data"]
        self.assertEqual(block["schema"], personal.SCHEMA)
        for f in block["fields"]:
            self.assertIn(f["class"], block["classes"])
        tagged = dict((f["path"], f["class"]) for f in block["fields"])
        for path, cls in (("target.hostname", "HOSTNAME"), ("target.fqdn", "FQDN"),
                          ("target.host_id", "HOST_CORRELATOR"), ("assessment.email", "EMAIL"),
                          ("password_max_age.rows.*.name", "USER_NAME"),
                          ("identity_evidence.evidence_root", "HOME_PATH")):
            self.assertEqual(tagged[path], cls)

    def test_the_pattern_language(self):
        self.assertTrue(personal.matches("a.*.c", ["a", 3, "c"]))
        self.assertFalse(personal.matches("a.*.c", ["a", 3, "d"]))
        self.assertFalse(personal.matches("a.b", ["a", "b", "c"]))
        self.assertTrue(personal.matches("a.**", ["a", "b", 4, "c"]))
        self.assertFalse(personal.matches("a.**", ["b", "c"]))


class Isolation(unittest.TestCase):

    def test_the_builder_reads_the_model_only(self):
        """views.build is a function of the v1 blocks: the same blocks give the same v2."""
        m = sample_model()
        v1 = dict((k, v) for k, v in m.items() if k not in V2_BLOCKS)
        again = views.build(json.loads(json.dumps(v1)), report_model._registry())
        for block, value in again.items():
            self.assertEqual(value, m[block], block)


if __name__ == "__main__":
    unittest.main(verbosity=0)
