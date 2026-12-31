# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Report guidance, figure kinds, Host Profile and reading levels (ISR-TASK-005).
# Implements: SCOPE-045, SCOPE-063, OUT-013, D-77, D-129
#
# Properties, not single places: every criterion, audited section and work-list kind has
# guidance or says NOT_AVAILABLE; no command carries a host value or changes the host; every
# number of the model has a kind; the Host Profile refers to the inventory and names each
# source; the JSON, Markdown and HTML of a report carry the same guidance; the HTML has no
# script and uses only the colours the report already had.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Report UX v0.8: guidance, figure kinds, Host Profile, reading levels."""
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, HERE)

from isedraf import catalog                                            # noqa: E402
from isedraf.report import guidance, layout, render, views             # noqa: E402
from isedraf.report import sections as report_sections                 # noqa: E402
import test_baseline as baseline_                                      # noqa: E402
import test_evaluate as slice_                                         # noqa: E402
import test_report_model_v2 as v2                                      # noqa: E402
import test_report_pages as pages_                                     # noqa: E402

KINDS_EMITTED = ("EVIDENCE_DOES_NOT_VERIFY", "EVALUATION_DOES_NOT_VERIFY", "FAIL",
                 "BASELINE_CHANGE", "MANUAL_REVIEW", "NEEDS_FULL_AUDIT", "NOT_EVALUATED",
                 "AREA_PARTIAL", "AREA_NOT_TESTED", "AREA_ERROR", "EVIDENCE_LIMITATION")
OUTCOMES = ("PERMISSION_DENIED", "NOT_SUPPORTED", "NOT_FOUND", "NOT_REPORTED", "IO_ERROR",
            "TRUNCATED", "PERMISSION_DENIED_FULL_AUDIT")
# A command that writes, starts, stops, reloads or edits anything is not an investigation.
MUTATING = re.compile(
    r"(^|[\s|;&])(rm|mv|cp|chmod|chown|chgrp|setfacl|usermod|useradd|userdel|groupmod|"
    r"passwd|chage|mount|umount|setenforce|semanage|setsebool|semodule|sysctl|tee|dd|"
    r"apt|apt-get|dnf|yum|rpm|dpkg|kill|pkill|reboot|shutdown)(\s|$)"
    r"|systemctl\s+(start|stop|restart|reload|enable|disable|mask|edit)"
    r"|auditctl\s+-[^sl]|sed\s+-i|>|\$\(|`|\{|<")
# The colours of the report's style sheet before v0.8: the additions reuse them (owner, 2026-12-22).
PALETTE = {"#1d2330", "#4a5264", "#d9dde3", "#f4f6f8", "#1f3a5a", "#fff", "#e6e9ee",
           "#e3f4e8", "#17602f", "#fff3d6", "#6b4800", "#fde2e2", "#8a1c1c", "#e9ecf2",
           "#39414f", "#e6eefb"}


def kb():
    return guidance.load()


def leaves(node, path=()):
    if isinstance(node, dict):
        for k in sorted(node):
            for item in leaves(node[k], path + (k,)):
                yield item
    elif isinstance(node, list):
        for i, v in enumerate(node):
            for item in leaves(v, path + (i,)):
                yield item
    else:
        yield path, node


def kb_texts(node):
    for _path, value in leaves(node):
        if isinstance(value, str):
            yield value


class KnowledgeBase(unittest.TestCase):

    def test_every_criterion_section_kind_and_outcome_has_an_entry(self):
        base = kb()
        registry = catalog.load()[0]
        for c in registry["criteria"]:
            entry = base["criteria"].get(c["criterion_id"])
            self.assertIsInstance(entry, dict, c["criterion_id"])
            for part in ("problem", "related", "commands", "prerequisites", "suggested_role",
                         "sections", "verify_next"):
                self.assertTrue(entry.get(part), (c["criterion_id"], part))
            for name in entry["sections"]:
                self.assertIn(name, report_sections.ORDER)
        for name in report_sections.ORDER:
            self.assertTrue(base["sections"][name].get("verify_next"), name)
        for kind in KINDS_EMITTED:
            self.assertIn(kind, base["kinds"], kind)
        for outcome in OUTCOMES:
            self.assertIn(outcome, base["outcomes"], outcome)

    def test_every_reference_in_the_base_resolves(self):
        base = kb()
        for table in ("kinds", "outcomes", "sections", "criteria"):
            for key, entry in base[table].items():
                for cid in entry.get("commands") or []:
                    self.assertIn(cid, base["commands"], (table, key))
                role = entry.get("suggested_role")
                if role is not None:
                    self.assertIn(role, base["roles"], (table, key))

    def test_no_command_changes_the_host_or_takes_a_value(self):
        """Commands are fixed, read-only templates (contract s8 X-08, CLAUDE.md s2)."""
        for cid, entry in kb()["commands"].items():
            command = entry["command"]
            self.assertIn(entry["privilege"], ("ADMINISTRATOR", "UNPRIVILEGED"), cid)
            self.assertIsNone(MUTATING.search(command), (cid, command))
            self.assertEqual(entry["privilege"] == "ADMINISTRATOR",
                             command.startswith("sudo "), cid)

    def test_the_wording_holds_the_text_rules(self):
        for text in kb_texts(kb()):
            self.assertEqual(pages_.punctuation_faults("kb", text), [], text)
            for words in ("compliant", "ready to implement", "safe to apply", "guarantee",
                          "tamper-proof", "verified"):
                self.assertNotIn(words, text.lower(), text)

    def test_a_missing_entry_is_not_available_never_invented(self):
        base = json.loads(json.dumps(kb()))
        del base["criteria"]["ISE-SSH-003"]
        g = guidance.compose(base, "NEEDS_FULL_AUDIT", criterion="ISE-SSH-003")
        self.assertEqual(g["status"], guidance.NOT_AVAILABLE)
        self.assertEqual(g["missing"], ["criterion:ISE-SSH-003"])
        for part in guidance.PARTS:
            self.assertIsNone(g[part], part)
        g = guidance.compose(base, "NO_SUCH_KIND", section="ssh")
        self.assertEqual((g["status"], g["missing"]), (guidance.NOT_AVAILABLE,
                                                       ["kind:NO_SUCH_KIND"]))
        self.assertEqual(guidance.compose(None, "FAIL")["status"], guidance.NOT_AVAILABLE)

    def test_a_full_audit_run_is_not_told_to_run_a_full_audit(self):
        g = guidance.compose(kb(), "EVIDENCE_LIMITATION", section="authorizedkeys",
                             outcome="PERMISSION_DENIED", full_audit_run=True)
        # v0.9: the case has its own entry, which names the reduced account and no route.
        self.assertEqual(g["status"], guidance.AVAILABLE)
        self.assertIn("reduced account", g["reasoning"])
        for cid in guidance.ROUTE_COMMANDS:
            self.assertNotIn(cid, g["investigation"]["commands"])
        for part in guidance.PARTS:
            self.assertNotIn("isedraf audit", "%s" % (g[part],), part)
        g = guidance.compose(kb(), "FAIL", criterion="ISE-SSH-003", full_audit_run=True)
        for cid in guidance.ROUTE_COMMANDS:
            self.assertNotIn(cid, g["investigation"]["commands"])


class Checks(object):
    """Over one model of a real run."""

    def assert_guidance(self, m):
        known = (m.get("guidance_commands") or {}).get("commands") or {}
        base = kb()
        for key in m["worklist"]["order"]:
            g = m["worklist"]["items"][key]["guidance"]
            self.assertIn(g["status"], (guidance.AVAILABLE, guidance.NOT_AVAILABLE))
            if g["status"] == guidance.NOT_AVAILABLE:
                self.assertTrue(g["missing"], key)
                continue
            for part in ("problem", "reasoning", "verification", "limits_impact",
                         "suggested_role", "verify_next"):
                self.assertTrue(g[part], (key, part))
            self.assertTrue(g["action_prerequisites"], key)
            for cid in g["investigation"]["commands"]:
                self.assertEqual(known[cid]["command"], base["commands"][cid]["command"])
            for ref in g["uncertain"] + g["investigation"]["host_values"] + (
                    [g["reasoning_ref"]] if g["reasoning_ref"] else []):
                views.resolve(m, ref)                      # raises when it does not resolve
        # Host values never reach a command: every command shown is the base's own text.
        self.assertEqual(set(e["command"] for e in known.values()) -
                         set(e["command"] for e in base["commands"].values()), set())

    def assert_formats_carry_the_guidance(self, m):
        md, page, js = render.to_markdown(m), render.to_html(m), json.loads(render.to_json(m))
        self.assertEqual(js["worklist"], m["worklist"])
        units = pages_.md_units(md)["Work list"]
        html_units = pages_.html_units(page).units["Work list"]
        self.assertEqual(units, html_units)
        text = "\n".join(units)
        for key in m["worklist"]["order"]:
            g = m["worklist"]["items"][key]["guidance"]
            for part in ("problem", "reasoning", "verification", "limits_impact",
                         "suggested_role"):
                if g.get(part):
                    self.assertIn(g[part], text, (key, part))
            for p in g.get("action_prerequisites") or []:
                self.assertIn(p, text)

    def assert_figure_kinds(self, m):
        """RUX-12: every number of the model has a field class, so a kind (or is layout)."""
        for path, value in leaves(m):
            if isinstance(value, int) and not isinstance(value, bool):
                self.assertIsNotNone(views.field_class_of(list(path)), path)
        posture = m["posture"]["results"]
        if posture["total"] is None:
            self.assertEqual(views.figure_kind(m, "posture.results.total"), views.UNKNOWN)
        else:
            self.assertEqual(views.figure_kind(m, "posture.results.total"), "DERIVED")
        rules = [r["pattern"] for r in m["figures"]["rules"]]
        self.assertEqual(rules, [p for p, _c in views.FIGURE_RULES])

    def assert_host_profile(self, m):
        for cat in m["host_profile"]["categories"]:
            self.assertIn(cat["category"], layout.CATEGORIES)
            for item in cat["items"]:
                self.assertIn(item["item"], layout.ITEMS)
                if item["ref"] is not None:
                    self.assertTrue(item["ref"].startswith(("inventory.subdomains.",
                                                            "target.")), item)
                    self.assertIsNotNone(views.resolve(m, item["ref"]))
                    self.assertTrue(item["source_ref"], item)
                    views.resolve(m, item["source_ref"])

    def assert_html(self, m):
        page = render.to_html(m)
        self.assertNotIn("<script", page.lower())
        self.assertIsNone(re.search(r"\bon[a-z]+\s*=", page))       # no event handler
        style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
        self.assertEqual(set(re.findall(r"#[0-9a-fA-F]{3,6}\b", style)) - PALETTE, set())
        self.assertEqual(re.findall(r'id="level-(\w+)"', page),
                         ["management", "administrator", "auditor"])
        for p in m["pages"]["order"]:
            hidden = set(lv for lv in views.LEVELS if lv not in p["levels"])
            tag = re.search(r'<section class="([^"]*)" id="page-%s">' % p["id"], page).group(1)
            self.assertEqual(set(c[len("not-"):].upper() for c in tag.split()
                                 if c.startswith("not-")), hidden, p["id"])
        self.assertIn("No score, percentage or saving is computed", page)
        self.assertIn("No score, percentage or saving is computed", render.to_markdown(m))

    def assert_all(self, m):
        v2.Checks.assert_v2(self, m)
        self.assert_guidance(m)
        self.assert_formats_carry_the_guidance(m)
        self.assert_figure_kinds(m)
        self.assert_host_profile(m)
        self.assert_html(m)


class StandardRun(Checks, v2.Checks, pages_.Parity, slice_.Slice):
    """An audited, evaluated DEV run: NOT_EVALUATED criteria, incomplete areas, limits."""

    def test_an_incomplete_run(self):
        self.audit()
        self.evaluate()
        m = v2.build_committed(self.store)
        self.assert_all(m)
        self.assert_pages(m)
        kinds = set(m["worklist"]["items"][k]["kind"] for k in m["worklist"]["order"])
        self.assertTrue(kinds)

    def test_a_failure_carries_the_catalogue_guidance(self):
        self.audit(**{"etc/passwd": slice_.ROOT_ONLY + "toor:x:0:0::/root:/bin/sh\n"})
        self.evaluate()
        m = v2.build_committed(self.store)
        self.assert_all(m)
        g = m["worklist"]["items"]["criterion:ISE-ACCOUNT-001"]["guidance"]
        self.assertEqual(g["status"], guidance.AVAILABLE)
        record = dict((c["criterion_id"], c) for c in catalog.load()[0]["criteria"])
        self.assertIn(record["ISE-ACCOUNT-001"]["remediation_guidance"],
                      g["action_prerequisites"])
        self.assertTrue(g["investigation"]["host_values"])
        for ref in g["investigation"]["host_values"]:
            self.assertTrue(ref.startswith("native_results.results."), ref)

    def test_a_run_not_evaluated(self):
        self.audit()
        m = v2.build_committed(self.store)
        self.assert_all(m)


class ComparedRun(Checks, v2.Checks, baseline_.Store):

    def test_a_change_has_guidance(self):
        self.approved_store()
        self.audit(**{"etc/ssh/sshd_config": baseline_.SSHD.replace("PermitRootLogin no",
                                                                    "PermitRootLogin yes")})
        self.evaluate()
        m = v2.build_committed(self.store)
        self.assert_all(m)
        g = m["worklist"]["items"]["change:ssh"]["guidance"]
        self.assertEqual((g["status"], g["suggested_role"]),
                         (guidance.AVAILABLE, "SECURITY_OFFICER"))


class LogoRenditions(unittest.TestCase):
    """RUX-11: the renditions are what SHA256SUMS records, RGBA (transparency kept), under
    64 KiB, and keep the 1920:819 aspect within the rounding of one pixel of height."""

    def test_the_renditions_hold_their_record(self):
        import hashlib
        import struct
        base = os.path.join(REPO, "lib", "isedraf", "report", "assets")
        with open(os.path.join(base, "SHA256SUMS")) as fh:
            lines = [line.split() for line in fh.read().splitlines() if line.strip()]
        self.assertEqual(len(lines), 4)
        for digest, name in lines:
            with open(os.path.join(base, name), "rb") as fh:
                data = fh.read()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)
            self.assertLess(len(data), 64 * 1024, name)
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n", name)
            width, height, depth, colour = struct.unpack(">IIBB", data[16:26])
            self.assertEqual((depth, colour), (8, 6), name)
            self.assertLessEqual(abs(height - width * 819.0 / 1920), 0.5, name)


class SampleRun(Checks, v2.Checks, unittest.TestCase):

    def test_the_published_sample(self):
        self.assert_all(v2.sample_model())


class Alike(unittest.TestCase):
    """Sources that were not observed for one reason are one card, and none of them is lost."""

    def test_one_card_for_one_reason(self):
        limits = [("a", "/k/%d" % i, "DENIED: /k/%d was not observed" % i) for i in range(3)] + [
            ("a", "/z", "GONE: /z was not observed"), ("b", "/k/9", "DENIED: /k/9 was not observed")]
        m = {"evidence_limitations": {"items": [
            {"section": s, "source": p, "reason": r} for s, p, r in limits]}}
        items = [{"subject_ref": "evidence_limitations.items.%d" % i} for i in range(len(limits))]
        cards = [[("observation", "What was observed", r),
                  ("investigation", layout.HOST_VALUES, [("code", p)])] for _s, p, r in limits]
        found = layout._alike(m, items, cards)
        self.assertEqual([title for title, _rows in found],
                         ["a: 3 sources, the same outcome", "a: /z", "b: /k/9"])
        rows = found[0][1]
        self.assertIn("each source listed below", rows[0][2])
        self.assertEqual([x for x in rows[-1][2] if isinstance(x, tuple)],
                         [("code", "/k/0"), ("code", "/k/1"), ("code", "/k/2")])
        self.assertEqual(found[1][1], cards[3])


if __name__ == "__main__":
    unittest.main(verbosity=0)
