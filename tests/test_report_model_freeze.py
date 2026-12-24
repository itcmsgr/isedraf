# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The frozen names of report model schema 9 stay as the owner approved them.
# Implements: NORM-034, SCOPE-045, OUT-013
#
# Owner freeze approval of 2026-12-22. test-vectors/report-v2/frozen_names.json holds the names; a
# later version may add names, and may not remove, rename or reclassify one. Wording, page section
# lists, reading levels and the inside of framework packs are not frozen.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Report model v2: the frozen names (v0.8)."""
import json
import os
import re
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, HERE)

from isedraf.report import guidance, personal, views                  # noqa: E402
import report_scenarios as scenarios                                   # noqa: E402
import test_report_model_v2 as v2                                      # noqa: E402

FROZEN = os.path.join(REPO, "test-vectors", "report-v2", "frozen_names.json")
ID = re.compile(r"ISE-[A-Z]+-[0-9]{3}|^[0-9]+$")
# Blocks whose keys are values of the run (an area, a change, a limitation), not names.
KEYED = ("worklist.items", "criteria.items")
# Values, wording and presentation: outside the freeze.
OPEN = ("frameworks.packs", "pages.order.*.sections", "pages.order.*.levels",
        "pages.order.*.title", "pages.levels", "pages.guidance_levels", "guidance_commands", "help_refs",
        "personal_data.classes", "personal_data.fields")


def references(value, path=""):
    """Every dotted reference below one block; list positions and keys of a criterion read as *."""
    if path in OPEN:
        return {path}
    found = {path} if path else set()
    items = value.items() if isinstance(value, dict) else \
        enumerate(value) if isinstance(value, list) else ()
    for key, below in items:
        key = "*" if path in KEYED or ID.search("%s" % key) else "%s" % key
        found |= references(below, path + "." + key if path else key)
    return found


def names():
    """The names this engine uses, in the shape of the frozen file."""
    refs, blocks = set(), set()
    models = [v2.sample_model()] + [scenarios.build(sid) for sid, _title in scenarios.SCENARIOS
                                    if sid != "S15"]           # S15 is a refusal, not a report
    # A model whose knowledge base lacks an entry: the names that say what is missing.
    short = json.loads(json.dumps(guidance.load()))
    del short["kinds"]["NEEDS_FULL_AUDIT"]
    with mock.patch.object(guidance, "knowledge", lambda: short):
        models.append(scenarios.build("S01"))
    for model in models:
        for block in v2.V2_BLOCKS:
            if block in model:
                blocks.add(block)
                refs |= references(model[block], block)
    return {
        "blocks": sorted(blocks),
        "references": sorted(refs),
        "pages": [page for page, _title in views.PAGES],
        "categories": [name for name, _kinds in views.ATTENTION],
        "integrity": [views.VERIFIED, views.DOES_NOT_VERIFY, views.NOT_VERIFIED],
        "personal_data_classes": sorted(personal.CLASSES),
        "personal_data_fields": dict(personal.FIELDS),
    }


class Freeze(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(FROZEN, "rb") as fh:
            cls.frozen = json.loads(fh.read().decode("utf-8"))["names"]
        cls.now = names()

    def test_no_frozen_name_is_gone(self):
        self.assertEqual(sorted(self.frozen), sorted(self.now))
        for group in ("blocks", "references", "pages", "categories", "integrity",
                      "personal_data_classes"):
            self.assertTrue(self.frozen[group], group)
            self.assertEqual([n for n in self.frozen[group] if n not in self.now[group]], [],
                             "frozen %s are missing" % group)

    def test_no_personal_data_field_is_reclassified(self):
        self.assertTrue(self.frozen["personal_data_fields"])
        for path, cls in self.frozen["personal_data_fields"].items():
            self.assertEqual(self.now["personal_data_fields"].get(path), cls, path)

    def test_the_pages_keep_their_order(self):
        kept = [p for p in self.now["pages"] if p in self.frozen["pages"]]
        self.assertEqual(kept, self.frozen["pages"])


if __name__ == "__main__":
    unittest.main()
