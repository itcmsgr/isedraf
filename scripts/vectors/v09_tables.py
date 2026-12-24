#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Write the classification tables the v0.9 baseline vectors are computed over.
# Implements: NORM-039, SCOPE-045, SCOPE-047, BASE-027
#
# As v04_tables.py: the class of a field is specification data (SCOPE-045) and is the one thing
# read from lib/. tests/test_baseline_vectors.py fails when a production table differs from this
# copy, so a reclassification cannot change the meaning of the vectors silently (SCOPE-047).
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="test-vectors/v09/v1/tables.json"
# meta:binaries=""
# =============================================================================
"""usage: v09_tables.py   (writes test-vectors/v09/v1/tables.json)"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf.auditsys import model as auditsys_model          # noqa: E402
from isedraf.baseline import parts                            # noqa: E402
from isedraf.pam import model as pam_model                    # noqa: E402
from isedraf.sudo import model as sudo_model                  # noqa: E402


def tables():
    return {"auditsys.declared": dict(auditsys_model.CLASSIFICATION),
            "mounts.declared": dict(parts.FSTAB),
            "pam": dict(pam_model.CLASSIFICATION),
            "sudo": dict(sudo_model.CLASSIFICATION)}


def main():
    out = ROOT / "test-vectors" / "v09" / "v1" / "tables.json"
    out.write_text(json.dumps(tables(), indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
