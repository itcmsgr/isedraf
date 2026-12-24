# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Operational observations of one run: facts worth an administrator's look that are no
#          criterion result.
# Implements: D-135, D-76, D-79, REC-003
#
# An observation is not a finding and not a FAIL: it names what was observed, why it matters,
# what stays unknown and what to check next. It exists only from evidence that was really
# read; a source that was not read gives no observation.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Operational observations."""
from ..status import COLLECTED

NO_RULES_LOADED = "AUDIT_NO_RULES_LOADED"
FIELDS = ("kind", "title", "observed", "matters", "unknown", "next", "ref")


def _no_rules(evidence):
    source = (evidence.get("kernel_sources") or {}).get("rules") or {}
    if source.get("status") != COLLECTED or evidence.get("loaded_rules") != []:
        return None
    return {
        "kind": NO_RULES_LOADED,
        "title": "No audit rules are loaded",
        "observed": "The kernel was asked for its audit rules and answered that it holds none.",
        "matters": ("Without a rule the kernel writes no record of system calls or file access, "
                    "such as a change of the clock, a loaded kernel module or an edited account "
                    "file."),
        "unknown": ("Login, sudo and account programs can still write their own audit records, "
                    "which need no rule. Whether another tool records the rest is not known."),
        "next": ("Compare with the declared rules in this report. If rules are declared, check "
                 "why they were not loaded: sudo systemctl status auditd.service"),
        "ref": "audit_sections.auditsys",
    }


def derive(sections):
    """[observation] of one run, in a fixed order; empty when there is none."""
    section = (sections or {}).get("auditsys") or {}
    found = [_no_rules(section.get("evidence") or {})]
    return [item for item in found if item]
