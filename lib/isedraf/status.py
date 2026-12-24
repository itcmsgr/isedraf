# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The one collection-status vocabulary, at a layer everything can reach.
# Implements: SCOPE-022
#
# These four values were defined in inventory/model.py, which made every consumer of
# SCOPE-022 import a DOMAIN model to learn what COLLECTED means. ARCH-01 caught the
# consequence: shared/result.py imported isedraf.inventory.model, and shared primitives
# therefore sat above the domain they are supposed to sit below.
#
# The vocabulary is not an inventory concept. It is the project's definition of collection
# truth, used by identity, inventory, accounts, the shared primitives and every domain
# still to come. It belongs where all of them can reach it without reaching sideways.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""SCOPE-022 collection status. One definition, one home."""

COLLECTED = "COLLECTED"
PARTIAL = "PARTIAL"
NOT_TESTED = "NOT_TESTED"
ERROR = "ERROR"

STATUSES = (COLLECTED, PARTIAL, NOT_TESTED, ERROR)


def requires_reason(status):
    """A status other than COLLECTED must explain itself.

    Stated once here so the rule cannot drift between the three places that enforce it.
    """
    return status != COLLECTED


# OD-V08-AU-11 (owner ruling 2026-12-20): the Standard Audit keeps its exit-code behaviour for
# its declared scope. A section named here is a COVERAGE section: its own collection status is
# recorded, shown and carried into the Evidence Limits Manifest unchanged, but what it could not
# observe is a coverage limitation, not run incompleteness, so it does not decide the run's
# completeness, the report's completeness or the exit code. The one exception is a collector
# that raised (no evidence object at all): that is an engine failure and still counts.
COVERAGE_ONLY_SECTIONS = ("auditsys",)
# D-135 item 10: what a Full Audit acquired through a fixed operation is coverage it requires, so
# the level that operation serves does count. Decided from the committed coverage records, so
# every reader of a run agrees, and a run made before the operation existed reads as it did.
REQUIRED_LEVELS = {"read_audit_declared_config_v1": "declared"}


def completeness_status(name, section):
    """The status with which one committed audit section enters run completeness."""
    section = section if isinstance(section, dict) else {}
    status = section.get("collection_status")
    evidence = section.get("evidence")
    if name in COVERAGE_ONLY_SECTIONS and isinstance(evidence, dict):
        used = set(r.get("operation_id") for r in evidence.get("coverage") or []
                   if isinstance(r, dict))
        for operation_id, level in sorted(REQUIRED_LEVELS.items()):
            if operation_id in used:
                found = ((evidence.get("levels") or {}).get(level) or {}).get("collection_status")
                if found != COLLECTED:
                    return found or ERROR
        return COLLECTED
    return status
