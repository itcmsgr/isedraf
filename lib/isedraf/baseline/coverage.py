# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: What a baseline tracks of each audit area, what it leaves out, and why.
# Implements: BASE-027, SCOPE-045, D-140
#
# The matrix is made from the tables that the comparison itself uses: the profile, the parts of
# parts.py and the field classes. Nothing is listed here by hand but the reasons of a decision, so a
# part or a field that is added appears in it. It is additive: `not_tracked` of a comparison keeps its
# meaning (the optional parts the approved run did not hold), and this block changes no comparison.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The coverage and exclusion matrix of a baseline."""
from ..shared.result import DERIVED, OBSERVATION, PROVENANCE, STATE
from . import parts, profile

# What the matrix speaks of: the baseline this run was compared with, or a new approval.
IN_FORCE, NEW_APPROVAL = "BASELINE_IN_FORCE", "NEW_APPROVAL"

TRACKED = "TRACKED"
OPTIONAL = "OPTIONAL"
NOT_HELD = "NOT_HELD_BY_THE_APPROVED_RUN"
OUTSIDE = "OUTSIDE_THE_PROFILE"
NO_STATE = "NO_STATE_TO_COMPARE"

COMPARED, NOT_COMPARED = "COMPARED", "NOT_COMPARED"

# Why a field takes no part in a comparison, by its class (SCOPE-045).
CLASS_REASONS = {
    OBSERVATION: "changes by itself, or says how a value was written; it is shown and not compared",
    DERIVED: "computed from fields that are compared, so a change would be reported twice",
    PROVENANCE: "says where and how a value was read, not what it is",
}
# D-140: why the wider profile leaves these parts out.
_NOT_EVERYWHERE = "D-140 leaves it out because it is not available in every Full Audit."
DECIDED = dict((name, _NOT_EVERYWHERE) for name in (
    "mounts.active", "auditsys.kernel_settings", "auditsys.loaded_rules", "auditsys.service",
    "time.declared"))
LEFT_OUT = {"mounts.active": "Automounts and what they mounted, namespace handles, and mounts below "
                             "session, credential and container directories are left out and counted."}
IDENTITY = "host_identity"
_BETWEEN = "A comparison of two runs covers it."


def _own(part):
    """The fields of the table that the lists of one part hold."""
    prefixes = dict(part.spec["lists"])
    out = set()
    for pl in part.lists:
        prefix = prefixes[pl.key]
        others = [p for p in prefixes.values() if p and p != prefix]
        out |= set(name for name in part.spec["table"]
                   if name.startswith(prefix) and (prefix or not name.startswith(tuple(others)))
                   and (pl.fields is None or pl.fields(name[len(prefix):])))
    return out


def _fields(part):
    """{class: [field]} of one part, from the table the comparison uses. A field that no part holds
    (what one source says beside another) is named with every part of that table."""
    table = part.spec["table"]
    held = set().union(*(_own(p) for p in parts.PARTS if p.spec is part.spec))
    names = _own(part) | (set(table) - held)
    return dict((kind, sorted(n for n in names if table[n] == kind))
                for kind in (STATE, OBSERVATION, DERIVED, PROVENANCE))


def _standing(part, the_profile, tracked):
    """(what the baseline does with one part, why)."""
    name = next((n for n in (part.name, part.area)
                 if n in the_profile["tracked_sections"] + the_profile["optional_sections"]), None)
    if name is None:
        why = ["%s does not name it." % the_profile["profile_id"], DECIDED.get(part.name), _BETWEEN]
        return OUTSIDE, " ".join(w for w in why if w)
    if name in the_profile["tracked_sections"]:
        return TRACKED, "%s requires it." % the_profile["profile_id"]
    if tracked is None:
        return OPTIONAL, "An approval tracks it when the approved run collected it completely."
    if name in tracked:
        return TRACKED, "Optional in the profile, and the approved run held it completely."
    return NOT_HELD, "Optional in the profile, and the approved run did not hold it completely. " \
                     + _BETWEEN


def _row(area, part, standing, reason, between, status, fields=None):
    fields = fields or {}
    return {"area": area, "part": part, "baseline": standing, "reason": reason,
            "between_runs": between, "collected_now": status,
            "compared_fields": fields.get(STATE, []),
            "excluded_fields": dict((c.lower(), fields.get(c, [])) for c in CLASS_REASONS),
            "left_out": LEFT_OUT.get(part)}


def matrix(comparison, sections, identity_status):
    """The `baseline_coverage` block. `comparison`: the report's baseline comparison;
    `sections`: the audit sections of the run by name, or None."""
    held = comparison.get("profile") or {}
    the_profile = profile.lookup(held.get("profile_id"), held.get("profile_version"))
    tracked = None
    if the_profile is not None:
        # Not from the compared sections: where the baseline is of another host none is compared,
        # and the approved run still held them.
        tracked = (set(the_profile["tracked_sections"] + the_profile["optional_sections"])
                   - set(r["section"] for r in comparison.get("not_tracked") or []))
    else:
        the_profile = profile.default()
    sections = sections or {}

    def now(area, status):
        section = sections.get(area)
        return status(section)[0] if isinstance(section, dict) else None
    rows = [_row(IDENTITY, IDENTITY, TRACKED, "%s requires it. It decides whether two runs are of "
                 "one host." % the_profile["profile_id"], COMPARED, identity_status)]
    for area in parts.AREAS:
        for part in parts.PARTS:
            if part.area == area:
                standing, reason = _standing(part, the_profile, tracked)
                rows.append(_row(area, part.name, standing, reason, COMPARED,
                                 now(area, part.status), _fields(part)))
        rows += [_row(area, name, NO_STATE, why.split(": ", 1)[1][:1].upper()
                      + why.split(": ", 1)[1][1:] + ".", NOT_COMPARED, now(area, status))
                 for name, owner, status, why in parts.NOT_COMPARED if owner == area]
    return {"about": NEW_APPROVAL if tracked is None else IN_FORCE,
            "profile_id": the_profile["profile_id"],
            "excluded_because": dict((c.lower(), CLASS_REASONS[c]) for c in CLASS_REASONS),
            "rows": rows}
