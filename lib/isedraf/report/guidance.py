# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Administrator guidance of a work-list item, composed once from the knowledge base.
# Implements: SCOPE-063, D-77, D-129
#
# The words live in guidance.json, once per criterion, audited section, work-list kind and
# acquisition outcome. This module chooses the entries that apply to one work-list item and
# puts them into the report model; renderers only format what it returns. A missing entry is
# never filled in: the item's guidance is then NOT_AVAILABLE and names what is missing.
# Commands are fixed, read-only templates from the knowledge base. A value observed on the
# host is referenced (a path into the model) beside them and never placed inside one.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Compose the guidance object of a work-list item from the knowledge base."""
import os

from .. import strictjson

SCHEMA_VERSION = 1
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guidance.json")

AVAILABLE = "AVAILABLE"
NOT_AVAILABLE = "NOT_AVAILABLE"

# The parts of one guidance entry, in reading order (report UX contract, section 8 item 2).
PARTS = ("problem", "reasoning", "uncertain", "related", "investigation",
         "action_prerequisites", "verification", "limits_impact", "suggested_role",
         "verify_next")

# Commands of the supported route that a Full Audit run does not need to be told to run.
ROUTE_COMMANDS = ("FULL_AUDIT", "FULL_EVALUATE", "FULL_REPORT")
CRITERION_KINDS = ("FAIL", "MANUAL_REVIEW", "NEEDS_FULL_AUDIT", "NOT_EVALUATED")

_CACHE = {}


class Unreadable(Exception):
    """The knowledge base is missing, unreadable or not of this schema."""


def load(path=DATA):
    """The knowledge base as a dict, read once through the strict JSON reader."""
    if path in _CACHE:
        return _CACHE[path]
    try:
        with open(path, "rb") as fh:
            doc = strictjson.loads(fh.read(), expect=dict)
    except (OSError, ValueError) as exc:
        raise Unreadable("%s: %s" % (path, exc))
    for key in ("roles", "commands", "kinds", "outcomes", "sections", "criteria"):
        if not isinstance(doc.get(key), dict):
            raise Unreadable("%s: no %s table" % (path, key))
    if doc.get("schema_version") != SCHEMA_VERSION:
        raise Unreadable("%s: not of schema %d" % (path, SCHEMA_VERSION))
    _CACHE[path] = doc
    return doc


def knowledge():
    """The knowledge base, or None when it cannot be read (every item is then NOT_AVAILABLE)."""
    try:
        return load()
    except Unreadable:
        return None


def _commands(kb, ids, full_audit_run, needs_route):
    out = []
    wanted = [c for c in ids if c not in ROUTE_COMMANDS or (needs_route and not full_audit_run)]
    if needs_route and not full_audit_run:
        wanted += [c for c in ROUTE_COMMANDS if c not in wanted]
    for cid in wanted:
        if cid in kb["commands"] and cid not in out:
            out.append(cid)
    return out


def compose(kb, kind, criterion=None, section=None, outcome=None, full_audit_run=False,
            catalog_guidance=None, reasoning_ref=None, uncertain=(), host_values=()):
    """The guidance object of one work-list item.

    kind: the work-list kind; criterion: a criterion id; section: an audited section name;
    outcome: the acquisition outcome of an evidence limitation. catalog_guidance: the
    remediation_guidance of the criterion record, used only beside an observed FAIL or a
    MANUAL_REVIEW. reasoning_ref, uncertain, host_values: paths into the model."""
    layers, missing = [], []
    if kb is None:
        return {"status": NOT_AVAILABLE, "missing": ["knowledge base"],
                "sources": [], **dict((p, None) for p in PARTS)}
    kind_key = kind
    if kind == "EVIDENCE_LIMITATION":
        outcome_key = outcome or "NOT_RECORDED"
        if full_audit_run and outcome_key == "PERMISSION_DENIED":
            outcome_key = "PERMISSION_DENIED_FULL_AUDIT"
        entry = kb["outcomes"].get(outcome_key)
        layers.append(("outcome:%s" % outcome_key, entry))
    else:
        layers.append(("kind:%s" % kind_key, kb["kinds"].get(kind_key)))
    if criterion is not None:
        layers.append(("criterion:%s" % criterion, kb["criteria"].get(criterion)))
    elif section is not None:
        layers.append(("section:%s" % section, kb["sections"].get(section)))
    for name, entry in layers:
        if not isinstance(entry, dict):
            missing.append(name)
    if missing:
        return {"status": NOT_AVAILABLE, "missing": missing,
                "sources": [n for n, e in layers if isinstance(e, dict)],
                **dict((p, None) for p in PARTS)}
    merged = {}
    for _name, entry in layers:
        for key, value in entry.items():
            if key not in ("commands", "prerequisites", "sections"):
                merged.setdefault(key, value)
    ids = []
    for _name, entry in reversed(layers):
        ids += list(entry.get("commands") or [])
    needs_route = kind in ("NEEDS_FULL_AUDIT",) or (
        kind == "EVIDENCE_LIMITATION" and outcome == "PERMISSION_DENIED")
    prerequisites = [merged.get("action_prerequisites")]
    if kind in ("FAIL", "MANUAL_REVIEW"):
        if catalog_guidance:
            prerequisites.append(catalog_guidance)
        prerequisites.append((layers[-1][1] or {}).get("prerequisites"))
    role = merged.get("suggested_role")
    return {"status": AVAILABLE, "missing": [],
            "sources": [n for n, _e in layers],
            "problem": merged.get("problem"),
            "reasoning": merged.get("reasoning"),
            "reasoning_ref": reasoning_ref,
            "uncertain": list(uncertain),
            "related": list(merged.get("related") or []),
            "investigation": {"commands": _commands(kb, ids, full_audit_run, needs_route),
                              "host_values": list(host_values)},
            "action_prerequisites": [p for p in prerequisites if p],
            "verification": merged.get("verification"),
            "limits_impact": merged.get("limits_impact"),
            "suggested_role": role if role in kb["roles"] else None,
            "verify_next": merged.get("verify_next")}


def criterion_sections(kb, criterion):
    """The audited sections a criterion reads, as the knowledge base records them."""
    if kb is None:
        return []
    return list((kb["criteria"].get(criterion) or {}).get("sections") or [])


def commands_used(kb, work_items):
    """The commands the work list names, once each, in first-use order: {id: entry}."""
    out = {}
    if kb is None:
        return out
    for item in work_items:
        for cid in ((item.get("guidance") or {}).get("investigation") or {}).get(
                "commands") or []:
            if cid not in out:
                entry = kb["commands"][cid]
                out[cid] = {"command": entry["command"], "privilege": entry["privilege"],
                            "explains": entry["explains"]}
    return out
