# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Relate the selected framework packs to each other: overlap and gaps.
# Implements: D-65, D-112
#
# Derived once, for the model, from the packs the reader asked for and this run's own results.
# Overlap starts from the native criterion or area: which references of each pack rest on it, and
# which references share the evidence of one audited area. A gap is named only for an item a pack
# lists, so nothing is said about a framework outside a pack's declared scope. Neither is a
# coverage: there is no percentage and no result for a framework item, and counts() counts what the
# packs hold, never what a host meets.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Overlap and gaps of the selected framework packs."""
import re

from .frameworks import NO_NATIVE_EVIDENCE, PARTIALLY_SUPPORTS, SUPPORTS
from .sections import TITLES

# Why an item is in the list of gaps.
NOT_ESTABLISHED = "NOT_ESTABLISHED_IN_THIS_RUN"
_SECTION = re.compile(r"\Asections/([a-z]+)\.json\Z")


def evidence_areas(registry):
    """{criterion id: [audited area]}: the areas whose evidence each criterion reads."""
    out = {}
    for c in registry.get("criteria") or []:
        areas = []
        for p in c.get("evidence_pointers") or []:
            match = _SECTION.match(p["artifact"])
            if match and match.group(1) not in areas:
                areas.append(match.group(1))
        out[c["criterion_id"]] = areas
    return out


def overlap(blocks, registry):
    """{"rows", "shared"} from the pack blocks of the model (frameworks.view).

    rows: a native criterion or area, the evidence it reads, and every reference that names it.
    shared: an audited area whose evidence two or more references rest on."""
    reads = evidence_areas(registry)
    order = (["criterion:%s" % c for c in reads] + ["native-area:%s" % a for a in TITLES])
    native = {}
    for block in blocks:
        for item in block["items"]:
            reference = {"framework": block["framework"], "item": item["item"],
                         "relationship": item["relationship"]}
            for entry in ([(c["criterion"], c["ref"]) for c in item["criteria"]]
                          + [(a["area"], a["ref"]) for a in item["areas"]]):
                native.setdefault(entry[0], (entry[1], []))[1].append(reference)
    rows, by_area = [], {}
    for name in sorted(native, key=order.index):
        ref, references = native[name]
        which, ident = name.split(":", 1)
        areas = reads[ident] if which == "criterion" else [ident]
        rows.append({"native": name, "ref": ref, "references": references,
                     "evidence": ["native-area:%s" % a for a in areas]})
        for area in areas:
            seen = by_area.setdefault(area, {"native": [], "references": []})
            seen["native"].append(name)
            for r in references:
                short = {"framework": r["framework"], "item": r["item"]}
                if short not in seen["references"]:
                    seen["references"].append(short)
    shared = [dict(by_area[a], evidence="native-area:%s" % a) for a in TITLES
              if len(by_area.get(a, {}).get("references", ())) > 1]
    return {"rows": rows, "shared": shared}


def counts(blocks, related, installed):
    """How many of each thing the selected packs hold, each on its own: never added together, and
    no coverage. Without a pack only the installed ones can be counted; the rest is None."""
    names = ("frameworks", "references", "supports", "partially_supports", "no_native_evidence",
             "criteria_with_several_references", "overlap_groups")
    if not blocks:
        return dict(((name, None) for name in names), installed=installed)
    kinds = [item["relationship"] for block in blocks for item in block["items"]]
    several = [r for r in related["rows"]
               if r["native"].startswith("criterion:") and len(r["references"]) > 1]
    return dict(zip(names, (len(blocks), len(kinds), kinds.count(SUPPORTS),
                            kinds.count(PARTIALLY_SUPPORTS), kinds.count(NO_NATIVE_EVIDENCE),
                            len(several), len(related["shared"]))), installed=installed)


def _result(report, ref):
    """The result of a criterion in this run, or NOT_EVALUATED when the run holds none."""
    if ref is None:
        return "NOT_EVALUATED"
    item = report["criteria"]["items"][ref.rsplit(".", 1)[1]]
    return report["native_results"]["results"][int(item["result_ref"].rsplit(".", 1)[1])]["result"]


def _established(report, item):
    """Whether this run gave the item anything to rest on: a result of one of its criteria, or,
    for an item with areas only, an area that was read at least in part."""
    if item["criteria"]:
        return any(_result(report, c["ref"]) != "NOT_EVALUATED" for c in item["criteria"])
    sections = report.get("audit_sections") or {}
    return any(a["ref"] and sections[a["ref"].split(".", 1)[1]].get("collection_status")
               in ("COLLECTED", "PARTIAL") for a in item["areas"])


def gaps(report, blocks):
    """[{"framework", "item", "gap"}] for the items the packs list, in pack order. `report`
    must already hold the criteria block."""
    out = []
    for block in blocks:
        for item in block["items"]:
            gap = (NO_NATIVE_EVIDENCE if item["relationship"] == NO_NATIVE_EVIDENCE
                   else None if _established(report, item) else NOT_ESTABLISHED)
            if gap:
                out.append({"framework": block["framework"], "item": item["item"], "gap": gap})
    return out
