# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Report model v2: the page-owned blocks, with every count and decision made here.
# Implements: SCOPE-045, SCOPE-063, NORM-034, CMP-001, D-129
#
# A renderer formats; it never counts, ranks, orders or chooses wording from evidence. Every
# such calculation of a report is made once, here, from the blocks the model builder already
# holds, and a renderer reads the result. A v2 block refers to what another block owns by a
# path into the model ("native_results.results.3") and never copies its value, so one figure
# has one owner and two pages cannot disagree about it. No float enters a block (NORM-034).
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The v2 blocks of the report model, derived from its v1 blocks and nothing else."""

from ..inventory import model as inventory_model
from ..summary import STORE_WORDS
from ..shared import result as field_class
from . import framework_relations, frameworks as framework_packs
from . import guidance as kb_guidance
from . import knowledge
from .sections import ORDER

MODEL_VERSION = 2

# The pages of the report, in reading order (one owner per figure, unknown is visible).
PAGES = (("overview", "Overview"),
         ("host-profile", "Host Profile"),
         ("security-assessment", "Security Assessment"),
         ("audit-visibility", "Audit & Visibility"),
         ("baseline-changes", "Baseline & Changes"),
         ("frameworks", "Frameworks"),
         ("administrator", "Administrator"),
         ("technical-evidence", "Technical & Evidence"),
         ("knowledge-centre", "Knowledge Centre"))

RESULTS = ("PASS", "FAIL", "MANUAL_REVIEW", "NOT_APPLICABLE", "NOT_EVALUATED")
AREA_STATUSES = ("COLLECTED", "PARTIAL", "NOT_TESTED", "ERROR")
AREAS_ALWAYS = ("COLLECTED", "PARTIAL", "NOT_TESTED")
FINDINGS_NAMED = 4

# Validity of a work-list item. ISEDRAF never states more than what it observed: an item it
# can only point at is OBSERVED or NEEDS_INVESTIGATION here, never ready to act on (DELTA-021).
OBSERVED = "OBSERVED"
NEEDS_INVESTIGATION = "NEEDS_INVESTIGATION"

# Change categories of a compared section, from the comparison's own vocabulary (D-127).
CATEGORIES = {"MODIFIED": "CHANGED", "UNCHANGED": "UNCHANGED",
              "NOT_COMPARABLE": "CANNOT_BE_REASSESSED"}

AUDIT_LEVELS = ("DECLARED", "ACTIVE", "OBSERVED", "OPERATIONAL_HEALTH")
# The key of each page-3 level in the audit subsystem section (auditsys/model.py LEVELS).
AUDIT_LEVEL_KEYS = ("declared", "active", "observed", "health")
AUDIT_SECTION = "auditsys"
AUDIT_NOT_COLLECTED = ("AUDIT_SUBSYSTEM_NOT_COLLECTED: this run holds no audit-subsystem "
                       "section, so nothing about what this host records is established")
AUDIT_LEVEL_NOT_RECORDED = ("LEVEL_NOT_RECORDED: the audit-subsystem section of this run holds "
                            "no status for this level, so nothing about it is established")
FRAMEWORKS_NOT_SHOWN = ("no framework view is part of this report; the native results stand on "
                        "their own and no framework item is shown as covered (D-112)")
NO_PACK_INSTALLED = ("no framework pack is installed, so no view can be shown; the native results "
                     "stand on their own (D-112)")
NO_VIEW_ASKED = ("no framework view was asked for; the installed packs are listed here and the "
                 "native results stand on their own (D-112)")
NO_USABLE_PACK = ("every installed framework pack was refused, so no view can be shown; the "
                  "reason is beside each one")


def resolve(report, path):
    """The value at a dotted path of the model; list segments are indexes. KeyError if none.

    A lookup, not a calculation: renderers use it to follow a reference to its owner. A model
    that bounds how much text its references may bring in (workbook.py) is told of each one.

    A key can hold a dot itself: a tracked part of a baseline is named mounts.declared (D-140).
    In an object the longest key that the path goes on with is the one meant."""
    node, parts = report, path.split(".")
    while parts:
        taken = 1
        if isinstance(node, dict):
            taken = next((n for n in range(len(parts), 0, -1) if ".".join(parts[:n]) in node), 0)
            if not taken:
                raise KeyError(path)
            node = node[".".join(parts[:taken])]
        elif isinstance(node, list) and parts[0].isdigit() and int(parts[0]) < len(node):
            node = node[int(parts[0])]
        else:
            raise KeyError(path)
        parts = parts[taken:]
    charge = getattr(report, "charge", None)
    if charge is not None:
        charge(node)
    return node


def _ident(report):
    return report.get("identity_evidence") or {}


def _native(report):
    return report.get("native_results") or {}


def areas_order(report):
    """The audited areas in report order (owner, 2026-09-27), then any other by name."""
    sections = report.get("audit_sections") or {}
    rank = dict((n, i) for i, n in enumerate(ORDER))
    return sorted(sections, key=lambda n: (rank.get(n, len(rank)), n))


def route(ident):
    """The run's route in operator words."""
    if ident.get("run_mode") == "FULL_AUDIT":
        return "Full Audit"
    words = STORE_WORDS.get(ident.get("state_root_class"))
    return words[0] if words else (ident.get("run_mode") or "route not recorded")


def scope(report):
    """Page 1: what was assessed, at which level, by which method. Values owned elsewhere are
    referenced."""
    ident = _ident(report)
    unprivileged = ident.get("state_root_class") in ("DEV", "USER_PRODUCTION")
    origin = ident.get("import_provenance")
    # AUTH-009: the report line is the run mode's - UNPRIVILEGED or FULL_AUDIT.
    level = ("FULL_AUDIT" if ident.get("run_mode") == "FULL_AUDIT"
             else "UNPRIVILEGED" if unprivileged else ident.get("state_root_class"))
    return {"privilege_level": level,
            "unprivileged": unprivileged,
            "development_evidence": ident.get("state_root_class") == "DEV",
            "route": route(ident),
            # Collected on the host by `isedraf audit`, or (D-136) by the offline script or a
            # person, as the imported bundle states.
            "collection_method": (origin["collection_method"] if origin else
                                  "DIRECT_HOST_COLLECTION" if ident.get("available") else None),
            "refs": {"host_pseudonym": "target.host_id",
                     "snapshot": "identity_evidence.snapshot_id",
                     "collected_at": ("identity_evidence.import_provenance."
                                      "collection_finished_claimed" if origin
                                      else "identity_evidence.created_at"),
                     "evidence_class": "identity_evidence.state_root_class",
                     "report_status": "report.status"}}


def _results(native):
    status = native.get("status")
    block = {"status_ref": "native_results.status", "total": None, "by_result": None,
             "needs_full_audit": None, "evaluated": None,
             "problems": (len(native.get("problems") or []) if status == "DOES_NOT_VERIFY"
                          else None)}
    if status != "EVALUATED":
        return block
    results = native.get("results") or []
    counts = dict((r, 0) for r in RESULTS)
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    by_result = [{"result": r, "count": counts[r]} for r in RESULTS]
    by_result += [{"result": r, "count": n} for r, n in sorted(counts.items(), key=lambda kv:
                                                                str(kv[0])) if r not in RESULTS]
    needs = (native.get("not_evaluated") or {}).get("needs_full_audit") or []
    block.update(total=len(results), by_result=by_result, needs_full_audit=len(needs),
                 evaluated=len(results) - counts["NOT_EVALUATED"])
    return block


def _findings(native):
    if native.get("status") != "EVALUATED":
        return {"count": None, "named": [], "more": None}
    found = ["native_results.results.%d" % i
             for i, r in enumerate(native.get("results") or []) if r.get("finding_severity")]
    return {"count": len(found), "named": found[:FINDINGS_NAMED],
            "more": max(len(found) - FINDINGS_NAMED, 0)}


def _areas(report):
    sections = report.get("audit_sections")
    if not sections:
        return None
    named = {}
    for name in areas_order(report):
        named.setdefault(sections[name].get("collection_status"), []).append(
            "audit_sections.%s" % name)
    groups = []
    for status in AREA_STATUSES:
        refs = named.pop(status, [])
        if refs or status in AREAS_ALWAYS:
            groups.append({"status": status, "count": len(refs), "areas": refs})
    for status, refs in sorted(named.items(), key=lambda kv: str(kv[0])):
        groups.append({"status": status, "count": len(refs), "areas": refs})
    return {"total": len(sections), "groups": groups}


def _changes_headline(report):
    cmp_ = report.get("baseline_comparison") or {}
    block = {"status_ref": "baseline_comparison.status",
             # 0.7.1: the run was evaluated and its stored evaluation fails verification, so
             # the comparison in it is not shown - never "not evaluated".
             "evaluation_does_not_verify": _native(report).get("status") == "DOES_NOT_VERIFY",
             "rows": None, "by_primitive": None}
    if cmp_.get("status") != "COMPARED":
        return block
    kinds = {}
    for row in cmp_.get("changes") or []:
        kinds[row.get("primitive")] = kinds.get(row.get("primitive"), 0) + 1
    block.update(rows=sum(kinds.values()),
                 by_primitive=[{"primitive": k, "count": n}
                               for k, n in sorted(kinds.items(), key=lambda kv: str(kv[0]))])
    return block


def _apart(report, item):
    """OD-V08-10 (owner, 2026-12-22): whether an `evidence_limitations` item only says that a
    COLLECTED section keeps no per-source coverage record (time). That is no limit of what was
    observed. A section that was not COLLECTED, such as a crashed collector, stays a limitation.
    The items themselves keep the shape and values a schema 8 reader knows."""
    section = (report.get("audit_sections") or {}).get(item.get("section")) or {}
    return item.get("status") == "NOT_REPORTED" and section.get("collection_status") == "COLLECTED"


def limitation_indexes(report):
    """The positions in `evidence_limitations.items` that limit what was observed."""
    items = (report.get("evidence_limitations") or {}).get("items") or []
    return [i for i, item in enumerate(items) if not _apart(report, item)]


def collected_without_coverage(report):
    """The sections named apart from the limitations, in report order."""
    items = (report.get("evidence_limitations") or {}).get("items") or []
    return [item["section"] for item in items if _apart(report, item)]


# Integrity words (owner, 2026-12-22): PASS is a criterion outcome only. A check of stored bytes
# is VERIFIED, DOES_NOT_VERIFY, or NOT_VERIFIED when there was nothing to check.
VERIFIED, DOES_NOT_VERIFY, NOT_VERIFIED = "VERIFIED", "DOES_NOT_VERIFY", "NOT_VERIFIED"
# What VERIFIED means in an exported copy (model key `export`). The value in the model stays.
BEFORE_EXPORT = "the original was verified before export; this copy cannot be verified"
# A restricted package carries the snapshot files themselves, so they can be checked again.
BEFORE_RESTRICTED = "the original was verified before export; this copy was not verified again"


def before_export(report):
    """What VERIFIED means in an exported copy, by its kind; None in a report of the store."""
    package = report.get("export")
    if not package:
        return None
    return BEFORE_RESTRICTED if package.get("kind") == "RESTRICTED" else BEFORE_EXPORT


def _verification(report):
    """Two separate checks: the stored evidence with its ledger, and the one evaluation this
    report shows. Neither says anything about the other."""
    verification = _ident(report).get("verification") or {}
    native = _native(report).get("status")
    return {"verified_ref": "identity_evidence.verification.verified",
            "problems": len(verification.get("problems") or []),
            "evidence_state": {True: VERIFIED, False: DOES_NOT_VERIFY}.get(
                verification.get("verified"), NOT_VERIFIED),
            "evaluation_state": {"EVALUATED": VERIFIED, "DOES_NOT_VERIFY": DOES_NOT_VERIFY}.get(
                native, NOT_VERIFIED)}


def posture(report):
    """Page 1: the counts of the Overview. Each is counted here, once; a count that cannot be
    made (no evaluation, no comparison) is None, never zero."""
    limits = report.get("evidence_limitations") or {}
    return {"results": _results(_native(report)),
            "findings": _findings(_native(report)),
            "areas": _areas(report),
            "verification": _verification(report),
            "changes": _changes_headline(report),
            "completeness": {
                "report_status_ref": "report.status",
                "inventory_subdomains": len(report.get("collection_summary") or []),
                "inventory_not_collected": sum(
                    1 for r in report.get("collection_summary") or []
                    if r.get("collection_status") != "COLLECTED"),
                "evidence_limitations": (len(limitation_indexes(report))
                                         if limits.get("recorded") else None),
                "collected_without_coverage": collected_without_coverage(report),
                "limitations": len(report.get("limitations") or [])}}


def _family(criterion_id):
    return criterion_id.rsplit("-", 1)[0]


def _expected(entry, result):
    """What the criterion's own PASS rule requires, only beside a result that did not meet it.
    A criterion that was not evaluated gets none: nothing is known to differ from it."""
    if result not in ("FAIL", "MANUAL_REVIEW"):
        return None
    for rule in (entry.get("evaluation_semantics") or {}).get("rules") or []:
        if rule.get("result") == "PASS":
            return rule.get("when")
    return None


def criteria(report, registry):
    """Page 2: the native results grouped by area. Results are referenced, never copied."""
    native = _native(report)
    block = {"status_ref": "native_results.status", "areas": [], "items": {}}
    if native.get("status") != "EVALUATED":
        return block
    catalog = dict((c["criterion_id"], c) for c in registry.get("criteria") or [])
    families = registry.get("families") or {}
    by_area = {}
    order = []
    for i, r in enumerate(native.get("results") or []):
        cid = r["criterion_id"]
        entry = catalog.get(cid) or {}
        area = _family(cid)
        if area not in by_area:
            by_area[area] = {"area": area, "title": families.get(area), "criteria": [],
                             "by_result": dict((x, 0) for x in RESULTS)}
            order.append(area)
        group = by_area[area]
        group["criteria"].append("criteria.items.%s" % cid)
        group["by_result"][r["result"]] = group["by_result"].get(r["result"], 0) + 1
        block["items"][cid] = {"result_ref": "native_results.results.%d" % i,
                               "area": area,
                               "title": entry.get("title"),
                               "minimum_run": (entry.get("minimum_run") or {}).get("route"),
                               "help_ref": "criterion:%s" % cid,
                               "expected": _expected(entry, r["result"])}
    for area in order:
        group = by_area[area]
        group["count"] = len(group["criteria"])
        group["by_result"] = [{"result": r, "count": group["by_result"][r]} for r in RESULTS] + [
            {"result": r, "count": n} for r, n in sorted(group["by_result"].items(),
                                                         key=lambda kv: str(kv[0]))
            if r not in RESULTS]
        block["areas"].append(group)
    return block


def _incomplete_areas(report):
    sections = report.get("audit_sections") or {}
    return ["audit_sections.%s" % n for n in areas_order(report)
            if sections[n].get("collection_status") != "COLLECTED"]


def _audit_levels(section):
    """One item per level (D-135), each with its own collection status. A level the section
    records is referred to, never copied; a level it does not record is NOT_TESTED with a
    reason. A collection status is never a result: no level reads as PASS from no evidence."""
    recorded = (section or {}).get("levels") or {}
    missing = AUDIT_LEVEL_NOT_RECORDED if section is not None else AUDIT_NOT_COLLECTED
    out = []
    for level, key in zip(AUDIT_LEVELS, AUDIT_LEVEL_KEYS):
        entry = recorded.get(key)
        status = (entry or {}).get("collection_status")
        if status in AREA_STATUSES:
            out.append({"level": level, "status": status, "reason": None,
                        "ref": "audit_sections.%s.levels.%s" % (AUDIT_SECTION, key)})
        else:
            out.append({"level": level, "status": "NOT_TESTED", "reason": missing,
                        "ref": None})
    return out


def audit_visibility(report):
    """Page 3: what this host records, and what this report could not watch (AU-11). The
    audit-subsystem section's own status and its four levels, by reference; with no such
    section, every level is NOT_TESTED and says why."""
    sections = report.get("audit_sections") or {}
    section = sections.get(AUDIT_SECTION)
    present = section is not None
    if present:
        status = section.get("collection_status")
        status = status if status in AREA_STATUSES else "NOT_TESTED"
        reason = None
        reason_ref = ("audit_sections.%s.reason" % AUDIT_SECTION
                      if section.get("reason") else None)
    else:
        status, reason, reason_ref = "NOT_TESTED", AUDIT_NOT_COLLECTED, None
    native = _native(report)
    needs = (native.get("not_evaluated") or {}).get("needs_full_audit") or []
    return {"status": status, "reason": reason, "reason_ref": reason_ref,
            "section_ref": "audit_sections.%s" % AUDIT_SECTION if present else None,
            "levels": _audit_levels(section),
            "time_ref": "audit_sections.time" if "time" in sections else None,
            "incomplete_areas": _incomplete_areas(report),
            "needs_full_audit": ["criteria.items.%s" % c for c in needs],
            "blind_spots": ["evidence_limitations.items.%d" % i
                            for i in limitation_indexes(report)],
            "coverage_recorded_ref": "evidence_limitations.recorded"}


def changes(report):
    """Page 4: each compared section in a change category, by reference to the comparison."""
    cmp_ = report.get("baseline_comparison") or {}
    if cmp_.get("status") not in ("COMPARED", "NOT_COMPARED"):
        return {"status_ref": "baseline_comparison.status", "sections": [], "rows": []}
    return {"status_ref": "baseline_comparison.status",
            "sections": [{"ref": "baseline_comparison.sections.%s" % name,
                          "category": CATEGORIES.get(s.get("result"), s.get("result"))}
                         for name, s in sorted((cmp_.get("sections") or {}).items())],
            "rows": [{"ref": "baseline_comparison.changes.%d" % i,
                      "category": CATEGORIES.get(r.get("primitive"), r.get("primitive"))}
                     for i, r in enumerate(cmp_.get("changes") or [])]}


def frameworks(report, packs, crit, registry, listing=None):
    """The framework page: the packs asked for, how they overlap, their gaps, and which packs are
    installed. The native report never depends on one. `listing` is frameworks.catalogue(), or
    None on a route that does not read it."""
    installed = framework_packs.listed(listing, packs)
    usable = [p["framework"] for p in installed if p["status"] == framework_packs.VALID]
    status = (listing or {}).get("status", framework_packs.NOT_LISTED)
    reason = None
    if not packs:
        reason = (FRAMEWORKS_NOT_SHOWN if status != framework_packs.LISTED else
                  NO_VIEW_ASKED if usable else NO_USABLE_PACK if installed else
                  NO_PACK_INSTALLED)
    blocks = framework_packs.view(report, packs, crit["items"])
    overlap = framework_relations.overlap(blocks, registry)
    return {"status": "SHOWN" if packs else "NOT_SHOWN", "reason": reason, "packs": blocks,
            "installed": installed, "installed_status": status,
            "installed_problem": (listing or {}).get("problem"),
            "commands": [framework_packs.LIST_COMMAND] + (
                ["isedraf report --framework %s" % usable[0],
                 "isedraf report --framework all"] if usable else []),
            "notice": framework_packs.NOTICE if packs else None,
            "overlap": overlap,
            "gaps": framework_relations.gaps(dict(report, criteria=crit), blocks),
            "counts": framework_relations.counts(
                blocks, overlap,
                None if status == framework_packs.UNREADABLE or not (listing or packs)
                else len(usable))}


# What needs attention, in separate categories (owner, 2026-12-22): never added together, since
# a failed criterion, a fact that was not read and a recorded limitation are different things.
ATTENTION = (("VERIFICATION_PROBLEMS", ("EVIDENCE_DOES_NOT_VERIFY", "EVALUATION_DOES_NOT_VERIFY")),
             ("FAILED_CRITERIA", ("FAIL",)),
             ("BASELINE_CHANGES", ("BASELINE_CHANGE",)),
             ("MANUAL_REVIEWS", ("MANUAL_REVIEW",)),
             ("CRITERIA_NEED_FULL_AUDIT", ("NEEDS_FULL_AUDIT",)),
             ("CRITERIA_NOT_EVALUATED", ("NOT_EVALUATED",)),
             ("AREAS_NOT_TESTED", ("AREA_NOT_TESTED",)),
             ("AREAS_PARTIAL", ("AREA_PARTIAL",)),
             ("AREAS_ERROR", ("AREA_ERROR", "AREA_NOT_RECORDED")),
             ("EVIDENCE_LIMITATIONS", ("EVIDENCE_LIMITATION",)))


def _attention(report, items, order):
    """Each category with its items. A count nobody could make (no evaluation, no comparison,
    no audit section, no coverage record) is None, never zero."""
    evaluated = _native(report).get("status") == "EVALUATED"
    known = {"FAILED_CRITERIA": evaluated, "MANUAL_REVIEWS": evaluated,
             "CRITERIA_NEED_FULL_AUDIT": evaluated, "CRITERIA_NOT_EVALUATED": evaluated,
             "BASELINE_CHANGES": (report.get("baseline_comparison") or {}).get("status")
             == "COMPARED",
             "VERIFICATION_PROBLEMS": bool(_ident(report).get("available")),
             "EVIDENCE_LIMITATIONS": bool((report.get("evidence_limitations") or {}).get(
                 "recorded"))}
    out = []
    for name, kinds in ATTENTION:
        keys = [k for k in order if items[k]["kind"] in kinds]
        sure = known.get(name, bool(report.get("audit_sections")))
        out.append({"category": name, "kinds": list(kinds),
                    "count": len(keys) if keys or sure else None,
                    "item_refs": ["worklist.items.%s" % k for k in keys]})
    return out


def since_ref(report, criterion_id):
    """Where the comparison with an earlier run speaks of this criterion, or None (D-143)."""
    results = (report.get("run_comparison") or {}).get("results") or {}
    for name in ("persistent", "changes"):
        for i, row in enumerate(results.get(name) or []):
            if row["criterion_id"] == criterion_id:
                return "run_comparison.results.%s.%d" % (name, i)
    return None


def worklist(report, registry):
    """Page 6: every item that needs the administrator, in order, each with its validity."""
    severity_rank = dict((s, i) for i, s in enumerate(registry.get("severity_levels") or []))
    guided = set(c["criterion_id"] for c in registry.get("criteria") or []
                 if c.get("remediation_guidance"))
    items, order = {}, []

    def add(key, subject, kind, validity, guidance=None):
        items[key] = {"subject_ref": subject, "kind": kind, "validity": validity,
                      "guidance_ref": guidance}
        order.append(key)

    ident, native = _ident(report), _native(report)
    if (ident.get("verification") or {}).get("verified") is False:
        add("evidence", "identity_evidence.verification", "EVIDENCE_DOES_NOT_VERIFY",
            NEEDS_INVESTIGATION)
    if native.get("status") == "DOES_NOT_VERIFY":
        add("evaluation", "native_results", "EVALUATION_DOES_NOT_VERIFY", NEEDS_INVESTIGATION)
    results = list(enumerate(native.get("results") or [])
                   if native.get("status") == "EVALUATED" else [])
    failed = sorted((x for x in results if x[1]["result"] == "FAIL"),
                    key=lambda x: (severity_rank.get(x[1].get("finding_severity"),
                                                     len(severity_rank)), x[0]))
    for _i, r in failed:
        cid = r["criterion_id"]
        add("criterion:%s" % cid, "criteria.items.%s" % cid, "FAIL", OBSERVED,
            "criterion:%s" % cid if cid in guided else None)
        items[order[-1]]["since_ref"] = since_ref(report, cid)
    cmp_ = report.get("baseline_comparison") or {}
    if cmp_.get("status") == "COMPARED":
        for i, row in enumerate(cmp_.get("changes") or []):
            if row.get("primitive") == "MODIFIED":
                add("change:%s" % row.get("section"), "baseline_comparison.changes.%d" % i,
                    "BASELINE_CHANGE", NEEDS_INVESTIGATION)
    for _i, r in results:
        if r["result"] == "MANUAL_REVIEW":
            cid = r["criterion_id"]
            add("criterion:%s" % cid, "criteria.items.%s" % cid, "MANUAL_REVIEW",
                NEEDS_INVESTIGATION, "criterion:%s" % cid if cid in guided else None)
    needs = set((native.get("not_evaluated") or {}).get("needs_full_audit") or [])
    for _i, r in results:
        if r["result"] == "NOT_EVALUATED":
            cid = r["criterion_id"]
            add("criterion:%s" % cid, "criteria.items.%s" % cid,
                "NEEDS_FULL_AUDIT" if cid in needs else "NOT_EVALUATED", NEEDS_INVESTIGATION)
    sections = report.get("audit_sections") or {}
    for ref in _incomplete_areas(report):
        name = ref.split(".", 1)[1]
        add("area:%s" % name, ref, "AREA_%s" % (sections[name].get("collection_status")
                                                 or "NOT_RECORDED"), NEEDS_INVESTIGATION)
    for i in limitation_indexes(report):
        add("limitation:%d" % i, "evidence_limitations.items.%d" % i, "EVIDENCE_LIMITATION",
            NEEDS_INVESTIGATION)
    kb = kb_guidance.knowledge()
    for key in order:
        items[key]["guidance"] = _guidance(report, registry, kb, items[key])
        items[key].update(_support(report, kb, items[key]))
    return {"count": len(order), "order": order, "items": items,
            "categories": _attention(report, items, order)}


def _limitation_refs(report, sections):
    """The evidence limitations of the named sections, by reference, in report order."""
    items = (report.get("evidence_limitations") or {}).get("items") or []
    return ["evidence_limitations.items.%d" % i for i in limitation_indexes(report)
            if items[i].get("section") in sections]


def _outcome(report, item):
    """The structured acquisition outcome of an evidence limitation, from the bound manifest:
    the reason a collector wrote is shown as recorded and never parsed (R1.5-P)."""
    if item.get("status") == "NOT_REPORTED":
        return "NOT_REPORTED"
    manifest = report.get("evidence_limits") or {}
    for s in manifest.get("limitations") or []:
        if s.get("domain") == item.get("section") and s.get("source") == item.get("source"):
            return s.get("access_outcome")
    return None


def _guidance(report, registry, kb, item):
    """The guidance of one work-list item (report UX contract s4, s8): composed once, from
    the knowledge base; values observed on the host are referenced, never copied."""
    kind, ref = item["kind"], item["subject_ref"]
    full_audit = _ident(report).get("run_mode") == "FULL_AUDIT"
    if ref.startswith("criteria.items."):
        cid = ref[len("criteria.items."):]
        index = None
        for i, r in enumerate(_native(report).get("results") or []):
            if r.get("criterion_id") == cid:
                index = i
        result_ref = "native_results.results.%d" % index
        row = _native(report)["results"][index] if index is not None else {}
        record = dict((c["criterion_id"], c) for c in registry.get("criteria") or []).get(cid) \
            or {}
        return kb_guidance.compose(
            kb, kind, criterion=cid, full_audit_run=full_audit,
            catalog_guidance=record.get("remediation_guidance"),
            reasoning_ref="%s.reason" % result_ref if index is not None else None,
            uncertain=_limitation_refs(report, kb_guidance.criterion_sections(kb, cid)),
            host_values=["%s.observations.%d" % (result_ref, j)
                         for j in range(len(row.get("observations") or []))])
    if ref.startswith("audit_sections."):
        name = ref.split(".", 1)[1]
        refs = _limitation_refs(report, [name])
        reason = (report.get("audit_sections") or {}).get(name, {}).get("reason")
        return kb_guidance.compose(
            kb, kind, section=name, full_audit_run=full_audit,
            reasoning_ref="%s.reason" % ref if reason else None, uncertain=refs,
            host_values=["%s.source" % r for r in refs if resolve(report, r).get("source")])
    if ref.startswith("evidence_limitations.items."):
        limitation = resolve(report, ref)
        return kb_guidance.compose(
            kb, kind, section=limitation.get("section"),
            outcome=_outcome(report, limitation), full_audit_run=full_audit,
            reasoning_ref="%s.reason" % ref if limitation.get("reason") else None,
            uncertain=[ref],
            host_values=["%s.source" % ref] if limitation.get("source") else [])
    if ref.startswith("baseline_comparison.changes."):
        return kb_guidance.compose(kb, kind, section=_changed_area(report, ref),
                                   full_audit_run=full_audit)
    return kb_guidance.compose(kb, kind, full_audit_run=full_audit)


def _changed_area(report, ref):
    """The audited area of a baseline change: mounts for the tracked part mounts.declared."""
    return ("%s" % resolve(report, ref).get("section")).split(".", 1)[0]


def _support(report, kb, item):
    """What an item rests on, and what its result leaves open, both by reference: the audited
    sections read, and the limitations the criterion's own result carries."""
    ref, held = item["subject_ref"], report.get("audit_sections") or {}
    names, beyond = [], []
    if ref.startswith("criteria.items."):
        cid = ref[len("criteria.items."):]
        names = kb_guidance.criterion_sections(kb, cid)
        for i, r in enumerate(_native(report).get("results") or []):
            if r.get("criterion_id") == cid:
                beyond = ["native_results.results.%d.limitations.%d" % (i, j)
                          for j in range(len(r.get("limitations") or []))]
    elif ref.startswith("audit_sections."):
        names = [ref.split(".", 1)[1]]
    elif ref.startswith("evidence_limitations.items."):
        names = [resolve(report, ref).get("section")]
    elif ref.startswith("baseline_comparison.changes."):
        names = [_changed_area(report, ref)]
    return {"support_refs": ["audit_sections.%s" % n for n in names if n in held],
            "beyond_refs": beyond}


def guidance_commands(work):
    """The investigation commands the work list names, each once, with what it shows."""
    return {"commands": kb_guidance.commands_used(
        kb_guidance.knowledge(), [work["items"][k] for k in work["order"]])}


PRIORITY_KINDS = ("EVIDENCE_DOES_NOT_VERIFY", "EVALUATION_DOES_NOT_VERIFY", "FAIL",
                  "BASELINE_CHANGE", "MANUAL_REVIEW")


def priorities(work):
    """Page 1: the work-list items management sees first, by reference, in work-list order."""
    return {"items": ["worklist.items.%s" % key for key in work["order"]
                      if work["items"][key]["kind"] in PRIORITY_KINDS]}


def _network(report):
    """Which recorded addresses the report shows: loopback is host-internal and left out, and
    temporary IPv6 addresses stay apart from stable ones (they rotate by design)."""
    base = "inventory.subdomains.network.data"
    data = (((report.get("inventory") or {}).get("subdomains") or {}).get("network")
            or {}).get("data") or {}

    def pick(key, keep):
        return ["%s.%s.%d" % (base, key, i) for i, x in enumerate(data.get(key) or []) if keep(x)]
    return {"interfaces": pick("interfaces", lambda i: not i["loopback"]),
            "ipv4": pick("ipv4", lambda a: not a["loopback"]),
            "ipv6_stable": pick("ipv6_stable",
                                lambda a: a["classification"] != inventory_model.IPV6_LOOPBACK),
            "ipv6_volatile": pick("ipv6_volatile", lambda a: True)}


def evidence(report):
    """Page 7: where the evidence is. The v1 blocks keep their content; this orders them and
    selects what is shown."""
    return {"areas": ["audit_sections.%s" % n for n in areas_order(report)],
            "network": _network(report),
            "refs": {"identity": "identity_evidence", "inventory": "inventory",
                     "collection_summary": "collection_summary",
                     "evidence_limits": "evidence_limits", "provenance": "provenance"}}


def help_refs(report, crit):
    """Page 8: which Knowledge Centre article explains which block or item; the text is in
    the help source, never in the model."""
    items = dict(knowledge.BLOCK_ARTICLES)
    for cid, item in sorted(crit["items"].items()):
        items["criteria.items.%s" % cid] = item["help_ref"]
    return {"articles": [a for a, _title, _text in knowledge.ARTICLES], "items": items}


TECHNICAL_TAIL = ("limitations",)
# The inventory's detailed sections, shown on the Host Profile page behind its summary.
PROFILE_DETAIL = ("platform", "compute-and-memory", "storage", "network", "software", "time",
                  "collection-completeness")

# Reading levels (RUX-09): one model, one HTML; a level selects what is shown and printed.
MANAGEMENT, ADMINISTRATOR, AUDITOR = "MANAGEMENT", "ADMINISTRATOR", "AUDITOR"
LEVELS = (MANAGEMENT, ADMINISTRATOR, AUDITOR)
_ALL = list(LEVELS)
_WORKING = [ADMINISTRATOR, AUDITOR]
PAGE_LEVELS = {"overview": _ALL, "host-profile": _WORKING,
               "security-assessment": _ALL,
               "audit-visibility": _WORKING,
               "baseline-changes": _ALL, "frameworks": [AUDITOR],
               "administrator": _WORKING, "technical-evidence": [AUDITOR],
               "knowledge-centre": _WORKING}
# Sections of a page that fewer levels read than the page itself (owner, 2026-12-22): management
# gets scope, limits, results, changes and next steps. A level is presentation, never access
# control: every section is in the file at every level.
SECTION_LEVELS = {"run-summary": _WORKING, "report": _WORKING, "target": _WORKING,
                  "native-criteria": _WORKING, "baseline-coverage": _WORKING, "max-password-age": _WORKING}
# Which parts of a guidance card each level reads: management the decision, the others all.
GUIDANCE_LEVELS = {"observation": _ALL, "since": _ALL, "expected": _ALL, "evidence": _WORKING,
                   "problem": _ALL, "reasoning": _ALL, "uncertain": _ALL,
                   "related": [ADMINISTRATOR, AUDITOR],
                   "investigation": [ADMINISTRATOR, AUDITOR],
                   "action_prerequisites": [ADMINISTRATOR, AUDITOR],
                   "verification": [ADMINISTRATOR, AUDITOR],
                   "limits_impact": _ALL, "suggested_role": _ALL, "verify_next": _ALL}


def pages(report, packs=()):
    """The pages and their sections, in reading order. Every format renders exactly these, in
    this order, so the JSON, Markdown and HTML of one report carry the same sections. A section
    is listed only when the report has something for it to show or to say is missing. Headings
    are the renderers' wording (layout.py); an audited area's heading is its section's title."""
    def part(sid, fold=False):
        out = {"id": sid}
        if fold:
            out["fold"] = True
        if sid in SECTION_LEVELS:
            out["levels"] = list(SECTION_LEVELS[sid])
        return out

    plan = {
        "overview": ([part("at-a-glance"), part("attention"), part("priorities"),
                      part("next-steps"), part("coverage"), part("verification-scope"),
                      part("run-summary")]
                     + ([part("assessment")] if report.get("assessment") else [])
                     + [part("report"), part("target")]),
        "host-profile": ([part("host-profile")]
                         + [part(sid, fold=True) for sid in PROFILE_DETAIL]),
        "security-assessment": ([part("results-by-area"), part("native-criteria")]
                                + ([part("max-password-age", fold=True)]
                                   if report.get("password_max_age") else [])),
        "audit-visibility": [part("audit-subsystem"), part("recording"),
                             part("incomplete-areas"),
                             part("evidence-limitations")],
        "baseline-changes": [part("baseline-comparison"), part("run-comparison"),
                             part("history"), part("baseline-coverage", fold=True)],
        "frameworks": ([part("framework-views")]
                       + [{"id": "pack-%s" % p["framework"].lower(),
                           "title_ref": "frameworks.packs.%d.name" % i}
                          for i, p in enumerate(packs)]
                       + ([part("framework-overlap"), part("framework-gaps")] if packs else [])),
        "administrator": [part("worklist")],
        "technical-evidence": ([part("evidence"), part("audit-sections")]
                               + [{"id": "section-%s" % name,
                                   "title_ref": "audit_sections.%s.title" % name, "fold": True}
                                  for name in areas_order(report)]
                               + [part(sid) for sid in TECHNICAL_TAIL]),
        "knowledge-centre": [part("kc-%s" % aid) for aid, _title, _text in knowledge.ARTICLES],
    }
    return {"model_version": MODEL_VERSION,
            "levels": list(LEVELS),
            "guidance_levels": dict((k, list(v)) for k, v in GUIDANCE_LEVELS.items()),
            "order": [{"id": pid, "number": i + 1, "title": title, "sections": plan[pid],
                       "levels": list(PAGE_LEVELS[pid])}
                      for i, (pid, title) in enumerate(PAGES)]}


# --- Host Profile (report UX contract s3): the inventory, by reference, each with its source --

_INV = "inventory.subdomains"


def _sub(report, name):
    return (((report.get("inventory") or {}).get("subdomains") or {}).get(name)) or {}


def _item(report, item, subdomain, ref):
    """One profile item: the value by reference (None when the inventory holds none), and the
    method and collection status of the subdomain that observed it."""
    base = "%s.%s" % (_INV, subdomain)
    sub = _sub(report, subdomain)
    return {"item": item,
            "ref": ref,
            "source_ref": "%s.method" % base if "method" in sub else None,
            "status_ref": "%s.collection_status" % base if "collection_status" in sub else None}


def _field(report, item, subdomain, key):
    data = _sub(report, subdomain).get("data")
    ref = ("%s.%s.data.%s" % (_INV, subdomain, key)
           if isinstance(data, dict) and data.get(key) is not None else None)
    return _item(report, item, subdomain, ref)


def _each(report, item, subdomain, key, keep=lambda x: True):
    data = _sub(report, subdomain).get("data")
    values = data.get(key) if isinstance(data, dict) else None
    refs = ["%s.%s.data.%s.%d" % (_INV, subdomain, key, i)
            for i, x in enumerate(values or []) if keep(x)]
    return [_item(report, item, subdomain, r) for r in refs] or [_item(report, item, subdomain,
                                                                      None)]


def host_profile(report):
    """Page 2: the full server details from today's inventory (no new collection). Each item
    refers to its value and to the method that observed it; a value the inventory does not
    hold is a None reference, shown as not recorded, never as an empty success."""
    net = evidence(report)["network"]

    def shown(item, key):
        refs = net.get(key) or []
        return ([_item(report, item, "network", r) for r in refs]
                or [_item(report, item, "network", None)])
    root = (lambda x: isinstance(x, dict) and x.get("mount_point") == "/")
    return {"categories": [
        {"category": "SYSTEM", "items": [
            _field(report, "OPERATING_SYSTEM", "platform", "pretty_name"),
            _field(report, "KERNEL", "platform", "kernel_release"),
            _field(report, "ARCHITECTURE", "platform", "architecture"),
            _field(report, "INIT_SYSTEM", "platform", "init_system")]},
        {"category": "PROCESSOR_AND_MEMORY", "items": [
            _field(report, "PROCESSOR", "compute", "cpu_model"),
            _field(report, "LOGICAL_CPUS", "compute", "logical_cpus"),
            _field(report, "MEMORY", "memory", "total_bytes")]},
        {"category": "VIRTUALIZATION", "items": [
            _field(report, "VIRTUALIZED", "machine", "virtualized"),
            _field(report, "HYPERVISOR", "machine", "hypervisor")]},
        {"category": "STORAGE", "items": (
            _each(report, "BLOCK_DEVICE", "storage", "devices")
            + _each(report, "ROOT_FILESYSTEM", "storage", "filesystems", root)
            + _each(report, "ROOT_FILESYSTEM_USE", "storage", "utilisation", root))},
        {"category": "NETWORK", "items": (
            shown("INTERFACE", "interfaces") + shown("IPV4_ADDRESS", "ipv4")
            + _each(report, "DEFAULT_GATEWAY", "network", "default_routes")
            + _each(report, "DNS_SERVER", "dns", "servers")
            + [_field(report, "FQDN", "host", "fqdn")])},
        {"category": "SOFTWARE", "items": (
            [_field(report, "PACKAGE_MANAGER", "software", "manager"),
             _field(report, "INSTALLED_PACKAGES", "software", "package_count")]
            + _each(report, "SOURCE_IN_USE", "software", "sources",
                    lambda x: isinstance(x, dict) and x.get("enabled")))},
        {"category": "TIME", "items": [
            _field(report, "TIME_SYNCHRONIZED", "time", "synchronized"),
            _field(report, "TIME_PROVIDER", "time", "provider"),
            _field(report, "NTP_ENABLED", "time", "ntp_enabled"),
            _field(report, "TIMEZONE", "time", "timezone")]}]}


# --- Figure kinds (RUX-12, contract s8 X-03): every number of the model has a kind ----------
# The field class (SCOPE-045) of the block a number sits in; a pattern is "/"-separated, "*"
# is one key or index, "**" any rest. A STATE, OBSERVATION or PROVENANCE number is OBSERVED;
# a DERIVED one (a count the report or evaluation made) is DERIVED; a null where a number
# belongs is UNKNOWN. LAYOUT numbers (page numbers, schema versions of the report itself)
# describe the document, not the host, and are not figures.
LAYOUT = "LAYOUT"
OBSERVED, DERIVED_KIND, UNKNOWN = "OBSERVED", "DERIVED", "UNKNOWN"
FIGURE_RULES = (
    ("posture/**", field_class.DERIVED), ("criteria/**", field_class.DERIVED),
    ("overview/**", field_class.DERIVED),
    ("worklist/**", field_class.DERIVED),
    ("native_results/not_evaluated/**", field_class.DERIVED),
    ("native_results/result_counts/**", field_class.DERIVED),
    ("native_results/finding_counts/**", field_class.DERIVED),
    ("native_results/**", field_class.OBSERVATION),
    ("evidence_limits/**", field_class.DERIVED),
    ("inventory/schema_version", LAYOUT),
    ("inventory/**", field_class.OBSERVATION),
    ("audit_sections/**", field_class.OBSERVATION),
    ("recording/**", field_class.OBSERVATION), ("observations/**", field_class.OBSERVATION),
    ("collection_summary/**", field_class.OBSERVATION),
    ("password_max_age/**", field_class.STATE), ("pam_nullok/**", field_class.STATE),
    ("baseline_comparison/**", field_class.STATE), ("changes/**", field_class.STATE),
    ("run_comparison/host_changes/**", field_class.STATE),
    ("run_comparison/**", field_class.DERIVED), ("history/**", field_class.DERIVED),
    ("identity_evidence/**", field_class.PROVENANCE),
    ("report_schema_version", LAYOUT), ("provenance/**", LAYOUT), ("pages/**", LAYOUT),
    ("personal_data/**", LAYOUT), ("figures/**", LAYOUT), ("host_profile/**", LAYOUT),
    ("guidance_commands/**", LAYOUT), ("evidence/**", LAYOUT), ("help_refs/**", LAYOUT),
    ("scope/**", LAYOUT), ("audit_visibility/**", LAYOUT), ("priorities/**", LAYOUT),
    ("frameworks/packs/*/relationships/**", field_class.DERIVED),
    ("frameworks/counts/**", field_class.DERIVED),
    ("frameworks/**", LAYOUT), ("report/**", LAYOUT), ("target/**", LAYOUT),
    ("assessment/**", LAYOUT), ("evidence_limitations/**", LAYOUT),
    ("nss_scope/**", LAYOUT), ("limitations/**", LAYOUT),
    ("acquisition_authority/**", LAYOUT),
)
KINDS = {field_class.STATE: OBSERVED, field_class.OBSERVATION: OBSERVED,
         field_class.PROVENANCE: OBSERVED, field_class.DERIVED: DERIVED_KIND}


def _matches(pattern, path):
    parts = pattern.split("/")
    for i, p in enumerate(parts):
        if p == "**":
            return True
        if i >= len(path) or (p != "*" and p != "%s" % path[i]):
            return False
    return len(parts) == len(path)


def field_class_of(path):
    """The field class of the number at `path` (a list of keys and indexes), or None."""
    for pattern, cls in FIGURE_RULES:
        if _matches(pattern, path):
            return cls
    return None


def figure_kind(report, dotted):
    """OBSERVED, DERIVED or UNKNOWN for the value at a dotted path; None for a layout number.
    A lookup over the rules the model states (`figures.rules`), not a calculation."""
    path = dotted.split(".")
    try:
        value = resolve(report, dotted)
    except KeyError:
        value = None
    cls = field_class_of(path)
    if cls == LAYOUT:
        return None
    if value is None or isinstance(value, bool):
        return UNKNOWN if value is None else KINDS.get(cls, UNKNOWN)
    return KINDS.get(cls, UNKNOWN)


def figures():
    """The rules that give every number of the model its kind, stated in the model."""
    return {"rules": [{"pattern": p, "class": c, "kind": KINDS.get(c)}
                      for p, c in FIGURE_RULES],
            "unknown": UNKNOWN}


def build(report, registry, packs=(), listing=None):
    """Every v2 block, from the v1 blocks of `report`, the criteria registry, the framework
    packs the reader asked for and the list of installed ones."""
    crit = criteria(report, registry)
    work = worklist(report, registry)
    return {"pages": pages(report, packs),
            "scope": scope(report),
            "posture": posture(report),
            "priorities": priorities(work),
            "criteria": crit,
            "audit_visibility": audit_visibility(report),
            "changes": changes(report),
            "frameworks": frameworks(report, packs, crit, registry, listing),
            "worklist": work,
            "guidance_commands": guidance_commands(work),
            "host_profile": host_profile(report),
            "figures": figures(),
            "evidence": evidence(report),
            "help_refs": help_refs(report, crit)}
