# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The report model as an XLSX workbook of nine sheets, written with no dependency.
# Implements: D-12, OUT-013, OUT-016, SCOPE-063, NORM-034
#
# The workbook formats one finished report model: the object `isedraf report --json` prints. It
# ranks and concludes nothing; a value the model does not hold reads "not in this report". The
# summaries of 05 and 06 show counts of the model, or how many rows one of its lists has. zipfile and xml are not runtime imports (D-84), so the container (stored entries,
# CRC-32) and the SpreadsheetML parts are written here, with fixed times and sorted parts: one
# report gives one sequence of bytes. Every cell is an inline string, so a value that looks
# like a formula stays text; there is no formula, macro, external link or data connection.
# The saved JSON a user converts is untrusted input and is refused by name when it is not a
# report this version reads.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""XLSX: SHEETS says what each sheet holds; to_xlsx(report) writes it; convert(path) reads a
saved JSON report. To show a new model block, add one (title, "block_name") entry to SHEETS."""
import binascii
import os
import re
import stat
import struct

from .. import strictjson
from ..inventory import model as inventory_model
from ..shared.text import recorded, visible
from . import layout, model, sections, views

NOT_HERE = "not in this report"
MAX_INPUT = 32 * 1024 * 1024      # bytes of a saved JSON report
MAX_TEXT = 64 * 1024 * 1024       # characters of one workbook: references can repeat a value
MAX_ROWS = 1048576                # the format's limits: rows, then UTF-16 units and line
MAX_CELL = 32767                  # breaks in one cell
MAX_BREAKS = 253
OLDEST_SCHEMA = 9                 # the first model with the blocks a workbook shows

UNREADABLE = "REPORT_UNREADABLE"
TOO_LARGE = "REPORT_TOO_LARGE"
UNSUPPORTED = "REPORT_SCHEMA_UNSUPPORTED"
MALFORMED = "REPORT_MALFORMED"
DIGEST = "REPORT_DIGEST_MISMATCH"
WORKBOOK_LIMIT = "WORKBOOK_TOO_LARGE"


class Refused(Exception):
    """No workbook is made. reason is one of the names above, or strictjson's."""

    def __init__(self, reason, detail):
        Exception.__init__(self, "%s: %s" % (reason, detail))
        self.reason = reason


# --- how much text one workbook may make ---------------------------------------------------------

class _Counted(dict):
    """The model, counting the text that references bring in.

    One long value costs little in the file and can be named by thousands of references, and each
    place that shows it makes a copy. views.resolve() calls charge() with what a reference names,
    before a copy exists; row() counts what a row holds. Either count past MAX_TEXT is a refusal,
    so no more than that is ever held. The finished cells are counted again (_physical)."""

    def __init__(self, m):
        dict.__init__(self, m)
        self.left = {"references": MAX_TEXT, "rows": MAX_TEXT}

    def charge(self, node):
        held = node.values() if isinstance(node, dict) else node if isinstance(node, list) else (
            node,)
        self.spend("references", max([len(v) for v in held if isinstance(v, str)] or [0]))

    def spend(self, what, size):
        self.left[what] -= size
        if self.left[what] < 0:
            raise _over_limit()


def _over_limit():
    return Refused(WORKBOOK_LIMIT, "more than %d characters of text; use the JSON report"
                   % MAX_TEXT)


_counted = None                   # the model whose rows are being made (tables), else None


# --- reading the model -----------------------------------------------------------------------

def get(m, path):
    try:
        return views.resolve(m, path)
    except KeyError:
        return None


def say(value):
    """One model value as text; no value is said, never guessed."""
    if value is None or value == "":
        return NOT_HERE
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value == [] or value == {}:
        return "none"
    return layout.observation_text(value)


def plain(cell):
    """A cell of the report document (layout.py) as text."""
    if isinstance(cell, list):
        text = "".join(plain(c) if isinstance(c, tuple) else "%s" % (c,) for c in cell)
    elif isinstance(cell, tuple):
        text = "" if cell[0] == "key" else say(cell[1])
    else:
        text = say(cell)
    return NOT_HERE if text == "—" else text


def link(text, target):
    """A cell that leads to the row of a model path, to a sheet, or to a "sheet/section"."""
    return ("link", text, target)


def row(item, **cells):
    """One table row; key is the model path other sheets link to."""
    made = dict(cells, item=item)
    if _counted is not None:
        _counted.spend("rows", sum(
            len(v[1] if isinstance(v, tuple) else v) for v in made.values()
            if isinstance(v, str) or (isinstance(v, tuple) and isinstance(v[1], str))))
    return made


def field(m, label, path, is_status=False):
    value = get(m, path)
    if is_status and value is not None:
        return row(label, status=value)
    return row(label, value=say(value))


def figure(m, label, path, **cells):
    """A number of the model with its kind (RUX-12)."""
    return row(label, value=say(get(m, path)), kind=views.figure_kind(m, path) or "", **cells)


def labelled(pairs):
    return "\n".join("%s: %s" % (label, text) for label, text in pairs if text not in (None, ""))


# --- a block with no table of its own ----------------------------------------------------------

NAME_KEYS = ("item", "name", "mount_point", "address", "criterion_id", "criterion", "section",
             "run_id", "snapshot_id", "id", "family", "path", "title", "native", "framework",
             "entity", "part", "line", "evidence")
STATUS_KEYS = ("status", "result", "collection_status", "relationship", "category", "answer",
               "change", "gap", "state")


def _first(node, keys):
    return next((k for k in keys if isinstance(node.get(k), str)), None)


def _scalar(value):
    return not isinstance(value, (dict, list)) or value in ([], {})


def _value(m, key, value):
    """(words, value); a reference is followed to the one value it names. One that names a whole
    record stays a path: that record has its own rows, and records can refer to each other."""
    if (key == "ref" or key.endswith("_ref")) and isinstance(value, str):
        found = get(m, value)
        if found is not None and _scalar(found):
            value, key = found, key if key == "ref" else key[:-len("_ref")]
    return key.replace("_", " "), value


def _record(m, prefix, node, out):
    name, status = _first(node, NAME_KEYS), _first(node, STATUS_KEYS)
    label = ": ".join(x for x in (prefix, node[name] if name else None) if x) or "record"
    pairs = [_value(m, k, node[k]) for k in sorted(node) if k not in (name, status, "reason")]
    cells = {"value": labelled([(k, say(v)) for k, v in pairs if _scalar(v)])}
    if status:
        cells["status"] = node[status]
    if node.get("reason"):
        cells["detail"] = say(node["reason"])
    out.append(row(label, **cells))
    for key, value in pairs:
        if not _scalar(value):
            _walk(m, "%s / %s" % (label, key), value, out)


def _walk(m, prefix, node, out):
    if isinstance(node, list):
        for value in node:
            if isinstance(value, dict):
                _record(m, prefix, value, out)
            else:
                out.append(row(prefix, value=say(value)))
        return
    for key in sorted(node):
        words, value = _value(m, key, node[key])
        label = "%s / %s" % (prefix, words) if prefix else words
        if not _scalar(value):
            _walk(m, label, value, out)
        elif key in STATUS_KEYS and isinstance(value, str):
            out.append(row(label, status=value))
        else:
            out.append(row(label, value=say(value)))


def block(m, name):
    """The rows of a model block read by name (or by path), whatever its shape."""
    node = get(m, name)
    if node is None:
        return [row(name, value=NOT_HERE, detail="The report has no block of this name.")]
    out = []
    if _scalar(node):
        out.append(row(name, value=say(node)))
    else:
        _walk(m, "", node, out)
    return out


# --- 00_Overview -------------------------------------------------------------------------------

def _contents(m):
    return [row(link(s["name"], s["name"]), detail=s["about"]) for s in SHEETS]


SUMMARY = (
    ("Host", "target.hostname"), ("FQDN", "target.fqdn"), ("Host ID", "target.host_id"),
    ("Operating system", "inventory.subdomains.platform.data.pretty_name"),
    ("Route", "scope.route"), ("Privilege level", "scope.privilege_level", True),
    ("Evidence class", "identity_evidence.state_root_class"),
    ("Evidence collected (UTC)", None),
    ("Collection status", "report.status", True),
    ("Stored evidence", "posture.verification.evidence_state", True),
    ("Displayed evaluation", "posture.verification.evaluation_state", True),
    ("Approved baseline", "baseline_comparison.status", True),
    ("Run", "identity_evidence.snapshot_id"), ("Evaluation", "native_results.evaluation_id"),
    ("Report ID", "report.report_id"), ("Content digest", "report_identity.content_digest"),
    ("Generated (UTC)", "report.generated_at"), ("ISEDRAF version", "report.engine_version"),
    ("Report model version", "report_schema_version"))


def _collected_at(m):
    """When the evidence was collected. created_at of an imported run is the import (D-136), so
    the time its host stated is shown, and said to be that."""
    claimed = get(m, "identity_evidence.import_provenance.collection_finished_claimed")
    return ("%s, as the collected host stated" % claimed if claimed
            else say(get(m, "identity_evidence.created_at")))


def _summary(m):
    out = [field(m, *entry) if entry[1] else row(entry[0], value=_collected_at(m))
           for entry in SUMMARY]
    details = m.get("assessment") or {}
    return out + [row(label, value=say(details[key]))
                  for key, label in layout.ASSESSMENT_LABELS if details.get(key)]


def _figures(m):
    results = "posture.results"
    out = [figure(m, "Criteria in the evaluation", results + ".total"),
           figure(m, "Criteria evaluated", results + ".evaluated"),
           figure(m, "Criteria that need a Full Audit", results + ".needs_full_audit"),
           figure(m, "Findings", "posture.findings.count")]
    for i, x in enumerate(get(m, results + ".by_result") or []):
        out.append(figure(m, "Criteria with this result", "%s.by_result.%d.count" % (results, i),
                          status=x["result"]))
    for i, g in enumerate(get(m, "posture.areas.groups") or []):
        out.append(figure(m, "Collection areas with this status",
                          "posture.areas.groups.%d.count" % i, status=g["status"]))
    out.append(figure(m, "Change rows since the approved baseline", "posture.changes.rows"))
    for i, cat in enumerate(get(m, "worklist.categories") or []):
        words, meaning, _where = layout.ATTENTION.get(cat["category"], (cat["category"], "", None))
        count = cat["count"]
        out.append(figure(m, link(words, "07_Actions"), "worklist.categories.%d.count" % i,
                          detail=meaning if count else "none" if count == 0 else
                          layout.NOT_COUNTED.get(cat["category"], "not counted: not evaluated")))
    return out


def _material(m):
    """What a manager reads first, in the words of the report's first page (D-143)."""
    return [row(plain(label), detail=plain(said)) for label, said in layout.material(m)[2]]


def _priorities(m):
    out = []
    refs = get(m, "priorities.items") or []
    for part in layout.section_blocks(m, "priorities"):
        if part[0] == "table":
            out += [row(link(plain(cells[0]), get(m, ref + ".subject_ref")),
                        status=plain(cells[1]), detail=plain(cells[2]),
                        value="" if plain(cells[3]) == "—" else plain(cells[3]))
                    for ref, cells in zip(refs, part[2])]
        elif not refs:
            out.append(row("Priorities", detail=plain(part[1])))
    return out


def _limits_first(m):
    """What a reader must know before any figure, then every limitation of the model."""
    out = [row("Coverage", detail=layout.coverage_notice(m)),
           row("No score", detail="No score or percentage is computed. NOT_TESTED means not "
                                  "observed, never passed.")]
    if get(m, "scope.unprivileged"):
        out.append(row("No elevated privilege", detail=layout.UNPRIVILEGED_NOTE))
    if get(m, "scope.development_evidence"):
        out.append(row("Development evidence", detail=layout.DEV_NOTE))
    return out + _limitations(m)


def _limitations(m):
    items = m.get("limitations")
    if not items:
        return [row("Limitations", value=NOT_HERE)]
    return [row("Limitation %d" % (i + 1), detail=say(text)) for i, text in enumerate(items)]


# --- 01_Host_Profile ---------------------------------------------------------------------------

def _profile(m):
    out, category = [], ""
    for part in layout.section_blocks(m, "host-profile"):
        if part[0] != "table":
            continue
        for name, item, value, kind, source in part[2]:
            category = name or category
            out.append(row("%s: %s" % (category, item), value=plain(value), kind=plain(kind),
                           source=plain(source)))
    return out


def subdomains(*names):
    """Every recorded value of these inventory subdomains, one row each."""
    def rows(m):
        out = []
        for name in names:
            base = "inventory.subdomains.%s" % name
            found = get(m, base)
            if not found:
                out.append(row(name, value=NOT_HERE))
                continue
            cells = {"source": say(found.get("method"))}
            if found.get("collection_status"):
                cells["status"] = found["collection_status"]
            data = found.get("data")
            if not data or not isinstance(data, dict):
                out.append(row(name, value=say(data), detail=say(found.get("reason")), **cells))
                continue
            if found.get("reason"):
                out.append(row(name, detail=say(found["reason"]), **cells))
            for key in sorted(data):
                words = "%s: %s" % (name, key.replace("_", " "))
                many = isinstance(data[key], list) and data[key]
                for i, value in enumerate(data[key] if many else [data[key]]):
                    path = "%s.data.%s%s" % (base, key, ".%d" % i if many else "")
                    label = _first(value, NAME_KEYS) if isinstance(value, dict) else None
                    out.append(row("%s %s" % (words, value[label]) if label else words,
                                   value=say(value), kind=views.figure_kind(m, path) or "",
                                   **cells))
        return out
    return rows


def _other_subdomains(m):
    more = sorted(set(get(m, "inventory.subdomains") or {}) - set(inventory_model.SUBDOMAINS))
    return subdomains(*more)(m) if more else [row("Other inventory", value="none")]


# --- audited areas ------------------------------------------------------------------------------

def areas(*names):
    """The recorded status, reason and facts of these audited areas."""
    def rows(m):
        out = []
        for name in names:
            path = "audit_sections.%s" % name
            s = get(m, path)
            if s is None:
                out.append(row(sections.TITLES.get(name, name), value=NOT_HERE))
                continue
            title = s.get("title") or name
            out.append(row(title, key=path, status=say(s.get("collection_status")),
                           detail=recorded(s.get("reason")) or ""))
            shown = set()
            for label, status, detail in s.get("dimensions") or []:
                shown.add(label)
                out.append(row("%s: %s" % (title, label), status=status, detail=say(detail)))
            out += [row("%s: %s" % (title, label), value=say(value))
                    for label, value in s.get("summary") or [] if label not in shown]
        return out
    return rows


HOST_AREAS = ("inventory", "hostname", "mounts", "time")
LOGIN_AREAS = ("ssh", "pam", "loginpolicy", "authorizedkeys", "sudo")
ACCOUNT_AREAS = ("accounts", "nss")
PLACED = HOST_AREAS + LOGIN_AREAS + ACCOUNT_AREAS + (views.AUDIT_SECTION,)


def _other_areas(m):
    more = [n for n in views.areas_order(m) if n not in PLACED]
    return areas(*more)(m) if more else [row("Other audited areas", value="none")]


# --- 02_Security --------------------------------------------------------------------------------

def _results(m):
    """(evaluated rows, None), or (None, the row that says why there is none)."""
    native = m.get("native_results") or {}
    if native.get("status") == "EVALUATED":
        return native.get("results") or [], None
    why = native.get("reason") or "; ".join(say(p) for p in native.get("problems") or [])
    return None, row("Native criteria", status=say(native.get("status")), value=NOT_HERE,
                     detail=why or "no reason recorded")


def _by_area(m):
    found = get(m, "criteria.areas")
    if not found:
        return [row("Results by area", value=NOT_HERE)]
    return [row(a["area"], value=say(a.get("title")), detail=", ".join(
        "%s %s" % (x["count"], x["result"]) for x in a["by_result"])) for a in found]


def _criterion(m, r, item, **cells):
    entry = get(m, "criteria.items.%s" % r["criterion_id"]) or {}
    return row(item, status=r["result"], severity=r.get("finding_severity") or "",
               code=r.get("reason_code") or "", value=say(entry.get("title")),
               detail=say(r.get("reason")), scope=labelled([
                   ("Expected", entry.get("expected")), ("Scope", r.get("scope")),
                   ("Smallest run that can evaluate it", entry.get("minimum_run"))]), **cells)


def _criterion_link(r):
    return link(r["criterion_id"], "criteria.items.%s" % r["criterion_id"])


def _criteria(m):
    results, missing = _results(m)
    if results is None:
        return [dict(missing, key="native_results")]
    return [_criterion(m, r, "%s v%s" % (r["criterion_id"], r.get("criterion_version")),
                       key="criteria.items.%s" % r["criterion_id"]) for r in results]


def _since(m, criterion_id):
    """What the comparison with an earlier run says of one finding; NOT_HERE without one."""
    ref = views.since_ref(m, criterion_id)
    return layout.since_text(get(m, ref)) if ref else NOT_HERE


def _findings(m):
    results, missing = _results(m)
    if results is None:
        return [missing]
    return [_criterion(m, r, _criterion_link(r), since=_since(m, r["criterion_id"]))
            for r in results if r.get("finding_severity")] \
        or [row("Findings", value="none", detail="The evaluation recorded no finding. That is "
                                                 "not a verdict on the host.")]


def _observations(m):
    results, missing = _results(m)
    if results is None:
        return [missing]
    out = []
    for r in results:
        for what, texts in (
                ("observed", r.get("observations")),
                ("limit of the criterion", r.get("limitations")),
                ("name service (NSS)", layout.nss_lines(m.get("nss_scope"), r["criterion_id"]))):
            out += [row(_criterion_link(r), value=what, detail=say(t)) for t in texts or []]
    return out or [row("Observations", value="none")]


def _login(m):
    name = "PAM nullok (report observation)"
    lines = layout.nullok_lines(m.get("pam_nullok"))
    return areas(*LOGIN_AREAS)(m) + ([row(name, detail=say(t)) for t in lines]
                                     or [row(name, value=NOT_HERE)])


def _password_age(m):
    found = m.get("password_max_age")
    if not found:
        return [row("Maximum password age", value=NOT_HERE)]
    head = row("Maximum password age", status=say(found.get("accounts_section_status")),
               detail=say(found.get("note")))
    return [head] + [row(say(r.get("name")), value=layout.max_age_text(r),
                         detail="uid %s" % say(r.get("uid"))) for r in found.get("rows") or []]


# --- 03_Audit -----------------------------------------------------------------------------------

def _reason(m, node, ref):
    """The reason a node states itself, or the one it refers to; empty when there is none."""
    found = node.get("reason") or (get(m, node[ref]) if node.get(ref) else None) or ""
    return recorded(found) or ""


def _audit_status(m):
    audit = m.get("audit_visibility") or {}
    return [row("Audit subsystem", status=say(audit.get("status")),
                detail=_reason(m, audit, "reason_ref"))]


def level(name):
    """One of the four independent audit levels, with its own status and reason."""
    def rows(m):
        out = []
        for lv in get(m, "audit_visibility.levels") or []:
            if lv["level"] == name:
                found = _reason(m, lv, "ref")
                found = found.get("reason") or "" if isinstance(found, dict) else found
                out.append(row(name, status=lv["status"], detail=found))
        return out or [row(name, value=NOT_HERE)]
    return rows


# --- 04_History_Delta ---------------------------------------------------------------------------

BASELINE = (("Comparison", "baseline_comparison.status", True),
            ("Baseline", "baseline_comparison.baseline_revision"),
            ("Approved from run", "baseline_comparison.approved_snapshot_id"),
            ("Profile", "baseline_comparison.profile.profile_id"),
            ("Applicability", "baseline_comparison.applicability"),
            ("Reason", "baseline_comparison.reason"))


def _baseline(m):
    return [row("How to read it", detail=layout.COMPARISON_FRAMING)] + [
        field(m, *entry) for entry in BASELINE]


def _compared(m):
    out = []
    for entry in get(m, "changes.sections") or []:
        s = get(m, entry["ref"]) or {}
        out.append(row(entry["ref"].split(".", 2)[2], status=say(s.get("result")),
                       category=say(entry.get("category")),
                       value="collection method changed: %s" % say(s.get("method_changed"))))
    for i, r in enumerate(get(m, "baseline_comparison.not_tracked") or []):
        out.append(row(say(r.get("section")), key="baseline_comparison.not_tracked.%d" % i,
                       status=say(r.get("status")), value="not tracked by this baseline",
                       detail=say(r.get("reason"))))
    return out or [row("Compared areas", value=NOT_HERE)]


def _changes(m):
    out = []
    for entry in get(m, "changes.rows") or []:
        r = get(m, entry["ref"]) or {}
        out.append(row(say(r.get("section")), key=entry["ref"], status=say(r.get("primitive")),
                       category=say(entry.get("category")), value=r.get("interpretation") or "",
                       before=r.get("before_state_hash") or "",
                       after=r.get("after_state_hash") or "", detail=r.get("reason") or ""))
    if out:
        return out
    if get(m, "baseline_comparison.status") == "COMPARED":
        return [row("Changes", value="none", detail="No tracked area's recorded state differs "
                                                    "from the approved one.")]
    return [row("Changes", value=NOT_HERE, detail="No comparison was made.")]


def _baseline_coverage(m):
    """Every part of every area: whether a baseline tracks it, and every field left out."""
    found = m.get("baseline_coverage")
    if not found:
        return [row("Baseline coverage", value=NOT_HERE)]
    out = [row("How to read it", detail="%s %s" % (layout.coverage_about(found),
                                                   layout.COVERAGE_FRAMING))]
    out += [row("Fields left out: %s" % kind, detail=why)
            for kind, why in sorted(found["excluded_because"].items())]
    for r in found["rows"]:
        out.append(row(r["part"], status=r["baseline"], category=r["between_runs"],
                       value=labelled([("Compared fields", ", ".join(r["compared_fields"]))]),
                       after=say(r["collected_now"]), detail=labelled(
                           [("Why", r["reason"]), ("Left out", r["left_out"])]
                           + [("Fields left out, %s" % kind, ", ".join(names))
                              for kind, names in sorted(r["excluded_fields"].items())])))
    return out


def _evolution(m):
    """One row for each finding that both runs have: its extent then and now (D-143)."""
    results = get(m, "run_comparison.results") or {}
    if results.get("status") != "COMPARED":
        return [row("Findings in both runs", value=NOT_HERE, detail="No two runs were compared.")]
    out = [row("How to read it", detail=layout.EVOLUTION_FRAMING)]
    for r in results["persistent"]:
        found = r.get("evolution") or {}
        out.append(row(_criterion_link(r), status=found.get("state") or NOT_HERE,
                       category=r["category"], value=found.get("counted") or "",
                       before="" if found.get("before") is None else say(found["before"]),
                       after="" if found.get("after") is None else say(found["after"]),
                       detail=labelled([("Added", ", ".join(found.get("added") or [])),
                                        ("Gone", ", ".join(found.get("removed") or [])),
                                        ("Reason", found.get("reason"))])))
    return out if out[1:] else out + [row("Findings in both runs", value="none")]


# --- 05_Frameworks ------------------------------------------------------------------------------

NOT_ADDED = ("Each count is a separate thing. They are never added together, and none is a "
             "coverage or a score.")


def _count(label, target, value, detail):
    """One line of a summary: a count, what it counts, and a link to the rows it counts."""
    return row(link(label, target), value=say(value), detail=detail)


def _framework_summary(m):
    counts = get(m, "frameworks.counts") or {}
    installed = "Packs on this system that can be used. A refused pack is not counted."
    if get(m, "frameworks.installed_status") == "NOT_LISTED":
        installed = ("This report did not read the list of installed packs: only the packs it "
                     "shows are counted.")
    here = "05_Frameworks/"
    return [row("How to read it", detail=NOT_ADDED)] + [
        _count(label, here + part, counts.get(key), detail) for label, part, key, detail in (
            ("Installed frameworks", "Installed packs", "installed", installed),
            ("Frameworks in this report", "Relationships", "frameworks",
             "The views that were asked for."),
            ("References", "Mappings", "references", "The items these frameworks list here."),
            ("SUPPORTS relations", "Mappings", "supports",
             "Items for which a native criterion or area gives evidence."),
            ("PARTIALLY_SUPPORTS relations", "Mappings", "partially_supports",
             "Items for which it gives evidence of a part only."),
            ("Native criteria with more than one reference", "Overlap",
             "criteria_with_several_references",
             "One criterion that several items rest on; the items are not equivalent."),
            ("Overlap groups", "Overlap", "overlap_groups",
             "Audited areas whose evidence two or more items share."))]


def _packs(m):
    return get(m, "frameworks.packs") or []


def _no_pack(m):
    return [row("Framework packs", status=say(get(m, "frameworks.status")), value=NOT_HERE,
                detail=say(get(m, "frameworks.reason")))]


def _found(m, item):
    """What this run found for one item: each native result and each area's own status."""
    out = []
    for c in item["criteria"]:
        ref = c["ref"] and get(m, c["ref"] + ".result_ref")
        out.append("%s %s" % (c["criterion"].split(":", 1)[1],
                              get(m, ref + ".result") if ref else "NOT_EVALUATED"))
    for a in item["areas"]:
        area = get(m, a["ref"]) if a["ref"] else {}
        out.append("%s %s" % (area.get("title") or a["area"].split(":", 1)[1],
                              area.get("collection_status") or "NOT_TESTED"))
    return " · ".join(out) or "nothing: no native evidence bears on it"


def _mappings(m):
    """Every item of every pack. A pack of references alone has a rationale of ISEDRAF's own
    and no text on scope; what a pack does not state is said."""
    out = []
    for pack in _packs(m):
        for item in pack["items"]:
            out.append(row(
                "%s %s" % (pack["framework"], item["item"]), status=item["relationship"],
                value=item.get("host_scope") or labelled((
                    ("Technical rationale", item.get("rationale")),
                    ("Confidence", item.get("confidence_note")),
                    ("Review", item.get("review_status")))) or NOT_HERE,
                detail=_found(m, item), missing=say(item.get("not_covered")),
                outside=say(item.get("out_of_host_scope"))))
    return out or _no_pack(m)


def _relationships(m):
    return [row("%s %s" % (pack["name"], pack["version"]), status=r["relationship"],
                value="%s item(s)" % r["count"], detail="What the pack can show; not a coverage "
                                                        "and not a score.")
            for pack in _packs(m) for r in pack["relationships"]] or _no_pack(m)


def _pack_sources(m):
    out = []
    for pack in _packs(m):
        for key in ("source", "source_url", "scope", "out_of_scope", "mapping_version",
                    "mapping_date", "digest"):
            out.append(row("%s: %s" % (pack["name"], key.replace("_", " ")),
                           value=say(pack.get(key))))
        out += [row("%s: %s" % (pack["name"], key.replace("_", " ")), value=say(pack[key]))
                for key in ("kind", "review_status", "rights") if pack.get(key)]
        out += [row("%s: rights" % pack["name"], detail=say(t)) for t in pack["notice"]]
    if out and get(m, "frameworks.notice"):
        out.append(row("Notice", detail=say(get(m, "frameworks.notice"))))
    return out or _no_pack(m)


# --- 06_GAP_Analysis ----------------------------------------------------------------------------

def _gap_summary(m):
    areas = get(m, "audit_visibility.incomplete_areas") if m.get("audit_sections") else None
    work = m.get("worklist") or {}
    look = [k for k in work["order"] if work["items"][k]["validity"] == views.NEEDS_INVESTIGATION
            ] if work.get("order") is not None else None
    here = "06_GAP_Analysis/"
    note = NOT_ADDED + " One cause can be in more than one line."
    return [row("How to read it", detail=note)] + [
        _count("Items without native evidence", here + "Items not established",
               get(m, "frameworks.counts.no_native_evidence"),
               "Framework items on which no native criterion or area bears."),
        _count("Partial relations", "05_Frameworks/Mappings",
               get(m, "frameworks.counts.partially_supports"),
               "Framework items with PARTIALLY_SUPPORTS: the evidence covers a part only."),
        _count("Evidence limitations", here + "Evidence limitations",
               get(m, "posture.completeness.evidence_limitations"),
               "Sources that were absent or not read completely."),
        _count("Areas not collected", here + "Areas not collected",
               None if areas is None else len(areas),
               "Audited areas that are not COLLECTED, a partial one included."),
        _count("Items to look into", "07_Actions/Work list", None if look is None else len(look),
               "Work-list items with the validity NEEDS_INVESTIGATION.")]


def _gap_areas(m):
    if not m.get("audit_sections"):
        return [row("Audited areas", value=NOT_HERE)]
    out = []
    for ref in get(m, "audit_visibility.incomplete_areas") or []:
        s = get(m, ref) or {}
        out.append(row(link(s.get("title") or ref, ref), status=say(s.get("collection_status")),
                       detail=say(recorded(s.get("reason"))),
                       impact="Facts that were not observed are not established as absent."))
    return out or [row("Audited areas", value="none", detail="Every audited area was collected.")]


def _gap_criteria(m):
    results, missing = _results(m)
    if results is None:
        return [missing]
    out = [_criterion_link(r) for r in results if r["result"] == "NOT_EVALUATED"]
    needs = set(get(m, "audit_visibility.needs_full_audit") or [])
    return [row(link(layout.subject(m, ref), ref), status="NOT_EVALUATED",
                detail=say(get(m, get(m, ref + ".result_ref") + ".reason")),
                impact=("Needs a Full Audit. " if ref in needs else "")
                + "Neither passed nor failed.") for _kind, _text, ref in out] or [
        row("Criteria not evaluated", value="none")]


def _gap_inventory(m):
    out = [row(say(r.get("subdomain")), status=say(r.get("collection_status")),
               value=say(r.get("method")), detail=say(r.get("reason")))
           for r in m.get("collection_summary") or []
           if r.get("collection_status") != "COLLECTED"]
    return out or [row("Inventory", value="none" if m.get("collection_summary") else NOT_HERE)]


def _gap_evidence(m):
    limits = m.get("evidence_limitations") or {}
    out = [row("How to read it", detail=say(limits.get("note")))]
    for i in views.limitation_indexes(m):
        item = limits["items"][i]
        out.append(row(say(item.get("section")), key="evidence_limitations.items.%d" % i,
                       status=say(item.get("status")), value=say(item.get("source")),
                       detail=say(item.get("reason")), impact=" ".join(item.get("impact") or [])))
    return out + [row(name, value="collected, without a record of each source read")
                  for name in views.collected_without_coverage(m)]


def _gap_frameworks(m):
    if not _packs(m):
        return _no_pack(m)
    out = []
    for pack in _packs(m):
        for item in pack["items"]:
            if item.get("not_covered"):
                out.append(row("%s %s" % (pack["framework"], item["item"]),
                               status=item["relationship"], value=item["not_covered"],
                               impact="Outside the host: %s" % say(item.get("out_of_host_scope"))))
    return out or [row("Framework items", value="none")]


# --- 07_Actions ---------------------------------------------------------------------------------

def _worklist(m):
    work = m.get("worklist") or {}
    if not work.get("order"):
        return [row("Work list", value="none" if work else NOT_HERE,
                    detail="No item in this report needs the administrator." if work else "")]
    labels = dict(layout.GUIDANCE_LABELS)
    category = {}
    for cat in work.get("categories") or []:
        for ref in cat["item_refs"]:
            category[ref] = layout.ATTENTION.get(cat["category"], (cat["category"],))[0]
    out = []
    for name in work["order"]:
        item = work["items"][name]
        found = dict((label, plain(value)) for _part, label, value in layout.card_rows(m, item))

        def some(*labels):
            return labelled([(label, found.get(label)) for label in labels])
        out.append(row(
            link(layout.subject(m, item["subject_ref"]), item["subject_ref"]),
            category=category.get("worklist.items.%s" % name, ""),
            status=item["kind"], validity=item["validity"],
            value=found.get("Why it matters") or found.get("Guidance") or NOT_HERE,
            detail=some(*(labels[part] for part in (
                "observation", "since", "expected", "evidence", "reasoning", "supports",
                "uncertain"))),
            investigation=some("Related file or service", "Investigation (read-only)",
                               "Host values (as recorded, never part of a command)"),
            next=some("Suggested next step and prerequisites", "How to verify afterwards",
                      "Limits and operational impact"),
            role=found.get("Suggested role (advisory)") or ""))
    return out


def _next_steps(m):
    out = []
    for part in layout.section_blocks(m, "next-steps"):
        for spans in part[1] if part[0] == "list" else [part[1]]:
            out.append(row("Recommendation", value=plain(spans)))
    return out


def _commands(m):
    known = get(m, "guidance_commands.commands")
    if not known:
        return [row("Commands", value="none" if known == {} else NOT_HERE)]
    return [row(say(c.get("command")), value=say(c.get("explains")), role=say(c.get("privilege")))
            for _cid, c in sorted(known.items())]


# --- 08_Evidence --------------------------------------------------------------------------------

def _index(m):
    out = []
    for name in views.areas_order(m):
        ref = "audit_sections.%s" % name
        s = get(m, ref)
        bound = s.get("evidence_ref") or {}
        out.append(row(link(s.get("title") or name, ref), status=say(s.get("collection_status")),
                       value=say(bound.get("digest")), source=say(bound.get("path"))))
    return out or [row("Audited areas", value=NOT_HERE)]


IDENTITY = (("Run", "snapshot_id"), ("Manifest hash", "manifest_hash"),
            ("State hash", "state_hash"), ("Ledger sequence", "ledger_sequence"),
            ("Ledger record hash", "ledger_record_hash"), ("Run ID", "run_id"),
            ("Run mode", "run_mode"), ("Run created (UTC)", "created_at"),
            ("Collection status", "collection_status", True), ("Reason", "reason"),
            ("Evidence store", "evidence_root"), ("Interpreter", "interpreter"))
ARTIFACT = (("Inventory collection", "collection_id"), ("Inventory digest", "artifact_digest"),
            ("Inventory collected (UTC)", "collected_at"))


def _identity(m):
    out = [field(m, e[0], "identity_evidence.%s" % e[1], *e[2:]) for e in IDENTITY]
    out += [field(m, label, "inventory.%s" % key) for label, key in ARTIFACT]
    if "acquisition_authority" in m:
        out.append(field(m, "Acquisition authority", "acquisition_authority"))
    return out


def _verified(m):
    out = [row("Verification", key="identity_evidence.verification",
               status=say(get(m, "posture.verification.evidence_state")))]
    out += [row("Verification problem", detail=say(p))
            for p in get(m, "identity_evidence.verification.problems") or []]
    for part in layout.section_blocks(m, "verification-scope"):
        if part[0] == "table":
            out += [row(plain(check), status=plain(result), value=plain(covers),
                        detail=plain(limit)) for check, result, covers, limit in part[2]]
    return out


def _sources(m):
    found = get(m, "evidence_limits.sources")
    if not found:
        return [row("Evidence sources", value=NOT_HERE)]
    return [row("%s: %s" % (say(s.get("domain")), say(s.get("source"))),
                status=say(s.get("status")),
                value=labelled([("Outcome", s.get("access_outcome")),
                                ("Read by", s.get("acquisition_mode")),
                                ("Operation", s.get("operation_id"))]),
                detail=say(s["reason"]) if s.get("reason") else "") for s in found]


def _personal(m):
    """Which fields can hold personal data, as the model states it (OUT-020)."""
    tags = m.get("personal_data") or {}
    where = {}
    for f in tags.get("fields") or []:
        where.setdefault(f["class"], []).append(f["path"])
    return [row(name, value=say(text), detail="\n".join(where.get(name) or []) or "no field")
            for name, text in sorted((tags.get("classes") or {}).items())] or [
        row("Personal data", value=NOT_HERE)]


# Model blocks the sheets show or that only describe the report document itself.
KNOWN = frozenset((
    "report_schema_version", "report", "assessment", "target", "identity_evidence", "inventory",
    "collection_summary", "audit_sections", "evidence_limits", "native_results",
    "baseline_comparison", "baseline_coverage", "pam_nullok", "password_max_age", "nss_scope",
    "evidence_limitations", "limitations", "acquisition_authority", "provenance", "pages", "scope", "posture",
    "priorities", "criteria", "audit_visibility", "changes", "frameworks", "worklist",
    "guidance_commands", "host_profile", "figures", "evidence", "help_refs", "personal_data",
    "report_identity"))


def _not_shown(m):
    named = set(part.split(".")[0] for s in SHEETS for _title, part in s["parts"]
                if isinstance(part, str))
    return [row(name, value="in the JSON report, not shown in this workbook")
            for name in sorted(set(m) - KNOWN - named)] or [
        row("Model blocks", value="none", detail="Every block of the model has its sheet.")]


# --- the nine sheets ----------------------------------------------------------------------------
# columns: (row key, heading, width in characters). parts: (section, function of the model), or
# (section, "path of a model block"), which is shown when the report has it and said when not.

def _sheet(name, about, columns, parts):
    return {"name": name, "about": about, "columns": columns, "parts": parts}


SHEETS = (
    _sheet("00_Overview", "Summary, key figures and limitations.",
           (("section", "Section", 18), ("item", "Item", 38), ("value", "Value", 46),
            ("status", "Status", 20), ("kind", "Kind", 12), ("detail", "Explanation", 70)),
           (("Sheets", _contents), ("Summary", _summary), ("What matters first", _material),
            ("At a glance", "overview.lines"),
            ("Key figures", _figures), ("Priorities", _priorities),
            ("Limitations", _limits_first))),
    _sheet("01_Host_Profile", "Operating system, hardware, network and storage, as recorded.",
           (("section", "Section", 20), ("item", "Item", 40), ("value", "Value", 62),
            ("status", "Status", 16), ("kind", "Kind", 12), ("source", "Method", 40),
            ("detail", "Reason", 36)),
           (("Profile", _profile), ("Operating system", subdomains("host", "platform")),
            ("Hardware", subdomains("compute", "memory", "machine")),
            ("Network", subdomains("network", "dns")), ("Storage", subdomains("storage")),
            ("Time", subdomains("time")), ("Software", subdomains("software")),
            ("Other inventory", _other_subdomains),
            ("Audited areas", areas(*HOST_AREAS)))),
    _sheet("02_Security", "Criteria, findings, authentication and accounts.",
           (("section", "Section", 20), ("item", "Item", 34), ("status", "Status", 18),
            ("severity", "Severity", 12), ("value", "Title or value", 42),
            ("detail", "Reason or observation", 58), ("code", "Reason code", 26),
            ("scope", "Expected state and scope", 44), ("since", "Since the earlier run", 44)),
           (("Findings", _findings), ("Results by area", _by_area), ("Criteria", _criteria),
            ("Observations", _observations), ("Authentication", _login),
            ("Accounts", areas(*ACCOUNT_AREAS)), ("Password age", _password_age))),
    _sheet("03_Audit", "Audit configuration, rules, events, health and recording.",
           (("section", "Section", 24), ("item", "Item", 46), ("status", "Status", 18),
            ("value", "Value", 60), ("detail", "Reason", 60)),
           (("Status", _audit_status), ("Configuration", level("DECLARED")),
            ("Rules", level("ACTIVE")), ("Events", level("OBSERVED")),
            ("Health", level("OPERATIONAL_HEALTH")),
            ("Recorded facts", areas(views.AUDIT_SECTION)), ("Recording", "recording"),
            ("Operational observations", "observations"))),
    _sheet("04_History_Delta", "Baseline, previous run and changes.",
           (("section", "Section", 20), ("item", "Item", 32), ("status", "Status", 20),
            ("category", "Change category", 22), ("value", "Value", 46),
            ("before", "Before", 34), ("after", "Now", 34),
            ("detail", "Explanation", 50)),
           (("Baseline", _baseline), ("Changes", _changes), ("Compared areas", _compared),
            ("Finding evolution", _evolution), ("Previous run", "run_comparison"), ("History", "history"),
            ("Baseline coverage", _baseline_coverage))),
    _sheet("05_Frameworks", "Framework items beside what this run found, and where they overlap. "
                            "No item has a result.",
           (("section", "Section", 18), ("item", "Item", 32), ("status", "Relationship", 24),
            ("value", "Meaning for one host", 48), ("detail", "Evidence of this run", 48),
            ("missing", "Not covered", 40), ("outside", "Outside the host", 40)),
           (("Summary", _framework_summary), ("Installed packs", "frameworks.installed"),
            ("Relationships", _relationships), ("Mappings", _mappings),
            ("Overlap", "frameworks.overlap"), ("Sources and rights", _pack_sources))),
    _sheet("06_GAP_Analysis", "Missing coverage and documented gaps. A gap is not a failure.",
           (("section", "Section", 26), ("item", "Item", 40), ("status", "Status", 20),
            ("value", "Source or value", 48), ("detail", "Reason", 54), ("impact", "Impact", 54)),
           (("Summary", _gap_summary), ("Areas not collected", _gap_areas),
            ("Criteria not evaluated", _gap_criteria),
            ("Inventory not collected", _gap_inventory), ("Evidence limitations", _gap_evidence),
            ("Framework gaps", _gap_frameworks), ("Items not established", "frameworks.gaps"))),
    _sheet("07_Actions", "Recommendations and the administrator work list. ISEDRAF changes "
                         "nothing on the host.",
           (("section", "Section", 17), ("item", "Item", 34), ("category", "Category", 22),
            ("status", "Kind", 20), ("validity", "Validity", 20),
            ("value", "Why it matters", 40), ("detail", "What was recorded", 46),
            ("investigation", "Investigation (read-only)", 42), ("next", "Next step", 46),
            ("role", "Suggested role", 18)),
           (("Recommendations", _next_steps), ("Work list", _worklist),
            ("Commands", _commands))),
    _sheet("08_Evidence", "Evidence index, provenance and limitations.",
           (("section", "Section", 20), ("item", "Item", 42), ("status", "Status", 20),
            ("value", "Value or digest", 66), ("source", "Evidence file", 32),
            ("detail", "Explanation", 60)),
           (("Evidence index", _index), ("Verification", _verified),
            ("Run and artifacts", _identity), ("Other audited areas", _other_areas),
            ("Evidence sources", _sources), ("Provenance", "provenance"),
            ("Import", "identity_evidence.import_provenance"), ("Package", "export"),
            ("Limitations", _limitations), ("Personal data", _personal),
            ("Not shown", _not_shown))),
)


# --- text ---------------------------------------------------------------------------------------

# A spreadsheet reads _x000D_ in a string as an escape (ST_Xstring), so a literal one is escaped.
_ESCAPE = re.compile("_(?=x[0-9A-Fa-f]{4}_)")
CONTINUES = " [continues in the next row]"


def xml(text):
    text = _ESCAPE.sub("_x005F_", visible(text))
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _units(text):
    return len(text) + sum(1 for c in text if ord(c) > 0xffff)


def pieces(text):
    """The text as cells: one, or several rows that continue each other when one is too small."""
    if text.count("\n") <= MAX_BREAKS and (len(text) <= MAX_CELL // 2
                                           or _units(text) <= MAX_CELL):
        return [text]
    out, start, units, breaks = [], 0, 0, 0
    for i, c in enumerate(text):
        size = 2 if ord(c) > 0xffff else 1
        if units + size > MAX_CELL - len(CONTINUES) or (c == "\n" and breaks == MAX_BREAKS):
            out.append(text[start:i] + CONTINUES)
            start, units, breaks = i, 0, 0
        units += size
        breaks += c == "\n"
    return out + [text[start:]]


# --- styles -------------------------------------------------------------------------------------
# The colours of the HTML report and no others. One tone per status word on every sheet; the word
# itself is always there, so colour alone never says anything.

INK, MUTED, LINE, SOFT, ACCENT = "1D2330", "4A5264", "D9DDE3", "F4F6F8", "1F3A5A"
TONES = {"good": ("E3F4E8", "17602F"), "partial": ("FFF3D6", "6B4800"),
         "bad": ("FDE2E2", "8A1C1C"), "review": ("E6EEFB", "1F3A5A"),
         "neutral": ("E9ECF2", "39414F")}
STATUS_TONES = {"COLLECTED": "good", "COMPLETE": "good", "PASS": "good", "VERIFIED": "good",
                "PARTIAL": "partial", "ERROR": "bad", "FAIL": "bad", "DOES_NOT_VERIFY": "bad",
                "MANUAL_REVIEW": "review"}


def tone(word):
    return STATUS_TONES.get(word, "neutral")


def _style_table():
    """[(name, (size, bold, underline, colour), fill or None, border)] in a fixed order."""
    out = [("default", (10, 0, 0, INK), None, ""), ("title", (16, 1, 0, ACCENT), None, ""),
           ("identity", (10, 0, 0, MUTED), None, ""), ("about", (10, 0, 0, MUTED), SOFT, ""),
           ("alert", (10, 1, 0, TONES["bad"][1]), TONES["bad"][0], ""),
           ("header", (10, 1, 0, "FFFFFF"), ACCENT, "row"), ("back", (10, 0, 1, ACCENT), None, "")]
    for first in ("", "+"):               # "+": the first row of a section, under a strong line
        border = "first" if first else "row"
        out += [("section" + first, (10, 1, 0, MUTED), SOFT, border),
                ("item" + first, (10, 1, 0, INK), None, border),
                ("link" + first, (10, 1, 1, ACCENT), None, border),
                ("body" + first, (10, 0, 0, INK), None, border)]
        out += [(name + first, (10, 1, 0, TONES[name][1]), TONES[name][0], border)
                for name in sorted(TONES)]
    return out


STYLES = _style_table()
STYLE_IDS = dict((entry[0], i) for i, entry in enumerate(STYLES))
_BORDERS = ("", "row", "first")
_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PACKAGE = "http://schemas.openxmlformats.org/package/2006"


def _edge(side, style, colour):
    return '<%s style="%s"><color rgb="FF%s"/></%s>' % (side, style, colour, side)


def _styles_xml():
    fonts, fills = [], [None, "gray125"]
    for _name, font, fill, _border in STYLES:
        if font not in fonts:
            fonts.append(font)
        if fill not in fills:
            fills.append(fill)
    w = [_HEAD, '<styleSheet xmlns="%s"><fonts count="%d">' % (_MAIN, len(fonts))]
    for size, bold, underline, colour in fonts:
        w.append('<font>%s%s<sz val="%d"/><color rgb="FF%s"/><name val="Calibri"/>'
                 '<family val="2"/></font>' % ("<b/>" if bold else "", "<u/>" if underline else "",
                                               size, colour))
    w.append('</fonts><fills count="%d">' % len(fills))
    for fill in fills:
        if fill in (None, "gray125"):
            w.append('<fill><patternFill patternType="%s"/></fill>' % (fill or "none"))
        else:
            w.append('<fill><patternFill patternType="solid"><fgColor rgb="FF%s"/>'
                     '<bgColor indexed="64"/></patternFill></fill>' % fill)
    w.append('</fills><borders count="%d">' % len(_BORDERS))
    for border in _BORDERS:
        top = {"": "<top/>", "row": _edge("top", "thin", LINE),
               "first": _edge("top", "medium", ACCENT)}[border]
        w.append("<border><left/><right/>%s%s<diagonal/></border>"
                 % (top, _edge("bottom", "thin", LINE) if border else "<bottom/>"))
    w.append('</borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" '
             'borderId="0"/></cellStyleXfs><cellXfs count="%d">' % len(STYLES))
    for name, font, fill, border in STYLES:
        wrap = "" if name in ("default", "title", "identity", "back") else ' wrapText="1"'
        # quotePrefix: the cell stays text when somebody edits it, whatever it begins with.
        w.append('<xf numFmtId="0" fontId="%d" fillId="%d" borderId="%d" xfId="0" '
                 'quotePrefix="1" applyFont="1" applyFill="1" applyBorder="1" '
                 'applyAlignment="1"><alignment vertical="%s"%s/></xf>'
                 % (fonts.index(font), fills.index(fill), _BORDERS.index(border),
                    "center" if name in ("header", "about", "alert") else "top", wrap))
    w.append('</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/>'
             "</cellStyles></styleSheet>")
    return "".join(w)


# --- sheets -------------------------------------------------------------------------------------

HEADER_ROW = 4        # title, identity, notice, then the table's header: frozen and repeated


def _letter(index):
    return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[index]


def tables(m):
    """[(sheet, [row])]: each row holds one value per column of its sheet."""
    global _counted
    m = _counted = _Counted(m)
    try:
        return _tables(m)
    finally:
        _counted = None


def _exported(m, cells):
    """In an exported copy the word VERIFIED is about the original only, on every sheet."""
    if cells.get("status") == views.VERIFIED:
        cells["status"] = plain(layout.integrity(m, views.VERIFIED))
    return cells


def _tables(m):
    out = []
    for sheet in SHEETS:
        known = set(c[0] for c in sheet["columns"]) | {"key"}
        rows = []
        for title, part in sheet["parts"]:
            found = block(m, part) if isinstance(part, str) else part(m)
            for i, cells in enumerate(found):
                if set(cells) - known:
                    raise ValueError("%s has no column %s" % (sheet["name"],
                                                              sorted(set(cells) - known)))
                rows.append(_exported(m, dict(cells, section=title, first=i == 0)))
        out.append((sheet, rows))
    return out


def _physical(sheet, rows, budget):
    """[(row, part number, [text per column])]: a value longer than one cell goes on in the next
    rows, where the section and the item are repeated so that a filter keeps them together."""
    out = []
    names = [c[0] for c in sheet["columns"]]
    for cells in rows:
        parts = []
        for name in names:
            value = cells.get(name)
            value = value[1] if isinstance(value, tuple) else value
            text = visible("" if value is None else value)
            budget[0] -= len(text)
            if budget[0] < 0:
                raise _over_limit()
            parts.append(pieces(text))
        for k in range(max(len(p) for p in parts)):
            out.append((cells, k, [
                p[k] if k < len(p) else p[0] if len(p) == 1 and name in ("section", "item")
                else "" for name, p in zip(names, parts)]))
        if len(out) + HEADER_ROW > MAX_ROWS:
            raise Refused(WORKBOOK_LIMIT, "%s needs more than %d rows; use the JSON report"
                          % (sheet["name"], MAX_ROWS))
    return out


def _cell(ref, style, text):
    if text == "":
        return '<c r="%s" s="%d"/>' % (ref, STYLE_IDS[style])
    return '<c r="%s" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (
        ref, STYLE_IDS[style], xml(text))


def _cell_style(name, text, linked, first):
    if name in ("status", "validity") and text:
        style = tone(text)
    elif linked:
        style = "link"
    else:
        style = name if name in ("section", "item") else "body"
    return style + ("+" if first else "")


def _identity_line(m):
    def value(path):
        found = get(m, path)
        return plain(layout.integrity(m, found)) if found == views.VERIFIED else say(found)
    return " · ".join("%s: %s" % (label, value(path) if path else _collected_at(m))
                      for label, path in (
        ("Host", "target.hostname"), ("Route", "scope.route"),
        ("Evidence collected (UTC)", None),
        ("Stored evidence", "posture.verification.evidence_state"),
        ("Displayed evaluation", "posture.verification.evaluation_state")))


def _sheet_xml(m, sheet, rows, places, number):
    columns = sheet["columns"]
    last = _letter(len(columns) - 1)
    end = HEADER_ROW + len(rows)
    # Everything an alert says; its link leads to a section of the report document.
    alerts = " ".join(" ".join(plain([s for s in spans if s[0] != "link"]).split())
                      for spans in layout.page_alerts(m))
    alerts = pieces(visible(alerts))[0]
    lines = 2 + len(alerts) // 110                # the merged row does not grow by itself
    w = [_HEAD, '<worksheet xmlns="%s"><sheetPr><tabColor rgb="FF%s"/>'
                '<pageSetUpPr fitToPage="1"/></sheetPr><dimension ref="A1:%s%d"/>'
         % (_MAIN, ACCENT, last, end),
         '<sheetViews><sheetView showGridLines="0"%s workbookViewId="0"><pane ySplit="%d" '
         'topLeftCell="A%d" activePane="bottomLeft" state="frozen"/><selection '
         'pane="bottomLeft" activeCell="A%d" sqref="A%d"/></sheetView></sheetViews>'
         % ((' tabSelected="1"' if number == 0 else "", HEADER_ROW) + (HEADER_ROW + 1,) * 3),
         '<sheetFormatPr defaultRowHeight="15"/><cols>']
    w += ['<col min="%d" max="%d" width="%d" customWidth="1"/>' % (i + 1, i + 1, c[2])
          for i, c in enumerate(columns)]
    w.append("</cols><sheetData>")
    links = []
    title = _cell("A1", "title", "%s - %s" % (sheet["name"], layout.TITLE))
    if number:
        title += _cell(last + "1", "back", "Back to %s" % SHEETS[0]["name"])
        links.append((last + "1", SHEETS[0]["name"], 1))
    w.append('<row r="1" ht="24" customHeight="1">%s</row><row r="2">%s</row>'
             % (title, _cell("A2", "identity", pieces(visible(_identity_line(m)))[0])))
    note = "alert" if alerts else "about"
    w.append('<row r="3" ht="%d" customHeight="1">%s</row>' % (min(16 * lines, 400), "".join(
        _cell("%s3" % _letter(i), note, (alerts or sheet["about"]) if i == 0 else "")
        for i in range(len(columns)))))
    w.append('<row r="%d" ht="22" customHeight="1">%s</row>' % (HEADER_ROW, "".join(
        _cell("%s%d" % (_letter(i), HEADER_ROW), "header", c[1]) for i, c in enumerate(columns))))
    for r, (cells, part, texts) in enumerate(rows, HEADER_ROW + 1):
        w.append('<row r="%d">' % r)
        for i, (column, text) in enumerate(zip(columns, texts)):
            value, ref = cells.get(column[0]), "%s%d" % (_letter(i), r)
            linked = isinstance(value, tuple) and value[2] in places
            if linked:
                links.append((ref,) + places[value[2]])
            w.append(_cell(ref, _cell_style(column[0], text, linked, cells["first"] and part == 0),
                           text))
        w.append("</row>")
    w.append('</sheetData><autoFilter ref="A%d:%s%d"/><mergeCells count="1"><mergeCell '
             'ref="A3:%s3"/></mergeCells>' % (HEADER_ROW, last, end, last))
    if links:
        w.append("<hyperlinks>%s</hyperlinks>" % "".join(
            '<hyperlink ref="%s" location="%s"/>' % (ref, xml("'%s'!A%d" % (name, r)))
            for ref, name, r in links))
    w.append('<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.6" header="0.3" '
             'footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" '
             'fitToHeight="0"/><headerFooter><oddFooter>&amp;L%s&amp;C&amp;A&amp;R&amp;P / &amp;N'
             '</oddFooter></headerFooter><ignoredErrors><ignoredError sqref="A1:%s%d" '
             'numberStoredAsText="1"/></ignoredErrors></worksheet>'
             % (xml(layout.TITLE), last, end))
    return "".join(w)


def _workbook_xml(ends):
    w = [_HEAD, '<workbook xmlns="%s" xmlns:r="%s"><bookViews><workbookView xWindow="0" '
                'yWindow="0" windowWidth="28800" windowHeight="15000" activeTab="0"/></bookViews>'
                "<sheets>" % (_MAIN, _REL)]
    w += ['<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (s["name"], i + 1, i + 1)
          for i, s in enumerate(SHEETS)]
    w.append("</sheets><definedNames>")
    for i, s in enumerate(SHEETS):
        w.append('<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">'
                 "'%s'!$A$%d:$%s$%d</definedName>"
                 % (i, s["name"], HEADER_ROW, _letter(len(s["columns"]) - 1), ends[i]))
    for i, s in enumerate(SHEETS):
        w.append('<definedName name="_xlnm.Print_Titles" localSheetId="%d">'
                 "'%s'!$1:$%d</definedName>" % (i, s["name"], HEADER_ROW))
    return "".join(w) + "</definedNames></workbook>"


def _relationships_xml(entries):
    return _HEAD + '<Relationships xmlns="%s/relationships">%s</Relationships>' % (
        _PACKAGE, "".join('<Relationship Id="rId%d" Type="%s" Target="%s"/>' % (i + 1, kind, name)
                          for i, (kind, name) in enumerate(entries)))


def _content_types():
    kind = "application/vnd.openxmlformats-officedocument.spreadsheetml."
    parts = [("/xl/styles.xml", kind + "styles+xml"),
             ("/xl/workbook.xml", kind + "sheet.main+xml")]
    parts += [("/xl/worksheets/sheet%d.xml" % (i + 1), kind + "worksheet+xml")
              for i in range(len(SHEETS))]
    return (_HEAD + '<Types xmlns="%s/content-types"><Default Extension="rels" ContentType='
            '"application/vnd.openxmlformats-package.relationships+xml"/><Default '
            'Extension="xml" ContentType="application/xml"/>%s</Types>'
            % (_PACKAGE, "".join('<Override PartName="%s" ContentType="%s"/>' % p
                                 for p in parts)))


# --- the container ------------------------------------------------------------------------------

_TIME, _DATE = 0, (1 << 5) | 1    # 1980-01-01 00:00, the format's first moment


def container(parts):
    """A ZIP file of stored entries, by name, with fixed times: the same parts, the same bytes."""
    body, index, offset = [], [], 0
    for name in sorted(parts):
        data, raw = parts[name], name.encode("ascii")
        fields = struct.pack("<HHHHHIIIHH", 20, 0, 0, _TIME, _DATE,
                             binascii.crc32(data) & 0xffffffff, len(data), len(data), len(raw), 0)
        body += [b"PK\x03\x04", fields, raw, data]
        index += [b"PK\x01\x02", struct.pack("<H", 20), fields,
                  struct.pack("<HHHII", 0, 0, 0, 0, offset), raw]
        offset += 30 + len(raw) + len(data)
    size = sum(len(x) for x in index)
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(parts), len(parts), size, offset, 0)
    return b"".join(body + index + [end])


def to_xlsx(m):
    """The workbook of one report model, as bytes. Refused when it would not fit the format."""
    budget = [MAX_TEXT]
    pages = [(sheet, _physical(sheet, rows, budget)) for sheet, rows in tables(m)]
    places = dict((s["name"], (s["name"], 1)) for s in SHEETS)
    for sheet, rows in pages:
        for r, (cells, part, _texts) in enumerate(rows, HEADER_ROW + 1):
            if cells.get("key") and part == 0:
                places.setdefault(cells["key"], (sheet["name"], r))
            if cells["first"] and part == 0:        # "sheet/section": where a section starts
                places["%s/%s" % (sheet["name"], cells["section"])] = (sheet["name"], r)
    parts = {"[Content_Types].xml": _content_types(),
             "_rels/.rels": _relationships_xml((
                 (_REL + "/officeDocument", "xl/workbook.xml"),)),
             "xl/_rels/workbook.xml.rels": _relationships_xml(
                 [(_REL + "/worksheet", "worksheets/sheet%d.xml" % (i + 1))
                  for i in range(len(SHEETS))] + [(_REL + "/styles", "styles.xml")]),
             "xl/styles.xml": _styles_xml(),
             "xl/workbook.xml": _workbook_xml([HEADER_ROW + len(rows) for _s, rows in pages])}
    for i, (sheet, rows) in enumerate(pages):
        parts["xl/worksheets/sheet%d.xml" % (i + 1)] = _sheet_xml(m, sheet, rows, places, i)
    return container(dict((name, text.encode("utf-8")) for name, text in parts.items()))


# --- a saved JSON report (untrusted) --------------------------------------------------------------

_NONE = type(None)
SHAPE = dict([(name, dict) for name in (
    "report", "target", "identity_evidence", "inventory", "native_results", "baseline_comparison",
    "evidence_limitations", "provenance", "pages", "scope", "posture", "criteria",
    "audit_visibility", "changes", "frameworks", "worklist", "guidance_commands", "host_profile",
    "evidence", "personal_data", "report_identity")],
    report_schema_version=int, limitations=list, collection_summary=list,
    assessment=(dict, _NONE), audit_sections=(dict, _NONE))


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except (OSError, ValueError) as exc:
        raise Refused(UNREADABLE, "the file cannot be opened: %s"
                      % (getattr(exc, "strerror", None) or exc))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused(UNREADABLE, "not a regular file; save the JSON report to a file first")
        got, size = [], 0
        while size <= MAX_INPUT:
            data = os.read(fd, 1 << 20)
            if not data:
                return b"".join(got)
            got.append(data)
            size += len(data)
    except OSError as exc:
        raise Refused(UNREADABLE, "the file cannot be read: %s" % exc.strerror)
    finally:
        os.close(fd)
    raise Refused(TOO_LARGE, "more than %d bytes" % MAX_INPUT)


def parse(data):
    """The report model in the bytes of a saved JSON report, or Refused."""
    try:
        m = strictjson.loads(data, expect=dict, max_bytes=MAX_INPUT)
        strictjson.require(m, {"report_schema_version": int}, "the file")
        version = m["report_schema_version"]
        if not OLDEST_SCHEMA <= version <= model.REPORT_SCHEMA_VERSION:
            raise Refused(UNSUPPORTED, "report model version %d; this version of ISEDRAF reads %d "
                          "to %d" % (version, OLDEST_SCHEMA, model.REPORT_SCHEMA_VERSION))
        strictjson.require(m, SHAPE, "the report")
    except strictjson.StrictJSONError as exc:
        raise Refused(exc.reason, exc.detail)
    # A damaged or edited file is found here. The digest is no signature: whoever can write the
    # file can also write a matching one.
    if m["report_identity"].get("content_digest") != model.content_digest(m):
        raise Refused(DIGEST, "the content does not match the digest the report states; make the "
                              "JSON report again")
    return m


def convert(path):
    """(report model, workbook bytes) of a saved JSON report, or Refused."""
    m = parse(_read(path))
    try:
        if m["report"]["status"] not in ("COMPLETE", "PARTIAL"):
            raise ValueError("report.status")
        return m, to_xlsx(m)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, ArithmeticError) as exc:
        raise Refused(MALFORMED, "not a report this version can show (%s: %s)"
                      % (type(exc).__name__, ascii(exc)[:80]))


# --- the command line -----------------------------------------------------------------------------

def usage_problem(args, out):
    """(what is wrong, the command to use) for a workbook that cannot be made this way, or None."""
    source = args.from_json is not None
    form = "isedraf report --xlsx" + (" --from-json FILE" if source else "")
    if source and not args.xlsx:
        return "--from-json is only for a workbook", form
    others = [flag for flag in ("json", "html", "csv") if getattr(args, flag)]
    if others:
        return "--xlsx and --%s are two formats; choose one" % others[0], form
    refused = [flag for flag in ("save", "framework", "profile") if getattr(args, flag)]
    if source and refused:
        return ("--%s does not apply to a saved report, which is converted as it is"
                % refused[0], "(umask 077; %s > report.xlsx)" % form)
    if not args.save and out.isatty():
        return ("a workbook is binary and is not written to a terminal",
                "(umask 077; %s > report.xlsx)" % form)
    return None


def send(out, data):
    """The bytes to standard output, after anything already written there as text."""
    out.flush()
    out.buffer.write(data)
    out.buffer.flush()
