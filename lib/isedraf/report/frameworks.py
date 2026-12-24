# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Framework packs: read, check and relate them to one run (D-112).
# Implements: D-65, D-111, D-112
#
# A pack relates the items of one framework to native criteria and audited areas. It is data,
# read only when a report or an explanation asks for it by name. Collection and evaluation
# never read it, so the native report is the same with and without it. What a pack can show
# (the relationship) and what the run found stay apart, and an item without native evidence is
# shown as a gap. No item has a result, a score or a percentage of its own.
#
# Two kinds of pack. CONTENT is the first format: ISEDRAF's own sentence on what an item asks of
# one host, with every gap of a declared scope. REFERENCE_ONLY relates an identifier to native
# criteria and holds nothing of the framework: its fields are a closed list, so a title, a
# requirement or a remediation text has no place to stand, and an item without a native
# criterion or area is refused. A person still reads the rationale: no program can prove who
# wrote a sentence.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Read framework packs and build the frameworks block of the report model."""
import hashlib
import os
import re

from .. import strictjson, summary
from .sections import TITLES

SCHEMA_VERSION = 1
# Installed packs. The directory does not exist while no pack is distributed.
DIRECTORY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "frameworks")

SUPPORTS = "SUPPORTS"
PARTIALLY_SUPPORTS = "PARTIALLY_SUPPORTS"
NO_NATIVE_EVIDENCE = "NO_NATIVE_EVIDENCE"
RELATIONSHIPS = (SUPPORTS, PARTIALLY_SUPPORTS, NO_NATIVE_EVIDENCE)
ORIGINS = ("OPEN_AUTHORITY", "PROVIDER_AUTHORIZED")

CONTENT = "CONTENT"
REFERENCE_ONLY = "REFERENCE_ONLY"
KINDS = (CONTENT, REFERENCE_ONLY)
PROPOSED = "PROPOSED"
REVIEWED = "REVIEWED"
REVIEW_STATES = (PROPOSED, REVIEWED)
NOT_RECORDED = "NOT_RECORDED"            # a content pack that states no review status
# An installed pack is VALID, or REFUSED with the rules it breaks. The list itself is LISTED,
# UNREADABLE, or NOT_LISTED on a route that does not read it.
VALID, REFUSED = "VALID", "REFUSED"
LISTED, UNREADABLE, NOT_LISTED = "LISTED", "UNREADABLE", "NOT_LISTED"

# The owner's words (2026-12-22), shown wherever references appear.
NOTICE = ("Framework identifiers are provided for reference and traceability. Assessment "
          "criteria, technical observations and mapping relationships are independently "
          "authored by ISEDRAF. A reference does not establish compliance, certification, "
          "endorsement or complete coverage. Consult the applicable official publication for "
          "authoritative requirements.")
LIST_COMMAND = "isedraf explain --frameworks"

ALL = "all"
_ID = re.compile(r"^[A-Z0-9]+(-[A-Z0-9]+)*\Z")
_TEXTS = ("framework", "name", "version", "source", "source_url", "mapping_version",
          "mapping_date", "origin", "scope", "out_of_scope")
_ITEM_TEXTS = ("item", "host_scope", "out_of_host_scope")
# REFERENCE_ONLY: the only fields there are. Adding one is a change of what may be distributed.
_REFERENCE_TEXTS = ("framework", "name", "version", "source", "source_url", "mapping_version",
                    "mapping_date", "review_status", "scope", "out_of_scope")
_REFERENCE_FIELDS = frozenset(_REFERENCE_TEXTS + ("schema_version", "kind", "rights", "notice",
                                                  "items"))
_RIGHTS_FIELDS = frozenset(("provenance", "terms", "unverified"))
_REFERENCE_ITEM_TEXTS = ("item", "rationale", "confidence_note", "review_status")
_REFERENCE_ITEM_FIELDS = frozenset(_REFERENCE_ITEM_TEXTS + ("criteria", "areas", "relationship"))
# An identifier: no space, at least one digit. A title does not fit. Greek law letters its cases
# in Greek: 15(2)(θ).
_REFERENCE = re.compile(r"^(?=[^0-9]*[0-9])[A-Za-z0-9][A-Za-z0-9α-ω.()/_-]{0,31}\Z")
_LONGEST = 600                           # characters of one rationale or note


class PackError(Exception):
    """A pack that is missing, unreadable or breaks a rule of the format."""


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _texts(value):
    return isinstance(value, list) and all(_text(v) for v in value)


def kind(pack):
    """The kind of a pack; the first format carries none and is a content pack."""
    return pack.get("kind", CONTENT)


def _native_problems(name, row, criteria):
    """The rules on native criteria and areas that both kinds share; None when neither list
    can be read."""
    native, areas = row.get("criteria"), row.get("areas")
    if not _texts(native) or not _texts(areas):
        return None
    return (["%s: unknown criterion %s" % (name, c) for c in native if c not in criteria]
            + ["%s: unknown area %s" % (name, a) for a in areas if a not in TITLES])


def _reference_problems(pack, criteria):
    """The rules of a REFERENCE_ONLY pack."""
    out = ["%s is missing" % k for k in _REFERENCE_TEXTS if not _text(pack.get(k))]
    out += ["%s is not a field of a reference-only pack" % k
            for k in sorted(set(pack) - _REFERENCE_FIELDS)]
    if pack.get("schema_version") != SCHEMA_VERSION:
        out.append("not of schema %d" % SCHEMA_VERSION)
    if _text(pack.get("framework")) and not _ID.match(pack["framework"]):
        out.append("framework is not an identifier")
    if pack.get("review_status") not in REVIEW_STATES:
        out.append("review_status is not one of %s" % ", ".join(REVIEW_STATES))
    if not pack.get("notice") or not _texts(pack.get("notice")):
        out.append("notice (rights and attribution) is missing")
    rights = pack.get("rights")
    if not isinstance(rights, dict) or set(rights) != _RIGHTS_FIELDS or not (
            _text(rights["provenance"]) and _text(rights["terms"])
            and _texts(rights["unverified"])):
        out.append("rights must hold provenance, terms and unverified, and nothing else")
    items = pack.get("items")
    if not isinstance(items, list) or not items:
        return out + ["no items"]
    seen = set()
    for i, row in enumerate(items):
        if not isinstance(row, dict):
            out.append("item %d is not an object" % i)
            continue
        name = row.get("item") if _text(row.get("item")) else "item %d" % i
        out += ["%s: %s is missing" % (name, k) for k in _REFERENCE_ITEM_TEXTS
                if not _text(row.get(k))]
        out += ["%s: %s is not a field of a reference" % (name, k)
                for k in sorted(set(row) - _REFERENCE_ITEM_FIELDS)]
        out += ["%s: %s is longer than %d characters" % (name, k, _LONGEST)
                for k in ("rationale", "confidence_note")
                if _text(row.get(k)) and len(row[k]) > _LONGEST]
        if _text(row.get("item")) and not _REFERENCE.match(row["item"]):
            out.append("%s: not an identifier" % name)
        if name in seen:
            out.append("%s: listed twice" % name)
        seen.add(name)
        if row.get("review_status") not in REVIEW_STATES:
            out.append("%s: review_status is not one of %s" % (name, ", ".join(REVIEW_STATES)))
        elif pack.get("review_status") == REVIEWED and row["review_status"] != REVIEWED:
            out.append("%s: %s in a pack that says %s" % (name, row["review_status"], REVIEWED))
        found = _native_problems(name, row, criteria)
        if found is None:
            out.append("%s: criteria and areas must be lists" % name)
            continue
        out += found
        if not row["criteria"] and not row["areas"]:
            out.append("%s: no native criterion or area" % name)
        if row.get("relationship") not in (SUPPORTS, PARTIALLY_SUPPORTS):
            out.append("%s: unknown relationship" % name)
    return out


def problems(pack, criteria):
    """Every rule the pack breaks; `criteria` is the set of native criterion ids."""
    if kind(pack) not in KINDS:
        return ["kind is not one of %s" % ", ".join(KINDS)]
    if kind(pack) == REFERENCE_ONLY:
        return _reference_problems(pack, criteria)
    out = ["%s is missing" % k for k in _TEXTS if not _text(pack.get(k))]
    if pack.get("schema_version") != SCHEMA_VERSION:
        out.append("not of schema %d" % SCHEMA_VERSION)
    if _text(pack.get("framework")) and not _ID.match(pack["framework"]):
        out.append("framework is not an identifier")
    if pack.get("origin") not in ORIGINS:
        out.append("origin is not one of %s" % ", ".join(ORIGINS))
    if not pack.get("notice") or not _texts(pack.get("notice")):
        out.append("notice (rights and attribution) is missing")
    if "review_status" in pack and pack["review_status"] not in REVIEW_STATES:
        out.append("review_status is not one of %s" % ", ".join(REVIEW_STATES))
    items = pack.get("items")
    if not isinstance(items, list) or not items:
        return out + ["no items"]
    seen = set()
    for i, row in enumerate(items):
        if not isinstance(row, dict):
            out.append("item %d is not an object" % i)
            continue
        name = row.get("item") if _text(row.get("item")) else "item %d" % i
        out += ["%s: %s is missing" % (name, k) for k in _ITEM_TEXTS if not _text(row.get(k))]
        if name in seen:
            out.append("%s: listed twice" % name)
        seen.add(name)
        found = _native_problems(name, row, criteria)
        if found is None:
            out.append("%s: criteria and areas must be lists" % name)
            continue
        out += found
        native, areas = row["criteria"], row["areas"]
        relationship = row.get("relationship")
        if relationship not in RELATIONSHIPS:
            out.append("%s: unknown relationship" % name)
        elif (relationship == NO_NATIVE_EVIDENCE) == bool(native or areas):
            out.append("%s: the relationship and the native evidence disagree" % name)
        if relationship != SUPPORTS and not _text(row.get("not_covered")):
            out.append("%s: not_covered is missing" % name)
    return out


def load(path, criteria):
    """One pack, with the digest of its bytes; PackError names every broken rule."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        pack = strictjson.loads(raw, expect=dict)
    except (OSError, ValueError) as exc:
        raise PackError("%s: %s" % (path, exc))
    found = problems(pack, criteria)
    if found:
        raise PackError("%s: %s" % (path, "; ".join(found)))
    pack["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    return pack


def installed(directory=None):
    """The identifiers of the installed packs. A directory that is there and cannot be read is
    an error, never "none installed"."""
    try:
        names = os.listdir(directory or DIRECTORY)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise PackError("the installed framework packs could not be listed: %s" % exc)
    return sorted(n[:-len(".json")] for n in names
                  if n.endswith(".json") and _ID.match(n[:-len(".json")]))


def select(wanted, registry, directory=None):
    """The packs named by `wanted`: identifiers separated by commas, or `all`."""
    directory = directory or DIRECTORY
    known = installed(directory)
    if not known:
        raise PackError("no framework pack is installed")
    names = known if wanted == ALL else [n.strip() for n in wanted.split(",")]
    criteria = set(c["criterion_id"] for c in registry["criteria"])
    out = []
    for name in names:
        if name not in known:
            raise PackError("no framework pack %r is installed; installed: %s"
                            % (name, ", ".join(known)))
        pack = load(os.path.join(directory, name + ".json"), criteria)
        if pack["framework"] != name:
            raise PackError("%s.json describes %s" % (name, pack["framework"]))
        if name not in [p["framework"] for p in out]:
            out.append(pack)
    return out


def _header(pack):
    """What identifies one pack, for the list of installed packs."""
    return {"framework": pack["framework"], "status": VALID, "problem": None,
            "kind": kind(pack), "name": pack["name"], "version": pack["version"],
            "mapping_version": pack["mapping_version"], "mapping_date": pack["mapping_date"],
            "review_status": pack.get("review_status", NOT_RECORDED), "scope": pack["scope"],
            "digest": pack["digest"]}


def catalogue(registry, directory=None):
    """{"status", "problem", "packs"}: every installed pack with its kind, version and review
    status. A pack that breaks a rule is listed as REFUSED with the reason; it never stops the
    native report and never disappears."""
    directory = directory or DIRECTORY
    try:
        names = installed(directory)
    except PackError as exc:
        return {"status": UNREADABLE, "problem": str(exc), "packs": []}
    rows = []
    for name in names:
        try:
            rows.append(_header(select(name, registry, directory)[0]))
        except PackError as exc:
            text = str(exc)
            path = os.path.join(directory, name + ".json") + ": "
            row = dict.fromkeys(("kind", "name", "version", "mapping_version", "mapping_date",
                                 "review_status", "scope", "digest"))
            row.update(framework=name, status=REFUSED,
                       problem=text[len(path):] if text.startswith(path) else text)
            rows.append(row)
    return {"status": LISTED, "problem": None, "packs": rows}


def listed(listing, packs):
    """The installed packs for the report, each with whether its view was asked for. A route
    that reads no list still names the packs it shows."""
    shown = [p["framework"] for p in packs]
    rows = [dict(r) for r in (listing or {}).get("packs") or []]
    known = [r["framework"] for r in rows]
    rows += [_header(p) for p in packs if p["framework"] not in known]
    for row in rows:
        row["shown"] = row["framework"] in shown
    return rows


def _row(row, items, sections):
    """One item for the model: criteria and areas by reference, texts as the pack has them."""
    out = {"item": row["item"], "relationship": row["relationship"],
           "criteria": [{"criterion": "criterion:%s" % c,
                         "ref": "criteria.items.%s" % c if c in items else None}
                        for c in row["criteria"]],
           "areas": [{"area": "native-area:%s" % a,
                      "ref": "audit_sections.%s" % a if a in sections else None}
                     for a in row["areas"]]}
    for key in ("host_scope", "not_covered", "out_of_host_scope", "rationale",
                "confidence_note", "review_status"):
        out[key] = row.get(key)
    return out


def view(report, packs, items):
    """The packs beside what this run found. Results and areas are referenced, never copied:
    `items` is criteria.items of the model, and a run without it gives None references."""
    sections = report.get("audit_sections") or {}
    out = []
    for pack in packs:
        rows = [_row(row, items, sections) for row in pack["items"]]
        # A reference-only pack cannot hold an item without native evidence.
        kinds = [r for r in RELATIONSHIPS
                 if kind(pack) == CONTENT or r != NO_NATIVE_EVIDENCE]
        block = dict((k, pack.get(k)) for k in _TEXTS)
        block.update(
            kind=kind(pack), review_status=pack.get("review_status", NOT_RECORDED),
            rights=pack.get("rights"),
            notice=list(pack["notice"]), digest=pack["digest"], items=rows,
            relationships=[{"relationship": r,
                            "count": sum(1 for x in rows if x["relationship"] == r)}
                           for r in kinds])
        out.append(block)
    return out


def item(pack, name):
    """The row `name` of a pack, or None."""
    for row in pack["items"]:
        if row["item"] == name:
            return row
    return None


def explained(pack, row):
    """[(label, text)] for `isedraf explain --framework`."""
    if kind(pack) == REFERENCE_ONLY:
        return [
            ("Framework", "%s %s, reference %s" % (pack["name"], pack["version"], row["item"])),
            ("Source", "%s, %s" % (pack["source"], pack["source_url"])),
            ("Kind", "REFERENCE_ONLY: the identifier and ISEDRAF's own reasoning, nothing of "
             "the framework's text"),
            ("Relationship", row["relationship"]),
            ("Native criteria", ", ".join(row["criteria"]) or "none"),
            ("Audited areas", ", ".join(TITLES[a] for a in row["areas"]) or "none"),
            ("Technical rationale", row["rationale"]),
            ("Confidence", row["confidence_note"]),
            ("Review", row["review_status"]),
            ("Mapping", "version %s of %s, by ISEDRAF; %s"
             % (pack["mapping_version"], pack["mapping_date"], pack["digest"])),
            ("Rights", " ".join(pack["notice"])), ("Notice", NOTICE)]
    return [
        ("Framework", "%s %s, item %s" % (pack["name"], pack["version"], row["item"])),
        ("Source", "%s, %s" % (pack["source"], pack["source_url"])),
        ("Meaning for one host", row["host_scope"]),
        ("What the pack can show", row["relationship"]),
        ("Native criteria", ", ".join(row["criteria"]) or "none"),
        ("Audited areas", ", ".join(TITLES[a] for a in row["areas"]) or "none"),
        ("Not covered", row.get("not_covered") or "nothing recorded"),
        ("Outside the host", row["out_of_host_scope"]),
        ("What this does not establish", "That the item is met, on this host or in the "
         "organization. A result belongs to a native criterion, never to the item."),
        ("Mapping", "version %s of %s, by ISEDRAF; %s"
         % (pack["mapping_version"], pack["mapping_date"], pack["digest"])),
        ("Rights", " ".join(pack["notice"]))]


def listing_lines(listing):
    """`isedraf explain --frameworks`: the installed packs, or why there is none."""
    if listing["status"] != LISTED:
        return summary.wrap("", "%s." % listing["problem"].rstrip("."), 2)
    if not listing["packs"]:
        return (summary.wrap("", "No framework pack is installed. A pack is part of a release "
                             "only after its rights are reviewed. The native criteria and the "
                             "report do not need one.", 0)
                + ["Next: isedraf report"])
    out = ["Installed framework packs"]
    for row in listing["packs"]:
        out.append("")
        if row["status"] != VALID:
            out += summary.wrap("%s  " % row["framework"], "%s: it is not shown anywhere. %s"
                                % (row["status"], row["problem"]), 2)
            continue
        out.append("%s  (%s)" % (row["framework"], row["kind"]))
        out += summary.wrap("  Framework: ", "%s, %s" % (row["name"], row["version"]), 4)
        out += summary.wrap("  Scope: ", row["scope"], 4)
        out += summary.wrap("  Mapping: ", "version %s of %s, review status %s"
                            % (row["mapping_version"], row["mapping_date"],
                               row["review_status"]), 4)
        out.append("  %s" % row["digest"])
    valid = [r["framework"] for r in listing["packs"] if r["status"] == VALID]
    if valid:
        out += ["", "Next:", "  isedraf report --framework %s" % valid[0],
                "  isedraf report --html --framework all --save",
                "  isedraf explain --framework %s ITEM" % valid[0]]
    return out + [""] + summary.wrap("", NOTICE, 0)


def criterion_lines(criterion_id, registry, directory=None):
    """The references of the installed packs that name one criterion, for `isedraf explain`.
    Nothing when no pack is installed: the explanation is then the generated page's text."""
    listing = catalogue(registry, directory)
    if listing["status"] != LISTED:
        return ["", "Framework references"] + summary.wrap("  ", listing["problem"], 2)
    if not listing["packs"]:
        return []
    out, found = ["", "Framework references (installed packs)"], False
    for row in listing["packs"]:
        if row["status"] != VALID:
            out += summary.wrap("  ", "%s: %s, not read" % (row["framework"], row["status"]), 4)
            continue
        pack = select(row["framework"], registry, directory)[0]
        for entry in pack["items"]:
            if criterion_id in entry["criteria"]:
                found = True
                out += summary.wrap("  ", "%s %s: %s (%s, %s)" % (
                    row["framework"], entry["item"], entry["relationship"], row["kind"],
                    entry.get("review_status", row["review_status"])), 4)
    if not found:
        return out + ["  No reference names this criterion."]
    return out + summary.wrap("  ", NOTICE, 2)
