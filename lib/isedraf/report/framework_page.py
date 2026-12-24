# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The Frameworks page: installed packs, references, overlap and gaps.
# Implements: D-65, D-112, OUT-013
#
# Blocks for layout.py, in its span vocabulary. Nothing is calculated here: the lists come from
# the `frameworks` block of the model.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Blocks of the Frameworks page that layout.py places."""
from . import framework_relations as relations
from . import frameworks
from .sections import TITLES

NO_ITEM_RESULT = ("A result belongs to the native criterion. It is never the result of a "
                  "framework item.")
GAP_WORDS = {
    frameworks.NO_NATIVE_EVIDENCE: "No native criterion or audited area bears on it.",
    relations.NOT_ESTABLISHED: "Native criteria or areas bear on it, and this run established "
                               "none of them.",
}


def _para(*spans):
    return ("p", list(spans), None)


def _status(value):
    return ("status", value)


def _code(value):
    return ("code", value)


def _joined(parts):
    """Spans of each part, separated by a middle dot."""
    out = []
    for part in parts:
        out += ([" · "] if out else []) + part
    return out


def _native(name):
    """A native criterion as its identifier, an audited area as its title."""
    which, ident = name.split(":", 1)
    return [_code(ident)] if which == "criterion" else [TITLES.get(ident, ident)]


def installed(block):
    """Which packs are installed, which were asked for, and the commands that show a view."""
    status, rows = block["installed_status"], []
    for p in block["installed"]:
        rows.append([[_code(p["framework"])], p["kind"] or "—",
                     "%s, %s" % (p["name"], p["version"]) if p["name"] else "—",
                     p["mapping_version"] or "—", [_status(p["review_status"] or "—")],
                     "in this report" if p["shown"] else
                     "not asked for" if p["status"] == frameworks.VALID else
                     [_status(p["status"]), " ", p["problem"]]])
    out = []
    if status == frameworks.UNREADABLE:
        out.append(_para("The list of installed packs could not be read: %s."
                         % block["installed_problem"].rstrip(".")))
    elif status == frameworks.NOT_LISTED:
        out.append(_para("This report did not read the list of installed packs."))
    elif not rows:
        out.append(_para("Installed packs: none."))
    if rows:
        out.append(("table", ["Pack", "Kind", "Framework", "Mapping version", "Review status",
                              "View"], rows, "results"))
    return out + [_para("Commands, as your normal user: ",
                        *_joined([[_code(c)] for c in block["commands"]]))]


def reference_pack(pack, found):
    """One REFERENCE_ONLY pack; `found(item)` gives the spans of what this run found."""
    rows = [[[_code(r["item"])], [_status(r["relationship"])], found(r), r["rationale"],
             [_status(r["review_status"]), " ", r["confidence_note"]]] for r in pack["items"]]
    rights = pack["rights"]
    return [("table", None, [
        ["Framework", "%s, %s" % (pack["name"], pack["version"])],
        ["Kind", "REFERENCE_ONLY: identifiers and ISEDRAF's own reasoning, nothing of the "
                 "framework's text"],
        ["Source", "%s, %s" % (pack["source"], pack["source_url"])],
        ["References shown", pack["scope"]], ["Out of scope", pack["out_of_scope"]],
        ["Mapping", ["version %s of %s, by ISEDRAF; review status "
                     % (pack["mapping_version"], pack["mapping_date"]),
                     _status(pack["review_status"])]],
        ["Source of the identifiers", rights["provenance"]], ["Terms", rights["terms"]],
        ["Not verified", " ".join(rights["unverified"]) or "nothing recorded"],
        ["Pack digest", [_code(pack["digest"])]]]),
        ("table", ["Reference", "Relationship", "This run found", "Technical rationale",
                   "Review"], rows, "results"),
        _para(NO_ITEM_RESULT)] + [("p", [line], "note") for line in pack["notice"]] + [
            ("p", [frameworks.NOTICE], "note")]


def _references(references):
    """The references by pack: the pack once, then its identifiers."""
    packs = []
    for r in references:
        if r["framework"] not in packs:
            packs.append(r["framework"])
    return _joined([["%s: " % p, ", ".join(r["item"] for r in references
                                           if r["framework"] == p)] for p in packs])


def overlap(block):
    """One native criterion or area to the references of each selected pack."""
    data = block["overlap"]
    out = [_para("Each row starts from ISEDRAF's own criterion or audited area. References in "
                 "one row rest on the same native work; it does not make them equivalent. ",
                 NO_ITEM_RESULT)]
    if not data["rows"]:
        return out + [_para("No item of the selected packs names a native criterion or area.")]
    out.append(("table", ["Native criterion or area", "Evidence read", "References by pack"],
                [[_native(r["native"]),
                  _joined([_native(e) for e in r["evidence"]]) or "not recorded",
                  _references(r["references"])] for r in data["rows"]], "results"))
    if data["shared"]:
        out += [("h3", "References that share the same evidence"),
                ("table", ["Evidence", "Read for", "References by pack"],
                 [[_native(r["evidence"]), _joined([_native(n) for n in r["native"]]),
                   _references(r["references"])] for r in data["shared"]], "results")]
    return out


def gaps(block):
    """The gaps inside the declared scope of each selected pack, and nothing beyond it."""
    out = [_para("Only items the selected packs list. Nothing is said about the rest of a "
                 "framework. A gap is a missing observation, not a failure.")]
    for pack in block["packs"]:
        mine = [g for g in block["gaps"] if g["framework"] == pack["framework"]]
        out.append(("h3", "%s: %s" % (pack["framework"], pack["scope"])))
        if not mine:
            out.append(_para("Each item this pack lists has some native evidence in this run. "
                             "That is not complete coverage of the item."))
            continue
        out.append(("table", ["Gap", "Meaning", "Items"],
                    [[[_status(kind)], words, ", ".join(g["item"] for g in mine
                                                        if g["gap"] == kind)]
                     for kind, words in GAP_WORDS.items()
                     if any(g["gap"] == kind for g in mine)], "results"))
    return out
