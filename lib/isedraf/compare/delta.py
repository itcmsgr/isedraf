# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: What differs between the STATE of two runs, by entity and field, and in coverage.
# Implements: CMP-021, CMP-030, CMP-031, DELTA-001, DELTA-006, NORM-037
#
# Pure. The state of each part comes from baseline/parts.py, the vocabulary from
# baseline/revision.py. A part is compared only where both runs COLLECTED it with one schema and,
# when the states differ, with one method: otherwise it is NOT_COMPARABLE with a named reason. A
# source read in one run only is evidence gained or lost, and never an entity added or removed.
#
# Entities are paired inside their identity: equal ones first, then the rest in recorded order. A
# STATE ordinal (a rule's position) is compared as order, so one inserted rule is one change and
# not a change of every rule after it. Whatever differs is always reported: when no row explains a
# difference of two states, one ORDER_CHANGED row says so.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The difference of two runs: host state and collection coverage."""
import re

from .. import canonical
from ..baseline import parts
from ..baseline.revision import MODIFIED, NOT_COMPARABLE, REVIEW_REQUIRED, UNCHANGED
from ..status import COLLECTED

ADDED, REMOVED, ORDER_CHANGED = "ADDED", "REMOVED", "ORDER_CHANGED"
GAINED, LOST, CHANGED = "GAINED", "LOST", "CHANGED"

# Why a part is NOT_COMPARABLE.
NOT_COLLECTED_IN_BOTH = "NOT_COLLECTED_IN_BOTH"
EVIDENCE_GAINED = "EVIDENCE_GAINED"
EVIDENCE_LOST = "EVIDENCE_LOST"
SCHEMA_VERSION_CHANGED = "SCHEMA_VERSION_CHANGED"
METHOD_CHANGED = "METHOD_CHANGED"
STATE_NOT_ESTABLISHED = "STATE_NOT_ESTABLISHED"

# --- shown values ----------------------------------------------------------------------------------
# A recorded argument or option can carry a credential. The comparison is made on the recorded
# value; only what is shown is replaced.
WITHHELD = "<not shown>"
SECRET_NAME = r"[A-Za-z0-9_.-]*(?:pass(?:wd|word|phrase)?|secret|token|bindpw|credential|api_?key)"
SECRET_OPTION = re.compile(r"(?i)(?<![A-Za-z0-9_.-])(%s)(\s*=\s*|(?<=[a-z])\s+(?=\S))([^\s,;\"']+)"
                           % SECRET_NAME)
URL_LOGIN = re.compile(r"((?:[A-Za-z][A-Za-z0-9+.-]*:)?//)[^/@\s]+@")
# A path after a name is where a secret is kept, not the secret.
PATHLIKE = re.compile(r"^[!/~]")


def _option(match):
    name, between, value = match.groups()
    if PATHLIKE.match(value) or (between.isspace() and not name.startswith("-")):
        return match.group(0)
    return name + between + WITHHELD


def shown(value):
    """(value as it may be shown, whether something was withheld)."""
    if isinstance(value, str):
        out = URL_LOGIN.sub(lambda m: m.group(1) + WITHHELD + "@", value)
        out = SECRET_OPTION.sub(_option, out)
        return out, out != value
    if isinstance(value, list):
        pairs = [shown(v) for v in value]
        return [p[0] for p in pairs], any(p[1] for p in pairs)
    if isinstance(value, dict):
        pairs = dict((k, shown(v)) for k, v in value.items())
        return dict((k, p[0]) for k, p in pairs.items()), any(p[1] for p in pairs.values())
    return value, False


def label(identity):
    """The identity of an entity as one line of text, without a credential."""
    words = []
    for part in identity:
        if part is None:
            continue
        if isinstance(part, (list, dict)):
            part = ",".join("%s" % x for x in part) if isinstance(part, list) else \
                canonical.canonical_bytes(part).decode("utf-8")
        words.append("%s" % part)
    return shown(" ".join(words))[0] or "(unnamed)"


# --- entities ---------------------------------------------------------------------------------------

def _bytes(value):
    return canonical.canonical_bytes(value)


def _groups(pl, entities):
    """[(identity bytes, identity, [(index, entity without its ordinals, its bytes)])]."""
    order, groups = [], {}
    for i, e in enumerate(entities):
        identity = tuple(pl.identity(e))
        key = _bytes(list(identity))
        plain = dict((k, v) for k, v in e.items() if k not in pl.positions)
        if key not in groups:
            groups[key] = (identity, [])
            order.append(key)
        groups[key][1].append((i, plain, _bytes(plain)))
    return order, groups


def _fields(old, new):
    rows = []
    for name in sorted(set(old) | set(new)):
        a, b = old.get(name), new.get(name)
        if _bytes(a) == _bytes(b) and (name in old) == (name in new):
            continue
        (a, hid_a), (b, hid_b) = shown(a), shown(b)
        rows.append({"field": name, "old": a, "new": b, "withheld": hid_a or hid_b})
    return rows


def _present(entity):
    return dict((k, v) for k, v in entity.items() if v is not None)


def compare_list(pl, old, new):
    """The rows of one entity list: ADDED, REMOVED, MODIFIED by entity, ORDER_CHANGED."""
    old_order, before = _groups(pl, old)
    new_order, after = _groups(pl, new)
    rows, pairs = [], []

    def row(change, identity, fields):
        rows.append({"list": pl.key, "entity": label(identity), "change": change,
                     "fields": fields})

    for key in old_order + [k for k in new_order if k not in before]:
        identity = (before.get(key) or after.get(key))[0]
        left = list(before[key][1]) if key in before else []
        right = list(after[key][1]) if key in after else []
        remaining = []
        for item in left:                                    # equal entities first
            match = next((r for r in right if r[2] == item[2]), None)
            if match is None:
                remaining.append(item)
            else:
                right.remove(match)
                pairs.append((item[0], match[0], identity))
        for a, b in zip(remaining, right):                   # then the rest, in order
            pairs.append((a[0], b[0], identity))
            row(MODIFIED, identity, _fields(a[1], b[1]))
        for a in remaining[len(right):]:
            row(REMOVED, identity, _fields(_present(a[1]), {}))
        for b in right[len(remaining):]:
            row(ADDED, identity, _fields({}, _present(b[1])))
    if pl.ordered:
        moved = _first_moved(pairs)
        if moved is not None:
            row(ORDER_CHANGED, moved, [])
    if not rows and _bytes(old) != _bytes(new):
        row(ORDER_CHANGED, ("(the recorded order)",), [])
    return rows


def _first_moved(pairs):
    """The identity of the first entity whose place among the kept ones changed, or None."""
    in_old = sorted(pairs)
    in_new = sorted(pairs, key=lambda p: (p[1], p[0]))
    for a, b in zip(in_old, in_new):
        if a != b:
            return b[2]
    return None


# --- parts ------------------------------------------------------------------------------------------

def _not_comparable(old, new):
    """The named reason this part cannot be compared, or None."""
    if old["status"] != COLLECTED or new["status"] != COLLECTED:
        if old["status"] == COLLECTED:
            token, words = EVIDENCE_LOST, "collected in the earlier run only"
        elif new["status"] == COLLECTED:
            token, words = EVIDENCE_GAINED, "collected in the later run only"
        else:
            token, words = NOT_COLLECTED_IN_BOTH, "not fully collected in either run"
        return "%s: %s (%s, then %s)" % (token, words, old["status"] or "NOT_RECORDED",
                                        new["status"] or "NOT_RECORDED")
    if old["schema_version"] != new["schema_version"]:
        return "%s: section schema %s, then %s" % (SCHEMA_VERSION_CHANGED, old["schema_version"],
                                                   new["schema_version"])
    if old["error"] or new["error"] or old["state"] is None or new["state"] is None:
        return "%s: %s" % (STATE_NOT_ESTABLISHED, old["error"] or new["error"] or "no state")
    if old["state_hash"] != new["state_hash"] and old["method"] != new["method"]:
        return ("%s: the states differ and so does the way they were collected, so no change of "
                "the host is stated; review it" % METHOD_CHANGED)
    return None


def coverage_change(old_status, new_status):
    """GAINED, LOST, CHANGED or None. Coverage is what a run could see, never a host change."""
    if old_status == new_status:
        return None
    if new_status == COLLECTED:
        return GAINED
    return LOST if old_status == COLLECTED else CHANGED


def compare_sections(old_sections, new_sections):
    """(parts, host_changes, coverage_changes) of two runs' sections ({name: object})."""
    results, changes, coverage = [], [], []

    def covered(name, area, old, new):
        kind = coverage_change(old[0], new[0])
        if kind is not None:
            coverage.append({"area": area, "part": name, "change": kind,
                             "old_status": old[0] or "NOT_RECORDED",
                             "new_status": new[0] or "NOT_RECORDED",
                             "old_reason": old[1], "new_reason": new[1]})

    for part in parts.PARTS:
        old = parts.facts(part, old_sections.get(part.area))
        new = parts.facts(part, new_sections.get(part.area))
        covered(part.name, part.area, (old["status"], old["reason"]),
                (new["status"], new["reason"]))
        reason = _not_comparable(old, new)
        entry = {"area": part.area, "part": part.name, "result": NOT_COMPARABLE,
                 "reason": reason, "interpretation": None, "method_changed":
                 None if old["method"] is None or new["method"] is None
                 else old["method"] != new["method"],
                 "left_out": sum(new["left_out"].values()), "changes": 0}
        if reason is not None:
            if reason.startswith(METHOD_CHANGED):
                entry["interpretation"] = REVIEW_REQUIRED
        elif old["state_hash"] == new["state_hash"]:
            entry["result"] = UNCHANGED
        else:
            rows = [dict(r, area=part.area, part=part.name) for pl in part.lists
                    for r in compare_list(pl, old["state"][pl.key], new["state"][pl.key])]
            changes.extend(rows)
            entry.update({"result": MODIFIED, "interpretation": REVIEW_REQUIRED,
                          "changes": len(rows)})
        results.append(entry)
    for name, area, status, reason in parts.NOT_COMPARED:
        pair = [(None, None) if not isinstance(s.get(area), dict) else status(s[area])
                for s in (old_sections, new_sections)]
        covered(name, area, pair[0], pair[1])
        results.append({"area": area, "part": name, "result": NOT_COMPARABLE, "reason": reason,
                        "interpretation": None, "method_changed": None, "left_out": 0,
                        "changes": 0})
    results.sort(key=lambda p: (parts.AREAS.index(p["area"]), p["part"]))
    return results, changes, coverage
