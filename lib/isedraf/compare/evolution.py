# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Whether a finding that is in both runs concerns more, fewer or other things now.
# Implements: D-143, CMP-030, CMP-031
#
# Pure. A result says that a criterion failed; it does not say how much of the host it concerns. For
# the criteria listed here the failing things themselves are in the structured observations of the
# evaluation, so two runs are compared thing by thing. The number alone never decides: one rule
# that went away and two that came are CHANGED, although the count grew. A criterion about one
# setting has no extent, and says NOT_MEASURED. No text of a reason is ever read.
#
# Both rows are of the same criterion version and both are FAIL. A FAIL of these criteria needs
# their whole source collected, so an unread source cannot look like something that went away. The
# one exception, ISE-ACCOUNT-006, fails on what was read; it is compared only when the area was
# collected completely in both runs.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The change of a finding's extent between two runs."""
INITIAL, UNCHANGED, WORSENED = "INITIAL", "UNCHANGED", "WORSENED"
IMPROVED, CHANGED = "IMPROVED", "CHANGED"
UNKNOWN, NOT_MEASURED = "UNKNOWN", "NOT_MEASURED"
STATES = (INITIAL, UNCHANGED, WORSENED, IMPROVED, CHANGED, UNKNOWN, NOT_MEASURED)

ONE_SETTING = ("NO_EXTENT: this criterion does not record a list of failing things that can be "
               "compared")
OTHER_REASON = "OTHER_REASON: the criterion fails for another reason than before"
UNRESOLVED_CHANGED = ("UNRESOLVED_CHANGED: what the evidence does not decide for this criterion is "
                      "not the same as before")
MEMBERS_CHANGED = "MEMBERS_CHANGED: some went away and others came"
NOT_READABLE = "OBSERVATIONS_NOT_READABLE: the stored observations do not have the expected form"
NOT_WHOLE = "NOT_COLLECTED_IN_BOTH: a run did not collect the area of this criterion completely"
NO_LONGER_EVALUATED = "NOT_EVALUATED_NOW: the later run did not evaluate this criterion"


def _of_kind(field, decisive, value):
    """(failing, undecided) by the word an observation carries in `field`."""
    def split(observations):
        failing = [value(o) for o in observations if o[field] == decisive]
        return failing, [value(o) for o in observations if o[field] != decisive]
    return split


def _principals(observation):
    """One declaration, by whom it is for. Its file and line are where it stands, not what it is."""
    return ", ".join(sorted("%s" % p for p in observation["principals"]))


def _shared(kind, number):
    """Each name that shares a number with another one, as number and name."""
    def split(observations):
        return ["%d %s" % (o[number], e["name"]) for o in observations if o["kind"] == kind
                for e in o["entries"]], []
    return split


def _uid_0(observations):
    return ["%s" % o["name"] for o in observations if o["name"] != "root"], []


def _names(observations):
    return ["%s" % o["name"] for o in observations], []


def _ageing(observations):
    # An account whose ageing is not established is not a failing one; it is undecided.
    return _of_kind("ageing", "MIN_ABOVE_MAX", lambda o: "%s" % o["name"])(observations)


def _weak(observations):
    (found,) = observations
    return ["%s" % n for n in found["weak"]], []


def _audit_rules(observations):
    (found,) = observations
    return (["%s" % r for r in found["declared_only"]],
            ["%s" % r for r in found["loaded_only"]] + ["order"] * bool(found["order_differs"]))


# Criteria that can fail although a part of their area was not read.
WHOLE_AREA = {"ISE-ACCOUNT-006": "accounts"}
# criterion: (reason code whose extent is defined, what is counted, how it is read)
RULES = {
    "ISE-ACCOUNT-001": ("ADDITIONAL_UID_0_ENTRY", "UID 0 entries other than root", _uid_0),
    "ISE-ACCOUNT-002": ("EMPTY_SHADOW_PASSWORD_FIELD", "accounts", _of_kind(
        "shadow_field", "EMPTY_UNLOCKED", lambda o: "%s" % o["name"])),
    "ISE-ACCOUNT-003": ("UID_SHARED_BY_NAMES", "names that share a UID",
                        _shared("UID_SHARED_BY_NAMES", "uid")),
    "ISE-ACCOUNT-004": ("MD5_PASSWORD_HASH", "accounts", _names),
    "ISE-ACCOUNT-005": ("GID_SHARED_BY_NAMES", "names that share a GID",
                        _shared("GID_SHARED_BY_NAMES", "gid")),
    "ISE-ACCOUNT-006": ("MIN_AGE_ABOVE_MAX_AGE", "accounts", _ageing),
    "ISE-LOG-002": ("RULES_DIFFER", "declared rules that are not loaded", _audit_rules),
    "ISE-PRIV-001": ("UNAUTHENTICATED_ALL_AS_ROOT", "sudo declarations", _of_kind(
        "kind", "UNAUTHENTICATED_ALL_AS_ROOT", _principals)),
    "ISE-PRIV-002": ("AUTHENTICATION_DISABLED", "sudo scopes", _of_kind(
        "kind", "AUTHENTICATION_DISABLED",
        lambda o: "%s %s" % (o["scope_type"], o["scope_member"]))),
    "ISE-PRIV-003": ("ALL_WITH_EXCLUSION", "sudo declarations", _of_kind(
        "kind", "ALL_WITH_EXCLUSION",
        lambda o: _principals(o) if "principals" in o else "alias %s" % o["alias"])),
    "ISE-SSH-010": ("CIPHERS_WEAK", "weak ciphers", _weak),
    "ISE-SSH-011": ("MACS_WEAK", "weak MAC algorithms", _weak),
    "ISE-SSH-012": ("KEX_WEAK", "weak key exchange methods", _weak),
}


def _read(row):
    """(failing, undecided) of one FAIL row, or None when the criterion has no extent for it.
    Raises ValueError when the observations do not have the form the criterion writes."""
    rule = RULES.get(row["criterion_id"])
    if rule is None or row.get("reason_code") != rule[0]:
        return None
    try:
        failing, undecided = rule[2](row.get("observations") or [])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError(NOT_READABLE)
    if not failing and not undecided:
        raise ValueError(NOT_READABLE)          # a FAIL that names nothing it failed for
    return failing, undecided


def extent(row):
    """How many things one FAIL row concerns, or None when that is not measured."""
    try:
        found = _read(row)
    except ValueError:
        return None
    return len(found[0]) if found else None


def _less(left, right):
    """The entries of `left` that `right` does not have, each as often as it is missing."""
    rest = list(right)
    out = []
    for value in left:
        if value in rest:
            rest.remove(value)
        else:
            out.append(value)
    return sorted(out)


def _answer(state, row, before=None, after=None, added=(), removed=(), reason=None):
    rule = RULES.get(row["criterion_id"])
    return {"state": state, "counted": rule[1] if rule else None, "before": before,
            "after": after, "added": list(added), "removed": list(removed), "reason": reason}


def initial(row):
    """The extent of a finding that the earlier run did not have."""
    return _answer(INITIAL, row, after=extent(row))


def lost(row):
    """A finding the later run could not evaluate: nothing is known, and nothing improved."""
    return _answer(UNKNOWN, row, before=extent(row), reason=NO_LONGER_EVALUATED)


def between(old, new, collected=()):
    """The change of one finding that is FAIL in both runs, of the same criterion version.
    `collected`: the areas both runs collected completely."""
    if WHOLE_AREA.get(new["criterion_id"]) not in (None,) + tuple(collected):
        return _answer(UNKNOWN, new, extent(old), extent(new), reason=NOT_WHOLE)
    if old.get("reason_code") != new.get("reason_code"):
        return _answer(CHANGED, new, extent(old), extent(new), reason=OTHER_REASON)
    try:
        first, second = _read(old), _read(new)
    except ValueError as exc:
        return _answer(UNKNOWN, new, extent(old), extent(new), reason="%s" % exc)
    if first is None or second is None:
        return _answer(NOT_MEASURED, new, reason=ONE_SETTING)
    added, removed = _less(second[0], first[0]), _less(first[0], second[0])
    open_added, open_removed = _less(second[1], first[1]), _less(first[1], second[1])
    reason = None
    if added and removed:
        state, reason = CHANGED, MEMBERS_CHANGED
    elif added:
        state = WORSENED
    elif removed and not open_added:
        state = IMPROVED
    elif removed or open_added or open_removed:
        # What went away may now stand where the evidence does not decide it.
        state, reason = CHANGED, UNRESOLVED_CHANGED
    else:
        state = UNCHANGED
    return _answer(state, new, len(first[0]), len(second[0]), added, removed, reason)


WORDS = {INITIAL: "first seen in this comparison", UNCHANGED: "unchanged", WORSENED: "worsened",
         IMPROVED: "improved, still failing", CHANGED: "changed",
         UNKNOWN: "extent not known", NOT_MEASURED: "extent not measured"}


def text(found):
    """One evolution in words: 'worsened, 2 to 3 sudo declarations'. "" when there is none."""
    if not found:
        return ""
    words = WORDS[found["state"]]
    before, after = found["before"], found["after"]
    if before is not None and after is not None:
        words += ", %d %s" % (after, found["counted"]) if before == after else ", %d to %d %s" % (
            before, after, found["counted"])
    elif after is not None or before is not None:
        words += ", %d %s" % (before if after is None else after, found["counted"])
    return words
