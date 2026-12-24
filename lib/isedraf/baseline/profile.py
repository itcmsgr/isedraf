# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The packaged baseline profiles, their hashes, and which one an approval was made under.
# Implements: BASE-005, BASE-020, BASE-021, BASE-027, SCOPE-073, SCOPE-074, D-140
#
# BASE-021: the required sections come from a versioned profile shipped with the release,
# never from the baseline being created. D-127 admits `v0.4-default-1` (owner rulings D2
# and O2, 2026-11-11) in the object shape SCOPE-073 freezes. It is immutable data in the
# installed package - packaging installs every .py under lib/isedraf, so the profile needs
# no separate data file and no packaging change.
#
# D-140 (v0.9): `v0.9-default-1` is the profile of a NEW approval. A baseline keeps the profile
# it was approved under: everything that reads a baseline takes the profile from it
# (`approved_under`, `lookup`), and `default` is for approvals only.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""BASE-021: the release's default baseline profile."""
from .. import canonical

# SCOPE-073's shape; every list sorted (BASE-005). REQUIRED is a subset of TRACKED (BASE-022),
# and no section is narrowed to what a host can collect (BASE-026).
V0_4 = {
    "optional_sections": [],
    "profile_id": "v0.4-default-1",
    "profile_version": 1,
    "required_sections": ["accounts", "host_identity", "loginpolicy", "ssh"],
    "tracked_sections": ["accounts", "host_identity", "loginpolicy", "ssh"],
}
# A dotted name is one part of a section (baseline/parts.py). `tracked_sections` is the minimum of
# every baseline under the profile; BASE-027 adds each optional part the approved run holds.
V0_9 = {
    "optional_sections": ["auditsys.declared", "mounts.declared", "sudo"],
    "profile_id": "v0.9-default-1",
    "profile_version": 1,
    "required_sections": ["accounts", "host_identity", "loginpolicy", "pam", "ssh"],
    "tracked_sections": ["accounts", "host_identity", "loginpolicy", "pam", "ssh"],
}
DEFAULT = V0_9
PROFILES = dict(((p["profile_id"], p["profile_version"]), p) for p in (V0_4, V0_9))


def profile_bytes(profile):
    """canonical_bytes of the object WITHOUT a profile_hash field (SCOPE-073)."""
    return canonical.canonical_bytes(dict(profile))


def profile_hash_raw(profile):
    return canonical.hash_frame(canonical.DOMAIN_PROFILE, profile_bytes(profile))


def profile_hash(profile):
    """HASH_FRAME_V1("ISEDRAF:PROFILE:V1", canonical_bytes(profile_object))."""
    return canonical.rendered(profile_hash_raw(profile))


def _raw(rendered_hash):
    if not (isinstance(rendered_hash, str) and rendered_hash.startswith("sha256:")
            and len(rendered_hash) == 71):
        raise ValueError("not a rendered sha256 digest: %r" % (rendered_hash,))
    return bytes.fromhex(rendered_hash[7:])


def revision_hash(manifest_hash, the_profile_hash):
    """SCOPE-074: HASH_FRAME_V1("ISEDRAF:BASELINE:V1", manifest_hash, profile_hash), raw."""
    return canonical.rendered(canonical.hash_frame(
        canonical.DOMAIN_BASELINE, _raw(manifest_hash), _raw(the_profile_hash)))


def _copy(profile):
    return dict((k, list(v) if isinstance(v, list) else v) for k, v in profile.items())


def default():
    """The profile of a NEW approval, as a copy, so no caller can change the packaged one."""
    return _copy(DEFAULT)


def lookup(profile_id, profile_version):
    """The packaged profile with that identity, as a copy, or None."""
    found = PROFILES.get((profile_id, profile_version))
    return None if found is None else _copy(found)


def approved_under(manifest_hash, the_revision_hash):
    """The packaged profile a baseline was approved under, as a copy, or None (D-140 item 3).

    The ledger record of an approval does not name the profile, and its revision hash binds the
    approved manifest and the profile hash (SCOPE-074): exactly one packaged profile gives it.
    None: a profile this version does not ship, or a record that is not readable."""
    for _identity, packaged in sorted(PROFILES.items()):
        try:
            if revision_hash(manifest_hash, profile_hash(packaged)) == the_revision_hash:
                return _copy(packaged)
        except ValueError:
            return None
    return None
