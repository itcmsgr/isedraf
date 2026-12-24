# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The comparable parts of the twelve audit areas, and the areas that are not comparable.
# Implements: SCOPE-045, CMP-020, CMP-021, CMP-030, CMP-031, NORM-037
#
# docs/development/V0_9_COMPARABILITY_DECISIONS.md states each decision; this module is the same
# decisions as data. An area is compared in PARTS: a part is one source with its own collection
# status, so a source that was not read (the shadow file for an ordinary user) does not hide the
# sources that were. Every part goes through the one projection of baseline/projection.py: only
# STATE fields, and a field without a class makes the part not comparable.
#
# The baseline comparison uses two of these parts, mounts.declared and auditsys.declared, and
# whole sections otherwise (profile v0.9-default-1, D-140). A change of a class or of a state
# object here is therefore a new baseline contract: test-vectors/v09 holds both.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""v0.9: the comparable parts of each audit area."""
import hashlib
import re

from .. import canonical
from ..shared.result import DERIVED, OBSERVATION, PROVENANCE, STATE
from ..hostname import model as hostname_model
from ..status import COLLECTED, NOT_TESTED, PARTIAL
from . import projection

PARTS_VERSION = 1

# --- classes of the sections that have no table of their own ---------------------------------
# As SCOPE-045 names them (D-140). FSTAB is bound by a baseline that tracks mounts.declared; the
# others are used only to compare two runs. No state hash of a snapshot depends on them.
_LINE = {"source_path": PROVENANCE, "source_line": PROVENANCE, "ordinal": PROVENANCE,
         "parse_status": PROVENANCE, "kind": STATE}

FSTAB = dict(_LINE, **{
    "source_spec": STATE, "source_spec_tag": DERIVED, "source_spec_value": DERIVED,
    "target": STATE, "target_encoding": PROVENANCE, "target_bytes_hex": STATE,
    "target_escaped": OBSERVATION, "fstype": STATE, "options": STATE,
    "options_raw": OBSERVATION, "dump": STATE, "pass": STATE,
    # "0" written and nothing written mean the same (fstab(5)).
    "dump_declared": OBSERVATION, "pass_declared": OBSERVATION,
    "dump_raw": OBSERVATION, "pass_raw": OBSERVATION, "field_count": OBSERVATION})

MOUNTINFO = dict(_LINE, **{
    "mount_point": STATE, "mount_point_encoding": PROVENANCE, "mount_point_bytes_hex": STATE,
    "root": STATE, "root_encoding": PROVENANCE, "root_bytes_hex": STATE,
    "fstype": STATE, "mount_source": STATE, "mount_source_encoding": PROVENANCE,
    "mount_source_bytes_hex": STATE, "mount_options": STATE,
    # The kernel gives these numbers anew at every mount; peer groups too.
    "mount_id": OBSERVATION, "parent_mount_id": OBSERVATION, "mount_id_raw": OBSERVATION,
    "parent_mount_id_raw": OBSERVATION, "major_minor": OBSERVATION, "major": OBSERVATION,
    "minor": OBSERVATION, "optional_fields": OBSERVATION,
    "unknown_optional_fields": OBSERVATION,
    # Sizes, inode counts and layer paths the filesystem reports by itself.
    "super_options": OBSERVATION, "super_options_raw": OBSERVATION,
    "mount_options_raw": OBSERVATION, "raw_line_bytes_hex": OBSERVATION})

AUTHORIZED_KEY = dict(_LINE, **{
    "account_ref.name": STATE, "account_ref.name_bytes_hex": STATE, "account_ref.uid": STATE,
    "account_ref.source": PROVENANCE, "account_ref.nss_source": PROVENANCE, "account_ref.passwd_line": PROVENANCE,
    "key_type": STATE, "key_fingerprint": STATE, "key_digest_algorithm": PROVENANCE,
    "key_bits_source": PROVENANCE,
    "blob_type": STATE, "blob_type_agreement": DERIVED,
    # Option names; a value that is not kept shows as not kept, so a change of it is not seen.
    "options": STATE, "comment_present": OBSERVATION, "comment_retention": PROVENANCE,
    "structure": DERIVED, "duplicate_of": DERIVED, "candidate_resolution": PROVENANCE,
    "effective_source": PROVENANCE, "declaration_scope": PROVENANCE,
    "declaration_applicability": PROVENANCE, "declaration_match_index": PROVENANCE,
    "declaration_match_criteria": PROVENANCE})

TIME_DIRECTIVE = {"directive": STATE, "value": STATE, "at": PROVENANCE}

_SIDE_OUTSIDE = ("scope", "dimension", "source_name", "source_space", "mount_namespace",
                 "namespace_boundary", "universe_note", "resolution", "universe_complete",
                 "malformed_count", "coverage_in")
SPECS = {
    "mounts.declared": {"table": FSTAB, "lists": (("records", ""),), "outside": _SIDE_OUTSIDE},
    "mounts.active": {"table": MOUNTINFO, "lists": (("records", ""),),
                      "outside": _SIDE_OUTSIDE},
    "authorizedkeys": {"table": AUTHORIZED_KEY, "lists": (("records", ""),),
                       "outside": ("status", "reason", "source", "anomalies", "provenance")},
    "time.declared": {"table": TIME_DIRECTIVE, "lists": (("sources", ""),),
                      "outside": ("files", "unresolved")},
    "hostname": {"table": hostname_model.CLASSIFICATION, "lists": (("names", ""),),
                 "outside": ()},
}

# --- active mounts that come and go by themselves ----------------------------------------------
AUTOFS = "autofs"
TRANSIENT_TYPES = (AUTOFS, "nsfs")
TRANSIENT_BELOW = ("/run/user/", "/run/credentials/", "/run/netns/", "/run/docker/",
                   "/run/containerd/", "/var/lib/docker/", "/var/lib/containers/",
                   "/var/lib/kubelet/pods/")
LOOP_DEVICE = re.compile(r"^/dev/loop[0-9]+$")


def _persistent_mounts(entities):
    """(entities, number left out): automounts and what they mounted, namespace handles, session,
    credential and container mounts are left out and counted; a loop device loses its number."""
    automounted = set(e.get("mount_point") for e in entities if e.get("fstype") == AUTOFS)
    kept = []
    for e in entities:
        point = e.get("mount_point") or ""
        if (e.get("fstype") in TRANSIENT_TYPES or point in automounted
                or point.startswith(TRANSIENT_BELOW)):
            continue
        if LOOP_DEVICE.match(e.get("mount_source") or ""):
            e = dict(e, mount_source="/dev/loop")
        kept.append(e)
    return kept, len(entities) - len(kept)


# --- one list of a part -------------------------------------------------------------------------

class PartList(object):
    """One entity list: which entities and fields take part, and what names an entity."""

    def __init__(self, key, identity, ordered=True, positions=(), fields=None, select=None,
                 clean=None):
        self.key, self.identity, self.ordered = key, identity, ordered
        self.positions = frozenset(positions)      # STATE ordinals: compared as order
        self.fields, self.select, self.clean = fields, select, clean


def _by(*names):
    return lambda e: tuple(e.get(n) for n in names)


def _name(prefix):
    return lambda e: (e.get(prefix + "name") or e.get(prefix + "name_bytes_hex"),)


def _sudo(e):
    for names in (("alias_type", "name"), ("principals", "host")):
        if e.get(names[0]) is not None:
            return (e.get("kind"),) + tuple(e.get(n) for n in names)
    if e.get("scope_type") is not None or e.get("options") is not None:
        return (e.get("kind"), e.get("scope_type"), e.get("scope"))
    return (e.get("kind"), e.get("raw_digest"))


def _pam(e):
    return (e.get("service"), e.get("type"), e.get("kind"),
            e.get("module") or e.get("target_service") or e.get("raw_digest"))


def _audit_rule(prefix):
    def identity(e):
        what = next((e.get(prefix + n) for n in ("control", "watch_path")
                     if e.get(prefix + n) is not None), None)
        return (e.get(prefix + "set"), e.get(prefix + "kind"),
                what if what is not None else e.get(prefix + "normalized"))
    return identity


def _mount(point):
    return lambda e: (e.get(point) or e.get(point + "_bytes_hex"),)


def _shadow_field(name):
    return name == "shadow" or name.startswith("shadow.")


# --- status and context of a part -----------------------------------------------------------------

def _evidence(section):
    evidence = section.get("evidence")
    return evidence if isinstance(evidence, dict) else {}


def _at(obj, *path):
    for key in path:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj


def _whole(section):
    return section.get("collection_status"), section.get("reason")


def _side(*path):
    """The status recorded at `path`; without one, the section's own."""
    def status(section):
        side = _at(_evidence(section), *path)
        if isinstance(side, dict) and side.get("status"):
            return side["status"], side.get("reason")
        return _whole(section)
    return status


def _account_file(name):
    def status(section):
        entry = (_evidence(section).get("sources") or {}).get(name)
        if isinstance(entry, dict) and entry.get("status"):
            return entry["status"], entry.get("reason")
        return _whole(section)
    return status


def _ssh_effective(section):
    side = _at(_evidence(section), "provenance", "resolved")
    if isinstance(side, dict) and side.get("status"):
        return side["status"], side.get("reason")
    return NOT_TESTED, ("RESOLVED_NOT_COLLECTED: only a Full Audit asks sshd for its effective "
                        "configuration")


def _mount_side(source_name):
    """The status of one mount table, from its own coverage entry (the first of its side)."""
    def status(section):
        evidence = _evidence(section)
        ends = {"fstab": "etc/fstab", "mountinfo": "/mountinfo"}[source_name]
        for entry in _at(evidence, "provenance", "coverage") or []:
            if isinstance(entry, dict) and str(entry.get("source")).endswith(ends):
                return entry.get("status"), entry.get("reason")
        return _whole(section)
    return status


def _time_declared(section):
    evidence = _evidence(section)
    declared, mechanism = evidence.get("declared"), _at(evidence, "mechanism", "name")
    if not isinstance(declared, dict):
        return _whole(section)
    if not declared.get("files"):
        return NOT_TESTED, ("NO_CONFIGURATION_READ: no configuration file of a supported time "
                            "service was found (mechanism %s)" % mechanism)
    if declared.get("unresolved") or not all(f.get("read") for f in declared["files"]):
        return PARTIAL, "UNRESOLVED_CONFIGURATION: a file or an include was not read"
    return COLLECTED, None


def _audit_level(level):
    def status(section):
        found = _at(_evidence(section), "levels", level)
        if isinstance(found, dict) and found.get("collection_status"):
            return found["collection_status"], found.get("reason")
        return _whole(section)
    return status


def _kernel_source(name):
    def status(section):
        found = _at(_evidence(section), "kernel_sources", name)
        if isinstance(found, dict) and found.get("status"):
            return found["status"], found.get("reason")
        return NOT_TESTED, "LEVEL_NOT_COLLECTED: the run did not record this kernel query"
    return status


def _audit_service(section):
    if _evidence(section).get("service"):
        return COLLECTED, None
    reason = _at(_evidence(section), "levels", "health", "reason")
    return NOT_TESTED, reason or "LEVEL_NOT_COLLECTED: the service state was not recorded"


def _hostname_view(section):
    """The section's evidence is one object; as a list of one it is projected like any other."""
    evidence = _evidence(section)
    return {"names": [dict((k, evidence[k]) for k in ("declared", "active") if k in evidence)]}


class Part(object):
    def __init__(self, name, area, spec, lists, status=_whole, view=_evidence, context=None):
        self.name, self.area, self.spec, self.lists = name, area, spec, lists
        self.status, self.view, self.context = status, view, context


def _section(name):
    return projection.SECTIONS[name]


_AUDIT_TABLES = (lambda s: _evidence(s).get("method_tables"))
_AUDIT = _section("auditsys")
_RESOLVED = "RESOLVED_SETTING"

PARTS = (
    Part("accounts.passwd", "accounts", _section("accounts"),
         (PartList("local_accounts", _name(""), fields=lambda f: not _shadow_field(f)),),
         status=_account_file("etc/passwd")),
    Part("accounts.groups", "accounts", _section("accounts"),
         (PartList("local_groups", _name("group.")),), status=_account_file("etc/group")),
    Part("accounts.shadow", "accounts", _section("accounts"),
         (PartList("local_accounts", _name(""),
                   fields=lambda f: _shadow_field(f) or f in ("name", "name_bytes_hex")),),
         status=_account_file("etc/shadow")),
    Part("hostname.declared", "hostname", SPECS["hostname"],
         (PartList("names", lambda e: ("declared",),
                   fields=lambda f: f.startswith("declared.")),),
         status=_side("declared"), view=_hostname_view),
    Part("hostname.active", "hostname", SPECS["hostname"],
         (PartList("names", lambda e: ("active",), fields=lambda f: f.startswith("active.")),),
         status=_side("active"), view=_hostname_view),
    Part("mounts.declared", "mounts", SPECS["mounts.declared"],
         (PartList("records", _mount("target"), ordered=False),),
         status=_mount_side("fstab"),
         view=lambda s: _at(_evidence(s), "provenance", "declared")),
    Part("mounts.active", "mounts", SPECS["mounts.active"],
         (PartList("records", _mount("mount_point"), ordered=False,
                   clean=_persistent_mounts),),
         status=_mount_side("mountinfo"),
         view=lambda s: _at(_evidence(s), "provenance", "active"),
         context=lambda s: _at(_evidence(s), "provenance", "active", "source_space")),
    Part("ssh.declared", "ssh", _section("ssh"),
         (PartList("records", _by("kind", "scope", "match_criteria", "keyword"),
                   positions=("occurrence", "match_index"),
                   select=lambda e: e.get("kind") != _RESOLVED),),
         status=_side("provenance", "declared")),
    Part("ssh.effective", "ssh", _section("ssh"),
         (PartList("records", _by("keyword"), positions=("occurrence",),
                   select=lambda e: e.get("kind") == _RESOLVED),), status=_ssh_effective),
    Part("pam", "pam", _section("pam"), (PartList("records", _pam),)),
    Part("sudo", "sudo", _section("sudo"), (PartList("records", _sudo),)),
    Part("loginpolicy", "loginpolicy", _section("loginpolicy"),
         (PartList("records", _by("key", "domain", "limit_type", "item")),)),
    Part("authorizedkeys", "authorizedkeys", SPECS["authorizedkeys"],
         (PartList("records", lambda e: _name("account_ref.")(e) + (e.get("key_fingerprint"),)),)),
    Part("time.declared", "time", SPECS["time.declared"],
         (PartList("sources", _by("directive", "value")),),
         status=_time_declared, view=lambda s: _evidence(s).get("declared"),
         context=lambda s: _at(_evidence(s), "mechanism", "name")),
    Part("auditsys.declared", "auditsys", _AUDIT,
         (PartList("files", _by("file.path"), positions=("file.load_position",)),
          PartList("daemon_settings", _by("daemon.key"), positions=("daemon.occurrence",)),
          PartList("rules", _audit_rule("rule."), positions=("rule.position",))),
         status=_audit_level("declared"), context=_AUDIT_TABLES),
    Part("auditsys.kernel_settings", "auditsys", _AUDIT,
         (PartList("kernel_settings", lambda e: ("kernel",)),),
         status=_kernel_source("status"), context=_AUDIT_TABLES),
    Part("auditsys.loaded_rules", "auditsys", _AUDIT,
         (PartList("loaded_rules", _audit_rule("loaded."), positions=("loaded.position",)),),
         status=_kernel_source("rules"), context=_AUDIT_TABLES),
    Part("auditsys.service", "auditsys", _AUDIT,
         (PartList("service", lambda e: ("auditd.service",)),), status=_audit_service),
)
BY_NAME = dict((p.name, p) for p in PARTS)

# Decided not comparable: only a change of their collection status is reported.
AREA_NOT_COMPARABLE = "AREA_NOT_COMPARABLE"
NOT_COMPARED = (
    ("inventory", "inventory", _whole,
     "AREA_NOT_COMPARABLE: the server inventory holds observations (sizes, use, uptime, leases), "
     "and none of its fields is classified as state"),
    ("nss", "nss", _whole,
     "AREA_NOT_COMPARABLE: name service evidence says where identities may come from, and none "
     "of its fields is classified as state"),
    ("auditsys.observed", "auditsys", _audit_level("observed"),
     "AREA_NOT_COMPARABLE: the records in the audit log are events, not state"),
)
AREAS = ("inventory", "accounts", "nss", "hostname", "mounts", "ssh", "pam", "sudo",
         "loginpolicy", "authorizedkeys", "time", "auditsys")


# --- the facts of one part ------------------------------------------------------------------------

def _sort_key(identity):
    return lambda e: canonical.canonical_bytes(list(identity(e)))


def _method(part, section):
    method = section.get("method") or {}
    try:
        data = canonical.canonical_bytes({
            "part": part.name, "parts_version": PARTS_VERSION,
            "collector_id": method["collector_id"],
            "collector_version": method["collector_version"],
            "parser_version": method["parser_version"],
            "context": part.context(section) if part.context else None})
    except (KeyError, TypeError, canonical.CanonicalError):
        raise projection.NotProjectable(projection.MALFORMED_SECTION,
                                        "%s: the section method is not readable" % part.name)
    return "sha256:" + hashlib.sha256(data).hexdigest()


def state(part, section):
    """({list: [entity]}, {list: number left out}) of one part. Raises NotProjectable."""
    projected = projection.project_evidence(part.name, part.view(section), part.spec)["lists"]
    lists, left_out = {}, {}
    for pl in part.lists:
        items = projected[pl.key]
        if pl.select is not None:
            items = [e for e in items if pl.select(e)]
        if pl.fields is not None:
            items = [dict((k, v) for k, v in e.items() if pl.fields(k)) for e in items]
        if pl.clean is not None:
            items, left_out[pl.key] = pl.clean(items)
        if not pl.ordered:
            # Order inside one identity (mounts stacked on one point) is kept: the sort is stable.
            items = sorted(items, key=_sort_key(pl.identity))
        lists[pl.key] = items
    return lists, left_out


def facts(part, section):
    """What one run says about one part: status, reason, schema, method, state, error."""
    out = {"status": None, "reason": "SECTION_NOT_RECORDED: the run has no %s section" % part.area,
           "schema_version": None, "method": None, "state": None, "state_hash": None,
           "left_out": {}, "error": None}
    if not isinstance(section, dict):
        return out
    out["status"], out["reason"] = part.status(section)
    out["schema_version"] = section.get("schema_version")
    try:
        out["method"] = _method(part, section)
        if out["status"] == COLLECTED:
            out["state"], out["left_out"] = state(part, section)
            out["state_hash"] = canonical.rendered(canonical.hash_frame(
                canonical.DOMAIN_STATE, canonical.canonical_bytes(
                    {"parts_version": PARTS_VERSION, "part": part.name, "lists": out["state"]})))
    except (projection.NotProjectable, canonical.CanonicalError) as exc:
        out["state"], out["error"] = None, "%s" % exc
    return out
