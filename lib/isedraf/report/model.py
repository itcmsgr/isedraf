# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The one report model. Every renderer consumes this and nothing else.
# Implements: SNAP-020, SNAP-023, STORE-024, REC-005, SCOPE-045, SCOPE-063
#
# The rule this file exists to enforce: a report may never make a stronger evidentiary
# claim than the artifacts behind it support. Identity evidence is snapshot-bound,
# manifest-hashed, ledger-chained and independently verified. The inventory is collected,
# normalized and digested - and is NOT inside the frozen snapshot. The model keeps them in
# separate blocks, each carrying its own maturity, so a renderer cannot blur them even by
# accident.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""Build the report model from evidence already on disk plus one inventory collection."""
import hashlib
import json
import os

from .. import ENGINE_VERSION, catalog, ids, ledger, snapshot, strictjson, verify
from ..baseline import coverage as baseline_coverage
from ..compare import runs as compare_runs
from ..evaluate import record as evaluation_record
from ..inventory import model as inventory_model
from ..recording import observations as recording_observations, view as recording_view
from ..status import completeness_status
from . import artifact as artifact_module
from . import overview, personal, views
from . import sections as section_summaries
from .profile import IDENTITY_DISCLAIMER

REPORT_SCHEMA_VERSION = 9          # 2: evidence_limitations (IQ-042 (3)); 3: native_results (D-125)
                                   # 4: baseline_comparison (D-127, D-128)
                                   # 5: pam_nullok, password_max_age (D-132)
                                   # 6: identity_evidence.interpreter (D-133)
                                   # 7: native_results.not_evaluated (v0.7 review)
                                   # 8: nss_scope; baseline_comparison NOT_SHOWN; inventory
                                   #    collected_at/collection_id from the run (0.7.1)
                                   # 9: model v2 - scope, posture, priorities, criteria,
                                   #    audit_visibility, changes, frameworks, worklist,
                                   #    evidence, help_refs, pages, personal_data (v0.8)

# D-133 point 4: the run's bound interpreter record (snapshot.RUNTIME_ARTIFACT), read by path -
# a renderer does not import the module that writes runs.
RUNTIME_ARTIFACT = "method/runtime.json"

# Plain words on the report itself (GA v0.1 public docs review): the two blocks stay
# distinct, because host identity is part of host state and inventory is not.
IDENTITY_MATURITY = ("committed host identity - part of the snapshot's host state, "
                     "manifest-hashed and ledger-chained")
INVENTORY_MATURITY = ("collected and normalized; committed with the audit run as a bound "
                      "section, NOT part of the snapshot's host-state hash")

# Only limitations that say something. A reader who has to wade through boilerplate stops
# reading the ones that matter.
BASE_LIMITATIONS = [
    "Host identity derives from a locally readable machine identity. It is not remote "
    "attestation, and a local root adversary can change the source it derives from.",
    "Cloned systems share a machine identity when cloning did not regenerate it, so two "
    "hosts can legitimately present the same host_id.",
    "Hardware facts — CPU model, core counts, memory capacity, disk topology — are "
    "observations, not configuration. They change legitimately on virtualized hosts and "
    "do not by themselves indicate drift.",
    "Network addresses and routes describe local configuration. They do not prove that "
    "anything outside this host can reach it.",
    "Configured DNS servers are what this host is told to use. No query was performed, "
    "so nothing here describes resolution behaviour.",
    "Host inventory is not part of the frozen snapshot contract. It is bound to this "
    "report by an artifact digest, which is a content digest and not a snapshot hash.",
    IDENTITY_DISCLAIMER,
]


def _latest_snapshot(root, wanted=None):
    """The snapshot of the LAST snapshot_committed RECORD - the latest committed run.

    D-50: the ledger append is the commit. The newest directory under snapshots/ can be an
    orphan whose run stopped between the atomic rename and the append; reporting it would
    present uncommitted evidence as the run (GA track, found while wiring `audit`).
    D-127: the ledger also carries baseline_approved records, which name a snapshot they
    approve, not a run; they are never "the latest run".
    """
    try:
        records = ledger.snapshot_records(root)
    except (OSError, ValueError):
        return None
    if not records:
        return None
    name = records[-1]["snapshot_id"]
    if wanted is not None:              # D-136: an imported run is always named, never "latest"
        name = wanted if wanted in [r["snapshot_id"] for r in records] else name
    return name if os.path.isdir(os.path.join(root, "snapshots", name)) else None


def committed_run(root, snapshot_id=None):
    """The latest committed run's audit sections, or None when it has none.

    Read from the bundle, never collected. An identity-only run is a committed run but not
    an audit run, and a report never mixes one run's identity with another's sections.
    """
    name = _latest_snapshot(root, snapshot_id)
    if name is None:
        return None
    base = os.path.join(root, "snapshots", name, "sections")
    if not os.path.isdir(base):
        return None
    sections = {}
    for entry in sorted(os.listdir(base)):
        if entry.endswith(".json"):
            with open(os.path.join(base, entry), "rb") as fh:
                sections[entry[:-5]] = strictjson.loads(fh.read(), expect=None)
    if "inventory" not in sections:
        return None
    try:
        with open(os.path.join(root, "snapshots", name, "manifest.json"), "rb") as fh:
            bound = strictjson.loads(fh.read(), expect=None)["manifest_core"][
                "auxiliary_artifacts"]
    except (OSError, ValueError, KeyError):
        bound = {}
    digests = {n: bound.get("sections/%s.json" % n) for n in sections}
    limits = None
    if "coverage/evidence_limits.json" in bound:
        # IQ-042 (3): the bound Evidence Limits Manifest of THIS run, read from the bundle.
        # A run committed without one (GA 0.1.x) keeps None: coverage NOT ESTABLISHED.
        try:
            with open(os.path.join(root, "snapshots", name, "coverage",
                                   "evidence_limits.json"), "rb") as fh:
                limits = strictjson.loads(fh.read(), expect=None)
        except (OSError, ValueError):
            limits = None
    return {"snapshot_id": name, "sections": sections, "digests": digests,
            "evidence_limits": limits}


def identity_evidence(root, snapshot_id=None, set_aside=()):
    """Read the committed identity evidence and re-verify it. Never re-collect it.

    A report renders evidence that already exists; collecting during rendering would mean
    the report described something the ledger had never seen.
    """
    block = {"available": False, "maturity": IDENTITY_MATURITY, "evidence_root": root,
             "snapshot_id": None, "manifest_hash": None, "host_id": None,
             "collection_status": None, "reason": None, "state_root_class": None,
             "ledger_sequence": None, "ledger_record_hash": None,
             "verification": {"verified": None, "problems": []}}
    name = _latest_snapshot(root, snapshot_id)
    if name is None:
        block["reason"] = "no snapshot has been committed in this evidence root"
        return block
    manifest = os.path.join(root, "snapshots", name, "manifest.json")
    try:
        with open(manifest, "rb") as fh:
            envelope = strictjson.loads(fh.read(), expect=None)
    except (OSError, ValueError) as exc:
        block["reason"] = "snapshot %s is unreadable: %s" % (name, exc)
        return block
    # Two different objects, kept in two names: the snapshot's manifest_core describes the
    # run; a ledger record_core only binds it. Reusing one name for both nulled the run's
    # metadata in every report (regression found in owner review, 2026-11-12).
    manifest_core = envelope["manifest_core"]
    section = manifest_core["sections"]["host_identity"]
    problems = verify.verify_store(root, set_aside)
    record = None
    for row in ledger.read_records(root):
        record_core = row["record_core"]
        if (record_core.get("event") == ledger.EVENT_SNAPSHOT_COMMITTED
                and record_core.get("snapshot_id") == name):
            record = row
    block.update({
        "available": True,
        "snapshot_id": name,
        "manifest_hash": envelope.get("manifest_hash"),
        "host_id": manifest_core.get("host_id"),
        "collection_status": section.get("collection_status"),
        "reason": section.get("reason"),
        "state_hash": section.get("state_hash"),
        "state_root_class": manifest_core.get("state_root"),
        "created_at": manifest_core.get("created_at"),
        "run_id": manifest_core.get("run_id"),
        # D-124: absent from 0.1.x manifests, and then not rendered.
        "run_mode": manifest_core.get("run_mode"),
        # D-133: "CPython 3.6.8", or None when the run binds no interpreter record.
        "interpreter": _interpreter(os.path.join(root, "snapshots", name), manifest_core),
        "ledger_sequence": record["record_core"]["sequence"] if record else None,
        "ledger_record_hash": record["record_hash"] if record else None,
        "verification": {"verified": not problems, "problems": problems},
    })
    if snapshot.IMPORT_PROVENANCE in manifest_core:
        # D-136: who collected, how, and when by that host's clock. Imported runs only.
        block[snapshot.IMPORT_PROVENANCE] = manifest_core[snapshot.IMPORT_PROVENANCE]
    return block


def _interpreter(snapshot_dir, manifest_core):
    """The bound interpreter record as "<implementation> <version>", or None when not bound.

    The digest binding is checked by the verification the report states; this only reads."""
    if RUNTIME_ARTIFACT not in (manifest_core.get("auxiliary_artifacts") or {}):
        return None
    try:
        with open(os.path.join(snapshot_dir, RUNTIME_ARTIFACT), "rb") as fh:
            record = strictjson.loads(fh.read(), expect=None)
        return "%s %s" % (record["implementation"], record["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return "unreadable"


def _collection_summary(inventory):
    rows = []
    for name in inventory_model.SUBDOMAINS:
        block = inventory.get("subdomains", {}).get(name, {})
        if not block and name in inventory_model.LATER_SUBDOMAINS:
            continue            # an older run: not collected then is not a gap of that run
        rows.append({"subdomain": name,
                     "collection_status": block.get("collection_status"),
                     "reason": block.get("reason"),
                     "method": block.get("method")})
    return rows


def _limitations(inventory):
    out = list(BASE_LIMITATIONS)
    network = (inventory.get("subdomains", {}).get("network", {}).get("data") or {})
    if network.get("ipv6_volatile"):
        out.append("Temporary IPv6 addresses (RFC 4941) are present. They rotate by "
                   "design and are reported separately from stable addresses so that "
                   "normal IPv6 behaviour does not read as configuration change.")
    time_data = (inventory.get("subdomains", {}).get("time", {}).get("data") or {})
    if time_data.get("ntp_enabled") and time_data.get("synchronized") is False:
        out.append("Time synchronization is configured but the clock is NOT "
                   "synchronized. Event times observed on this host carry no ordering "
                   "guarantee (REC-005, CLOCK_UNSYNCHRONIZED).")
    elif time_data.get("synchronized") is None:
        out.append("Clock synchronization state could not be determined. That is not a "
                   "statement that the clock is correct.")
    return out


FULL_AUDIT_KEYS_LIMITATION = (
    "Full Audit has no privileged operation for other users' authorized_keys files: those the "
    "reduced engine cannot read are NOT_TESTED, and their absence is not established.")


def acquisition_authority(manifest):
    """How the run's sources were acquired, from the bound Evidence Limits Manifest only:
    each fixed privileged operation with its sections and source count, the sources read by
    the run's own identity, and any other or unrecorded mode as recorded. None without one."""
    if not manifest or not isinstance(manifest.get("sources"), list):
        return None
    operations, own, other = {}, 0, {}
    for source in manifest["sources"]:
        mode = source.get("acquisition_mode")
        if mode == "SUPERVISOR_FIXED_OPERATION" and source.get("operation_id"):
            entry = operations.setdefault(source["operation_id"], [set(), 0])
            entry[0].add(source.get("domain"))
            entry[1] += 1
        elif mode == "CURRENT_IDENTITY":
            own += 1
        else:
            other[mode or "not recorded"] = other.get(mode or "not recorded", 0) + 1
    parts = []
    if operations:
        parts.append("%d source(s) through fixed privileged operations: %s" % (
            sum(n for _d, n in operations.values()),
            ", ".join("%s (%s, %d)" % (op, ", ".join(sorted(str(d) for d in doms)), n)
                      for op, (doms, n) in sorted(operations.items()))))
    parts.append("%d by the audit's own reduced identity (CURRENT_IDENTITY)" % own)
    for mode, n in sorted(other.items()):
        parts.append("%d with acquisition mode %s" % (n, mode))
    return "; ".join(parts)


def _coverage_limitations(manifest):
    """Limitation sentences derived from STRUCTURED coverage, never from prose.

    R1.5-P's point in one function: the renderer reads fields. It does not parse the
    English `reason` a collector wrote, because a consumer that has to parse a sentence to
    learn whether privilege caused a gap is a consumer that will eventually parse it
    wrong.
    """
    if not manifest:
        return []
    out = []
    limited = [s for s in manifest["limitations"] if s["privilege_limited"]]
    if limited:
        classes = sorted(set(s["required_access"] for s in limited))
        out.append(
            "%d requested source(s) were not observed because the collection identity "
            "lacked sufficient access. Additional evidence access required: %s. This is "
            "a statement about who was asking, not about the host's security."
            % (len(limited), ", ".join(classes)))
    other = [s for s in manifest["limitations"] if not s["privilege_limited"]]
    if other:
        out.append(
            "%d requested source(s) were not fully observed for reasons unrelated to "
            "access. Additional authority would not change them." % len(other))
    forbidden = [s for s in manifest["sources"] if not s["absence_claim_allowed"]]
    if forbidden:
        out.append(
            "%d requested source(s) were not observed completely, so absence of a record "
            "in them is NOT evidence that the record does not exist."
            % len(forbidden))
    if manifest["limitations"]:
        out.append(
            "This collection is incomplete over its requested evidence universe. No "
            "acquisition mode makes it complete: additional authority would change the "
            "access-limited sources above and nothing else.")
    return out


NOT_ESTABLISHED = ("This run carries no evidence-limits record, so its coverage is not "
                   "established. The absence of a limitation is not evidence that the "
                   "collection was complete.")


def evidence_limitations(manifest):
    """IQ-042 (3): each recorded limit as an ASSURANCE LIMITATION - section, source,
    status, reason and impact. Never a finding, a severity or a verdict.

    The impact is derived from the manifest's structured fields, never from the reason a
    collector wrote; the reason is shown as recorded.
    """
    if manifest is None:
        return {"recorded": False, "note": NOT_ESTABLISHED, "items": []}
    items = []
    for s in manifest.get("limitations", []):
        impact = []
        if s.get("privilege_limited"):
            impact.append("Not observed with the access of the identity that ran the "
                          "audit; additional access (%s) would be needed."
                          % s.get("required_access"))
        if not s.get("absence_claim_allowed"):
            impact.append("The absence of a record in this source cannot be established.")
        elif s.get("access_outcome") == "NOT_FOUND":
            impact.append("The source does not exist; there was nothing in it to observe.")
        if not impact:
            impact.append("This source was not observed completely.")
        items.append({"section": s.get("domain"), "source": s.get("source"),
                      "status": s.get("status"), "reason": s.get("reason"),
                      "impact": impact})
    for u in manifest.get("unreported_sections", []):
        items.append({"section": u.get("section"), "source": None,
                      "status": "NOT_REPORTED", "reason": u.get("reason"),
                      "impact": ["The section reported no acquisition coverage; nothing "
                                 "about its sources is established."]})
    items.sort(key=lambda i: (i["section"] or "", i["source"] or ""))
    return {"recorded": True,
            "note": ("Limits of what this run could observe. They describe the "
                     "collection, not the state of the host."),
            "items": items}


# D-125 (EVAL-001, EVAL-005): the report SHOWS a committed evaluation; it never evaluates.
# The one evaluation that applies is found by its derived identity (EVAL-006) - this
# snapshot, this engine, this catalog - so nothing is chosen among several.
NATIVE_NOT_LOOKED_UP = ("no evaluation was looked up for this rendering. Run `isedraf evaluate` "
                        "then `isedraf report` for your own store, or `sudo isedraf evaluate` "
                        "then `sudo isedraf report` for a Full Audit (D-125, D-126)")


# D-140: the profile comes from the baseline in force; one that is not shipped is not guessed.
BASELINE_NOT_KNOWN = ("the evaluation cannot be located: the approved baseline was not made under "
                      "a profile this version ships")
_NATIVE_FIELDS = ("criterion_id", "criterion_version", "result", "reason_code", "reason",
                  "scope", "limitations", "observations")


def native_results(root, snapshot_id, engine_version=ENGINE_VERSION):
    """The committed evaluation of `snapshot_id`, verified, or why there is none."""
    try:
        with open(os.path.join(root, "snapshots", snapshot_id, "manifest.json"), "rb") as fh:
            envelope = strictjson.loads(fh.read(), expect=None)
        _registry, raw = catalog.load()
    except (OSError, ValueError, KeyError) as exc:
        return {"status": "UNAVAILABLE", "reason": "the evaluation cannot be located: %s" % exc}
    try:
        in_force = ledger.baseline_records(root)
    except (OSError, ValueError, KeyError) as exc:
        return {"status": "UNAVAILABLE", "reason": "the evaluation cannot be located: %s" % exc}
    # D-127/D-128: a baseline in force is part of the evaluation's identity (EVAL-006).
    key_revision, key_profile = evaluation_record.baseline_key(in_force[-1] if in_force else None)
    if key_revision is not None and key_profile is None:
        return {"status": "UNAVAILABLE", "reason": BASELINE_NOT_KNOWN}
    the_key = evaluation_record.key(snapshot_id, envelope.get("manifest_hash"), engine_version,
                                    catalog.digest(raw), key_revision, key_profile)
    evl_id = evaluation_record.evaluation_id(envelope["manifest_core"]["created_at"], the_key)
    loaded = evaluation_record.load(root, evl_id)
    if loaded is None:
        return {"status": "NO_EVALUATION", "evaluation_id": evl_id,
                "reason": "this run has not been evaluated by this engine and catalog; "
                          "run `isedraf evaluate` (a report never evaluates)"}
    manifest, objects, problems = loaded
    if problems:
        return {"status": "DOES_NOT_VERIFY", "evaluation_id": evl_id, "problems": problems}
    severity = dict((f["criterion_id"], f["severity"])
                    for f in objects["findings.json"]["findings"])
    results = objects["results.json"]["results"]
    return {"status": "EVALUATED", "evaluation_id": evl_id,
            "not_evaluated": not_evaluated_summary(
                results, envelope["manifest_core"].get("run_mode"), _registry),
            "changes": objects["changes.json"],
            "state_root": manifest.get("state_root"),
            "result_counts": manifest.get("result_counts"),
            "finding_counts": manifest.get("finding_counts"),
            "results": [dict([(k, r[k]) for k in _NATIVE_FIELDS],
                             finding_severity=severity.get(r["criterion_id"]))
                        for r in results]}


def not_evaluated_summary(results, run_mode, registry):
    """Why the NOT_EVALUATED results were not evaluated, in two groups (v0.7 owner review):
    a criterion whose declared minimum route (minimum_run) is a Full Audit, in a run that was
    not one, needs a Full Audit; every other NOT_EVALUATED keeps the reason code its result
    recorded. Read from the committed results and the registry the evaluation was keyed on;
    nothing is evaluated here."""
    route = dict((c["criterion_id"], c["minimum_run"]["route"])
                 for c in registry.get("criteria") or [])
    full_audit_run = run_mode == "FULL_AUDIT"
    needs, other = [], []
    for r in results:
        if r["result"] != "NOT_EVALUATED":
            continue
        if not full_audit_run and route.get(r["criterion_id"]) == "FULL_AUDIT":
            needs.append(r["criterion_id"])
        else:
            other.append({"criterion_id": r["criterion_id"], "reason_code": r["reason_code"]})
    return {"count": len(needs) + len(other), "of": len(results),
            "needs_full_audit": needs, "other": other}


# D-127/D-128: the comparison is SHOWN as the committed evaluation recorded it; the report
# never compares, never re-verifies the baseline and never interprets a row.
COMPARISON_NOT_EVALUATED = ("the run has not been evaluated, so no comparison was recorded; "
                            "run `isedraf evaluate` (a report never compares)")


EVALUATION_DOES_NOT_VERIFY = ("the stored evaluation %s exists but does not verify, so the "
                              "comparison it records is not shown")


def baseline_comparison(native):
    """The committed changes.json of the reported evaluation, or why there is none."""
    if native and native.get("status") == "DOES_NOT_VERIFY":
        # 0.7.1: the run was evaluated; its stored evaluation fails verification. Saying
        # "not evaluated" here was wrong (owner, 2026-12-04).
        return {"status": "NOT_SHOWN",
                "reason": EVALUATION_DOES_NOT_VERIFY % native.get("evaluation_id")}
    if not native or native.get("status") != "EVALUATED":
        return {"status": "NOT_EVALUATED", "reason": COMPARISON_NOT_EVALUATED}
    changes = native.get("changes") or {}
    if changes.get("baseline_revision") is None:
        return {"status": "NO_BASELINE",
                "reason": "no approved baseline was in force when this run was evaluated",
                "unledgered_revision": changes.get("unledgered_revision")}
    return {"status": "COMPARED" if changes.get("comparison_performed") else "NOT_COMPARED",
            "baseline_revision": changes.get("baseline_revision"),
            "approved_snapshot_id": changes.get("approved_snapshot_id"),
            "profile": changes.get("profile"),
            "applicability": changes.get("applicability"),
            "reason": changes.get("reason"),
            "sections": changes.get("sections") or {},
            "changes": changes.get("changes") or [],
            # BASE-027: only under a profile that has optional parts.
            **({"not_tracked": changes["not_tracked"]} if "not_tracked" in changes else {})}


# D-132 (3): two report additions, read from the committed sections of the reported snapshot.
# Both are presentation of recorded evidence: neither is a criterion, neither has a threshold,
# and neither changes a committed evaluation result.
NULLOK_BESIDE = "ISE-ACCOUNT-002"
NULLOK_NOTE = ("A report observation from the PAM section of the same snapshot, not part of the "
               "evaluation: %s keeps the result its committed evaluation recorded. pam_unix with "
               "nullok on an auth line does not refuse an account because its password field is "
               "empty; whether a login succeeds depends on the whole stack, which is not computed."
               % NULLOK_BESIDE)


def _section_evidence(audit_sections, name):
    section = (audit_sections or {}).get(name) or {}
    return section.get("collection_status"), section.get("reason"), section.get("evidence")


def pam_nullok(audit_sections, snapshot_id):
    """Every auth-type pam_unix rule with the nullok argument, with its service and file.

    OBSERVED: at least one such line. NOT_OBSERVED: none, over a COLLECTED PAM section.
    NOT_ESTABLISHED: none, but the section is incomplete, so a line in what was not read is
    not excluded. NOT_COLLECTED: the section holds no evidence."""
    status, reason, evidence = _section_evidence(audit_sections, "pam")
    block = {"beside": NULLOK_BESIDE, "snapshot_id": snapshot_id,
             "pam_section_status": status, "pam_section_reason": reason,
             "lines": [], "note": NULLOK_NOTE}
    if not isinstance(evidence, dict):
        return dict(block, status="NOT_COLLECTED")
    for r in evidence.get("records") or []:
        if (r.get("kind") == "RULE" and r.get("type") == "auth"
                and os.path.basename(r.get("module") or "") == "pam_unix.so"
                and "nullok" in (r.get("arguments") or [])):
            block["lines"].append({"service": r.get("service"),
                                   "source_path": r.get("source_path"),
                                   "source_line": r.get("source_line"),
                                   "control": r.get("control"),
                                   "module": r.get("module")})
    block["lines"].sort(key=lambda x: (str(x["source_path"]), x["source_line"] or 0))
    if block["lines"]:
        return dict(block, status="OBSERVED")
    return dict(block, status="NOT_OBSERVED" if status == "COLLECTED" else "NOT_ESTABLISHED")


# 0.7.1 (owner wording, 2026-12-02): beside a criterion that reads a local identity file, the
# other sources NSS declares for that database, from the NSS section of the same snapshot. A
# presentation of recorded evidence: it is not a criterion and changes no committed result.
IDENTITY_FILES = (("etc/passwd", "passwd"), ("etc/group", "group"), ("etc/shadow", "shadow"),
                  ("etc/gshadow", "gshadow"))
NSS_COLLECTED = ("COLLECTED", "PARTIAL")
NSS_COMPAT = "COMPAT"           # reads the file itself; its +/- inclusions are judged elsewhere
NSS_DEFAULT_NOT_ASSERTED = "DEFAULT_NOT_ASSERTED"


def _names(services):
    return services[0] if len(services) == 1 else "%s and %s" % (", ".join(services[:-1]),
                                                                  services[-1])


def _nss_line(path, database, status, evidence):
    if status not in NSS_COLLECTED or not isinstance(evidence, dict):
        return ("Whether NSS declares other sources for %s was not established: the NSS "
                "configuration is %s in this run." % (path, status or "absent"))
    services = []
    for s in evidence.get("non_files_identity_sources") or []:
        if (s.get("database") == database and s.get("class") != NSS_COMPAT
                and s.get("service") not in services):
            services.append(s.get("service"))
    if services:
        return ("The criterion evaluated the entries of %s. NSS also declares %s. Entries from "
                "%s were not evaluated." % (path, _names(services),
                                            "that source" if len(services) == 1
                                            else "those sources"))
    undeclared = evidence.get("undeclared_identity_databases") or {}
    if undeclared.get(database) == NSS_DEFAULT_NOT_ASSERTED:
        return ("NSS declares no %s line; the default glibc applies is not asserted, so other "
                "sources for %s are not excluded." % (database, path))
    return None


def nss_scope(audit_sections, snapshot_id, registry):
    """Per criterion that reads a local identity file, what NSS declares besides the file."""
    status, _reason, evidence = _section_evidence(audit_sections, "nss")
    notes = {}
    for c in registry.get("criteria") or []:
        facts = json.dumps(c.get("facts_required"))
        lines = [_nss_line("/" + rel, database, status, evidence)
                 for rel, database in IDENTITY_FILES if rel in facts]
        lines = [line for line in lines if line]
        if lines:
            notes[c["criterion_id"]] = lines
    return {"snapshot_id": snapshot_id, "nss_section_status": status, "notes": notes}


MAX_AGE_NOTE = ("The maximum password age each local account's /etc/shadow record states, as "
                "recorded: a setting, not a criterion, with no threshold applied. An empty field "
                "(no limit), a number of days as written (99999 included) and a value that was "
                "not collected are kept apart.")


def _max_age(account):
    shadow = account.get("shadow")
    if not isinstance(shadow, dict):
        relation = account.get("shadow_record")
        return ("NOT_COLLECTED", None, "no /etc/shadow record"
                if relation == "ABSENT_FROM_COLLECTED_SOURCE"
                else "/etc/shadow not read (%s)" % (relation or "not recorded"))
    source = shadow.get("max_days_source")
    if source == "UNSPECIFIED":
        return ("NO_LIMIT", None, "field empty")
    if source == "OBSERVED" and isinstance(shadow.get("max_days"), int):
        return ("DAYS", shadow["max_days"], "as written")
    return ("NOT_COLLECTED", None, "field %s" % (source or "not recorded").lower())


def password_max_age(audit_sections, snapshot_id):
    """One row per local account of the accounts section, in /etc/passwd order."""
    status, reason, evidence = _section_evidence(audit_sections, "accounts")
    block = {"snapshot_id": snapshot_id, "accounts_section_status": status,
             "accounts_section_reason": reason, "rows": [], "note": MAX_AGE_NOTE}
    if not isinstance(evidence, dict):
        return block
    for a in evidence.get("local_accounts") or []:
        state, days, detail = _max_age(a)
        name = a.get("name")
        if name is None and a.get("name_bytes_hex"):
            name = "hex:" + a["name_bytes_hex"]
        block["rows"].append({"name": name, "uid": a.get("uid"),
                              "passwd_line": a.get("passwd_line"), "max_age": state,
                              "max_days": days, "detail": detail})
    return block


def _registry():
    """The installed criteria registry, or an empty one: the v2 blocks then group nothing by
    area and name no criterion, and every result keeps its v1 row."""
    try:
        return catalog.load()[0]
    except (OSError, ValueError, KeyError):
        return {}


def _audit_section(name, s, audit_digests):
    """One line of `audit_sections`: status, reason, summary rows and the evidence reference.
    `dimensions` (SSH) and `levels` (the audit subsystem, D-135) only where the section has
    them, so every other section keeps its shape."""
    entry = {"collection_status": s.get("collection_status"),
             "reason": s.get("reason"),
             "title": section_summaries.TITLES.get(name, name),
             "summary": [[label, value] for label, value in
                         section_summaries.summarize(name, s)],
             "evidence_ref": {
                 "path": "sections/%s.json" % name,
                 "digest": (audit_digests or {}).get(name)}}
    dims = section_summaries.dimensions(name, s)
    if dims:
        entry["dimensions"] = [list(d) for d in dims]
    levels = section_summaries.levels(name, s)
    if levels:
        entry["levels"] = levels
    return entry


def build(root, inventory, assessment=None, generated_at=None, report_id=None,
          inventory_artifact=None, coverage_manifest=None, audit_sections=None,
          audit_digests=None, snapshot_id=None, framework_packs=(),
          framework_listing=None, set_aside=(), compare_with=None, handed_over=False):
    """The whole model. Assessment metadata is presentation and touches no evidence.

    `compare_with`: the earlier run to compare with, when it is not the previous one;
    `handed_over`: `root` holds only the runs this report was given (AUTH-032).

    `set_aside` (AUTH-032): earlier snapshots the caller found unusable. The comparison names
    them and why; the verification stated for the reported run does not count them."""
    generated_at = generated_at or ids.now_utc()
    report_id = report_id or ids.new_id("RPT", generated_at)
    # The run asked for when it is not the latest one: imported runs only (D-136).
    identity = (identity_evidence(root, set_aside=set_aside) if set_aside
                else identity_evidence(root) if snapshot_id in (None, _latest_snapshot(root))
                else identity_evidence(root, snapshot_id))
    art = inventory_artifact or run_inventory_artifact(inventory, identity)
    summary = _collection_summary(inventory)

    host = (inventory.get("subdomains", {}).get("host", {}).get("data") or {})
    statuses = [r["collection_status"] for r in summary]
    # Every audited section counts, not only inventory: a run with a NOT_TESTED section
    # was labelled COMPLETE and exited 0 (GA smoke test, 2026-09-27).
    # OD-V08-AU-11: a coverage section (status.COVERAGE_ONLY_SECTIONS) shows its own status and
    # reason in audit_sections and the Evidence Limits Manifest; its limits are not incompleteness.
    statuses += [completeness_status(n, s) for n, s in (audit_sections or {}).items()]
    status = "COMPLETE" if all(s == inventory_model.COLLECTED for s in statuses) \
        else "PARTIAL"

    native = (native_results(root, snapshot_id) if snapshot_id is not None
              else {"status": "NOT_SHOWN", "reason": NATIVE_NOT_LOOKED_UP})
    model = {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "report": {
            "report_id": report_id,
            "generated_at": generated_at,
            "engine_version": ENGINE_VERSION,
            # Evidence completeness only. There is deliberately no secure/insecure and no
            # pass/fail here: inventory is evidence, and a score would be a judgement the
            # data does not support.
            "status": status,
        },
        "assessment": assessment or None,
        "target": {
            "hostname": host.get("hostname"),
            "fqdn": host.get("fqdn"),
            "fqdn_source": host.get("fqdn_source"),
            "host_id": identity.get("host_id"),
        },
        "identity_evidence": identity,
        "inventory": {
            "maturity": INVENTORY_MATURITY,
            "collection_id": art["core"]["collection_id"],
            "artifact_digest": art["artifact_digest"],
            "collected_at": art["core"]["collected_at"],
            "schema_version": inventory.get("schema_version"),
            "collection_status": inventory.get("collection_status"),
            "subdomains": inventory.get("subdomains", {}),
        },
        "collection_summary": summary,
        # GA track: one line per audited domain of the committed run. Status and reason
        # only; the evidence itself stays in the bundle's section files.
        "audit_sections": ({name: _audit_section(name, s, audit_digests)
                            for name, s in sorted(audit_sections.items())}
                           if audit_sections is not None else None),
        # R1.5-P. The Evidence Limits Manifest is carried, not re-derived: the report
        # RENDERS coverage evidence and does not compute it, for the same reason a
        # renderer does not collect. Absent when the caller supplied none, so that
        # "no manifest" and "an empty manifest" stay distinguishable (NORM-034).
        "evidence_limits": coverage_manifest,
        # D-125: kept apart from collection status, with its own counters (CMP-001).
        "native_results": native,
        # D-127/D-128: the committed comparison, apart from criterion results and from
        # collection status (CMP-001); a report never compares.
        "baseline_comparison": baseline_comparison(native),
        # D-140: which part of each area a baseline tracks, what is left out of it and why.
        "baseline_coverage": baseline_coverage.matrix(
            baseline_comparison(native), audit_sections, identity.get("collection_status")),
        # v0.9: run_comparison and history, from the committed runs up to this one. Neither
        # needs, reads or changes a baseline.
        **compare_runs.report_blocks(root, snapshot_id, native.get("evaluation_id"), compare_with,
                                     handed_over),
        # D-132 (3): from the same committed sections; None when the caller gave none.
        "pam_nullok": (pam_nullok(audit_sections, snapshot_id)
                       if audit_sections is not None else None),
        "password_max_age": (password_max_age(audit_sections, snapshot_id)
                             if audit_sections is not None else None),
        # 0.7.1: what NSS declares besides each local identity file a criterion reads.
        "nss_scope": (nss_scope(audit_sections, snapshot_id, catalog.load()[0])
                      if audit_sections is not None else None),
        # D-76: what this host records, and operational observations; neither is a result.
        "recording": recording_view.derive(audit_sections),
        "observations": recording_observations.derive(audit_sections),
        "evidence_limitations": evidence_limitations(coverage_manifest),
        "limitations": (_limitations(inventory) + _coverage_limitations(coverage_manifest)
                        + ([FULL_AUDIT_KEYS_LIMITATION]
                           if identity.get("run_mode") == "FULL_AUDIT" else [])),
        # F4: only for a Full Audit run, so a standard report keeps its shape.
        **({"acquisition_authority": acquisition_authority(coverage_manifest)}
           if identity.get("run_mode") == "FULL_AUDIT" else {}),
        "provenance": {
            "engine_version": ENGINE_VERSION,
            "inventory_schema_version": inventory.get("schema_version"),
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "collection_methods": {r["subdomain"]: r["method"] for r in summary},
        },
    }
    # Model v2: the page-owned blocks, every count made once (views.py); every v1 key above
    # keeps its meaning.
    model.update(views.build(model, _registry(), framework_packs, framework_listing))
    model["personal_data"] = personal.schema()
    # v0.9: the first page reads the other blocks, so it is built after all of them.
    model["overview"] = overview.build(model)
    # The same in every format of one report; each rendering keeps its own Report ID.
    model["report_identity"] = {"content_digest": content_digest(model)}
    return model


def run_inventory_artifact(inventory, identity):
    """The inventory artifact of the reported run (0.7.1, owner 2026-12-04).

    Its time is the run's recorded `created_at` and its identifier is derived from the
    snapshot, so two renderings of one snapshot give the same `collected_at`,
    `collection_id` and `artifact_digest`. Before 0.7.1 the artifact took the time of the
    rendering, which a field named `collected_at` must never carry. A run without a
    recorded time gives None for both, rendered as "not recorded".
    """
    snapshot_id, created_at = identity.get("snapshot_id"), identity.get("created_at")
    # D-136: created_at of an imported run is the import; the evidence is from the claimed time.
    created_at = (identity.get(snapshot.IMPORT_PROVENANCE) or {}).get(
        "collection_finished_claimed", created_at)
    if not snapshot_id or not created_at:
        return artifact_module.build(inventory, collected_at=None)
    return artifact_module.build(inventory, collected_at=created_at,
                                 collection_id="INV" + snapshot_id[len("SDS"):])


# Fields that must change between two renderings of the same evidence. Excluding them is
# what makes a reproducibility claim meaningful rather than trivially false.
NON_REPRODUCIBLE = ("report.report_id", "report.generated_at")


def content_digest(report):
    """A digest over everything EXCEPT the fields that must differ per rendering.

    Two reports built from the same evidence, the same inventory artifact and the same
    assessment metadata produce the same value; changing only the assessor changes it,
    because assessment metadata is part of the report even though it is not evidence.
    """
    copy = json.loads(json.dumps(report, sort_keys=True))
    copy.pop("report_identity", None)      # the block that carries this digest
    for path in NON_REPRODUCIBLE:
        block, _, field = path.partition(".")
        copy.get(block, {}).pop(field, None)
    payload = json.dumps(copy, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()
