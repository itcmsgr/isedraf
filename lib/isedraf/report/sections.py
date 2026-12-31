# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: A few factual lines per committed audit section, for Report 0.1.
# Implements: OUT-010, D-117
#
# Presentation only: it reads one committed section's evidence and states what it contains -
# counts and plain host facts. No judgement (no pass, no fail, no score), no collection, and
# no free text from account or configuration files, which stays in the evidence itself.
#
# meta:type="renderer"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Factual summaries of committed audit sections."""
from ..auditsys import model as auditsys_model

# Report order (owner, 2026-09-27): the host first, then identity, then access paths.
ORDER = ("inventory", "time", "auditsys", "accounts", "nss", "hostname", "mounts", "ssh", "pam",
         "sudo", "authorizedkeys", "loginpolicy")

TITLES = {
    "inventory": "Host and platform", "nss": "Name service (NSS) configuration",
    "hostname": "Hostname", "accounts": "Local accounts and groups", "sudo": "sudo",
    "ssh": "SSH server configuration", "pam": "PAM", "loginpolicy": "Login policy",
    "mounts": "Mounts", "authorizedkeys": "SSH authorized keys",
    "time": "Time synchronization",
    "auditsys": "Linux audit subsystem (declared configuration)",
}


def _data(evidence, subdomain):
    return (((evidence or {}).get("subdomains") or {}).get(subdomain) or {}).get("data") or {}


def _inventory(e):
    host, plat = _data(e, "host"), _data(e, "platform")
    comp, mem = _data(e, "compute"), _data(e, "memory")
    net, sto = _data(e, "network"), _data(e, "storage")
    total = mem.get("total_bytes")
    return [
        ("Hostname", host.get("hostname")),
        ("FQDN", host.get("fqdn")),
        ("Operating system", plat.get("pretty_name")),
        ("Kernel", plat.get("kernel_release")),
        ("Architecture", plat.get("architecture")),
        ("CPU", comp.get("cpu_model")),
        ("Logical CPUs", comp.get("logical_cpus")),
        ("Memory", "%.1f GiB" % (total / 1024.0 ** 3) if total else None),
        ("Network interfaces", len(net.get("interfaces") or []) if net else None),
        ("Block devices", len(sto.get("devices") or []) if sto else None),
    ]


def _accounts(e):
    accounts = e.get("local_accounts") or []
    effective = ((e.get("nss_file_effectiveness") or {}).get("etc/passwd") or {})
    return [
        ("Local account records (/etc/passwd)", len(accounts)),
        ("Accounts with uid 0", sum(1 for a in accounts if a.get("uid") == 0)),
        ("Local group records (/etc/group)", len(e.get("local_groups") or [])),
        ("/etc/passwd consulted by NSS", effective.get("files_effective")),
    ]


def _nss(e):
    rows = []
    for rec in e.get("records") or []:
        if rec.get("database") in ("passwd", "group", "shadow", "initgroups"):
            rows.append(("%s" % rec["database"],
                         " ".join(x.get("service") or "?" for x in rec.get("entries") or [])))
    return rows or [("Identity databases", "none declared")]


def _hostname(e):
    return [("Declared (/etc/hostname)", (e.get("declared") or {}).get("value")),
            ("Active (kernel)", (e.get("active") or {}).get("value")),
            ("Declared vs active", e.get("relation"))]


def _records(e):
    return [("Records observed", len((e or {}).get("records") or []))]


MATCH_NOT_RESOLVED = ("not resolved by this audit: sshd -T ran without a connection context, "
                      "so Match blocks were not applied; the Match blocks are recorded as "
                      "declared configuration")


def ssh_dimensions(e):
    """AUTH-031: [(dimension, collection status, detail)] for an ssh section with a resolved
    dimension, else None. Each dimension keeps its own status; the global effective
    configuration is never presented as the effective configuration of every connection."""
    provenance = (e or {}).get("provenance") or {}
    resolved = provenance.get("resolved")
    if not resolved:
        return None
    records = (e or {}).get("records") or []
    settings = [r for r in records if r.get("kind") == "RESOLVED_SETTING"]
    declared = provenance.get("declared") or {}
    d_status = declared.get("status") or "NOT RECORDED SEPARATELY"
    d_detail = "%d records" % (len(records) - len(settings))
    if declared.get("status") not in (None, "COLLECTED") and declared.get("reason"):
        d_detail += "; " + declared["reason"]
    r_status = resolved.get("status")
    r_detail = ("%d settings" % len(settings) if r_status == "COLLECTED"
                else (resolved.get("reason") or "no reason recorded"))
    return [("Declared configuration", d_status, d_detail),
            ("Global effective configuration (sshd -T, global only)", r_status, r_detail),
            ("Match-dependent (connection-specific) values", "NOT_TESTED", MATCH_NOT_RESOLVED)]


def _ssh(e):
    """A declared-only section renders exactly as before."""
    dims = ssh_dimensions(e)
    if dims is None:
        return _records(e)
    return [(label, "%s - %s" % (status, detail)) for label, status, detail in dims]


AUDITSYS_LEVELS = (("declared", "Declared configuration (files on disk)"),
                   ("active", "Active (loaded in the kernel)"),
                   ("observed", "Observed (local audit log)"),
                   ("health", "Operational health"))


def auditsys_levels(e):
    """v0.8 (AU-L1): one row per level, each with its own status and reason; never merged.
    Summary rows, not report dimensions: the report's shape is unchanged by this section."""
    levels = (e or {}).get("levels") or {}
    out = []
    for key, label in AUDITSYS_LEVELS:
        level = levels.get(key) or {}
        status = level.get("collection_status") or "NOT RECORDED"
        detail = level.get("reason") or (
            "%d rule line(s), %d daemon setting(s)" % (len(e.get("rules") or []),
                                                       len(e.get("daemon_settings") or []))
            if key == "declared" else "")
        out.append((label, "%s - %s" % (status, detail) if detail else status))
    return out


def levels(name, section):
    """The audit subsystem's recorded levels, each with its own status and reason, as the
    section holds them (D-135: four independent levels); empty when it holds none. Only the
    recorded values are carried: a level the section does not hold is absent here, never
    filled in, and the report model's page 3 says NOT_TESTED for it."""
    if name != "auditsys" or not isinstance(section.get("evidence"), dict):
        return {}
    recorded = section["evidence"].get("levels")
    if not isinstance(recorded, dict):
        return {}
    out = {}
    for key, _label in AUDITSYS_LEVELS:
        level = recorded.get(key)
        if isinstance(level, dict):
            out[key] = {"collection_status": level.get("collection_status"),
                        "reason": level.get("reason")}
    return out


def dimensions(name, section):
    """The per-dimension rows of a section, for both formats; empty when it has none."""
    if name != "ssh" or section.get("evidence") is None:
        return []
    try:
        return ssh_dimensions(section["evidence"]) or []
    except (AttributeError, TypeError, KeyError):
        return []


_ANSWER_WORDS = {"ANSWER_YES": "yes", "ANSWER_NO": "no", "ANSWER_PARTIAL": "partly",
                 "ANSWER_UNKNOWN": "unknown", "ANSWER_NOT_TESTED": "not tested"}
_AUDITSYS_ANSWER_LABELS = (
    ("AUDIT_DECLARED_IMMUTABLE", "Declared immutable (-e 2)"),
    ("AUDIT_DECLARED_FAILURE_MODE", "Declared failure mode (-f)"),
    ("AUDIT_DECLARED_BACKLOG_LIMIT", "Declared backlog limit (-b)"),
    ("AUDIT_DECLARED_LOGINUID_IMMUTABLE", "Declared login identity immutable"),
    ("AUDIT_DECLARED_EXCLUSION_RULES", "Declared rules that suppress records"),
    ("AUDIT_DECLARED_LOCAL_LOG_WRITING", "Declared local log writing"),
)


def _auditsys(e):
    """v0.8: the declared configuration's answers in plain words, each labelled DECLARED."""
    found = dict((a.get("id"), a) for a in (e.get("answers") or []))
    rows = auditsys_levels(e)
    rows.append(("Level of these answers", "DECLARED - what the files say for the next load; "
                 "not what is loaded, and not whether anything is recorded"))
    for key, label in _AUDITSYS_ANSWER_LABELS:
        a = found.get(key)
        if a is None:
            continue
        word = _ANSWER_WORDS.get(a.get("answer"), a.get("answer"))
        if a.get("value") not in (None, True, False):
            word = "%s (%s)" % (word, a.get("value"))
        rows.append((label, "%s - %s" % (word, a.get("basis"))))
    asked = [s for s in (e.get("kernel_sources") or {}).values() if s.get("operation_id")]
    if asked:
        rows.append(("How the kernel was asked", auditsys_model.KERNEL_ACQUISITION))
    for settings in e.get("kernel_settings") or []:
        counters = e.get("kernel_counters") or {}
        rows.append(("Kernel auditing (loaded state)", "enabled %s, failure mode %s, records "
                     "lost %s, receiving process %s" % (
                         settings.get("enabled"), settings.get("failure"), counters.get("lost"),
                         counters.get("pid") or "none")))
    comparison = e.get("loaded_comparison") or {}
    if comparison.get("result") not in (None, "NOT_TESTED"):
        rows.append(("Declared rules vs loaded rules", "%s - %d only declared, %d only loaded"
                     % (comparison["result"], len(comparison.get("declared_only") or []),
                        len(comparison.get("loaded_only") or []))))
    for state in e.get("service") or []:
        rows.append(("Audit daemon service", "%s, %s" % (state.get("load_state"),
                                                         state.get("active_state"))))
    load = e.get("load_order") or {}
    rows.append(("Rule files in load order", len(load.get("files") or []) or None))
    rows.append(("Compiled rule file vs rules directory",
                 (e.get("composite_consistency") or {}).get("result")))
    return rows


CLOCK_RESERVATION = ("CLOCK_UNSYNCHRONIZED: a reservation on this run's event times, from the "
                     "state observed at collection (REC-005)")


def _ns(value, unit_label="ns"):
    return None if value is None else "%+d %s" % (value, unit_label)


def _chrony_flag(flag):
    if not flag:
        return None
    return "service %s; rtcsync %s" % (
        {True: "running (%s)" % flag.get("service_unit"), False: "not running",
         None: "not established"}[flag.get("service_running")],
        "set in %s" % flag["rtcsync_at"] if flag.get("rtcsync_at") else "not found")


def _time(e):
    """v0.7.x (owner decisions 2026-12-01): what the host reported about its clock."""
    kernel = e.get("kernel") or {}
    chrony = e.get("chrony") or {}
    tracking = chrony.get("tracking") or {}
    selected = ((chrony.get("sources") or {}).get("selected") or [])
    timesyncd = ((e.get("timesyncd") or {}).get("status") or {})
    declared = e.get("declared") or {}
    offset = tracking.get("offset_ns") if tracking else timesyncd.get("offset_ns")
    source = None
    if tracking.get("reference_id") not in (None, "00000000"):
        source = "%s (reference %s), stratum %s, leap status %s" % (
            ", ".join(selected) or tracking.get("reference_name") or "unnamed",
            tracking.get("reference_id"), tracking.get("stratum"), tracking.get("leap_status"))
    elif timesyncd.get("server_address"):
        source = "%s, stratum %s, packet count %s" % (
            timesyncd.get("server_address"), timesyncd.get("stratum"),
            timesyncd.get("packet_count"))
    flag = {True: "synchronized", False: "not synchronized", None: "not read"}[
        kernel.get("synchronized")]
    rows = [
        ("Answer", "%s - %s" % (e.get("answer"), e.get("answer_explanation"))),
        ("Mechanism", (e.get("mechanism") or {}).get("name")),
        ("Kernel flag", "%s (timedatectl NTPSynchronized)" % flag),
        ("chronyd and this flag", _chrony_flag(chrony.get("kernel_flag"))),
        ("Selected source", source),
        ("Offset (measurement, local - reference)", _ns(offset)),
        ("Last offset (chrony, separate measurement)", _ns(tracking.get("last_offset_ns"))),
        ("Declared sources", len(declared.get("sources") or []) or None),
        ("Unresolved configuration", ", ".join(
            "%s %s (%s)" % (u.get("directive"), u.get("target"), u.get("reason"))
            for u in (declared.get("unresolved") or [])) or None),
    ]
    if e.get("answer") == "REPORTED_NOT_SYNCHRONIZED":
        rows.append(("Event times", CLOCK_RESERVATION))
    return rows


_SUMMARIES = {"inventory": _inventory, "accounts": _accounts, "nss": _nss,
              "hostname": _hostname, "ssh": _ssh, "time": _time, "auditsys": _auditsys}


def summarize(name, section):
    """[(label, value)] for one committed section; empty when it holds no evidence."""
    evidence = section.get("evidence")
    if evidence is None:
        return []
    try:
        rows = _SUMMARIES.get(name, _records)(evidence)
    except (AttributeError, TypeError, KeyError):
        # A summary is a convenience, never evidence: an unexpected shape shows nothing
        # rather than something wrong. The section's evidence file remains authoritative.
        return []
    return [(label, value) for label, value in rows if value not in (None, "", [])]
