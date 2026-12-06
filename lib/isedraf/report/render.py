# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Renderers. They format the model and decide nothing.
# Implements: REC-005, SCOPE-063
#
# Every renderer reads the same model and adds no facts of its own. A PDF renderer added
# later reads this same structure, which is the only way two formats of one report cannot
# disagree.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""JSON and Markdown, both from the report model and from nothing else."""
import json

from ..inventory import model as inventory_model
from . import run_summary

_ASSESSMENT_LABELS = (
    ("report_title", "Report title"), ("prepared_by", "Prepared by"), ("role", "Role"),
    ("organization", "Organization"), ("email", "Email"), ("customer", "Customer"),
    ("engagement", "Engagement"), ("reference", "Reference"), ("notes", "Notes"),
)


INTERPRETER_NOT_RECORDED = "not recorded (the run was written before ISEDRAF recorded it)"


def to_json(report, indent=2):
    return json.dumps(report, indent=indent, sort_keys=True, ensure_ascii=False) + "\n"


def _gib(value):
    return "%.1f GiB" % (value / (1024.0 ** 3)) if value else "—"


def _row(out, label, value):
    out.append("%-20s %s" % (label, "—" if value in (None, "") else value))


NATIVE_FRAMING = ("Native criterion results are separate from collection status. Each one "
                  "is the result of one ISEDRAF criterion over the evidence that criterion "
                  "names, and only that; it is not a verdict on the host. "
                  "`isedraf explain <criterion>` says what a result does not establish.")


def _scalar(value):
    if isinstance(value, list):
        return "[" + "; ".join(observation_text(v) if isinstance(v, dict) else _scalar(v)
                               for v in value) + "]"
    return "none" if value is None else "%s" % (value,)


def observation_text(o):
    """One observation as text, whatever criterion made it: every field, in a fixed order.

    Observations differ per criterion (an account line, a UID shared by names, a Match
    declaration), so nothing here assumes one shape; a name with no decodable text is shown
    by its exact bytes. Used by the report and by `isedraf evaluate`."""
    if not isinstance(o, dict):
        return _scalar(o)
    fields = dict(o)
    if "name" in fields and fields["name"] is None and fields.get("name_bytes_hex"):
        fields["name"] = "hex:" + fields["name_bytes_hex"]
    fields.pop("name_bytes_hex", None)
    return ", ".join("%s=%s" % (k, _scalar(fields[k])) for k in sorted(fields))


def _observed(o):
    return observation_text(o)


def nullok_lines(block):
    """D-132 (3): the nullok observation beside ISE-ACCOUNT-002, as plain sentences."""
    if not block:
        return []
    head = "%s report observation (PAM, snapshot %s): " % (block.get("beside"),
                                                         block.get("snapshot_id"))
    status = block.get("status")
    if status == "OBSERVED":
        return [head + "pam_unix with nullok on an auth line in service %s (%s line %s)"
                % (x.get("service"), x.get("source_path"), x.get("source_line"))
                for x in block.get("lines") or []] + [block.get("note")]
    if status == "NOT_OBSERVED":
        return [head + "no auth line of pam_unix carries nullok in the PAM section"]
    if status == "NOT_ESTABLISHED":
        return [head + "no auth line of pam_unix carries nullok in what was read; the PAM "
                "section is %s, so a line in what was not read is not excluded"
                % block.get("pam_section_status")]
    return [head + "not collected; the PAM section is %s"
            % (block.get("pam_section_status") or "absent")]


def max_age_text(row):
    """One account's maximum password age: no limit, a number of days, or not collected."""
    if row.get("max_age") == "NO_LIMIT":
        return "no limit (%s)" % row.get("detail")
    if row.get("max_age") == "DAYS":
        return "%s days (%s)" % (row.get("max_days"), row.get("detail"))
    return "not collected (%s)" % row.get("detail")


def _max_age_markdown(block):
    if not block:
        return []
    out = ["## Maximum password age per local account", "", "*%s*" % block.get("note"), ""]
    if block.get("accounts_section_status") != "COLLECTED":
        out += ["The accounts section is %s%s." % (
            block.get("accounts_section_status") or "absent",
            ": " + block["accounts_section_reason"].replace("|", "\\|")
            if block.get("accounts_section_reason") else ""), ""]
    if not block.get("rows"):
        return out + ["No local account record in the committed evidence.", ""]
    out += ["| Account | UID | Maximum password age |", "|---|---|---|"]
    for r in block["rows"]:
        out.append("| %s | %s | %s |" % (("%s" % r.get("name")).replace("|", "\\|"),
                                         r.get("uid"), max_age_text(r)))
    return out + [""]


def not_evaluated_lines(summary):
    """The NOT_EVALUATED results in two groups, as the model read them (v0.7 owner review)."""
    if not summary or not summary.get("count"):
        return []
    lines = ["%d of %d criteria are NOT_EVALUATED; not evaluated is never a pass or a failure."
             % (summary["count"], summary["of"])]
    if summary["needs_full_audit"]:
        lines.append("%d need a Full Audit (`sudo isedraf audit`), which this run was not: %s."
                     % (len(summary["needs_full_audit"]), ", ".join(summary["needs_full_audit"])))
    if summary["other"]:
        named = ", ".join("%s (%s)" % (o["criterion_id"], o["reason_code"])
                          for o in summary["other"])
        lines.append("%d not evaluated for the reason in its row: %s."
                     % (len(summary["other"]), named))
    return lines


def nss_lines(nss, criterion_id):
    """0.7.1: what NSS declares besides the identity files this criterion read."""
    return ((nss or {}).get("notes") or {}).get(criterion_id) or []


def _native_markdown(native, nullok=None, nss=None):
    out = ["## Native criteria", "", "*%s*" % NATIVE_FRAMING, ""]
    status = native.get("status")
    if status != "EVALUATED":
        out += ["Not shown: %s (%s)." % ((native.get("reason") or "; ".join(
            native.get("problems") or [])).replace("|", "\\|"), status), ""]
        out += ["- %s" % line for line in nullok_lines(nullok)]
        return out + ([""] if nullok else [])
    out.append("Evaluation `%s`" % native.get("evaluation_id"))
    out += ["", "| Criterion | Result | Severity | Reason |", "|---|---|---|---|"]
    for r in native.get("results") or []:
        out.append("| %s v%s | %s | %s | %s |" % (
            r["criterion_id"], r["criterion_version"], r["result"],
            r.get("finding_severity") or "—", r["reason"].replace("|", "\\|")))
    out.append("")
    summary = not_evaluated_lines(native.get("not_evaluated"))
    if summary:
        out += ["- %s" % line for line in summary] + [""]
    for r in native.get("results") or []:
        for o in r.get("observations") or []:
            out.append("- %s observed %s" % (r["criterion_id"], _observed(o)))
        out.append("- %s scope: %s" % (r["criterion_id"], r.get("scope")))
        out += ["- %s NSS: %s" % (r["criterion_id"], line)
                for line in nss_lines(nss, r["criterion_id"])]
        if nullok and r["criterion_id"] == nullok.get("beside"):
            out += ["- %s" % line for line in nullok_lines(nullok)]
    out.append("")
    return out


COMPARISON_FRAMING = ("The comparison with the approved baseline, as the evaluation recorded it. "
                      "Approved means accepted, not secure. MODIFIED means a section's recorded "
                      "state differs from the approved one; it is REVIEW_REQUIRED, never a "
                      "regression or an improvement by itself. NOT_COMPARABLE is not a change.")
HOW_TO_APPROVE = ("`isedraf baseline approve <SDS-id>` approves a development (DEV) run; "
                  "`sudo isedraf baseline approve` approves the latest complete Full Audit run")


def _comparison_markdown(cmp_):
    out = ["## Baseline comparison", "", "*%s*" % COMPARISON_FRAMING, ""]
    status = cmp_.get("status")
    if status in ("NOT_EVALUATED", "NOT_SHOWN"):
        return out + ["Not shown: %s." % cmp_.get("reason"), ""]
    if status == "NO_BASELINE":
        out.append("No approved baseline: nothing was compared. %s." % HOW_TO_APPROVE)
        if cmp_.get("unledgered_revision"):
            out.append("")
            out.append("%s exists without its ledger record (an interrupted approval) and was "
                       "not used." % cmp_["unledgered_revision"])
        return out + [""]
    out.append("Baseline `%s`, approved from `%s` · profile `%s` · %s" % (
        cmp_.get("baseline_revision"), cmp_.get("approved_snapshot_id"),
        (cmp_.get("profile") or {}).get("profile_id"), cmp_.get("applicability")))
    if cmp_.get("reason"):
        out += ["", cmp_["reason"].replace("|", "\\|")]
    if cmp_.get("sections"):
        out += ["", "| Section | Result | Collection method changed |", "|---|---|---|"]
        for name, s in sorted(cmp_["sections"].items()):
            out.append("| %s | %s | %s |" % (name, s.get("result"),
                                              {True: "yes", False: "no"}.get(
                                                  s.get("method_changed"), "—")))
    rows = cmp_.get("changes") or []
    out.append("")
    if not rows:
        out.append("No change rows: no tracked section's state differs from the approved one.")
    for r in rows:
        if r.get("primitive") == "MODIFIED":
            out.append("- %s MODIFIED, %s (state %s → %s)" % (
                r["section"], r.get("interpretation"), r.get("before_state_hash"),
                r.get("after_state_hash")))
        else:
            out.append("- %s %s: %s" % (r["section"], r.get("primitive"),
                                        (r.get("reason") or "").replace("|", "\\|")))
    return out + [""]


def _run_summary_markdown(report):
    """0.7.1: the six run-summary lines, each linked to the section it counts."""
    out = ["## Run summary", "", "| | | Detail |", "|---|---|---|"]
    for label, text, (anchor, _html, heading) in run_summary.lines(report):
        out.append("| %s | %s | [%s](%s) |" % (label, text.replace("|", "\\|"), heading, anchor))
    return out + ["", "*%s*" % run_summary.FRAMING, ""]


def to_markdown(report):
    out = []
    r, target = report["report"], report["target"]
    inv = report["inventory"]
    d = inv.get("subdomains", {})

    def data(name):
        return (d.get(name, {}).get("data") or {})

    out.append("# ISEDRAF System Assurance Report")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| Report ID | `%s` |" % r["report_id"])
    out.append("| Generated (UTC) | %s |" % r["generated_at"])
    out.append("| ISEDRAF version | %s |" % r["engine_version"])
    out.append("| Report status | **%s** |" % r["status"])
    out.append("")
    out.append("> This report describes what was **observed**. It contains no "
               "secure/insecure verdict, because host inventory is evidence and a score "
               "would be a judgement the data does not support.")
    out.append("")
    out.extend(_run_summary_markdown(report))

    # v0.5 R5: coverage, the native results and the baseline comparison first; the target,
    # the evidence detail and the technical part (hashes, methods, limitations) follow.
    sections = report.get("audit_sections") or {}
    if sections:
        from .sections import ORDER
        out.append("## Audit sections")
        out.append("")
        out.append("| Area | Status | Reason |")
        out.append("|---|---|---|")
        rank = {n: i for i, n in enumerate(ORDER)}
        for name, s in sorted(sections.items(), key=lambda kv: rank.get(kv[0], 99)):
            out.append("| %s | %s | %s |" % (
                s.get("title") or name, s.get("collection_status"),
                (s.get("reason") or "").replace("|", "\\|") or "—"))
            for label, status, detail in s.get("dimensions") or []:
                out.append("| %s · %s | %s | %s |" % (s.get("title") or name, label, status,
                                                      (detail or "").replace("|", "\\|")))
        out.append("")
        out.append("*NOT_TESTED means not observed - never passed. The HTML report "
                   "(`isedraf report --html`) shows each area's facts and evidence "
                   "reference.*")
        out.append("")
    out.extend(_native_markdown(report.get("native_results") or {"status": "NOT_SHOWN",
                                                                  "reason": "no native results"},
                                report.get("pam_nullok"), report.get("nss_scope")))
    out.extend(_comparison_markdown(report.get("baseline_comparison") or {
        "status": "NOT_EVALUATED", "reason": "no comparison in this report"}))
    out.extend(_max_age_markdown(report.get("password_max_age")))

    assessment = report.get("assessment")
    if assessment:
        out.append("## Assessment")
        out.append("")
        out.append("| | |")
        out.append("|---|---|")
        for key, label in _ASSESSMENT_LABELS:
            if assessment.get(key):
                out.append("| %s | %s |" % (label, assessment[key]))
        out.append("")

    out.append("## Target")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| Hostname | %s |" % (target.get("hostname") or "—"))
    fqdn = target.get("fqdn")
    out.append("| FQDN | %s |" % (fqdn if fqdn else
                                  "*not resolvable locally — no resolver was consulted*"))
    out.append("| Host ID | `%s` |" % (target.get("host_id") or "—"))
    out.append("")

    # --- evidence: two blocks, two maturities, never merged ----------------------------
    ident = report["identity_evidence"]
    out.append("## Evidence")
    out.append("")
    out.append("### Host identity — %s" % ident["maturity"])
    out.append("")
    if not ident["available"]:
        out.append("No identity evidence in this evidence root: %s"
                   % (ident.get("reason") or "unknown"))
    else:
        out.append("| | |")
        out.append("|---|---|")
        out.append("| Snapshot ID | `%s` |" % ident["snapshot_id"])
        out.append("| Manifest hash | `%s` |" % ident["manifest_hash"])
        out.append("| State hash | `%s` |" % (ident.get("state_hash") or "—"))
        out.append("| Ledger record | sequence %s, `%s` |"
                   % (ident.get("ledger_sequence"), ident.get("ledger_record_hash")))
        out.append("| Collection status | %s |" % ident["collection_status"])
        out.append("| Evidence root | `%s` (%s) |"
                   % (ident["evidence_root"], ident.get("state_root_class")))
        if ident.get("run_mode"):
            out.append("| Run mode | %s |" % ident["run_mode"])
        if "interpreter" in ident:
            out.append("| Interpreter | %s |" % (ident["interpreter"] or INTERPRETER_NOT_RECORDED))
        if "acquisition_authority" in report:
            out.append("| Acquisition authority | %s |"
                       % (report["acquisition_authority"] or "not recorded (no evidence-limits record)"))
        verified = ident["verification"]["verified"]
        out.append("| Independent verification | %s |"
                   % ("**PASS** — every hash recomputed from the stored preimages"
                      if verified else "**FAIL**"))
        if ident["verification"].get("scope"):
            out.append("| Verification scope | %s |" % ident["verification"]["scope"])
        for problem in ident["verification"]["problems"]:
            out.append("| Verification problem | %s |" % problem)
    out.append("")
    out.append("### Host inventory — %s" % inv["maturity"])
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| Collection ID | %s |" % ("`%s`" % inv["collection_id"]
                                           if inv.get("collection_id") else "not recorded"))
    out.append("| Artifact digest | `%s` |" % inv["artifact_digest"])
    out.append("| Collected (UTC) | %s |" % (inv.get("collected_at") or "not recorded"))
    out.append("| Inventory schema | %s |" % inv["schema_version"])
    out.append("| Collection status | %s |" % inv["collection_status"])
    out.append("")
    out.append("The artifact digest is a content SHA-256 over the deterministic "
               "inventory artifact. It is **not** a snapshot hash and the inventory is "
               "**not** inside the frozen snapshot.")
    out.append("")

    # --- the system profile -------------------------------------------------------------
    platform, machine = data("platform"), data("machine")
    out.append("## Platform")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| Operating system | %s |" % (platform.get("pretty_name") or "—"))
    out.append("| Version | %s |" % (platform.get("version_id") or "—"))
    out.append("| Family | %s |" % (platform.get("family") or "—"))
    out.append("| Kernel | `%s` |" % (platform.get("kernel_release") or "—"))
    out.append("| Architecture | %s |" % (platform.get("architecture") or "—"))
    out.append("| Init system | %s |" % (platform.get("init_system") or "—"))
    virt = machine.get("virtualized")
    out.append("| Machine | %s |" % {True: "virtual", False: "physical",
                                     None: "unknown"}[virt])
    out.append("| Hypervisor | %s |" % (machine.get("hypervisor") or "—"))
    out.append("| Vendor / product | %s / %s |" % (machine.get("vendor") or "—",
                                                   machine.get("product") or "—"))
    out.append("")

    compute, memory = data("compute"), data("memory")
    out.append("## Compute and memory")
    out.append("")
    out.append("*Hardware observations. They change legitimately on virtualized hosts "
               "and do not by themselves indicate configuration drift.*")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| CPU | %s |" % (compute.get("cpu_model") or "—"))
    out.append("| Vendor | %s |" % (compute.get("cpu_vendor") or "—"))
    out.append("| Sockets / cores per socket | %s / %s |"
               % (compute.get("sockets") or "—", compute.get("cores_per_socket") or "—"))
    out.append("| Logical CPUs | %s |" % (compute.get("logical_cpus") or "—"))
    out.append("| Memory | %s |" % _gib(memory.get("total_bytes")))
    out.append("| Swap | %s |" % _gib(memory.get("swap_total_bytes")))
    out.append("")

    storage = data("storage")
    out.append("## Storage")
    out.append("")
    devices = storage.get("devices") or []
    if devices:
        # D-114. Column headers name the SOURCE, so a reader cannot mistake a kernel
        # flag for a physical fact: "Kernel removable flag", not "Removable".
        out.append("| Device | Size | Kernel subsystem | Queue rotational | "
                   "Kernel removable flag | Vendor | Model |")
        out.append("|---|---|---|---|---|---|---|")
        for dev in devices:
            size = "%.1f GB" % (dev["size_bytes"] / 1e9) if dev.get("size_bytes") else "—"

            def tri(v):
                return "—" if v is None else ("true" if v else "false")

            out.append("| `%s` | %s | %s | %s | %s | %s | %s |"
                       % (dev["name"], size,
                          dev.get("kernel_subsystem") or "—",
                          tri(dev.get("queue_rotational")),
                          tri(dev.get("kernel_removable")),
                          dev.get("vendor") or "—",
                          dev.get("model") or "—"))
        out.append("")
        out.append("*Kernel-reported block-device attributes. `Queue rotational` and "
                   "`Kernel removable flag` describe how Linux presents the block "
                   "queue; neither establishes the physical storage medium, and a "
                   "block device does not necessarily correspond to one physical "
                   "disk.*")
        out.append("")
    filesystems = storage.get("filesystems") or []
    if filesystems:
        out.append("| Mount point | Source | Type | Mode | Options |")
        out.append("|---|---|---|---|---|")
        for fs in filesystems:
            out.append("| `%s` | `%s` | %s | %s | `%s` |"
                       % (fs["mount_point"], fs["source"], fs["fstype"],
                          "read-only" if fs["read_only"] else "read-write",
                          ",".join(fs["options"][:6])))
        out.append("")
    utilisation = storage.get("utilisation") or []
    if utilisation:
        out.append("**Utilisation** — a volatile observation, not configuration:")
        out.append("")
        out.append("| Mount point | Used |")
        out.append("|---|---|")
        for u in utilisation:
            out.append("| `%s` | %s%% |" % (u["mount_point"],
                                            round(u["used_permille"] / 10.0, 1)))
        out.append("")

    network, dns = data("network"), data("dns")
    out.append("## Network")
    out.append("")
    interfaces = [i for i in (network.get("interfaces") or []) if not i["loopback"]]
    if interfaces:
        out.append("| Interface | State | MTU |")
        out.append("|---|---|---|")
        for i in interfaces:
            out.append("| `%s` | %s | %s |" % (i["name"], i["state"] or "—",
                                               i["mtu"] or "—"))
        out.append("")
    ipv4 = [a for a in (network.get("ipv4") or []) if not a["loopback"]]
    if ipv4:
        out.append("**IPv4**")
        out.append("")
        out.append("| Address | Interface | Scope |")
        out.append("|---|---|---|")
        for a in ipv4:
            out.append("| `%s/%s` | `%s` | %s |" % (a["address"], a["prefix_length"],
                                                    a["interface"], a["scope"] or "—"))
        out.append("")
    stable = [a for a in (network.get("ipv6_stable") or [])
              if a["classification"] != inventory_model.IPV6_LOOPBACK]
    volatile = network.get("ipv6_volatile") or []
    if stable or volatile:
        out.append("**IPv6**")
        out.append("")
        out.append("| Address | Interface | Classification |")
        out.append("|---|---|---|")
        for a in stable:
            out.append("| `%s/%s` | `%s` | %s |" % (a["address"], a["prefix_length"],
                                                    a["interface"],
                                                    a["classification"]))
        for a in volatile:
            out.append("| `%s/%s` | `%s` | **%s** |" % (a["address"],
                                                        a["prefix_length"],
                                                        a["interface"],
                                                        a["classification"]))
        out.append("")
        if volatile:
            out.append("Temporary privacy addresses rotate by design (RFC 4941) and are "
                       "reported separately from stable configuration.")
            out.append("")
    routes = network.get("default_routes") or []
    if routes:
        out.append("| Default route | Gateway | Interface |")
        out.append("|---|---|---|")
        for route in routes:
            out.append("| %s | `%s` | `%s` |" % (route["family"],
                                                 route.get("gateway") or "—",
                                                 route.get("interface") or "—"))
        out.append("")
    out.append("**DNS** — %s" % (", ".join("`%s`" % s for s in (dns.get("servers") or []))
                                 or "none observed"))
    if dns.get("method"):
        out.append("")
        out.append("Source: `%s`%s" % (dns["method"],
                                       " (%s)" % dns["note"] if dns.get("note") else ""))
    out.append("")
    out.append("Addresses and routes describe local configuration. They do not prove "
               "that anything outside this host can reach it.")
    out.append("")

    time_data = data("time")
    out.append("## Time")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| Timezone | %s |" % (time_data.get("timezone") or "—"))
    out.append("| NTP provider | %s |" % (time_data.get("provider") or "none detected"))
    enabled = time_data.get("ntp_enabled")
    synced = time_data.get("synchronized")
    out.append("| NTP enabled | %s |" % {True: "yes", False: "no",
                                         None: "unknown"}[enabled])
    out.append("| **Clock synchronized** | %s |" % {True: "yes", False: "**NO**",
                                                    None: "unknown"}[synced])
    if time_data.get("source"):
        out.append("| Current source | `%s` (stratum %s) |"
                   % (time_data["source"], time_data.get("stratum")))
    if time_data.get("offset_nanoseconds") is not None:
        out.append("| Offset | %s ms |"
                   % round(time_data["offset_nanoseconds"] / 1e6, 3))
    out.append("")
    out.append("*NTP enabled and clock synchronized are different facts.* Configuration "
               "says what was intended; synchronization says what is true now.")
    if synced is False:
        out.append("")
        out.append("> **CLOCK_UNSYNCHRONIZED.** Event times observed on this host carry "
                   "no ordering guarantee (`REC-005`).")
    out.append("")

    out.append("## Collection completeness")
    out.append("")
    out.append("| Subdomain | Status | Method | Reason |")
    out.append("|---|---|---|---|")
    for row in report["collection_summary"]:
        out.append("| %s | %s | `%s` | %s |"
                   % (row["subdomain"], row["collection_status"],
                      row.get("method") or "—", row.get("reason") or "—"))
    out.append("")
    out.append("An incomplete observation is reported as incomplete. A missing tool is "
               "`NOT_TESTED`, a present tool that failed is `ERROR`, and neither is "
               "rendered as an empty success.")
    out.append("")

    limits = report.get("evidence_limitations") or {"recorded": False, "items": [],
                                                    "note": None}
    out.append("## Evidence limitations")
    out.append("")
    out.append("*%s*" % limits.get("note"))
    out.append("")
    if limits.get("items"):
        out.append("| Section | Source | Status | Reason | Impact |")
        out.append("|---|---|---|---|---|")
        for item in limits["items"]:
            out.append("| %s | %s | %s | %s | %s |" % tuple(
                (str(v) if v is not None else "—").replace("|", "\\|") for v in (
                    item["section"], item["source"], item["status"], item["reason"],
                    " ".join(item["impact"]))))
        out.append("")
    out.append("## Limitations")
    out.append("")
    for limitation in report["limitations"]:
        out.append("- %s" % limitation)
    out.append("")
    return "\n".join(out) + "\n"


# --- Report 0.1: static HTML (GA v0.1) ------------------------------------------------------
# One page, no script, no external resource, every value escaped. It renders the model and
# nothing else, exactly like to_markdown: host-derived text is data, never markup (OUT-013).

def _esc(value):
    """HTML-escape any value. `html` is not on the runtime import allowlist, so it is done here."""
    text = "" if value is None else "%s" % (value,)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


_STYLE = """
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;color:#1d2330;
background:#f6f7f9;line-height:1.45}
main{max-width:980px;margin:0 auto;padding:16px}
h1{font-size:1.5rem;margin:.2rem 0}h2{font-size:1.1rem;margin:0 0 .4rem}
.banner{background:#1d2330;color:#fff;padding:16px}
.banner .facts{font-weight:700;letter-spacing:.02em}
.banner p{margin:.3rem 0 0;max-width:780px}
section,.panel{background:#fff;border:1px solid #d9dde3;border-radius:6px;padding:12px 14px;
margin:12px 0}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:4px 6px;
border-bottom:1px solid #eceef2;vertical-align:top;overflow-wrap:anywhere}
th{font-weight:600;color:#4a5264;width:34%}
.status{display:inline-block;padding:1px 8px;border-radius:10px;font-size:.85rem;font-weight:600}
.COLLECTED{background:#e3f4e8;color:#17602f}.PARTIAL{background:#fff3d6;color:#7a5200}
.NOT_TESTED{background:#e9ecf2;color:#39414f}.ERROR{background:#fde2e2;color:#8a1c1c}
.PASS{background:#e3f4e8;color:#17602f}.FAIL{background:#fde2e2;color:#8a1c1c}
.NOT_EVALUATED{background:#e9ecf2;color:#39414f}
.reason{color:#4a5264;font-size:.92rem}.ref{font-family:ui-monospace,monospace;
font-size:.8rem;color:#4a5264;overflow-wrap:anywhere}
"""


def _ordered(sections):
    from .sections import ORDER
    rank = {name: i for i, name in enumerate(ORDER)}
    return sorted(sections.items(), key=lambda kv: (rank.get(kv[0], len(rank)), kv[0]))


def _status(value):
    return '<span class="status %s">%s</span>' % (_esc(value), _esc(value))


def to_html(report):
    """Report 0.1: a factual rendering of one committed audit run."""
    ident = report.get("identity_evidence") or {}
    sections = report.get("audit_sections") or {}
    overall = report["report"]["status"]
    unprivileged = ident.get("state_root_class") in ("DEV", "USER_PRODUCTION")
    # AUTH-009: the report line is the run mode's - UNPRIVILEGED or FULL_AUDIT.
    level = ("FULL_AUDIT" if ident.get("run_mode") == "FULL_AUDIT"
             else "UNPRIVILEGED" if unprivileged else ident.get("state_root_class"))
    out = []
    w = out.append
    w('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
      '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
      '<title>ISEDRAF Host Evidence Report</title>\n<style>%s</style>\n</head>\n<body>\n'
      % _STYLE)
    w('<header class="banner"><main>\n<h1>ISEDRAF Host Evidence Report</h1>\n')
    w('<div class="facts">PRIVILEGE LEVEL: %s &middot; OVERALL EVIDENCE: %s</div>\n'
      % (_esc(level), _esc(overall)))
    if unprivileged:
        w("<p>This run had no elevated privilege. Facts that need it were NOT_TESTED. "
          "NOT_TESTED does not mean those controls passed; it means they were not "
          "observed.</p>\n")
    if ident.get("state_root_class") == "DEV":
        w("<p>Development evidence (DEV): not production evidence.</p>\n")
    w("</main></header>\n<main>\n")

    # 0.7.1: the six run-summary lines, each linked to the panel it counts.
    w('<div class="panel" id="run-summary"><h2>Run summary</h2><table>\n')
    for label, text, (_md, target, heading) in run_summary.lines(report):
        w('<tr><th>%s</th><td>%s</td><td><a href="%s">%s</a></td></tr>\n'
          % (_esc(label), _esc(text.replace("`", "")), _esc(target), _esc(heading)))
    w('</table>\n<p class="reason">%s</p></div>\n' % _esc(run_summary.FRAMING))

    w('<div class="panel" id="run"><h2>Run</h2><table>\n')
    for label, value in (("Host", (report.get("target") or {}).get("hostname")),
                         ("Host id (pseudonymous)", ident.get("host_id")),
                         ("Snapshot", ident.get("snapshot_id")),
                         ("Run", ident.get("run_id")),
                         ("Collected at", ident.get("created_at")),
                         ("Report generated", report["report"].get("generated_at")),
                         ("Engine version", report["report"].get("engine_version")),
                         ("Evidence class", ident.get("state_root_class"))):
        w("<tr><th>%s</th><td>%s</td></tr>\n" % (_esc(label), _esc(value)))
    if ident.get("run_mode"):
        w("<tr><th>Run mode</th><td>%s</td></tr>\n" % _esc(ident["run_mode"]))
    if "interpreter" in ident:
        w("<tr><th>Interpreter</th><td>%s</td></tr>\n"
          % _esc(ident["interpreter"] or INTERPRETER_NOT_RECORDED))
    if "acquisition_authority" in report:
        w("<tr><th>Acquisition authority</th><td>%s</td></tr>\n"
          % _esc(report["acquisition_authority"] or "not recorded (no evidence-limits record)"))
    verification = ident.get("verification") or {}
    verified = verification.get("verified")
    w("<tr><th>Evidence verification</th><td>%s</td></tr>\n"
      % ("verified: hashes, bindings and ledger chain hold" if verified
         else "NOT VERIFIED" if verified is False else "not performed"))
    if verification.get("scope"):
        w("<tr><th>Verification scope</th><td>%s</td></tr>\n" % _esc(verification["scope"]))
    w("</table>\n")
    for problem in verification.get("problems") or []:
        w('<p class="reason">%s</p>\n' % _esc(problem))
    w("</div>\n")

    w('<div class="panel" id="sections"><h2>Sections</h2><table>\n')
    for name, s in _ordered(sections):
        w('<tr><th><a href="#section-%s">%s</a></th><td>%s</td></tr>\n'
          % (_esc(name), _esc(s.get("title") or name), _status(s.get("collection_status"))))
    w("</table></div>\n")

    # v0.5 R5: coverage, the native results and the baseline comparison first; the
    # per-section evidence detail, with its digests, follows them.
    native = report.get("native_results") or {"status": "NOT_SHOWN", "reason": "no native results"}
    nullok = report.get("pam_nullok")
    w('<div class="panel" id="native-criteria"><h2>Native criteria</h2>\n'
      '<p class="reason">%s</p>\n' % _esc(NATIVE_FRAMING))
    if native.get("status") != "EVALUATED":
        w("<p>Not shown: %s (%s).</p>\n" % (_esc(native.get("reason") or "; ".join(
            native.get("problems") or [])), _esc(native.get("status"))))
        for line in nullok_lines(nullok):
            w('<p class="reason">%s</p>\n' % _esc(line))
    else:
        w('<p class="ref">evaluation: %s</p>\n<table>\n' % _esc(native.get("evaluation_id")))
        for r in native.get("results") or []:
            w("<tr><th>%s v%s</th><td>%s %s</td><td>%s</td></tr>\n" % (
                _esc(r["criterion_id"]), _esc(r["criterion_version"]), _status(r["result"]),
                _esc(r.get("finding_severity") or ""), _esc(r["reason"])))
            for o in r.get("observations") or []:
                w("<tr><th></th><td colspan=\"2\">observed %s</td></tr>\n" % _esc(_observed(o)))
            w('<tr><th></th><td colspan="2" class="reason">scope: %s</td></tr>\n'
              % _esc(r.get("scope")))
            for line in nss_lines(report.get("nss_scope"), r["criterion_id"]):
                w('<tr><th></th><td colspan="2" class="reason">NSS: %s</td></tr>\n' % _esc(line))
            if nullok and r["criterion_id"] == nullok.get("beside"):
                for line in nullok_lines(nullok):
                    w('<tr><th></th><td colspan="2">%s</td></tr>\n' % _esc(line))
        w("</table>\n")
        for line in not_evaluated_lines(native.get("not_evaluated")):
            w('<p class="reason">%s</p>\n' % _esc(line.replace("`", "")))
    w("</div>\n")

    cmp_ = report.get("baseline_comparison") or {"status": "NOT_EVALUATED",
                                                 "reason": "no comparison in this report"}
    w('<div class="panel" id="baseline-comparison"><h2>Baseline comparison</h2>\n'
      '<p class="reason">%s</p>\n'
      % _esc(COMPARISON_FRAMING))
    if cmp_.get("status") in ("NOT_EVALUATED", "NOT_SHOWN"):
        w("<p>Not shown: %s.</p>\n" % _esc(cmp_.get("reason")))
    elif cmp_.get("status") == "NO_BASELINE":
        w("<p>No approved baseline: nothing was compared. %s.</p>\n" % _esc(HOW_TO_APPROVE))
        if cmp_.get("unledgered_revision"):
            w("<p>%s exists without its ledger record (an interrupted approval) and was not "
              "used.</p>\n" % _esc(cmp_["unledgered_revision"]))
    else:
        w('<p class="ref">baseline %s, approved from %s &middot; profile %s &middot; %s</p>\n'
          % (_esc(cmp_.get("baseline_revision")), _esc(cmp_.get("approved_snapshot_id")),
             _esc((cmp_.get("profile") or {}).get("profile_id")),
             _esc(cmp_.get("applicability"))))
        if cmp_.get("reason"):
            w('<p class="reason">%s</p>\n' % _esc(cmp_["reason"]))
        if cmp_.get("sections"):
            w("<table>\n<tr><th>Section</th><th>Result</th><th>Collection method changed</th>"
              "</tr>\n")
            for name, s in sorted(cmp_["sections"].items()):
                w("<tr><th>%s</th><td>%s</td><td>%s</td></tr>\n" % (
                    _esc(name), _esc(s.get("result")),
                    {True: "yes", False: "no"}.get(s.get("method_changed"), "")))
            w("</table>\n")
        rows = cmp_.get("changes") or []
        if not rows:
            w("<p>No change rows: no tracked section's state differs from the approved one."
              "</p>\n")
        for r in rows:
            if r.get("primitive") == "MODIFIED":
                w("<p>%s MODIFIED, %s</p>\n" % (_esc(r["section"]),
                                                 _esc(r.get("interpretation"))))
            else:
                w("<p>%s %s: %s</p>\n" % (_esc(r["section"]), _esc(r.get("primitive")),
                                         _esc(r.get("reason"))))
    w("</div>\n")

    ages = report.get("password_max_age")
    if ages:
        w('<div class="panel"><h2>Maximum password age per local account</h2>\n'
          '<p class="reason">%s</p>\n' % _esc(ages.get("note")))
        if ages.get("accounts_section_status") != "COLLECTED":
            w("<p>The accounts section is %s%s.</p>\n" % (
                _esc(ages.get("accounts_section_status") or "absent"),
                _esc(": " + ages["accounts_section_reason"])
                if ages.get("accounts_section_reason") else ""))
        if ages.get("rows"):
            w("<table>\n<tr><th>Account</th><th>UID</th><th>Maximum password age</th></tr>\n")
            for row in ages["rows"]:
                w("<tr><td>%s</td><td>%s</td><td>%s</td></tr>\n" % (
                    _esc(row.get("name")), _esc(row.get("uid")), _esc(max_age_text(row))))
            w("</table>\n")
        else:
            w("<p>No local account record in the committed evidence.</p>\n")
        w("</div>\n")

    for name, s in _ordered(sections):
        w('<section id="section-%s">\n<h2>%s %s</h2>\n'
          % (_esc(name), _esc(s.get("title") or name), _status(s.get("collection_status"))))
        if s.get("reason"):
            w('<p class="reason">%s</p>\n' % _esc(s["reason"]))
        rows = s.get("summary") or []
        if rows:
            w("<table>\n")
            for label, value in rows:
                w("<tr><th>%s</th><td>%s</td></tr>\n" % (_esc(label), _esc(value)))
            w("</table>\n")
        ref = s.get("evidence_ref") or {}
        w('<p class="ref">evidence: %s &middot; %s</p>\n</section>\n'
          % (_esc(ref.get("path")), _esc(ref.get("digest") or "unbound")))

    limits = report.get("evidence_limitations") or {"recorded": False, "items": [],
                                                    "note": None}
    w('<div class="panel"><h2>Evidence limitations</h2>\n<p>%s</p>\n'
      % _esc(limits.get("note")))
    if limits.get("items"):
        w("<table>\n<tr><th>Section</th><th>Source</th><th>Status</th><th>Reason</th>"
          "<th>Impact</th></tr>\n")
        for item in limits["items"]:
            w("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n" % (
                _esc(item["section"]), _esc(item["source"] or "—"), _esc(item["status"]),
                _esc(item["reason"] or "—"), _esc(" ".join(item["impact"]))))
        w("</table>\n")
    w("</div>\n")
    w('<div class="panel"><h2>Limitations</h2><ul>\n')
    for item in report.get("limitations") or []:
        w("<li>%s</li>\n" % _esc(item))
    w("</ul></div>\n</main>\n</body>\n</html>\n")
    return "".join(out)
