# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Synthetic report scenarios S01-S15 (owner, 2026-12-22), for tests and layout review.
# Implements: D-79, NORM-034, OUT-013
#
# meta:type="test-support"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""Synthetic report scenarios: usage: report_scenarios.py <output directory>

Every host, account, address and result here is invented. Runs, comparisons and verification
failures come from the real engine over a fixture host in a DEV store. A result the engine
cannot reach without a Full Audit is taken from the criterion's own rule in the catalog and is
given to the report model as an evaluation; no production check is relaxed for it."""
import copy
import hashlib
import json
import os
import struct
import sys
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import catalog, report                                   # noqa: E402
from isedraf.report import logo                                        # noqa: E402
from isedraf.report import model as report_model                       # noqa: E402
import test_baseline as baseline_                                      # noqa: E402
import test_report as report_                                          # noqa: E402

FIXED = {"generated_at": "2026-12-22T00:00:00Z", "report_id": "RPT-20261222T000000Z-0000"}
LABEL = "SYNTHETIC TEST DATA"
SCENARIOS = (
    ("S01", "Standard Audit with partial coverage"), ("S02", "Full Audit, complete collection"),
    ("S03", "Multiple failed criteria"), ("S04", "Manual review"),
    ("S05", "Mixed criterion outcomes"), ("S06", "No approved baseline"),
    ("S07", "Approved baseline without changes"), ("S08", "Approved baseline with changes"),
    ("S09", "Evidence verification failure"), ("S10", "Evaluation verification failure"),
    ("S11", "Missing evaluation"), ("S12", "Large assessment"),
    ("S13", "Long identifiers, paths, host names and IPv6"),
    ("S14", "Organization profile with logo"), ("S15", "No available evidence"))
LONG_HOST = "synthetic-" + "-".join(["very-long-host-name"] * 2) + ".example.invalid"
LONG_PATH = "/srv/" + "/".join(["a-directory-with-a-long-name"] * 6)
FULL_ADDRESS = "2001:db8:1234:5678:9abc:def0:1234:5678"
ORDER_OF_RESULTS = {"S02": ("PASS",), "S03": ("FAIL", "FAIL", "PASS"), "S04": ("MANUAL_REVIEW", "PASS"),
                    "S05": ("PASS", "FAIL", "MANUAL_REVIEW", "NOT_EVALUATED", "NOT_APPLICABLE"),
                    "S12": ("FAIL", "MANUAL_REVIEW", "NOT_EVALUATED")}
FULL_AUDIT = ("S02", "S03", "S04", "S05", "S12")


class Scenario(baseline_.Store):
    """One fixture host and store; `model()` is the report model of the scenario."""

    def runTest(self):
        """This class builds; tests/test_report_scenarios.py asserts."""

    def assessment(self, sid):
        out = {"report_title": "%s - %s %s" % (LABEL, sid, dict(SCENARIOS)[sid]),
               "notes": "%s. No real host, person or organization is described." % LABEL}
        if sid == "S14":
            mark = logo.encode(organization_mark())
            out.update(organization="Example Assessor Ltd", prepared_by="A. Assessor",
                       role="Security assessor", customer="Example Customer",
                       engagement="Synthetic host review", reference="SYN-14",
                       logo={"png_base64": mark, "sha256": "sha256:" + hashlib.sha256(
                           organization_mark()).hexdigest()})
        return out

    def prepare(self, sid):
        """Run the engine for the scenario; the store then holds what the report reads."""
        host = LONG_HOST if sid == "S13" else "synthetic-%s" % sid.lower()
        files = {"etc/hostname": host + "\n", "proc/sys/kernel/hostname": host + "\n",
                 "var/log/journal/kept": ""}          # a journal that survives a restart
        if sid == "S12":
            files["etc/passwd"] = baseline_.FILES["etc/passwd"] + "".join(
                "user%03d:x:%d:%d::/home/user%03d:/bin/sh\n" % (i, 2000 + i, 2000 + i, i)
                for i in range(300))
        if sid not in ("S07", "S08"):
            del self.files["etc/pam.d/sshd"]     # only an approval needs PAM (D-140)
        if sid in ("S07", "S08"):
            self.approve(self.audit(**files))
            files = {}
        if sid == "S08":
            files = {"etc/ssh/sshd_config": baseline_.SSHD.replace("PermitRootLogin no",
                                                                   "PermitRootLogin yes")}
        self.audit(**files)
        if sid != "S11":
            self.evaluate()
        if sid == "S09":
            self.damage("snapshots", "sections", "ssh.json")
        if sid == "S10":
            self.damage("evaluations", "", "results.json")

    def damage(self, kind, folder, name):
        base = os.path.join(self.store, kind)
        path = os.path.join(base, sorted(os.listdir(base))[-1], folder, name)
        os.chmod(path, 0o600)
        with open(path, "ab") as fh:
            fh.write(b" ")

    def inventory(self, sid, host):
        inv = copy.deepcopy(report_.synthetic_inventory())
        subs = inv["subdomains"]
        subs["host"]["data"]["hostname"] = host
        if sid == "S12":
            fs = subs["storage"]["data"]["filesystems"]
            for i in range(80):
                fs.append(dict(fs[0], mount_point="/srv/volume-%02d" % i,
                               source="/dev/mapper/synthetic-volume%02d" % i))
        if sid == "S13":
            subs["network"]["data"]["ipv6_stable"][0]["address"] = FULL_ADDRESS
            subs["storage"]["data"]["filesystems"].append(dict(
                subs["storage"]["data"]["filesystems"][0], mount_point=LONG_PATH))
        return inv

    def model(self, sid):
        self.prepare(sid)
        committed = report.committed_run(self.store)
        clean = lambda node: json.loads(json.dumps(node).replace(self.host, ""))   # noqa: E731
        sections, limits = clean(committed["sections"]), clean(committed.get("evidence_limits"))
        host = LONG_HOST if sid == "S13" else "synthetic-%s" % sid.lower()
        full = sid in FULL_AUDIT
        if full:
            for name in sections:
                sections[name].update(collection_status="COLLECTED", reason=None)
            limits["limitations"] = []
        real_identity, real_native = report_model.identity_evidence, report_model.native_results

        def identity(root):
            block = real_identity(root)
            block["evidence_root"] = "/synthetic/evidence"
            if full:
                block.update(run_mode="FULL_AUDIT", state_root_class="SYSTEM_PRODUCTION",
                             collection_status="COLLECTED", reason=None)
            return block

        def native(root, snapshot_id, *args):
            block = clean(real_native(root, snapshot_id, *args))
            return synthetic_results(block, ORDER_OF_RESULTS[sid]) if full else block
        with mock.patch.object(report_model, "identity_evidence", identity), \
                mock.patch.object(report_model, "native_results", native):
            return report.build(self.store, self.inventory(sid, host),
                                assessment=self.assessment(sid), audit_sections=sections,
                                audit_digests=committed["digests"], coverage_manifest=limits,
                                snapshot_id=committed["snapshot_id"], **FIXED)


def organization_mark(width=240, height=80):
    """A plain invented mark: a grey plate with a white diagonal band."""
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff))
    rows = b"".join(b"\0" + bytes(255 if 60 < x + y < 110 else 90 for x in range(width))
                    for y in range(height))
    return (logo.SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def synthetic_results(block, wanted):
    """The evaluation with each result replaced by one its criterion can produce, in turn."""
    registry = catalog.load()[0]
    known = dict((c["criterion_id"], c) for c in registry["criteria"])
    block = copy.deepcopy(block)
    for i, row in enumerate(block["results"]):
        rules = dict((r["result"], r["when"])
                     for r in known[row["criterion_id"]]["evaluation_semantics"]["rules"])
        result = wanted[i % len(wanted)]
        result = result if result in rules else "PASS"
        row.update(result=result, reason_code="SYNTHETIC_RESULT",
                   reason="synthetic result; the rule reads: %s" % rules[result],
                   finding_severity=known[row["criterion_id"]]["default_severity"]
                   if result == "FAIL" else None)
    block["not_evaluated"] = report_model.not_evaluated_summary(block["results"], "FULL_AUDIT",
                                                                registry)
    block["result_counts"] = {}
    for row in block["results"]:
        block["result_counts"][row["result"]] = block["result_counts"].get(row["result"], 0) + 1
    return block


def build(sid):
    """The model of one scenario, or for S15 (exit code, output, message) of the refusal."""
    case = Scenario()
    case.setUp()
    try:
        return case.run_cli(["report", "--html"]) if sid == "S15" else case.model(sid)
    finally:
        case.doCleanups()


def main(argv):
    if len(argv) != 2:
        sys.stderr.write(__doc__ + "\n")
        return 64
    os.makedirs(argv[1], exist_ok=True)
    for sid, _title in SCENARIOS:
        m = build(sid)
        texts = ({"txt": "%s\nexit %d\n%s" % (LABEL, m[0], m[2])} if sid == "S15" else
                 {"html": report.render.to_html(m), "md": report.render.to_markdown(m),
                  "json": report.render.to_json(m)})
        for extension, text in texts.items():
            with open(os.path.join(argv[1], "%s.%s" % (sid.lower(), extension)), "w",
                      encoding="utf-8") as fh:
                fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
