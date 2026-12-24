#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Reference generator for the v0.9 baseline vectors: profile, revision, new state objects.
# Implements: NORM-039, SCOPE-045, SCOPE-073, SCOPE-074, BASE-021, BASE-027, DELTA-007
#
# Written from the text of D-140 and of the requirements it amends, not from lib/: it imports
# nothing from lib/isedraf. Canonical bytes and HASH_FRAME_V1 come from the W1-A reference
# generator, the state object of a whole section from the v0.4 one. The classification tables are
# read from tables.json (v09_tables.py).
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="test-vectors/v09/v1/expected.json"
# meta:binaries=""
# =============================================================================
"""usage: v09_reference.py [--check]   (writes or checks test-vectors/v09/v1/expected.json)"""
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import generate as ref                                         # noqa: E402
import v04_reference as v04                                    # noqa: E402

VEC = HERE.parent.parent / "test-vectors" / "v09" / "v1"
PARTS_VERSION = 1
SECTIONS = ("pam", "sudo")
for _name in SECTIONS:
    v04.LISTS[_name] = [("records", "")]
# The state object of a part: its lists, with the prefix of their fields in the table.
PART_LISTS = {
    "mounts.declared": [("records", "")],
    "auditsys.declared": [("files", "file."), ("daemon_settings", "daemon."),
                          ("rules", "rule.")],
}


def part_evidence(name, section):
    evidence = section["evidence"]
    return evidence["provenance"]["declared"] if name == "mounts.declared" else evidence


def part_state(name, section, table):
    lists = {}
    for key, prefix in PART_LISTS[name]:
        lists[key] = [v04._flatten(e, prefix, table, {})
                      for e in part_evidence(name, section)[key]]
    if name == "mounts.declared":
        # A set by mount target; two entries for one target keep their order.
        lists["records"].sort(key=lambda e: ref.canonical_bytes([e["target"]]))
    return ref.canonical_bytes({"parts_version": PARTS_VERSION, "part": name, "lists": lists})


def part_fingerprint(name, section):
    m = section["method"]
    context = section["evidence"].get("method_tables") if name == "auditsys.declared" else None
    obj = {"part": name, "parts_version": PARTS_VERSION, "collector_id": m["collector_id"],
           "collector_version": m["collector_version"], "parser_version": m["parser_version"],
           "context": context}
    return "sha256:" + hashlib.sha256(ref.canonical_bytes(obj)).hexdigest()


def compute():
    cases = json.loads((VEC / "cases.json").read_text())
    tables = json.loads((VEC / "tables.json").read_text())
    prof = ref.canonical_bytes(cases["profile"])
    p_hash = ref.frame("ISEDRAF:PROFILE:V1", prof)
    m_hash = cases["baseline"]["manifest_hash"]
    bl = ref.frame("ISEDRAF:BASELINE:V1", bytes.fromhex(m_hash[7:]), p_hash)
    out = {"profile_canonical": prof.decode("utf-8"), "profile_hash": ref.rendered(p_hash),
           "baseline": {"manifest_hash": m_hash, "revision_hash": ref.rendered(bl)},
           "sections": []}
    for c in cases["sections"]:
        name, section, table = c["name"], c["section"], tables[c["name"]]
        if name in SECTIONS:
            data = v04.projection(name, section, table)
            method = v04.fingerprint(name, section, table)
        else:
            data, method = part_state(name, section, table), part_fingerprint(name, section)
        out["sections"].append({
            "case": c["case"], "state_canonical": data.decode("utf-8"),
            "state_hash": ref.rendered(ref.frame("ISEDRAF:STATE:V1", data)),
            "method_fingerprint": method})
    return json.dumps(out, indent=1, sort_keys=True) + "\n"


def main(argv):
    text = compute()
    target = VEC / "expected.json"
    if "--check" in argv:
        if target.read_text() != text:
            print("v09 vectors: expected.json does not reproduce")
            return 1
        print("v09 vectors: expected.json reproduces")
        return 0
    target.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
