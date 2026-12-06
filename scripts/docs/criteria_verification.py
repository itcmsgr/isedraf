# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Generate and check where each native criterion has been verified.
# Implements: D-134, D-130, D-125, EVAL-002
#
# docs/development/V0_7X_CRITERIA_VERIFICATION_MATRIX_DESIGN.md. The one source is
# docs/development/verification/RESULTS.json: one row per verified scenario, written once.
# From it this script generates docs/reference/NATIVE_CRITERIA_VERIFICATION.csv and
# lib/isedraf/catalog/verification.json (what `isedraf explain` reads, installed with the
# code). `current_validity` is computed here and never written in the source: a row stays
# CURRENT while the criterion version, the method of every section the criterion reads and
# the digest of every access entry are unchanged, and becomes NEEDS_RECHECK otherwise.
#
# `check` (the gate check-criteria-verification) fails when a row breaks the column rules of
# its measured_status, when its summary_sha256 is not the digest of its fields, when its
# acceptance entry is missing or says something else, when a committed row was changed or
# removed, or when a generated file is stale. `digests` prints the summary_sha256 and the
# current access entries of every row, for the engineer writing a new row.
#
# meta:type="script"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="generated files only"
# meta:binaries="git"
# =============================================================================
"""`generate`, `check` or `digests` for the native criteria verification matrix."""
import csv
import hashlib
import io
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(
    subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
sys.path.insert(0, str(ROOT / "lib"))
from isedraf import audit, canonical, catalog          # noqa: E402
from isedraf.evaluate import criteria                  # noqa: E402
from isedraf.launcher import engine                    # noqa: E402
from isedraf.supervisor import contracts               # noqa: E402

SOURCE_REL = "docs/development/verification/RESULTS.json"
SOURCE = ROOT / SOURCE_REL
CSV_TARGET = ROOT / "docs" / "reference" / "NATIVE_CRITERIA_VERIFICATION.csv"
JSON_TARGET = ROOT / "lib" / "isedraf" / "catalog" / "verification.json"
SCHEMA_VERSION = 1
FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")

# Section 4: the sources each criterion's evaluator reads, and how. A lab row for a criterion
# not listed here is refused: its access cannot be compared, so its validity cannot be known.
ACCESS = {
    "ISE-ACCOUNT-001": ("engine:/etc/passwd",),
    "ISE-ACCOUNT-002": ("engine:/etc/passwd", "op:read_shadow_v1"),
    "ISE-ACCOUNT-003": ("engine:/etc/passwd",),
    "ISE-ACCOUNT-004": ("engine:/etc/passwd", "op:read_shadow_v1"),
    "ISE-ACCOUNT-005": ("engine:/etc/group",),
    "ISE-ACCOUNT-006": ("engine:/etc/passwd", "op:read_shadow_v1"),
    "ISE-AUTH-001": ("engine:/etc/login.defs",),
    "ISE-PRIV-001": ("op:read_sudoers_graph_v1",),
    "ISE-PRIV-002": ("op:read_sudoers_graph_v1",),
    "ISE-SSH-001": ("op:resolve_sshd_effective_config_v1", "op:read_sshd_declared_config_v1"),
    "ISE-SSH-002": ("op:resolve_sshd_effective_config_v1",),
    "ISE-SSH-003": ("op:resolve_sshd_effective_config_v1",),
    "ISE-SSH-004": ("op:resolve_sshd_effective_config_v1",),
    "ISE-SSH-005": ("op:resolve_sshd_effective_config_v1",),
    "ISE-STORAGE-001": ("engine:/proc/1/mountinfo",),
    "ISE-STORAGE-002": ("engine:/proc/1/mountinfo",),
}

# Section 6: exactly the fields summary_sha256 signs, in no particular order (canonical JSON
# sorts keys). It leaves out summary_sha256 itself and the computed current_validity.
SIGNED = ("verification_id", "criterion_id", "criterion_version", "distro_id",
          "distro_version_id", "arch", "route", "install", "build_commit", "package_sha256",
          "sections", "access", "scenario", "expected", "result", "reason_code",
          "independent_check", "independent_result", "agreement", "measured_status",
          "test_file", "test_name", "acceptance_ref", "measured_on")
FIELDS = SIGNED + ("summary_sha256",)
PLATFORM = ("distro_id", "distro_version_id", "arch", "route", "install", "package_sha256")
INDEPENDENT = ("independent_check", "independent_result")
FIXTURE = ("test_file", "test_name")
STATUSES = ("LAB_CONFIRMED", "MISMATCH", "RAN_NOT_VERIFIED", "FIXTURE_ONLY")
RESULTS = ("PASS", "FAIL", "NOT_EVALUATED", "NOT_APPLICABLE", "MANUAL_REVIEW")
ROUTES = ("STANDARD_AUDIT", "FULL_AUDIT")
INSTALLS = ("deb", "rpm", "tarball")
VID = re.compile(r"^VER-[0-9]{4}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

CSV_COLUMNS = ("verification_id", "criterion_id", "criterion_version", "measured_status",
               "current_validity", "distro_id", "distro_version_id", "arch", "route",
               "install", "build_commit", "package_sha256", "scenario", "expected", "result",
               "reason_code", "independent_check", "independent_result", "agreement",
               "test_file", "test_name", "sections", "access", "acceptance_ref",
               "summary_sha256", "measured_on")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def summary_digest(row):
    return sha256(canonical.canonical_bytes(dict((k, row.get(k)) for k in SIGNED)))


def access_entry(name, route):
    """{name, digest} of one source access, recomputed from the code."""
    kind, _sep, target = name.partition(":")
    if kind == "op":
        if target not in contracts.CONTRACTS:
            raise ValueError("%s is not a supervisor operation" % name)
        what = {"access": name, "route": route, "contract": contracts.CONTRACTS[target]}
    elif kind == "engine" and target.startswith("/"):
        what = {"access": name, "route": route,
                "engine_argv": list(engine.ARGV) if route == "FULL_AUDIT" else None}
    else:
        raise ValueError("%s is neither op:<operation> nor engine:<absolute path>" % name)
    what = json.loads(json.dumps(what))          # tuples become lists, as canonical form needs
    return {"name": name, "digest": sha256(canonical.canonical_bytes(what))}


def sections_now(criterion_id):
    """The method of every section the criterion's evaluator reads, from the engine now."""
    _fn, _pointers, needs = criteria.EVALUATORS[criterion_id]
    out = {}
    for artifact in needs:
        name = artifact[len("sections/"):-len(".json")]
        out[name] = dict(audit.METHODS[name])
    return out


def load_source():
    doc = json.loads(SOURCE.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION or \
            not isinstance(doc.get("rows"), list):
        raise ValueError("%s is not a verification source of schema %d"
                         % (SOURCE_REL, SCHEMA_VERSION))
    return doc


def validity(row, registry):
    record = catalog.criterion(registry, row["criterion_id"])
    if record is None or record["version"] != row["criterion_version"]:
        return "NEEDS_RECHECK"
    if row.get("sections") != sections_now(row["criterion_id"]):
        return "NEEDS_RECHECK"
    if row.get("access") is not None:
        now = [access_entry(a["name"], row["route"]) for a in row["access"]]
        if now != row["access"]:
            return "NEEDS_RECHECK"
    return "CURRENT"


def row_problems(row, registry):
    """Section 5 and 6: the column rules of a row's measured_status, and its digest."""
    out, vid = [], row.get("verification_id")
    where = "%s %s" % (SOURCE_REL, vid)
    if set(row) != set(FIELDS):
        return ["%s: fields %s, expected exactly %s" % (where, sorted(row), sorted(FIELDS))]
    if not isinstance(vid, str) or not VID.match(vid):
        out.append("%s: verification_id is not VER-nnnn" % where)
    status = row["measured_status"]
    if status not in STATUSES:
        return out + ["%s: measured_status %r is not one of %s" % (where, status, STATUSES)]
    record = catalog.criterion(registry, row["criterion_id"])
    if record is None:
        out.append("%s: %s is not an admitted criterion" % (where, row["criterion_id"]))
    elif not isinstance(row["criterion_version"], int) or \
            not 1 <= row["criterion_version"] <= record["version"]:
        out.append("%s: criterion_version %r never existed" % (where, row["criterion_version"]))
    for name in ("expected", "result"):
        if row[name] not in RESULTS:
            out.append("%s: %s %r is not a result" % (where, name, row[name]))
    for name in ("scenario", "reason_code", "acceptance_ref"):
        if not isinstance(row[name], str) or not row[name]:
            out.append("%s: %s is empty" % (where, name))
    if not isinstance(row["build_commit"], str) or not HEX40.match(row["build_commit"]):
        out.append("%s: build_commit is not a full commit" % where)
    if not isinstance(row["measured_on"], str) or not DATE.match(row["measured_on"]):
        out.append("%s: measured_on is not YYYY-MM-DD" % where)
    if row["criterion_id"] in criteria.EVALUATORS and \
            not isinstance(row["sections"], dict):
        out.append("%s: sections is not the method of the sections read" % where)
    filled = lambda names: all(row[n] not in (None, "") for n in names)    # noqa: E731
    empty = lambda names: all(row[n] in (None, "") for n in names)         # noqa: E731
    lab = status != "FIXTURE_ONLY"
    if lab:
        if not filled(PLATFORM) or row["route"] not in ROUTES or row["install"] not in INSTALLS:
            out.append("%s: %s needs a real platform, route and package" % (where, status))
        elif not HEX64.match(row["package_sha256"]):
            out.append("%s: package_sha256 is not a SHA-256" % where)
        if not empty(FIXTURE):
            out.append("%s: %s names a test" % (where, status))
        if row["criterion_id"] not in ACCESS:
            out.append("%s: the access of %s is not declared" % (where, row["criterion_id"]))
        elif not isinstance(row["access"], list) or \
                [a.get("name") for a in row["access"] if isinstance(a, dict)] != \
                list(ACCESS[row["criterion_id"]]):
            out.append("%s: access must list %s" % (where, ACCESS[row["criterion_id"]]))
    else:
        if row["install"] != "fixture" or not empty(PLATFORM[:4] + ("package_sha256",)):
            out.append("%s: FIXTURE_ONLY has install 'fixture' and no platform or package"
                       % where)
        if not filled(FIXTURE):
            out.append("%s: FIXTURE_ONLY names the test file and the test" % where)
        if row["access"] is not None:
            out.append("%s: FIXTURE_ONLY reads no source on a host" % where)
    rules = {"LAB_CONFIRMED": (True, "AGREES"), "MISMATCH": (True, "DISAGREES"),
             "RAN_NOT_VERIFIED": (False, None), "FIXTURE_ONLY": (False, None)}
    want_reading, want_agreement = rules[status]
    if want_reading and not filled(INDEPENDENT):
        out.append("%s: %s needs an independent reading and its result" % (where, status))
    if not want_reading and not empty(INDEPENDENT):
        out.append("%s: %s has no independent reading" % (where, status))
    if row["agreement"] != want_agreement:
        out.append("%s: %s has agreement %r, expected %r"
                   % (where, status, row["agreement"], want_agreement))
    if row["summary_sha256"] != summary_digest(row):
        out.append("%s: summary_sha256 is not the digest of the row's signed fields" % where)
    return out


ACCEPTANCE_ROW = re.compile(r"^\|\s*(VER-[0-9]{4})\s*\|(.*)\|\s*$")


def acceptance_problems(row):
    """Section 7.4: the public acceptance entry says the same as the row."""
    where = "%s %s" % (SOURCE_REL, row["verification_id"])
    path, _sep, anchor = row["acceptance_ref"].partition("#")
    target = ROOT / path
    if anchor != row["verification_id"] or not path.startswith("docs/") or not target.exists():
        return ["%s: acceptance_ref %r does not name an existing record and this row's ID"
                % (where, row["acceptance_ref"])]
    found = []
    for line in target.read_text(encoding="utf-8").splitlines():
        m = ACCEPTANCE_ROW.match(line)
        if m and m.group(1) == row["verification_id"]:
            found.append([c.strip().strip("`") for c in m.group(2).split("|")])
    if len(found) != 1:
        return ["%s: %s has %d entries for it" % (where, path, len(found))]
    platform = "fixture" if row["measured_status"] == "FIXTURE_ONLY" else \
        "%s %s %s" % (row["distro_id"], row["distro_version_id"], row["arch"])
    want = [row["criterion_id"], str(row["criterion_version"]), platform,
            row["route"] or "", row["scenario"], row["expected"], row["result"],
            row["measured_status"], row["summary_sha256"]]
    if found[0] != want:
        return ["%s: the acceptance entry in %s says %s, the row %s"
                % (where, path, found[0], want)]
    return []


def committed_rows():
    """The rows of the source as last committed, or [] when it has never been committed."""
    try:
        raw = subprocess.check_output(["git", "show", "HEAD:" + SOURCE_REL], cwd=str(ROOT),
                                      stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        return []
    return json.loads(raw.decode("utf-8")).get("rows", [])


def generated(doc, registry):
    rows = []
    for row in doc["rows"]:
        out = dict(row)
        out["current_validity"] = validity(row, registry)
        rows.append(out)
    matrix_version = sha256(canonical.canonical_bytes(doc))
    data = canonical.canonical_bytes({"schema_version": SCHEMA_VERSION,
                                      "matrix_version": matrix_version, "rows": rows})
    text = io.StringIO()
    writer = csv.writer(text, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for r in rows:
        cells = []
        for name in CSV_COLUMNS:
            v = r.get(name)
            if name == "sections" and isinstance(v, dict):
                v = " | ".join("%s: collector %s, parser %s" % (k, v[k]["collector_version"],
                                                                 v[k]["parser_version"])
                               for k in sorted(v))
            elif name == "access" and isinstance(v, list):
                v = " | ".join("%s sha256:%s" % (a["name"], a["digest"]) for a in v)
            cells.append("" if v is None else " ".join(str(v).split()))
        writer.writerow(cells)
    return data, text.getvalue().encode("utf-8"), rows


def problems():
    registry, _raw = catalog.load()
    try:
        doc = load_source()
    except (OSError, ValueError) as exc:
        return ["%s cannot be read: %s" % (SOURCE_REL, exc)]
    out = []
    ids = [r.get("verification_id") for r in doc["rows"]]
    if len(set(ids)) != len(ids):
        out.append("%s: a verification_id is used twice" % SOURCE_REL)
    for row in doc["rows"]:
        found = row_problems(row, registry)
        out += found or acceptance_problems(row)
    now = dict((r.get("verification_id"), r) for r in doc["rows"])
    for old in committed_rows():
        if now.get(old.get("verification_id")) != old:
            out.append("%s: committed row %s was changed or removed; a new measurement is a "
                       "new row" % (SOURCE_REL, old.get("verification_id")))
    if out:
        return out
    data, text, rows = generated(doc, registry)
    for r in rows:
        for name in CSV_COLUMNS:
            v = r.get(name)
            if isinstance(v, str) and v.startswith(FORMULA_LEADS):
                out.append("%s: %s starts with %r, which a spreadsheet runs as a formula"
                           % (r["verification_id"], name, v[:1]))
    for target, want in ((JSON_TARGET, data), (CSV_TARGET, text)):
        if not target.exists() or target.read_bytes() != want:
            out.append("%s is stale or edited by hand; run: python3 "
                       "scripts/docs/criteria_verification.py generate"
                       % target.relative_to(ROOT))
    return out


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "check"
    if action == "digests":
        registry, _raw = catalog.load()
        for row in load_source()["rows"]:
            access = None if row["criterion_id"] not in ACCESS or not row.get("route") else \
                [access_entry(a, row["route"]) for a in ACCESS[row["criterion_id"]]]
            filled = dict(row)              # a new row's empty sections and access, filled now
            if filled.get("sections") is None:
                filled["sections"] = sections_now(row["criterion_id"])
            if filled.get("access") is None:
                filled["access"] = access
            print(json.dumps({"verification_id": row["verification_id"],
                              "sections": filled["sections"], "access": filled["access"],
                              "summary_sha256": summary_digest(filled)}, sort_keys=True))
        return 0
    if action == "generate":
        registry, _raw = catalog.load()
        data, text, _rows = generated(load_source(), registry)
        JSON_TARGET.write_bytes(data)
        CSV_TARGET.write_bytes(text)
        print("  generated %s and %s" % (JSON_TARGET.relative_to(ROOT),
                                         CSV_TARGET.relative_to(ROOT)))
        return 0
    found = problems()
    for p in found:
        print("  FAIL  %s" % p)
    if not found:
        print("  OK    %s: every row keeps its rules, digest and acceptance entry; generated "
              "files fresh" % SOURCE_REL)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
