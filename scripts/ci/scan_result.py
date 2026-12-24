# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: A scanner that read nothing, or did not finish, is a failure and not a clean result.
# Implements: D-90, GOV-002
#
# meta:type="ci-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Judge what a scanner wrote.

  scan_result.py semgrep RESULT.json RESULT.sarif
      The scan read the product's code and the workflows with rules loaded and without an error
      that stopped it. Findings are counted, not judged: a person examines them.
  scan_result.py osv EXIT_STATUS RESULT.json REQUIREMENTS
      Exactly the packages pinned in the requirements file were looked up, and none has a known
      vulnerability.
"""
import json
import re
import sys

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;#\\]+)")


def load(path, problems):
    try:
        with open(path, encoding="utf-8") as fh:
            found = json.load(fh)
    except (OSError, ValueError) as exc:
        problems.append("%s cannot be read: %s" % (path, exc))
        return {}
    if not isinstance(found, dict):
        problems.append("%s is not a result" % path)
        return {}
    return found


def semgrep(result, sarif):
    """(problems, summary)."""
    problems = []
    scanned = (result.get("paths") or {}).get("scanned") or []
    if not any(p.startswith("lib/isedraf/") and p.endswith(".py") for p in scanned):
        problems.append("no file of lib/isedraf was scanned")
    if not any(p.startswith(".github/workflows/") for p in scanned):
        problems.append("no workflow was scanned")
    for error in result.get("errors", [{"level": "error", "type": "no list of errors"}]):
        if error.get("level") == "error":
            problems.append("the scanner reports an error: %s" % error.get("type"))
    runs = sarif.get("runs") or []
    if not any(((r.get("tool") or {}).get("driver") or {}).get("rules") for r in runs):
        problems.append("no rule was loaded")
    findings = len(result.get("results") or [])
    if sum(len(r.get("results") or []) for r in runs) < findings:
        problems.append("the SARIF file holds fewer findings than the scan")
    return problems, "%d files scanned, %d findings to examine" % (len(scanned), findings)


def _name(text):
    return re.sub(r"[-_.]+", "-", text).lower()


def pinned(text):
    """({(name, version)}, [lines that are neither a pin nor a comment])."""
    pins, other = set(), []
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PIN.match(line)
        if match:
            pins.add((_name(match.group(1)), match.group(2)))
        else:
            other.append(line)
    return pins, other


def osv(status, result, requirements):
    """(problems, summary). The exit status alone is not trusted: 0 and 1 both need a list of
    packages, and it must be the list that was asked for."""
    problems = []
    pins, other = pinned(requirements)
    if not pins:
        problems.append("the requirements file pins no package, so nothing could be scanned")
    for line in other:
        problems.append("a line of the requirements file is not an exact pin: %s" % line)
    if status not in ("0", "1"):
        problems.append("the scan did not finish (exit status %s)" % status)
    seen, vulnerable = set(), []
    for source in result.get("results") or []:
        for entry in source.get("packages") or []:
            package = entry.get("package") or {}
            seen.add((_name(package.get("name") or ""), package.get("version")))
            for one in entry.get("vulnerabilities") or []:
                vulnerable.append("%s %s: %s" % (package.get("name"), package.get("version"),
                                                 one.get("id")))
    if seen != pins:
        problems.append("the scan looked up %s, and the file pins %s"
                        % (sorted(seen, key=str), sorted(pins)))
    problems += ["known vulnerability: " + v for v in sorted(set(vulnerable))]
    if status == "1" and not vulnerable:
        problems.append("the scanner reports a finding that its result does not hold")
    return problems, "%d pinned package(s) looked up, no known vulnerability" % len(seen)


def main(argv):
    problems = []
    if len(argv) == 3 and argv[0] == "semgrep":
        files = [load(p, problems) for p in argv[1:]]
        if not problems:
            problems, summary = semgrep(*files)
    elif len(argv) == 4 and argv[0] == "osv":
        with open(argv[3], encoding="utf-8") as fh:
            requirements = fh.read()
        problems, summary = osv(argv[1], load(argv[2], problems), requirements)
    else:
        print(__doc__, file=sys.stderr)
        return 64
    for problem in problems:
        print("  FAIL  %s" % problem, file=sys.stderr)
    if problems:
        print("=== the scan is not a clean result ===", file=sys.stderr)
        return 1
    print("  OK    %s" % summary)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
