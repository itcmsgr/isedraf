# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The repository's security configuration and policy documents stay in force.
# Implements: D-88, D-90, D-91, D-93, GOV-002
#
# OpenSSF Baseline Level 2, 2026-09-29. Each property below was established once and then
# had nothing holding it: a workflow can regain a write-all token, Scorecard can stop
# publishing, a policy document can lose its response targets, and pre-release wording can
# return to a released project. These are file properties, so they are checked here, where
# every change passes. Settings that live only on the forge (private vulnerability
# reporting, secret scanning) are not files and are verified by API at release time.
#
#   workflows   top-level `permissions:` is empty or read-only; no write-all; no
#               pull_request_target; the DCO job runs on pull requests
#   hardening   every action and container by full digest with its version in a comment; no
#               expression in a run block but two harmless ones; no stored checkout token; a
#               timeout on every job; every download checked against a checksum
#   scorecard   results are published and the job holds exactly its three permissions
#   documents   SECURITY.md, MAINTAINERS.md, CONTRIBUTING.md and docs/DEPENDENCIES.md
#               exist and state what OpenSSF Baseline asks of each
#   wording     at GENERAL_AVAILABILITY and at PREVIEW the front-door documents carry no
#               retired stage name and no instruction to use an option 0.1 does not have
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="git"
# =============================================================================
"""Repository security configuration and policy documents (OpenSSF Baseline Level 2)."""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"],
                                            universal_newlines=True).strip())
fail = []


def bad(msg):
    fail.append(msg)


def read(rel):
    p = ROOT / rel
    return p.read_text(encoding="utf-8") if p.is_file() else None


# --- workflow hardening ------------------------------------------------------------------
# Read line by line in the block style these workflows are written in, because the standard
# library has no YAML reader. A form this cannot read is refused, not skipped.
ACTION = re.compile(r"^[\w.-]+(?:/[\w.-]+)+@[0-9a-f]{40}[ \t]+# v\d+\.\d+\.\d+$")
IMAGE = re.compile(r"^[\w.-]+(?:/[\w.-]+)*@sha256:[0-9a-f]{64}[ \t]+# \d+\.\d+\S*$")
# Everything else reaches a script through `env:`, where the shell cannot take it for code.
IN_A_SCRIPT = re.compile(r"^(?:needs\.[\w-]+\.result|github\.repository)$")
FETCH = re.compile(r"\b(?:curl|wget|gh[ \t]+(?:release|run)[ \t]+download)\b")
CHECKED = re.compile(r"\bsha256sum[ \t]+(?:-c|--check)\b")
UNCHECKED_INSTALLER = re.compile(r"\b(?:npx|pipx|uvx|(?:npm|cargo|go|gem)[ \t]+install)\b")


def scripts_of(step):
    """The text of every run block of a step, without its shell comment lines."""
    out, lines = [], step.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^([ \t]*)((?:-[ \t]+)?)run:[ \t]*(.*)$", line)
        if not m:
            continue
        body, depth = [m.group(3)], len(m.group(1)) + len(m.group(2))
        for more in lines[i + 1:]:
            if more.strip() and len(more) - len(more.lstrip()) <= depth:
                break
            body.append(more)
        out.append("\n".join(x for x in body if not x.lstrip().startswith("#")))
    return out


def hardening(rel, text):
    lines = text.splitlines()
    if "jobs:" not in lines:
        bad("%s: no `jobs:` block this gate can read" % rel)
        return
    jobs, name = {}, None
    for number, line in enumerate(lines, 1):
        code = "" if line.lstrip().startswith("#") else line
        if re.match(r"^[ \t]*(?:-[ \t]+)?(?:[\"'][\w-]+[\"'][ \t]*:|\{)", code) or "\t" in code[:1]:
            bad("%s:%d: a quoted key, an inline mapping or a tab, which this gate does not read"
                % (rel, number))
        m = re.match(r"^[ \t]*(?:-[ \t]+)?(uses|image|container):[ \t]*(.*?)[ \t]*$", code)
        if m and m.group(1) == "uses" and not ACTION.match(m.group(2)):
            bad("%s:%d: %s is not pinned by a full commit SHA with its version in a comment"
                % (rel, number, m.group(2) or "an action"))
        if m and m.group(1) != "uses" and m.group(2) and not IMAGE.match(m.group(2)):
            bad("%s:%d: the container %s is not pinned by digest with its version in a comment"
                % (rel, number, m.group(2)))
        if number <= lines.index("jobs:") + 1:
            continue
        m = re.match(r"^  ([\w-]+):(.*)$", code)
        if m:
            name = m.group(1)
            jobs[name] = []
            if m.group(2).split("#")[0].strip():
                bad("%s:%d: a job written inline, which this gate does not read" % (rel, number))
        elif name:
            jobs[name].append(line)
    if not jobs:
        bad("%s: no job this gate can read" % rel)
    for name, body in sorted(jobs.items()):
        where = "%s: job %s" % (rel, name)
        body = "\n".join(body)
        if not re.search(r"^    timeout-minutes:[ \t]*[1-9]\d*[ \t]*(?:#.*)?$", body, re.M):
            bad("%s has no timeout-minutes; a job that hangs would run for six hours" % where)
        for step in re.split(r"(?m)^(?=      - )", body)[1:]:
            if "actions/checkout@" in step and not re.search(
                    r"^[ \t]+persist-credentials:[ \t]*false[ \t]*$", step, re.M):
                bad("%s: a checkout without `persist-credentials: false` leaves the token on disk"
                    % where)
            for script in scripts_of(step):
                for found in re.findall(r"\$\{\{\s*(.*?)\s*\}\}", script, re.S):
                    if not IN_A_SCRIPT.match(found):
                        bad("%s: ${{ %s }} is put into a script as code; pass it through env"
                            % (where, found))
                fetches = [m.start() for m in FETCH.finditer(script)]
                checks = [m.start() for m in CHECKED.finditer(script)]
                if fetches and (len(checks) < len(fetches) or checks[-1] < fetches[-1]):
                    bad("%s: a download without a checksum check after it" % where)
                for install in re.findall(r"\bpip3?\"?[ \t]+install\b[^\n]*", script):
                    if "--require-hashes" not in install or "--only-binary" not in install:
                        bad("%s: pip install without --require-hashes and --only-binary" % where)
                if UNCHECKED_INSTALLER.search(script):
                    bad("%s: an installer that takes no checksum" % where)


# --- workflows ---------------------------------------------------------------------------
WF = ROOT / ".github" / "workflows"
workflows = sorted(list(WF.glob("*.yml")) + list(WF.glob("*.yaml"))) if WF.is_dir() else []
if not workflows:
    bad("no workflows found under .github/workflows")
for wf in workflows:
    rel = wf.relative_to(ROOT)
    text = wf.read_text(encoding="utf-8")
    m = re.search(r"^permissions:[ \t]*(.*)\n((?:[ \t]+\S.*\n)*)", text, re.M)
    if not m:
        bad("%s: no top-level `permissions:`; the token would get the repository default" % rel)
    else:
        inline, block = m.group(1).strip(), m.group(2)
        if inline not in ("{}", "read-all", ""):
            bad("%s: top-level permissions %r are not empty or read-only" % (rel, inline))
        for scope, level in re.findall(r"^[ \t]+([a-z-]+):[ \t]*(\S+)", block, re.M):
            if level != "read":
                bad("%s: top-level permission %s: %s; grant write per job, not workflow-wide"
                    % (rel, scope, level))
    if re.search(r"write-all", text):
        bad("%s: `write-all` grants every scope" % rel)
    # In any form: a key, a list item or an inline list. workflow_run has the same two properties.
    for trigger in sorted(set(re.findall(r"\b(pull_request_target|workflow_run)\b",
                                         re.sub(r"(?m)(^|\s)#.*$", "", text)))):
        bad("%s: %s runs untrusted pull request code with a write token" % (rel, trigger))
    hardening(rel, text)

gov = read(".github/workflows/governance.yml") or ""
if not re.search(r"^\s*-?\s*run:\s*make check-dco-pr\s*$", gov, re.M):
    bad("governance.yml: no job runs `make check-dco-pr`, so pull requests are not DCO-checked")
if "github.event.pull_request.base.sha" not in gov:
    bad("governance.yml: the DCO job is not given the pull request's base commit")

# --- scorecard ---------------------------------------------------------------------------
sc = read(".github/workflows/scorecard.yml")
if sc is None:
    bad("scorecard.yml is missing: the README Scorecard badge would have nothing behind it")
else:
    if not re.search(r"^\s*publish_results:\s*true\s*$", sc, re.M):
        bad("scorecard.yml: publish_results is not true, so the README badge shows no result")
    for need in ("contents: read", "security-events: write", "id-token: write"):
        if need not in sc:
            bad("scorecard.yml: the job lacks `%s`" % need)
    if not re.search(r"upload-sarif@[0-9a-f]{40}", sc):
        bad("scorecard.yml: results are not uploaded to code scanning")

# --- documents ---------------------------------------------------------------------------
REQUIRED = {
    "SECURITY.md": [
        (r"private vulnerability reporting", "the private reporting route (VM-03.01)"),
        (r"3 business days", "the acknowledgement target (VM-01.01)"),
        (r"10 business days", "the assessment target (VM-01.01)"),
        (r"90 days", "the coordinated disclosure target (VM-01.01)"),
        (r"Security Advisor", "publication through security advisories (VM-04.01)"),
        (r"\bCVE\b", "CVE assignment where warranted (VM-04.01)"),
    ],
    "MAINTAINERS.md": [
        (r"access to sensitive resources", "who holds sensitive access (GV-01.01)"),
        (r"Roles and responsibilities", "roles and responsibilities (GV-01.02)"),
    ],
    "CONTRIBUTING.md": [
        (r"make check", "the local validation requirement (GV-03.02)"),
        (r"Signed-off-by", "the DCO sign-off (LE-01.01)"),
        (r"git commit -s", "how to sign off (LE-01.01)"),
        (r"Assisted-by", "AI disclosure, separate from the sign-off"),
        (r"SECURITY\.md", "where vulnerabilities go instead"),
    ],
    "docs/DEPENDENCIES.md": [
        (r"standard library only", "the runtime dependency policy (DO-06.01)"),
        (r"full commit SHA", "how CI dependencies are pinned (DO-06.01)"),
        (r"Dependabot", "how dependencies are monitored (DO-06.01)"),
    ],
}
for rel, needs in REQUIRED.items():
    text = read(rel)
    if text is None:
        bad("%s is missing" % rel)
        continue
    for pattern, what in needs:
        if not re.search(pattern, text, re.I):
            bad("%s no longer states %s" % (rel, what))

# --- wording at general availability and at preview ---------------------------------------
status = json.loads(read("scripts/ci/project_status.json") or "{}")
stage = status.get("project_stage")
if stage in ("GENERAL_AVAILABILITY", "PREVIEW"):
    FRONT = ["README.md", "SECURITY.md", "CONTRIBUTING.md", "MAINTAINERS.md", "SUPPORT.md",
             "docs/GETTING_STARTED.md", "docs/EVIDENCE_MODEL.md", "docs/AUDITOR_GUIDE.md",
             "docs/REPORT_GUIDE.md", "docs/SECURITY_AND_LIMITATIONS.md", "docs/DEPENDENCIES.md"]
    FRONT += [str(p.relative_to(ROOT)) for p in sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml"))]
    STALE = [
        (r"technical preview", "calls the project a technical preview"),
        (r"no release has been published", "says no release exists"),
        (r"not accepting (external )?contributions", "says contributions are not accepted"),
        (r"before public release", "promises something for a release that has happened"),
        (r"--redact\b", "tells the reader to use --redact, which 0.1 does not have"),
    ]
    if stage == "PREVIEW":
        STALE.append((r"general(ly)?[ -]availab", "calls the project generally available"))
    for rel in FRONT:
        text = read(rel)
        if text is None:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for pattern, why in STALE:
                if re.search(pattern, line, re.I):
                    bad("%s:%d %s at %s" % (rel, n, why, stage))

if fail:
    print("=== repository security gate FAILED ===")
    for f in fail:
        print("  FAIL  " + f)
    sys.exit(1)
print("  OK    repository security: %d workflows least-privilege and hardened, Scorecard publishing, "
      "DCO wired, %d policy documents complete, no pre-release wording"
      % (len(workflows), len(REQUIRED)))
