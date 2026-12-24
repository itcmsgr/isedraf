# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Generate llms.txt and AI.txt, the project facts for AI tools, from one source.
# Implements: D-88, D-89, C-01
#
# Search engines and AI assistants repeat what they find. Two short files at the root say what
# ISEDRAF is, which version they describe, which version is public, and what is not there. A
# number typed by hand would age as the README badges once did, so every version, count and
# platform comes from the registry, VERSION, the native catalogue and the code. The prose is in
# scripts/docs/ai_context.in. The two files hold the same bytes.
#
# This generator refuses rather than writes when the prose names a feature state, a document or
# a command that the repository does not confirm. It reads no network: whether the public
# release is still the latest one is checked by hand at each release
# (docs/development/DOCUMENTATION_POLICY.md, section 13).
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="llms.txt, AI.txt"
# meta:binaries="git"
# =============================================================================

"""`generate` writes both files; `check` fails when they differ or are stale."""
import json
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = pathlib.Path(
    subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "scripts" / "docs"))

import public_ux                                                          # noqa: E402
from isedraf import commands, snapshot, summary                           # noqa: E402

SOURCE = ROOT / "scripts" / "docs" / "ai_context.in"
TARGETS = ("llms.txt", "AI.txt")
#: The owner's common description, 2026-12-23.
DESCRIPTION = (
    "ISEDRAF is a Linux host assurance, state comparison and evidence collection tool. It helps "
    "administrators establish approved baselines, evaluate system state and investigate changes "
    "through verifiable evidence.")
AREAS = {
    "inventory": "host and platform", "nss": "name service", "hostname": "hostname",
    "accounts": "local accounts and groups", "sudo": "sudo", "ssh": "SSH server", "pam": "PAM",
    "loginpolicy": "login policy", "mounts": "mounts", "authorizedkeys": "SSH authorized keys",
    "time": "time synchronization", "auditsys": "audit subsystem"}
#: Areas that older releases do not have, with the first version that writes them.
AREA_SINCE = {"time": snapshot.TIME_SECTION_REQUIRED_FROM,
              "auditsys": snapshot.AUDITSYS_SECTION_REQUIRED_FROM}
#: What the prose says about a capability, as the status registry must have it.
STATES = {
    "audit_command": "IMPLEMENTED", "native_evaluation": "IMPLEMENTED",
    "baseline_approval": "IMPLEMENTED", "run_comparison": "IMPLEMENTED",
    "store_verification": "IMPLEMENTED", "offline_collection": "IMPLEMENTED",
    "export": "IMPLEMENTED", "framework_mapping_packs": "IMPLEMENTED",
    "package_deb": "IMPLEMENTED", "package_rpm": "IMPLEMENTED", "report_pdf": "PLANNED",
    "signing": "PLANNED", "services": "PLANNED", "arm64": "NOT_TESTED"}
#: Said only while the public release is older than the version that brought it.
SINCE = (
    ("0.9.0", "Not in {public}: the audit subsystem area, framework packs, CSV and XLSX output, "
              "comparison with an earlier run, sanitized copies, offline collection and the run "
              "log."),)
MAIN = "https://github.com/itcmsgr/isedraf/blob/main/"


def core(version):
    """(major, minor, patch) of a version string, without its pre-release part."""
    return tuple(int(part) for part in re.match(r"(\d+)\.(\d+)\.(\d+)", version).groups())


def facts():
    registry = json.loads((ROOT / "scripts" / "ci" / "project_status.json").read_text())
    catalogue = json.loads(
        (ROOT / "lib" / "isedraf" / "catalog" / "native_controls.json").read_text())["criteria"]
    version = (ROOT / "VERSION").read_text().strip()
    public, public_date = re.match(
        r"(\d+\.\d+\.\d+)(, published \d{4}-\d{2}-\d{2})?$", registry["public_release"]).groups("")
    problems = ["the text calls %s %s; the status registry says %s"
                % (name, state, registry["capabilities"].get(name, {}).get("status"))
                for name, state in sorted(STATES.items())
                if registry["capabilities"].get(name, {}).get("status") != state]
    if set(AREAS) != set(snapshot.SECTION_NAMES):
        problems.append("the areas named here are not snapshot.SECTION_NAMES")
    if version == public:
        statement = "This file describes ISEDRAF %s, the latest public release." % version
    else:
        statement = ("This file describes ISEDRAF %s, which is not published. The latest public "
                     "release is %s." % (version, public))
    families = {}
    for record in catalogue:
        name = record["criterion_id"].split("-")[1]
        families[name] = families.get(name, 0) + 1
    platforms, runtime = registry["platforms"], registry["runtime"]
    missing = [text.format(public=public) for since, text in SINCE if core(since) > core(public)]
    areas_public = sum(1 for n in snapshot.SECTION_NAMES
                       if n not in AREA_SINCE or core(AREA_SINCE[n]) <= core(public))
    criteria_public = sum(1 for c in catalogue if core(c["introduced_in"]) <= core(public))
    compared = "- %s has %d native criteria and %d areas." % (public, criteria_public, areas_public)
    if version != public:
        compared += " %s has %d and %d." % (version, len(catalogue), len(snapshot.SECTION_NAMES))
    return {
        "description": DESCRIPTION, "version_statement": statement, "version": version,
        "public_version": public, "public_date": public_date,
        "stage": registry["project_stage"].replace("_", " ").capitalize(),
        "areas": ", ".join(AREAS.get(n, n) for n in snapshot.SECTION_NAMES),
        "areas_total": str(len(snapshot.SECTION_NAMES)),
        "criteria_total": str(len(catalogue)),
        "releases_compared": compared,
        "families": ", ".join("%s %d" % item for item in sorted(families.items())),
        "packs": str(len(list((ROOT / "frameworks").glob("*/pack.json")))),
        "not_public": "".join("- %s\n" % line for line in missing),
        "full_audit": summary.FULL_AUDIT_PLATFORMS,
        "arch_measured": ", ".join(platforms["architectures_measured"]),
        "arch_untested": " and ".join(platforms["architectures_not_tested"]),
        "distributions": ", ".join(platforms["distributions_measured"]),
        "python_floor": runtime["production_python_floor"],
        "dependencies": runtime["dependencies"],
    }, problems


def render(source, values):
    """The text, and what is wrong with the placeholders."""
    body = source.split("\n%%\n", 1)[1]
    used = set(re.findall(r"\{\{(\w+)\}\}", body))
    problems = ["the prose asks for %r, which nothing provides" % n
                for n in sorted(used - set(values))]
    problems += ["%r is provided and never used" % n for n in sorted(set(values) - used)]
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values.get(m.group(1), m.group(0)), body), problems


def claims(text):
    """Links to documents, commands and forbidden words the text may not hold."""
    problems = []
    for target in re.findall(re.escape(MAIN) + r"([^)#\s]+)", text):
        if not (ROOT / target).is_file():
            problems.append("the text links %s, which does not exist" % target)
    paths = [record["path"] for record in commands.COMMANDS]
    for words in re.findall(r"`(?:sudo )?isedraf ([a-z][a-z ]*)`", text):
        if tuple(words.split()) not in paths:
            problems.append("the text names `isedraf %s`, which is not a command" % words)
    rules = public_ux.Rules(ROOT)
    for term in rules.forbidden:
        for m in re.finditer(re.escape(term), text, re.I):
            if rules.is_claim(text, m.start(), m.end()):
                problems.append("the text holds the forbidden claim %r" % term)
    return problems


def compare(files, expected, version):
    """What is wrong with the committed files; empty when both are current."""
    first, second = (files.get(name) for name in TARGETS)
    if first is None or second is None:
        return ["llms.txt or AI.txt is missing"]
    if first != second:
        return ["llms.txt and AI.txt differ; they hold the same bytes"]
    named = re.search(r"^This file describes ISEDRAF (\S+?),", first, re.M)
    if not named or named.group(1) != version:
        return ["the files describe version %s; VERSION says %s"
                % (named.group(1) if named else "nothing", version)]
    return [] if first == expected else ["llms.txt and AI.txt are stale"]


def self_test():
    good = "This file describes ISEDRAF 1.2.3, the latest public release.\n"
    cases = (({"llms.txt": good, "AI.txt": good}, "1.2.3", False),
             ({"llms.txt": good}, "1.2.3", True),
             ({"llms.txt": good, "AI.txt": good + "x"}, "1.2.3", True),
             ({"llms.txt": good, "AI.txt": good}, "1.2.4", True),
             ({"llms.txt": good + "x", "AI.txt": good + "x"}, "1.2.3", True))
    wrong = [i for i, (files, version, bad) in enumerate(cases)
             if bool(compare(files, good, version)) != bad]
    if not claims("[x](%sdocs/NO_SUCH.md)" % MAIN) or not claims("`isedraf nosuch`"):
        wrong.append("claims")
    if not render("\n%%\n{{a}}", {"b": ""})[1]:
        wrong.append("placeholders")
    return wrong


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "check"
    if action not in ("generate", "check"):
        print("usage: ai_context.py [generate|check]", file=sys.stderr)
        return 2
    wrong = self_test()
    values, problems = facts()
    text, more = render(SOURCE.read_text(encoding="utf-8"), values)
    problems += more + claims(text) + ["self-test case %s judged wrongly" % w for w in wrong]
    if action == "generate" and not problems:
        for name in TARGETS:
            (ROOT / name).write_text(text, encoding="utf-8")
            print("  generated %s" % name)
        return 0
    if not problems:
        files = {name: (ROOT / name).read_text(encoding="utf-8")
                 for name in TARGETS if (ROOT / name).is_file()}
        problems = compare(files, text, values["version"])
    if problems:
        print("=== AI context gate FAILED ===", file=sys.stderr)
        for p in problems:
            print("  FAIL  %s" % p, file=sys.stderr)
        print("  Fix the source, then run: python3 scripts/docs/ai_context.py generate",
              file=sys.stderr)
        return 1
    print("  OK    llms.txt and AI.txt are the same and current for %s; public release %s"
          % (values["version"], values["public_version"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
