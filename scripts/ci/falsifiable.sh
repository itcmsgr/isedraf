#!/usr/bin/env bash
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Prove every critical gate DISCRIMINATES, by injecting its prohibited
#          condition into a disposable tree copy and asserting the gate rejects it
#          AND says why.
# Implements: GOV-002, D-105, D-96, Z-20
#
# A gate that has never been observed to fail is not a gate; it is a comment.
# One centralized harness, not one twin script per gate (owner decision, OD-15).
#
# The contract lives in scripts/ci/falsifiable_lib.sh (Z-20): four distinguishable
# outcomes, and a gate that dies counts as a harness failure, never as a firing gate.
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="git,bash,python3,mktemp"
# =============================================================================
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel)"; cd "$ROOT" || exit 2
# shellcheck source=scripts/ci/falsifiable_lib.sh
. "$ROOT/scripts/ci/falsifiable_lib.sh"

echo "=== GOV-002 falsifiability harness ==="

inject "L-03 junk meta:owner" \
  'bash scripts/ci/check_headers.sh' \
  'sed -i "s|meta:owner=\"Antonios Voulvoulis / ITCMS\"|meta:owner=\"identity\"|" scripts/ci/check_bootstrap_scope.sh' \
  'meta:owner is not the canonical value'

inject "L-11 foreign contact in an SPDX declaration" \
  'bash scripts/ci/check_headers.sh' \
  'sed -i "s|<contact@itcms.gr>|<contact@example.invalid>|" scripts/ci/check_bootstrap_scope.sh' \
  'declares a non-canonical contact'

inject "L-04 missing SPDX identifier" \
  'bash scripts/ci/check_headers.sh' \
  'sed -i "/SPDX-License-Identifier/d" scripts/ci/check_bootstrap_scope.sh' \
  'missing SPDX-License-Identifier'

inject "L-07 synthetic licence key in JSON" \
  'bash scripts/ci/check_headers.sh' \
  'printf "{\"_license\":\"MPL-2.0\"}\n" > schemas_probe.json && git add -A' \
  'synthetic licence key'

# D-96 is a PRE-freeze rule, so the injection removes the freeze manifests as well:
# post-freeze the gate is meant to permit implementation, and an injection that quietly
# stopped applying would be a gate reported as tested while testing nothing.
inject "D-96 product code with no verified freeze set" \
  'bash scripts/ci/check_bootstrap_scope.sh' \
  'rm -f docs/architecture/freeze/*.sha256 && mkdir -p lib/isedraf && touch lib/isedraf/engine.py && git add -A' \
  'D-96'

# IQ-018: the pattern that made the bytecode gate intermittent must not come back.
inject "IQ-018 an early-exit grep -q reader in a shell pipeline" \
  'make -s check-shell' \
  'printf "git ls-files %s grep -qE x && true\n" "|" >> scripts/ci/check_paths.sh' \
  'early-exit reader in a pipeline'

inject "D-84 network import in tooling" \
  'bash scripts/ci/check_bootstrap_scope.sh' \
  'printf "import socket\n" >> scripts/docs/doclint.py && git add -A' \
  'network/database import'

inject "D-17/D-86 committed bytecode" \
  'bash scripts/ci/check_bootstrap_scope.sh' \
  'mkdir -p scripts/__pycache__ && touch scripts/__pycache__/x.pyc && git add -f -A' \
  'committed bytecode'

inject "C-05 forbidden claim in a non-exempt document" \
  'python3 scripts/docs/doclint.py' \
  'printf "\nISEDRAF is tamper-proof.\n" >> docs/reference/GLOSSARY.md' \
  'forbidden claim'

inject "T-27 an architecture document declares its own status" \
  'python3 scripts/docs/doclint.py' \
  'printf "\nStatus: FROZEN\n" >> docs/architecture/NATIVE_CONTROL_CATALOG.md' \
  'declare status externally'

inject "C-06 competitive framing" \
  'python3 scripts/docs/doclint.py' \
  'printf "\nISEDRAF replaces Lynis.\n" >> docs/roadmap/ROADMAP.md' \
  'competitive framing'

inject "C-01 broken internal link" \
  'python3 scripts/docs/doclint.py' \
  'printf "\n[x](docs/NOPE.md)\n" >> docs/README.md' \
  'broken internal link'

next_requires "docs/architecture/DECISIONS_REGISTER.md"
inject "D-105 undefined DECISION cited" \
  'python3 scripts/ci/check_requirement_refs.py' \
  'printf "\nPer D-999 this holds.\n" >> docs/architecture/DECISIONS_REGISTER.md  # refs:test-fixture' \
  'cites undefined decision D-999'  # refs:test-fixture

# The requirement-ID half of D-105 can only be exercised once the frozen architecture is in
# the repository (Prompt 04). Until then it is INERT in a CI checkout, and GOV-001 requires
# that to be stated rather than silently assumed. Recorded as KGG-006.
if ls docs/architecture/*.md >/dev/null 2>&1 && grep -qlE '^\*\*[A-Z]{2,6}-[0-9]{3}' docs/architecture/*.md 2>/dev/null; then
    next_requires "docs/architecture/W1A_CORE_FREEZE_SCOPE.md"
    inject "D-105 undefined requirement ID cited" \
      'python3 scripts/ci/check_requirement_refs.py' \
      'printf "\nSee FAKE-999 for details.\n" >> docs/architecture/DECISIONS_REGISTER.md  # refs:test-fixture' \
      'cites undefined requirement ID FAKE-999'  # refs:test-fixture
else
    echo "  SKIP requirement-ID half of D-105: architecture not yet in the repository (KGG-006)"
fi

next_requires "docs/architecture/DECISIONS_REGISTER.md"
inject "D-106 amendment cited as authority" \
  'python3 scripts/ci/check_requirement_refs.py' \
  'printf "\nPer A-042 this is authoritative.\n" >> docs/architecture/DECISIONS_REGISTER.md  # refs:test-fixture' \
  'cites amendment A-042 as authority'  # refs:test-fixture

inject "D-99 singular ledger.jsonl path reintroduced" \
  'bash scripts/ci/check_paths.sh' \
  'printf "\nledger at /var/lib/isedraf/ledger.jsonl\n" >> CLAUDE.md' \
  "singular 'ledger.jsonl'"

next_requires "docs/architecture/W1A_CORE_FREEZE_SCOPE.md"
inject "D-105 dangling ID in a non-architecture authority tier" \
  'python3 scripts/ci/check_requirement_refs.py' \
  'printf "\nSee BOGUS-777 here.\n" >> docs/development/HEADER_POLICY.md  # refs:test-fixture' \
  'cites undefined requirement ID BOGUS-777'  # refs:test-fixture

next_requires "docs/architecture/MASTER_INDEX.md"
inject "D-89 stale MASTER_INDEX" \
  'python3 scripts/docs/master_index.py check' \
  'printf "\n**ZZZ-001 (test) SHALL** placeholder.\n" >> docs/architecture/ISEDRAF_HLD.md  # refs:test-fixture' \
  'MASTER_INDEX is stale'

# D-107: the index status column is read from the freeze manifests. It was once a constant,
# and taking a document out of every freeze set left the index reporting itself fresh.
next_requires "docs/architecture/MASTER_INDEX.md"
inject "D-107 MASTER_INDEX status survives a document leaving its freeze sets" \
  'python3 scripts/docs/master_index.py check' \
  'sed -i "\|docs/architecture/ISEDRAF_HLD.md|d" docs/architecture/freeze/W1A_CORE.sha256 docs/architecture/freeze/W1A_CORE_PUBLIC.sha256' \
  'MASTER_INDEX is stale'

# W1-B: the production tests must be able to fail the build. A pipe to tail would have
# handed make tail's exit status, which is a gate that can never fire.
inject "W1-B production golden-compatibility test broken" \
  'make check-tests' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/identity.py"); s = p.read_text()
old = "    text = text.lower()"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    text = text.upper()"))
PYX' \
  'FAILED|Error'

# D-86/D-90: a clean source tree is not a correct package. The DEB once staged the
# payload to /usr/isedraf, where the launcher does not look: it built, installed, and did
# nothing. Both injections mutate the BUILD, then inspect the artifact.
# Since packaging/build.sh builds only from a clean commit (GA-PKG-2), these gates first
# commit the mutation inside the sandbox; otherwise the build refuses the dirty tree
# before the check under test is reached (all nine crashed, found 2026-09-28).
inject "D-90 the package payload installs to the wrong prefix" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'sed -i "s|install -D -m 0644 \"\$f\" \"\$STAGE/usr/\$f\"|install -D -m 0644 \"\$f\" \"\$STAGE/usr/\${f#lib/}\"|" packaging/build.sh' \
  'layout wrong|/usr/isedraf|missing from payload'

inject "D-86 bytecode reaches the package payload" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("packaging/build.sh"); s = p.read_text()
old = "find \"$STAGE\" -name '"'"'*.pyc'"'"' -delete 2>/dev/null"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "touch \"$STAGE/usr/lib/isedraf/cli.pyc\"", 1))
PYX' \
  'bytecode|forbidden content'

# D-90 owner decision 2026-09-19: CLAUDE.md is PUBLIC and ships in the repository and the
# source tarball, but never in the runtime payload. Staging it into the package must fail.
next_requires "CLAUDE.md"
inject "D-90 contributor documentation staged into the runtime payload" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("packaging/build.sh"); s = p.read_text()
old = "install -m 0644 README.md \"$STAGE/usr/share/doc/isedraf/README.md\""
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "\ninstall -m 0644 CLAUDE.md \"$STAGE/usr/share/doc/isedraf/CLAUDE.md\"", 1))
PYX' \
  'development documentation in the runtime payload|CLAUDE.md'

# NORM-037/D-86. A set-like field must not enter an artifact in filesystem order. The
# engine has had this gate since W1-A; the package build did not, and DEBIAN/sha256sums
# went in unsorted - same 24 lines, different sequence on btrfs and on ext4.
# `ls -U` reproduces raw directory order, which is what `find` was doing.
inject "NORM-037 the deb sha256sums entered the package in filesystem order" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_deb_ordering.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("packaging/build.sh"); s = p.read_text()
anchor = "| xargs -0 sha256sum > DEBIAN/sha256sums"
assert anchor in s, "mutation anchor miss"
head, _, tail = s.partition("( cd \"$DEBROOT\" && find usr -type f -print0")
_, _, rest = tail.partition(anchor)
p.write_text(head + "( cd \"$DEBROOT\" && find usr -type f -exec sha256sum {} + > DEBIAN/sha256sums" + rest)
PYX' \
  'not sorted|ordering gate FAILED'

# D-86. Two builds of the same tree must produce the same bytes.
#
# The injection stamps a nanosecond clock reading into the package, rather than removing
# the `ar` deterministic flag. Two earlier versions of this injection both passed
# SILENTLY on the CI runner while firing on the workstation: dropping `D` does nothing
# where binutils was COMPILED with deterministic archives on by default (Ubuntu), and
# forcing `U` did not restore non-determinism there either. Whether `ar` records the
# clock is a property of the local toolchain - which is exactly why the build writes `D`
# explicitly and never relies on a default.
#
# The property under test is "does this gate detect a non-reproducible build", so the
# experiment must MAKE one, on every platform, rather than hope the environment provides
# it. A nanosecond timestamp differs between two builds anywhere.
inject "D-86 a build stamps the clock into the package" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash scripts/ci/check_reproducible.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("packaging/build.sh"); s = p.read_text()
old = "INSTALLED_KB=$(find"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "echo \"X-Build-Stamp: $(date +%s%N)\" >> \"$DEBROOT/DEBIAN/control.stamp\"\n" + old, 1))
PYX' \
  'reproducible build gate FAILED|artifacts identical'

inject "D-86 the rights of the builder's files reach the package" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash scripts/ci/check_reproducible.sh' \
  'sed -i "/^umask 022$/d" packaging/build.sh' \
  'reproducible build gate FAILED'

# PRODUCT-DESCRIPTOR-001 (D-113). "Evidence Bridge" is retired. The mixed states below
# are the realistic failure: not a wholesale revert, but one surface left behind after a
# rename — which is precisely what happened before the descriptor was canonicalized.
inject "PRODUCT-DESCRIPTOR-001 a retired descriptor survives in a public document" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\nISEDRAF is an Evidence Bridge.\n" >> docs/reference/GLOSSARY.md' \
  'RETIRED product descriptor|public claims gate FAILED'

inject "PRODUCT-DESCRIPTOR-001 a source header is left behind after the rename" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|State Delta \& Evidence Engine|State Delta \& Evidence Bridge|" lib/isedraf/canonical.py' \
  'RETIRED product descriptor|public claims gate FAILED'

# The descriptor in prose case, and wrapped across a Markdown line. Both passed an
# exact-substring test, and the first was live in the canonical product description.
inject "PRODUCT-DESCRIPTOR-001 a retired descriptor written in lower case" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\nISEDRAF is an evidence bridge.\n" >> docs/reference/GLOSSARY.md' \
  'RETIRED product descriptor|public claims gate FAILED'

inject "PRODUCT-DESCRIPTOR-001 a retired descriptor wrapped across a line" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\nISEDRAF is an Evidence\nBridge.\n" >> docs/reference/GLOSSARY.md' \
  'RETIRED product descriptor|public claims gate FAILED'

inject "PRODUCT-DESCRIPTOR-001 the registry declares a retired descriptor as canonical" \
  'python3 scripts/ci/check_public_claims.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("scripts/ci/project_status.json"); d = json.loads(p.read_text())
d["identity"]["header"] = d["identity"]["header"].replace("Engine", "Bridge")
p.write_text(json.dumps(d, indent=2))
PYX' \
  'retired descriptor|absent from the header form|public claims gate FAILED'

# C-01/D-88. Five surfaces described the same product five different ways and nothing
# compared them, which is how "Evidence Bridge" and "Evidence Engine" both became true.
inject "C-01 an identity surface drifts from the declared canonical form" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|^DESCRIPTION=\".*\"$|DESCRIPTION=\"Something else entirely\"|" packaging/build.sh' \
  'package description is|public claims gate FAILED'

inject "C-01 the CLI describes the product differently from the packages" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|^DESCRIPTION = \"Linux host evidence and assurance tool\"|DESCRIPTION = \"A Linux tool\"|" lib/isedraf/commands.py' \
  'CLI description is|public claims gate FAILED'

inject "C-01 the frozen header policy and the identity registry disagree on the noun" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|State Delta & Evidence Engine|State Delta \& Evidence Bridge|g" docs/development/HEADER_POLICY.md' \
  'does not carry the declared noun|README subtitle is|public claims gate FAILED'

# D-112. Platform breadth drifts upward on its own: the collectors have no architecture
# branches, which is a reason to EXPECT a platform to work and is not evidence that it
# does. The gap between those two is where "supports ARM" gets written by someone who is
# not lying.
inject "D-112 a document claims support for all Linux distributions" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\n## Platforms\n\nISEDRAF supports all Linux distributions.\n" >> docs/reference/GLOSSARY.md' \
  'claims every Linux distribution|public claims gate FAILED'

inject "D-112 a document claims Raspberry Pi is supported" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\n## Platforms\n\nRaspberry Pi is fully supported.\n" >> docs/reference/GLOSSARY.md' \
  'no ARM campaign has produced evidence|public claims gate FAILED'

inject "D-112 a document claims an unmeasured distribution is supported" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\n## Platforms\n\nSLES is validated and supported.\n" >> docs/reference/GLOSSARY.md' \
  'not in distributions_measured|public claims gate FAILED'

inject "D-112 the mode invariant is removed from the product HLD" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|NEITHER B NOR C CAN CHANGE A|B and C may adjust A as needed|" docs/architecture/ISEDRAF_PRODUCT_HLD.md' \
  'no longer states the mode invariant|public claims gate FAILED'

# P0 LICENSING BOUNDARY. Each of these is a way the public release could ship a claim or
# a byte it has no right to. The gate is only worth the name if it refuses every one.
inject "D-90 README claims support for CIS Controls" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "\nISEDRAF supports CIS Controls v8.\n" >> README.md' \
  'CLAIM about CIS|licensing gate FAILED'

inject "D-90 a document claims ISO 27001 compatibility" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "\nISEDRAF is ISO 27001 compatible.\n" >> docs/roadmap/ROADMAP.md' \
  'CLAIM about ISO|licensing gate FAILED'

inject "D-90 a provider PDF enters the tracked tree" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "%%PDF-1.4 fake\n" > docs/reference/benchmark.pdf && git add -f -A' \
  'document/archive format|licensing gate FAILED'

inject "D-90 a provider control matrix enters the tree" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "PK fake\n" > docs/reference/controls.xlsx && git add -f -A' \
  'document/archive format|licensing gate FAILED'

inject "D-90 the public policy silently authorizes a framework mapping" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("scripts/ci/public_licensing_policy.json"); d = json.loads(p.read_text())
d["public_framework_mappings"].append("some-framework")
p.write_text(json.dumps(d, indent=2))
PYX' \
  'Nothing is authorized|licensing gate FAILED'

inject "D-90 the rpm declares a licence that is not MPL-2.0" \
  'python3 scripts/ci/check_licensing.py' \
  'sed -i "s|^License:        MPL-2.0|License:        Proprietary|" packaging/rpm/isedraf.spec.in' \
  'policy expects MPL-2.0|licensing gate FAILED'

inject "D-90 the deb ships no machine-readable copyright" \
  'python3 scripts/ci/check_licensing.py' \
  'rm -f packaging/deb/copyright' \
  'DEP-5 copyright file|is missing|licensing gate FAILED'

inject "D-90 the root LICENCE text is corrupted" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "Not a licence.\n" > LICENSE' \
  'does not begin with|licensing gate FAILED'

inject "D-90 the SBOM misattributes the external interpreter to this project" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/generate_sbom.py"); s = p.read_text()
old = "            \"licenseDeclared\": \"NOASSERTION\","
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            \"licenseDeclared\": \"MPL-2.0\",", 1))
PYX' \
  'does not license the interpreter|licensing gate FAILED'

inject "D-90 a public artifact is assembled through a symlink leaving the repository" \
  'python3 scripts/ci/check_licensing.py' \
  'ln -s /etc/hostname docs/reference/external-input.txt && git add -f -A' \
  'symlink pointing OUTSIDE|licensing gate FAILED'

# The artifact scan reuses the 5c allowlist by normalizing a source-tarball path, and only
# that. Each of these turns the normalization into a general relaxation.
inject "D-90 the artifact scan allowlists a restricted file by its name alone" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/check_licensing.py"); s = p.read_text()
old = "    if rel in allowed_bin:\n        return False\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if os.path.basename(rel) in set(os.path.basename(a) for a in allowed_bin):\n        return False\n", 1))
PYX' \
  'artifact self-test|licensing gate FAILED'

inject "D-90 the artifact scan exempts every restricted file in a source tarball" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/check_licensing.py"); s = p.read_text()
old = "    if rel in allowed_bin:\n        return False\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if rel in allowed_bin or artifact_name.endswith(\".tar.gz\"):\n        return False\n", 1))
PYX' \
  'artifact self-test|licensing gate FAILED'

inject "D-90 the artifact scan strips any top-level directory, not the archive own" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/check_licensing.py"); s = p.read_text()
old = "        if member.startswith(top):\n            return member[len(top):]\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if \"/\" in member:\n            return member.split(\"/\", 1)[1]\n", 1))
PYX' \
  'artifact self-test|licensing gate FAILED'

# STORAGE-SEMANTICS-001 (D-114). The retired inference must be provably dead, not
# merely absent. Each of these reintroduces it in a different disguise.
inject "STORAGE-SEMANTICS-001 non-rotational is inferred to be solid state" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "                \"queue_rotational\": rot,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "\n                \"type\": \"SOLID_STATE\" if rot is False else None,", 1))
PYX' \
  'reappeared|SOLID_STATE|FAILED'

inject "STORAGE-SEMANTICS-001 a physical medium field is reintroduced" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "                \"kernel_removable\": removable_flag,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "\n                \"physical_medium\": \"SOLID_STATE\",", 1))
PYX' \
  'reappeared|physical_medium|FAILED'

inject "STORAGE-SEMANTICS-001 the queue observation is deleted instead of the inference" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "                \"queue_rotational\": rot,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'queue_rotational|FAILED'

# FIXTURE-CONFINEMENT-001.
#
# The first version of this injection mutated readlink() to realpath() and DID NOT FIRE.
# Measured, not assumed: with a RELATIVE link inside a fixture root, realpath resolves
# within that root, and basename() of either is the same string. The two implementations
# are indistinguishable at this call site, so that mutation had nothing to detect and
# reporting it as a control would have been a green check proving nothing.
#
# The real failure mode is an implementation that VALIDATES the target - exists(), stat(),
# listdir() - because a fixture link legitimately points at something that is not there.
# That is what this mutates, and the test's deliberately non-existent target answers it.
inject "FIXTURE-CONFINEMENT-001 the subsystem link target is validated before use" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "                if os.path.islink(link):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                if os.path.islink(link) and os.path.exists(link):", 1))
PYX' \
  'example_fake_subsystem|FAILED'

# D-114 Defect A. An incomplete collection reported as complete is the one thing an
# evidence engine cannot be wrong about.
inject "SCOPE-022 DMI absent with virtualization present is reported COLLECTED" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "    missing = [n for n, v in ((\"vendor\", vendor), (\"product\", product)) if v is None]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    missing = [] if hypervisor else [n for n, v in ((\"vendor\", vendor), (\"product\", product)) if v is None]", 1))
PYX' \
  'PARTIAL|reason|FAILED'

# D-111. The native control catalog is authored first and is ISEDRAF's own. The invariant
# is frozen; these prove the gate enforcing it can refuse.
inject "D-111 a production module is named after a framework provider" \
  'python3 scripts/ci/check_native_catalog.py' \
  'cp lib/isedraf/identity.py lib/isedraf/cis_collector.py && git add -f -A' \
  'named after a framework provider|native control catalog gate FAILED'

# D-125: one registry. The former CI-only copy, restored, is a second record.
inject "D-125 a second native control registry exists" \
  'python3 scripts/ci/check_native_catalog.py' \
  'cp lib/isedraf/catalog/native_controls.json scripts/ci/native_controls.json && git add -f -A' \
  'is a second native control registry'

# D-125 / D-121: the first native criterion. Each injection breaks one guarantee the
# owner named (evidence authority, result correctness, determinism, separation).
inject "D-125 an incomplete passwd source yields PASS or FAIL" \
  'python3 tests/test_evaluate.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if status != COLLECTED:\n        return (NOT_EVALUATED_RESULT,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        return (NOT_EVALUATED_RESULT,", 1))
PYX' \
  'FAILED|Error'

inject "D-125 a compat INCLUDE of an uncollected NIS map is ignored" \
  'python3 tests/test_evaluate.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if \"etc/passwd\" in included:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-125 malformed evidence is turned into a result" \
  'python3 tests/test_evaluate.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if status not in STATUSES:\n        raise MalformedEvidence"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if status not in STATUSES:\n        return (NOT_EVALUATED_RESULT, \"X\", \"x\", [], [])\n        raise MalformedEvidence", 1))
PYX' \
  'FAILED|Error'

inject "D-125 a section is used without checking its binding" \
  'python3 tests/test_evaluate.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/run.py"); s = p.read_text()
old = "        if snapshot.auxiliary_digest(raw) != bound:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-125 an evaluation artifact carries a wall-clock time" \
  'python3 tests/test_evaluate.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/run.py"); s = p.read_text()
old = "    common = {\"schema_version\": record.SCHEMA_VERSION, \"evaluation_id\": evl_id,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    import time\n    common = {\"evaluated_at\": time.time_ns(), \"schema_version\": record.SCHEMA_VERSION, \"evaluation_id\": evl_id,", 1))
PYX' \
  'FAILED|Error'

inject "D-121 a PASS produces a finding" \
  'python3 tests/test_evaluate.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/run.py"); s = p.read_text()
old = "        if result == \"FAIL\":\n            findings.append("
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if result in (\"FAIL\", \"PASS\"):\n            findings.append(", 1))
PYX' \
  'FAILED|Error'

# D-126 / AUTH-033: the system-store evaluation route. Each breaks one boundary of the
# closed promotion contract or of the invocation.
# IQ-076: every reduced component proves its own reduction before it reads.
inject "IQ-076 the report renderer runs without checking its own reduction" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "    problems = reduction_check()\n    if problems:\n        sys.stderr.write(\"isedraf: ENGINE_NOT_REDUCED: %s; no report was rendered."
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    problems = []\n    if problems:\n        sys.stderr.write(\"isedraf: ENGINE_NOT_REDUCED: %s; no report was rendered.", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-033 the evaluator runs without checking its own reduction" \
  'python3 tests/test_evaluate_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/evaluator.py"); s = p.read_text()
old = "    problems = reduction_check()\n    if problems:\n        sys.stderr.write(\"isedraf: ENGINE_NOT_REDUCED"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    problems = []\n    if problems:\n        sys.stderr.write(\"isedraf: ENGINE_NOT_REDUCED", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-033 promotion accepts the identity the evaluator chose" \
  'python3 tests/test_evaluate_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/evalunit.py"); s = p.read_text()
old = "        if (obj.get(\"evaluation_id\") != evl_id or obj.get(\"snapshot_id\") != sid"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if (False or obj.get(\"snapshot_id\") != sid", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-033 promotion accepts a set of artifacts other than the four" \
  'python3 tests/test_evaluate_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/evalunit.py"); s = p.read_text()
old = "    if sorted(out) != sorted(ARTIFACTS):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if not out:", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-033 a different evaluation is overwritten" \
  'python3 tests/test_evaluate_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/evalunit.py"); s = p.read_text()
old = "            if not same:\n                raise Refused("
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n                raise Refused(", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-033 the outer entry admits evaluate with an argument" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "and tuple(argv) not in (EVALUATE_INVOCATION, BASELINE_INVOCATION)):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "and tuple(argv[:1]) != EVALUATE_INVOCATION and tuple(argv) != BASELINE_INVOCATION):", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-033 the report renderer accepts any name under evaluations/" \
  'python3 tests/test_evaluate_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "        elif _EVALUATION_NAME.match(name) or name in reportunit.BASELINE_NAMES:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        elif name.startswith(\"evaluations/\") or name in reportunit.BASELINE_NAMES:", 1))
PYX' \
  'FAILED|Error'

# Owner ruling 2026-11-04: the second batch of native criteria, one injection per decision boundary.
inject "ISE-ACCOUNT-002 a locked shadow field is counted as empty" \
  'python3 tests/test_criteria_batch1.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    empty = [r for r in rows if r[4] is not None and r[4][\"content\"] == \"EMPTY\"\n             and r[4][\"lock_prefix\"] == \"LOCK_PREFIX_ABSENT\"]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    empty = [r for r in rows if r[4] is not None and r[4][\"content\"] in (\"EMPTY\", \"DISABLED_TOKEN\")]", 1))
PYX' \
  'FAILED|Error'

inject "ISE-ACCOUNT-002 an account without a shadow record is passed" \
  'python3 tests/test_criteria_batch1.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    absent = [r for r in rows if r[3] == \"ABSENT_FROM_COLLECTED_SOURCE\"]\n    if absent:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    absent = [r for r in rows if r[3] == \"ABSENT_FROM_COLLECTED_SOURCE\"]\n    if False:", 1))
PYX' \
  'FAILED|Error'

inject "ISE-ACCOUNT-003 ambiguity is decided before a proven collision" \
  'python3 tests/test_criteria_batch1.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if collisions:\n        return (\"FAIL\", \"UID_SHARED_BY_NAMES\""
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if collisions and not ambiguous:\n        return (\"FAIL\", \"UID_SHARED_BY_NAMES\"", 1))
PYX' \
  'FAILED|Error'

inject "ISE-ACCOUNT-004 an unclassified password field passes" \
  'python3 tests/test_criteria_batch1.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if unclassified:\n        return (NE, \"UNCLASSIFIED_PASSWORD_FIELD\""
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        return (NE, \"UNCLASSIFIED_PASSWORD_FIELD\"", 1))
PYX' \
  'FAILED|Error'

inject "ISE-SSH-001 a resolved dimension that was not collected is evaluated" \
  'python3 tests/test_criteria_batch1.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if cstatus != COLLECTED:\n        return (NE, \"SOURCE_\" + cstatus"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        return (NE, \"SOURCE_\" + cstatus", 1))
PYX' \
  'FAILED|Error'

# Owner ruling 2026-11-05: the third batch of native criteria, one injection per decision boundary.
inject "ISE-ACCOUNT-005 ambiguity is decided before a proven GID collision" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "if shared:\n        return (\"FAIL\", \"GID_SHARED_BY_NAMES\""
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "if shared and not several:\n        return (\"FAIL\", \"GID_SHARED_BY_NAMES\"", 1))
PYX' \
  'FAILED|Error'

inject "ISE-ACCOUNT-005 an incomplete group source is evaluated" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if group_status != COLLECTED:\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "ISE-AUTH-001 YESCRYPT or BCRYPT passes without platform evidence" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "NON_LEGACY_METHODS = (\"SHA256\", \"SHA512\")"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "NON_LEGACY_METHODS = (\"SHA256\", \"SHA512\", \"YESCRYPT\", \"BCRYPT\")", 1))
PYX' \
  'FAILED|Error'

inject "ISE-AUTH-001 a differently spelled value is read as a known method" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if value in NON_LEGACY_METHODS:\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    if value.upper() in NON_LEGACY_METHODS:\n", 1))
PYX' \
  'FAILED|Error'

inject "ISE-AUTH-001 a repeated declaration is evaluated" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if len(found) > 1:\n        return (NE, \"ENCRYPT_METHOD_DECLARED_MORE_THAN_ONCE\""
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    if len(found) > 1:\n        found = found[-1:]\n    if False:\n        return (NE, \"ENCRYPT_METHOD_DECLARED_MORE_THAN_ONCE\"", 1))
PYX' \
  'FAILED|Error'

inject "ISE-AUTH-001 an incomplete login.defs source is evaluated" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if unseen:\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "ISE-SSH-002 a resolved dimension that was not collected is evaluated" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if entry_status != COLLECTED:\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "ISE-SSH-002 StrictModes no is passed" \
  'python3 tests/test_criteria_batch2.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/criteria.py"); s = p.read_text()
old = "    if setting == \"yes\":\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    if setting in (\"yes\", \"no\"):\n", 1))
PYX' \
  'FAILED|Error'

# EVAL-009: the generated page is the record, rendered; a hand edit is refused.
inject "D-125 a generated criterion page is edited by hand" \
  'python3 scripts/ci/check_native_catalog.py' \
  'printf "\\nA hand-written note.\\n" >> docs/reference/criteria/ISE-ACCOUNT-001.md' \
  'is stale'

inject "D-111 the namespace and the catalog document disagree" \
  'python3 scripts/ci/check_native_catalog.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("lib/isedraf/catalog/native_controls.json"); d = json.loads(p.read_text())
d["families"]["ISE-GHOST"] = "a family the catalog document has never heard of"
p.write_text(json.dumps(d, indent=2))
PYX' \
  'registry and not in the catalog document|native control catalog gate FAILED'

inject "D-111 a native criterion is derived from a framework" \
  'python3 scripts/ci/check_native_catalog.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("lib/isedraf/catalog/native_controls.json"); d = json.loads(p.read_text())
d["criteria"].append({f: "x" for f in d["required_criterion_fields"]})
d["criteria"][0]["criterion_id"] = "ISE-SSH-001"
d["criteria"][0]["purpose"] = "Implements CIS Controls safeguard 4.1"
p.write_text(json.dumps(d, indent=2))
PYX' \
  'names CIS in the criterion itself|native control catalog gate FAILED'

# D-111 extended (2026-10-14): check types, retirement and the documented field set.
inject "D-111 a criterion names a check type its family does not declare" \
  'python3 scripts/ci/check_native_catalog.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("lib/isedraf/catalog/native_controls.json"); d = json.loads(p.read_text())
c = {f: "x" for f in d["required_criterion_fields"]}
c.update(criterion_id="ISE-SSH-001", check_type="an undeclared group", version=1)
d["criteria"].append(c)
p.write_text(json.dumps(d, indent=2))
PYX' \
  'not declared for ISE-SSH in check_types'

inject "D-111 a retired criterion ID is reused" \
  'python3 scripts/ci/check_native_catalog.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("lib/isedraf/catalog/native_controls.json"); d = json.loads(p.read_text())
d["check_types"]["ISE-SSH"] = ["authentication settings"]
c = {f: "x" for f in d["required_criterion_fields"]}
c.update(criterion_id="ISE-SSH-001", check_type="authentication settings", version=1)
d["criteria"].append(c)
d["retired_criteria"].append({"criterion_id": "ISE-SSH-001", "last_version": 1, "retired_on": "2026-10-14"})
p.write_text(json.dumps(d, indent=2))
PYX' \
  'a retired ID is never reused'

inject "D-111 a required criterion field is missing from the catalog document" \
  'python3 scripts/ci/check_native_catalog.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("lib/isedraf/catalog/native_controls.json"); d = json.loads(p.read_text())
d["required_criterion_fields"].append("undocumented_field")
p.write_text(json.dumps(d, indent=2))
PYX' \
  'undocumented_field is in the registry and not named in the catalog document'

# D-122. The Evidence Limits Manifest schema is frozen; these prove its gate refuses a
# vocabulary that drifted from the code, a fixture that manufactures evaluation semantics or
# authors a derived field, and a rule that stopped firing.
inject "D-122 a code vocabulary gains a value the frozen schema does not have" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "OUTCOMES = (READ_OK, NOT_FOUND, PERMISSION_DENIED, IO_ERROR, NOT_SUPPORTED, TRUNCATED)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old.replace("TRUNCATED)", "TRUNCATED, \"ELEVATED_READ\")")))
PYX' \
  'evidence limits schema gate FAILED'

inject "D-122 a valid manifest carries an evaluation result" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import json, pathlib, sys
sys.path.insert(0, "lib")
from isedraf import canonical
p = pathlib.Path("tests/fixtures/evidence_limits/v2/valid/all-complete.json")
m = json.loads(p.read_text())
m["sources"][0]["note"] = "PASS"
p.write_bytes(canonical.canonical_bytes(m))
PYX' \
  'should conform: ELIM-002|evidence limits schema gate FAILED'

inject "D-122 a valid manifest authors a derived impact field" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import json, pathlib, sys
sys.path.insert(0, "lib")
from isedraf import canonical
p = pathlib.Path("tests/fixtures/evidence_limits/v2/valid/unprivileged-run.json")
m = json.loads(p.read_text())
for s in m["sources"]:
    if s["access_outcome"] == "PERMISSION_DENIED":
        s["absence_claim_allowed"] = True
p.write_bytes(canonical.canonical_bytes(m))
PYX' \
  'should conform: ELIM-010|evidence limits schema gate FAILED'

inject "D-122 the silent-section rule stops firing" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_evidence_limits_schema.py"); s = p.read_text()
old = "        if (name in reported) == (name in names):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n"))
PYX' \
  'should violate ELIM-003|evidence limits schema gate FAILED'

# D-123. The Full Audit authority model is frozen before any privileged code exists; these
# prove its gate refuses a command string, a caller input, CAP_SYS_ADMIN and a premature
# supervisor acquisition mode.
inject "D-123 a command string is registered as a privileged operation" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
d["operations"][2]["operation_id"] = "cat /etc/shadow"
d["operations"].sort(key=lambda o: o["operation_id"])
p.write_text(json.dumps(d, indent=2))
PYX' \
  'is not a fixed operation identifier|privileged operations gate FAILED'

inject "D-123 a privileged operation takes a caller input" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
d["operations"][2]["caller_inputs"] = ["path"]
p.write_text(json.dumps(d, indent=2))
PYX' \
  'takes caller inputs|privileged operations gate FAILED'

inject "D-123 a privileged operation is based on CAP_SYS_ADMIN" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
d["operations"][0]["privilege_basis"] = "needs CAP_SYS_ADMIN to enter namespaces"
p.write_text(json.dumps(d, indent=2))
PYX' \
  'is empty or forbidden|privileged operations gate FAILED'

inject "D-123 the supervisor acquisition mode is admitted before anything produces it" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
for o in d["operations"]:
    if o["status"] == "IMPLEMENTED":
        o["status"] = "PLANNED"
p.write_text(json.dumps(d, indent=2))
c = pathlib.Path("lib/isedraf/supervisor/contracts.py"); t = c.read_text()
old = "        \"status\": IMPLEMENTED,\n"
assert old in t, "mutation anchor miss"
c.write_text(t.replace(old, "        \"status\": \"PLANNED\",\n"))
PYX' \
  'while no operation is IMPLEMENTED'

inject "D-123 a fixed executable inherits the caller environment" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
for op in d["operations"]:
    if op["fixed_executable"]:
        op["env_policy"] = "INHERIT"
p.write_text(json.dumps(d, indent=2))
PYX' \
  'AUTH-014 requires|privileged operations gate FAILED'

inject "D-123 a privileged operation has no timeout" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
d["operations"][2]["timeout_seconds"] = 0
p.write_text(json.dumps(d, indent=2))
PYX' \
  'is not 1..|privileged operations gate FAILED'

inject "D-123 the supervisor returns parsed content" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/architecture/FULL_AUDIT_AUTHORITY_MODEL.md"); s = p.read_text()
old = "\"supervisor_output_fields\": [\"operation_id\", \"status\", \"bytes\", \"stderr_bytes\", \"status_metadata\"]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old.replace("\"status_metadata\"]", "\"status_metadata\", \"parsed\"]")))
PYX' \
  'not the AUTH-015 set|engine semantics|privileged operations gate FAILED'

# D-84/D-90. Third-party framework content is not relicensed by sitting in this
# repository. The registry is deny-by-default, and "deny by default" is a claim that has
# to be shown to deny something.
inject "D-90 an unregistered framework pack enters the tree" \
  'python3 scripts/ci/check_licensing.py' \
  'mkdir -p frameworks/cis-controls-8 && echo "{}" > frameworks/cis-controls-8/pack.json && git add -f -A' \
  'NOT registered|licensing gate FAILED'

inject "D-90 a LICENSE_REQUIRED framework is bundled anyway" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("scripts/ci/framework_sources.json"); d = json.loads(p.read_text())
d["sources"].append({f: "x" for f in d["policy"]["record_fields"]})
d["sources"][-1]["framework"] = "acme-framework"
d["sources"][-1]["disposition"] = "LICENSE_REQUIRED"
p.write_text(json.dumps(d, indent=2))
pathlib.Path("frameworks/acme-framework").mkdir(parents=True)
pathlib.Path("frameworks/acme-framework/pack.json").write_text("{}")
PYX
git add -f -A' \
  'does not allow|licensing gate FAILED'

# D-112, OD-08: a REFERENCE_ONLY source admits identifiers only. Each pack below is sound for the
# loader, so only the rule under test can refuse it.
inject "D-112 a content pack enters under a source registered REFERENCE_ONLY" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
text = dict((k, "x") for k in ("name", "version", "source", "source_url", "mapping_version",
                               "mapping_date", "scope", "out_of_scope"))
item = {"item": "1", "host_scope": "x", "out_of_host_scope": "x", "not_covered": "x",
        "criteria": ["ISE-ACCOUNT-001"], "areas": [], "relationship": "PARTIALLY_SUPPORTS"}
pack = dict(text, schema_version=1, framework="NIS2-EU", origin="OPEN_AUTHORITY",
            notice=["x"], items=[item])
d = pathlib.Path("frameworks/NIS2-EU"); d.mkdir(parents=True, exist_ok=True)
(d / "pack.json").write_text(json.dumps(pack))
PYX
git add -f -A' \
  'carries content and is registered REFERENCE_ONLY'

inject "D-112 a second file travels with an identifier-only pack" \
  'python3 scripts/ci/check_licensing.py' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
text = dict((k, "x") for k in ("name", "version", "source", "source_url", "mapping_version",
                               "mapping_date", "scope", "out_of_scope"))
item = {"item": "1", "rationale": "x", "confidence_note": "x", "review_status": "PROPOSED",
        "criteria": ["ISE-ACCOUNT-001"], "areas": [], "relationship": "PARTIALLY_SUPPORTS"}
pack = dict(text, schema_version=1, kind="REFERENCE_ONLY", framework="NIS2-EU",
            review_status="PROPOSED", notice=["x"],
            rights={"provenance": "x", "terms": "x", "unverified": []}, items=[item])
d = pathlib.Path("frameworks/NIS2-EU"); d.mkdir(parents=True, exist_ok=True)
(d / "pack.json").write_text(json.dumps(pack))
(d / "text.json").write_text("{}")
PYX
git add -f -A' \
  'holds more than pack.json'

inject "D-90 private licensing research is committed into the tree" \
  'python3 scripts/ci/check_licensing.py' \
  'mkdir -p docs/licensed-framework-research && echo x > docs/licensed-framework-research/notes.md && git add -f -A' \
  'private licensing research|licensing gate FAILED'

inject "D-90 a public document claims support for a restricted framework" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "\nISEDRAF supports CIS Controls v8.\n" >> docs/roadmap/ROADMAP.md' \
  'claims support for|licensing gate FAILED'

inject "D-84 a tracked file carries no licence statement at all" \
  'python3 scripts/ci/check_licensing.py' \
  'printf "amount,currency\n1,EUR\n" > pricing.csv && git add -f -A' \
  'no licence statement|licensing gate FAILED'

# C-01/D-88. A badge is a claim. On the day this repository went public, all four of its
# badges were wrong and its status line still said the project was private. Nothing
# checked them, so they aged while everything around them was gated.
inject "D-88 the README version badge disagrees with VERSION" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i -E "s#badge/version-[^)]*-lightgrey#badge/version-9.9.9-lightgrey#" README.md' \
  'version badge says|public claims gate FAILED'

# OpenSSF Baseline Level 2 (2026-09-29): the repository's security configuration and policy
# documents are file properties, so each one is attacked here.
inject "L2-SEC-1 a workflow regains a write-all token" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "0,/^permissions: {}/s//permissions: write-all/" .github/workflows/governance.yml' \
  'write-all|repository security gate FAILED'

inject "L2-SEC-2 a workflow gains pull_request_target" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/^  pull_request:$/  pull_request_target:/" .github/workflows/governance.yml' \
  'pull_request_target|repository security gate FAILED'

inject "L2-SEC-3 Scorecard stops publishing its results" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/publish_results: true/publish_results: false/" .github/workflows/scorecard.yml' \
  'publish_results|repository security gate FAILED'

inject "L2-SEC-4 pull requests are no longer DCO-checked" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/run: make check-dco-pr/run: true/" .github/workflows/governance.yml' \
  'DCO-checked|repository security gate FAILED'

inject "L2-SEC-5 SECURITY.md loses its acknowledgement target" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/3 business days/a reasonable time/" SECURITY.md' \
  'acknowledgement target|repository security gate FAILED'

inject "L2-SEC-6 the maintainers and roles document disappears" \
  'python3 scripts/ci/check_repo_security.py' \
  'rm -f MAINTAINERS.md' \
  'MAINTAINERS.md is missing|repository security gate FAILED'

inject "L2-SEC-7 an issue template tells users to use --redact again" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/Output, redacted by hand./Redacted output (--redact)./" .github/ISSUE_TEMPLATE/bug.yml' \
  'redact|repository security gate FAILED'

inject "L2-SEC-8 technical-preview wording returns in a front document" \
  'python3 scripts/ci/check_repo_security.py' \
  'printf "\nThis is a technical preview.\n" >> SUPPORT.md' \
  'calls the project a technical preview'

inject "L2-SEC-9 a front document says general availability while the project is a Preview" \
  'python3 scripts/ci/check_repo_security.py' \
  'printf "\nISEDRAF is at General Availability.\n" >> SUPPORT.md' \
  'calls the project generally available'

# Workflow hardening (v0.9): each rule, broken once in a workflow that keeps it today.
inject "L2-SEC-9 an action is pinned without the version it stands for" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "0,/ # v4.2.2/s///" .github/workflows/governance.yml' \
  'not pinned by a full commit SHA with its version'

inject "L2-SEC-10 a container is taken by tag" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s#semgrep/semgrep@sha256:[0-9a-f]* .*#semgrep/semgrep:latest#" .github/workflows/security.yml' \
  'container semgrep/semgrep:latest is not pinned by digest'

inject "L2-SEC-11 a workflow gains pull_request_target as a list item" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/^on:$/on: [pull_request_target]\nformer:/" .github/workflows/lint.yml' \
  'lint.yml: pull_request_target runs untrusted'

inject "L2-SEC-12 the title of a pull request is put into a script" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/^      - run: make check-lint$/      - run: echo \"\${{ github.event.pull_request.title }}\"/" .github/workflows/lint.yml' \
  'put into a script as code'

inject "L2-SEC-13 a checkout leaves its token on disk" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "/persist-credentials: false/d" .github/workflows/lint.yml' \
  'leaves the token on disk'

inject "L2-SEC-14 a job loses its time limit" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "/timeout-minutes/d" .github/workflows/fuzz.yml' \
  'has no timeout-minutes'

inject "L2-SEC-15 a download is no longer checked" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "/OSV_SHA256.*sha256sum/d" .github/workflows/security.yml' \
  'download without a checksum'

inject "L2-SEC-16 CI installs a package without its hash" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed -i "s/ --require-hashes//" .github/workflows/lint.yml' \
  'pip install without'

inject "L2-SEC-17 a workflow with the other file ending escapes the rules" \
  'python3 scripts/ci/check_repo_security.py' \
  'sed "s/^permissions: {}/permissions: write-all/" .github/workflows/lint.yml > .github/workflows/other.yaml' \
  'other.yaml: .write-all'

inject "GOV-002 a vulnerability scan that looked up no package is a clean result" \
  'python3 tests/test_scan_result.py' \
  'sed -i "s/^    if seen != pins:/    if seen - pins:/" scripts/ci/scan_result.py' \
  'FAILED|Error'

inject "GOV-002 a static analysis that read no product code counts as a scan" \
  'python3 tests/test_scan_result.py' \
  'sed -i "s/^    if not any(p.startswith(.lib.isedraf.*/    if False:/" scripts/ci/scan_result.py' \
  'FAILED|Error'

# The fuzz test must see each kind of defect it exists for.
inject "GOV-002 a parser of host text raises on damaged input" \
  'python3 tests/test_fuzz_smoke.py Smoke' \
  'sed -i "0,/^    records, anomalies, directives, keys = /s//    text.encode(\"ascii\")\n&/" lib/isedraf/accounts/sources.py' \
  'UnicodeEncodeError in lib/isedraf/accounts/sources.py:parse_passwd'

inject "STORE-024 one undecodable name costs the run every other section" \
  'python3 tests/test_fuzz_smoke.py DamagedSources' \
  'sed -i "s/^        except (canonical.CanonicalError, UnicodeEncodeError):/        except ZeroDivisionError:/" lib/isedraf/audit.py' \
  'surrogates not allowed|CanonicalError'

inject "STORE-024 a ledger record that does not match its hash is accepted" \
  'python3 tests/test_fuzz_smoke.py Smoke' \
  'sed -i "s/^            if _sealed(core)\[2\] != record_hash:/            if False:/" lib/isedraf/ledger.py' \
  'a changed ledger verified with other records'

inject "EVAL-001 a damaged account source passes the UID 0 criterion" \
  'python3 tests/test_fuzz_smoke.py DamagedSources' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/sources.py"); s = p.read_text()
old = "    records, anomalies, directives, keys = [], [], [], {}\n    malformed = 0\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "    if \"?\" in text:\n        text = \"root:x:0:0:root:/root:/bin/bash\"\n", 1))
PYX' \
  'FAILED'

inject "EXEC-016 the launcher searches more than its own package" \
  'python3 tests/test_launcher_environment.py' \
  'sed -i "s|sys.path = .p for p in sys.path if p.; ||" bin/isedraf' \
  'planted code was run'

inject "EXEC-016 the launcher starts an interpreter without a safe path" \
  'python3 tests/test_launcher_environment.py' \
  'sed -i "s|^PYTHONSAFEPATH=1$|PYTHONSAFEPATH=|" bin/isedraf' \
  'started without a safe path'

inject "EXEC-016 the launcher looks for programs in a relative entry of PATH" \
  'python3 tests/test_launcher_environment.py' \
  'sed -i "s|case \"\$dir\" in /\*) dirs|case \"\$dir\" in *) dirs|" bin/isedraf' \
  'planted code was run'

inject "EXEC-016 the launcher follows a relative path to an interpreter" \
  'python3 tests/test_launcher_environment.py' \
  'sed -i "s|^        \*/\*) echo|        :*) echo|" bin/isedraf' \
  'planted code was run'

inject "EXEC-016 the launcher accepts a path that splits the module path" \
  'python3 tests/test_launcher_environment.py' \
  'sed -i "s|^    \*:\*) echo|    *::*) echo|" bin/isedraf' \
  'planted code was run'

inject "AUTH-021 a creation time of any form is promoted into the system store" \
  'python3 tests/test_launcher_store.py' \
  'sed -i "s#if not isinstance(created_at, str) or not ids.TS_RE.match(created_at):#if False:#" lib/isedraf/launcher/store.py' \
  'test_a_creation_time_of_another_form_is_refused_before_the_commit'

inject "AUTH-027 the clean-up stops at a closed directory" \
  'python3 tests/test_launcher_store.py' \
  'sed -i "s#os.chmod(name, 0o700)#pass#" lib/isedraf/launcher/engine.py' \
  'the staging was not emptied'

# The release export is the only route to a public release. It broke for a week when exported
# documents began citing files the export removes; `make check` now runs it on every commit.
# The export reads committed bytes, so the mutation is committed inside the sandbox first.
inject "EXP-1 an exported document cites a file the export removes" \
  'git add -A && git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation && d=$(mktemp -d) && bash scripts/ci/release_export.sh --no-build "$d/x"' \
  'printf "\nSee \`docs/architecture/AMENDMENTS.md\` for the history.\n" >> docs/GETTING_STARTED.md' \
  'DANGLING_REFERENCE|release export FAILED'

inject "L2-DCO-1 the DCO check accepts a sign-off by someone other than the author" \
  'python3 scripts/ci/check_dco.py --self-test' \
  'sed -i -e "s/m.group(\"name\").strip() == name.strip()/True/" -e "s/m.group(\"email\").lower() == email.lower()/True/" scripts/ci/check_dco.py' \
  'DCO self-test'

inject "L2-DCO-2 the DCO check accepts a commit with no sign-off" \
  'python3 scripts/ci/check_dco.py --self-test' \
  'sed -i "s/        if not ok:/        if False:/" scripts/ci/check_dco.py' \
  'DCO self-test'

inject "D-88 the README status badge says general availability while the registry says PREVIEW" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|badge/status-preview-|badge/status-general%20availability-|" README.md' \
  'status badge says'

inject "D-88 the README status badge says technical preview while the registry says PREVIEW" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|badge/status-preview-|badge/status-technical%20preview-|" README.md' \
  'status badge says'

inject "D-88 the README Python badge promises an older interpreter than the runtime floor" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i "s|badge/python-3.6%2B-|badge/python-3.4%2B-|" README.md' \
  'Python badge says'

inject "D-88 the README gives the public release the criteria of the next version" \
  'python3 scripts/ci/check_public_claims.py' \
  'sed -i -E "/Latest public release:/s/[0-9]+ native criteria/99 native criteria/" README.md' \
  'counts 99 native criteria'

inject "D-89 llms.txt and AI.txt differ" \
  'python3 scripts/docs/ai_context.py check' \
  'printf "\nOne more line.\n" >> AI.txt' \
  'llms.txt and AI.txt differ'

inject "D-89 llms.txt and AI.txt describe an older version" \
  'python3 scripts/docs/ai_context.py check' \
  'sed -i -E "s/^(This file describes ISEDRAF )[^,]+,/\10.7.0,/" llms.txt AI.txt' \
  'describe version 0.7.0'

inject "D-88 a picture of the report is not the registered one" \
  'python3 scripts/docs/report_gallery.py check' \
  'cp docs/assets/gallery/knowledge-centre.png docs/assets/gallery/management-overview.png' \
  'management-overview.png is not the picture that was registered'

inject "D-88 the pictures of the report show another version than the release" \
  'python3 scripts/docs/report_gallery.py check' \
  'printf "9.9.9\n" > VERSION' \
  'take them again'

inject "D-90 the README tells a public reader the project is private" \
  'python3 scripts/ci/check_public_claims.py' \
  'printf "\n> **Status:** Private pre-release development.\n" >> README.md' \
  'says the project is private|public claims gate FAILED'

inject "C-01 a public document links to a file that does not exist" \
  'python3 scripts/ci/check_docs_truth.py' \
  'printf "\n[platforms](docs/reference/SUPPORTED_PLATFORMS.md)\n" >> README.md' \
  'DANGLING_LINK|documentation truth gate FAILED'

# D-86/EXEC-016. Both of these got past a green local build and were caught only by a
# runner: BuildRequires resolved on Fedora and failed on Ubuntu, and rpmbuild merely
# WARNS about a bogus weekday. A warning in a build log nobody reads is not a control.
inject "D-86 the rpm spec declares a build dependency the release builder cannot resolve" \
  'python3 scripts/ci/check_packaging.py' \
  'sed -i "s|^%description|BuildRequires:  coreutils\n\n%description|" packaging/rpm/isedraf.spec.in' \
  'declares a build dependency|packaging metadata gate FAILED'

inject "D-86 the rpm changelog states a weekday the date never fell on" \
  'python3 scripts/ci/check_packaging.py' \
  'sed -i "s|^\* Fri Sep 18 2026|* Thu Sep 18 2026|" packaging/rpm/isedraf.spec.in' \
  'which was a|packaging metadata gate FAILED'

# S2 include graph. A missed include is a missed rule: an sshd_config whose Include was
# not followed reports whatever the main file said, confidently and wrongly. These three
# prove the engine cannot lose an include silently, cannot spin on a cycle, and cannot
# reorder a graph whose order decides which declaration wins.
# ARCH-01. These are the edges that make the evidence pipeline a lie. The gate exists
# because the first dependency analysis found a real one: shared/result.py imported a
# domain model for four status constants, and shared/include_graph.py imported the
# inventory package for a file reader - which, because inventory/__init__ imports
# collectors, meant a generic include-graph primitive pulled in all nine inventory
# collectors. Nothing failed. Nothing would have, until a domain worker asked why the SSH
# lane depended on the storage collector.
# PAM lane. Two edges that look alike and are not, and two questions that one visited-set
# cannot answer at once.
inject "PAM include and substack are recorded as the same edge" \
  'python3 tests/test_pam_adversarial.py' \
  'sed -i "s|^SUBSTACK = \"substack\"|SUBSTACK = \"include\"|" lib/isedraf/pam/model.py' \
  'FAILED|Error'

inject "PAM a cycle is treated as an ordinary repeated inclusion" \
  'python3 tests/test_pam.py' \
  'sed -i "s|        if service in in_progress:|        if False:|" lib/isedraf/pam/acquire.py' \
  'FAILED|Error'

# v0.6 (D-130 scope A): @include is followed on Debian-family hosts and only there.
inject "PAM @include is left unread on a Debian-family host" \
  'python3 tests/test_pam.py' \
  'sed -i "s|        if at_include is not True:|        if True:|" lib/isedraf/pam/sources.py' \
  'FAILED|Error'

inject "PAM an absolute @include target is followed" \
  'python3 tests/test_pam.py' \
  'sed -i "s|== model.AT_INCLUDE$|== None|" lib/isedraf/pam/acquire.py' \
  'FAILED|Error'

# D-131: the first PRIV criteria - each injection breaks one rule of a definition.
inject "ISE-PRIV-001 an unresolved candidate no longer blocks PASS" \
  'python3 tests/test_criteria_priv.py' \
  'sed -i "s|return (\"MANUAL_REVIEW\", \"CANDIDATE_NOT_RESOLVED\"|return (\"PASS\", \"CANDIDATE_NOT_RESOLVED\"|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-PRIV-001 a declaration only for root is no longer excluded" \
  'python3 tests/test_criteria_priv.py' \
  'sed -i "s|continue                                   # a declaration only for root: excluded|pass|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-PRIV-002 settings that disagree across files are ordered anyway" \
  'python3 tests/test_criteria_priv.py' \
  'sed -i "s|        if len(values) > 1 and len(files) > 1:|        if False:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-PRIV-001 runas_default is ignored for a rule without a run-as list" \
  'python3 tests/test_criteria_priv.py' \
  'sed -i "s|in ROOT_TARGETS else \"other\"), cited|in ROOT_TARGETS else \"root\"), cited|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

# D-132: the second v0.6 batch.
inject "ISE-SSH-005 host-based authentication off no longer gives NOT_APPLICABLE" \
  'python3 tests/test_criteria_a064.py' \
  'sed -i "s|        return (\"NOT_APPLICABLE\", \"HOSTBASED_OFF\"|        return (\"PASS\", \"HOSTBASED_OFF\"|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-STORAGE-001 a mount table that is not the host's is accepted" \
  'python3 tests/test_criteria_a064.py' \
  'sed -i "s|    if any(r.get(\"source_path\") != HOST_MOUNT_TABLE for r in records):|    if False:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-SSH-003 without-password is read as no" \
  'python3 tests/test_criteria_a064.py' \
  'sed -i "s|    if value == \"no\":|    if value in (\"no\", \"without-password\"):|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

# D-134: the verification matrix. Each injection breaks one row; the gate must refuse it.
inject "D-134 a fixture row is relabelled LAB_CONFIRMED" \
  'python3 scripts/docs/criteria_verification.py check' \
  'sed -i "s|\"measured_status\": \"FIXTURE_ONLY\"|\"measured_status\": \"LAB_CONFIRMED\"|" docs/development/verification/RESULTS.json' \
  'FAIL'

inject "D-134 a verified row is moved to another distribution version" \
  'python3 scripts/docs/criteria_verification.py check' \
  'sed -i "s|\"distro_version_id\": \"12\"|\"distro_version_id\": \"13\"|" docs/development/verification/RESULTS.json' \
  'FAIL'

inject "D-134 a verified row is moved to another architecture" \
  'python3 scripts/docs/criteria_verification.py check' \
  'sed -i "s|\"arch\": \"amd64\"|\"arch\": \"arm64\"|" docs/development/verification/RESULTS.json' \
  'FAIL'

inject "D-134 a verified PASS is turned into a FAIL" \
  'python3 scripts/docs/criteria_verification.py check' \
  'sed -i "s|\"result\": \"PASS\"|\"result\": \"FAIL\"|" docs/development/verification/RESULTS.json' \
  'FAIL'

# D-134: /dev/shm nodev and the minimum password age above the maximum.
inject "ISE-STORAGE-002 nosuid is accepted in place of nodev" \
  'python3 tests/test_criteria_d134.py' \
  'sed -i "s|    if \"nodev\" in options:|    if \"nodev\" in options or \"nosuid\" in options:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

# D-138: the audit subsystem criteria.
inject "ISE-LOG-001 auditing that is off passes" \
  'python3 tests/test_criteria_log.py' \
  'sed -i "s|    if value == 0:|    if value == 9:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-LOG-002 rules that could not be compared with certainty pass" \
  'python3 tests/test_criteria_log.py' \
  'sed -i "s|    if result in (\"NOT_TESTED\", \"NOT_ESTABLISHED\"):|    if result == \"NOT_TESTED\":|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-LOG-004 a missing audit daemon is not a failure" \
  'python3 tests/test_criteria_log.py' \
  'sed -i "s|    if pid == 0:|    if pid < 0:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-LOG-005 a loss counter of 0 passes while auditing is off" \
  'python3 tests/test_criteria_log.py' \
  'sed -i "s|    if enabled == 0:|    if enabled == 9:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-LOG evidence that was not collected is judged" \
  'python3 tests/test_criteria_log.py' \
  'sed -i "s|    if status != COLLECTED:\$|    if status == \"NEVER\":|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

# v0.10: where the audit trail is blind. One rule of each criterion, and what may not be guessed.
inject "ISE-LOG-007 a kernel without a rule passes" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    if not rules:\$|    if rules is None:|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-007 a rule that could not be read is passed over" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    if unread:\$|    if False:|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-008 a rule with a condition records every start" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|r\[\"kind\"\] == \"RULE\" and not _conditions(r)|r[\"kind\"] == \"RULE\"|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-008 a call named by number reads as not recorded" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    if numbers and words|    if False and words|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-009 a login identity that can be changed passes" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|(0, 1)) == 1:|(0, 1)) >= 0:|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-009 a value the tool does not report reads as not locked" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    if value is None:|    if value == \"x\":|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-010 never,task beside recording rules is not a failure" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    if _defeated(rules) and _kernel_side(rules):|    if False:|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-010 a rate limit is not mentioned as suppression" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s/    if hidden or rate:/    if hidden:/" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-011 a rule for writes alone covers every change" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    whole = wanted == set(\"wa\")|    whole = bool(wanted)|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-011 a path that only begins the same is covered" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|above.rstrip(\"/\") + \"/\"|above.rstrip(\"/\")|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-012 a repeated rule passes" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|        if _same(r) in first:|        if False:|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-012 a file that was not read hides a repetition silently" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s|    if status != COLLECTED:\$|    if False:|" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-013 an ignored warning passes" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s#^    if quiet:#    if False:#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-014 a rotation that deletes passes as kept" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s#    if action == .KEEP_LOGS.:#    if action in (\"KEEP_LOGS\", \"ROTATE\"):#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-LOG-015 a journal in memory passes" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s#    if word == .PERSISTENT.:#    if word in (\"PERSISTENT\", \"VOLATILE\"):#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-PRIV-005 a policy file every user can write passes" \
  'python3 tests/test_criteria_v10.py' \
  'sed -i "s#if mode . 0o002 else#if False else#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-SW-001 a source with another address passes" \
  'python3 tests/test_software.py' \
  'sed -i "s#^    if other:#    if False:#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-NET-001 a resolver with DNSSEC off passes" \
  'python3 tests/test_software.py' \
  'sed -i "s#    if .no. in values:#    if \"off\" in values:#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "ISE-NET-002 a name file of another account passes" \
  'python3 tests/test_software.py' \
  'sed -i "s#if uid != 0 else#if False else#" lib/isedraf/evaluate/criteria_v10.py' \
  'FAILED|Error'

inject "a package source keeps the password in its address" \
  'python3 tests/test_software.py' \
  'sed -i "s#host.lower() or None,#host.lower() or None, \"raw\": text,#" lib/isedraf/inventory/software.py' \
  'FAILED|Error'

inject "a source that was not read leaves a list that looks complete" \
  'python3 tests/test_software.py' \
  'sed -i "s#None if files.problems else sources#sources#" lib/isedraf/inventory/software.py' \
  'FAILED|Error'

inject "sources with different reasons share one card" \
  'python3 tests/test_report_guidance.py Alike' \
  'sed -i "s#        key = .*common)#        key = section#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "CMP-030 a loss is counted across a start of the system" \
  'python3 tests/test_compare.py AuditLoss' \
  'sed -i "s/    if up_b < up_a or up_b <= apart + TOLERANCE:/    if up_b < up_a:/" lib/isedraf/compare/loss.py' \
  'FAILED|Error'

inject "CMP-030 a window of some seconds is called stable" \
  'python3 tests/test_compare.py AuditLoss' \
  'sed -i "s|^SHORTEST_WINDOW = 60|SHORTEST_WINDOW = 0|" lib/isedraf/compare/loss.py' \
  'FAILED|Error'

inject "CMP-030 a counter that was reset gives a negative loss" \
  'python3 tests/test_compare.py AuditLoss' \
  'sed -i "s|    if lost_b < lost_a:|    if False:|" lib/isedraf/compare/loss.py' \
  'FAILED|Error'

inject "CMP-030 a refused query is read as a counter" \
  'python3 tests/test_compare.py AuditLoss' \
  'sed -i "s|if source.get(\"status\") == \"COLLECTED\" else None|if source else None|" lib/isedraf/compare/loss.py' \
  'FAILED|Error'

# v0.9: one case for each new criterion, and one for the first page of the report.
inject "ISE-SSH-006 a user environment that is allowed is not a failure" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|        return _ssh(\"FAIL\", \"USER_ENVIRONMENT_YES\"|        return _ssh(\"PASS\", \"USER_ENVIRONMENT_YES\"|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SSH-007 no login time limit passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    if int(value) == 0:|    if int(value) < 0:|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SSH-008 a level that hides logins passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|^QUIET_LEVELS = .*|QUIET_LEVELS = (\"SILENT\", \"QUIET\", \"FATAL\")|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SSH-009 password login becomes a failure" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|        return _ssh(\"MANUAL_REVIEW\", \"PASSWORD_METHOD_YES\"|        return _ssh(\"FAIL\", \"PASSWORD_METHOD_YES\"|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SSH-010 an unknown cipher name passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    unknown = \[n for n in names if n not in table\[\"weak\"\] + table\[\"review\"\] + table\[\"known\"\]\]|    unknown = []|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SSH-011 an MD5 algorithm is not weak" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    \"weak\": (\"hmac-md5\", |    \"weak\": (|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SSH-012 the 1024-bit group is not weak" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    \"weak\": (\"diffie-hellman-group1-sha1\",),|    \"weak\": (),|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-AUTH-002 a lockout module outside the SSH stack counts" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|            if r.get(\"service\") != current:|            if False:|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-AUTH-003 a missing quality module becomes a failure" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    return (\"MANUAL_REVIEW\", code + \"_NOT_DECLARED\"|    return (\"FAIL\", code + \"_NOT_DECLARED\"|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-AUTH-004 a mask that leaves files writable by everyone passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    if not mask & 0o002:|    if mask < 0:|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-PRIV-003 an exclusion beside ALL is believed" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|        if grants:|        if grants and False:|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-PRIV-004 the first use_pty setting wins" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    last = max(found,|    last = min(found,|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-STORAGE-003 nodev is accepted in place of nosuid" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|_mount_rule(\"/tmp\", \"nosuid\")|_mount_rule(\"/tmp\", \"nodev\")|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-STORAGE-004 nosuid is accepted in place of nodev" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|_mount_rule(\"/tmp\", \"nodev\")|_mount_rule(\"/tmp\", \"nosuid\")|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-STORAGE-005 nodev is accepted in place of nosuid" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|_mount_rule(\"/var/tmp\", \"nosuid\")|_mount_rule(\"/var/tmp\", \"nodev\")|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-STORAGE-006 nosuid is accepted in place of nodev" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|_mount_rule(\"/var/tmp\", \"nodev\")|_mount_rule(\"/var/tmp\", \"nosuid\")|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-ACCOUNT-007 a primary group without a name passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|        if gid not in gids:|        if False:|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-ACCOUNT-008 a member without an account passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|        missing = \[m for m in members if m not in names\]|        missing = []|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-TIME-001 a clock that is not synchronized passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    if answer == \"REPORTED_SYNCHRONIZED\":|    if answer != \"NOT_ESTABLISHED\":|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-SW-001 the servers of a mirror list are not read" \
  'python3 tests/test_software.py' \
  'sed -i "s|            places += rows or \[place\]|            places += [place]|" lib/isedraf/inventory/software.py' \
  'FAILED|Error'

inject "ISE-TIME-001 the flag of the kernel answers for a chronyd that never clears it" \
  'python3 tests/test_timesync.py' \
  'sed -i "s|                and flag.get(\"rtcsync_at\"))|                )|" lib/isedraf/timesync/sources.py' \
  'FAILED|Error'

inject "ISE-TIME-001 a chronyd without rtcsync fails a correct clock" \
  'python3 tests/test_timesync.py' \
  'sed -i "s|        if kernel_synchronized is False and chrony_flag.get|        if None and chrony_flag.get|" lib/isedraf/timesync/sources.py' \
  'FAILED|Error'

inject "ISE-LOG-006 a full log disk that is ignored passes" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s|    if action == \"IGNORE\":|    if action == \"NEVER\":|" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "Overview: a run with an uncollected area reads COMPLETE" \
  'python3 tests/test_report_overview.py' \
  'sed -i "s|    return COMPLETE if all(|    return COMPLETE if True or all(|" lib/isedraf/report/overview.py' \
  'FAILED|Error'

inject "ISE-ACCOUNT-006 a literal -1 is compared as a number" \
  'python3 tests/test_criteria_d134.py' \
  'sed -i "s|    if value == NO_LIMIT_SENTINEL:|    if False:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-ACCOUNT-006 equal ages are read as a contradiction" \
  'python3 tests/test_criteria_d134.py' \
  'sed -i "s|            if low\[1\] > high\[1\]:|            if low[1] >= high[1]:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-ACCOUNT-006 an unresolved account no longer blocks PASS" \
  'python3 tests/test_criteria_d134.py' \
  'sed -i "s|    if unresolved and not contradictions:|    if False:|" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

# D-132 (3): the report additions.
inject "Report nullok: a password-type line is read as an auth line" \
  'python3 tests/test_report_additions.py' \
  'sed -i "s|if (r.get(\"kind\") == \"RULE\" and r.get(\"type\") == \"auth\"|if (r.get(\"kind\") == \"RULE\" and r.get(\"type\") in (\"auth\", \"password\")|" lib/isedraf/report/model.py' \
  'FAILED|Error'

inject "Report maximum password age: an empty field is shown as 99999 days" \
  'python3 tests/test_report_additions.py' \
  'sed -i "s|        return (\"NO_LIMIT\", None, \"field empty\")|        return (\"DAYS\", 99999, \"as written\")|" lib/isedraf/report/model.py' \
  'FAILED|Error'

# D-133 point 4: method/runtime.json, required by contract per run.
inject "Runtime provenance: the per-run contract rule is skipped" \
  'python3 tests/test_runtime_provenance.py' \
  'sed -i "s|    if (runtime not in seen and snapshot_mod.runtime_required(core.get(\"engine_version\"))|    if (False and snapshot_mod.runtime_required(core.get(\"engine_version\"))|" lib/isedraf/verify.py' \
  'FAILED|Error'

inject "Runtime provenance: the audit route stops writing method/runtime.json" \
  'python3 tests/test_runtime_provenance.py' \
  'sed -i "s|                                   runtime=snapshot.runtime_object())|                                   runtime=None)|" lib/isedraf/cli.py' \
  'FAILED|Error'

inject "Runtime provenance: an rc version sorts before its dev version" \
  'python3 tests/test_runtime_provenance.py' \
  'sed -i "s|_STAGES = {\"dev\": 0, \"alpha\": 1, \"beta\": 2, \"rc\": 3}|_STAGES = {\"dev\": 3, \"alpha\": 1, \"beta\": 2, \"rc\": 0}|" lib/isedraf/snapshot.py' \
  'FAILED|Error'

inject "Runtime provenance: the Full Audit launcher refuses method/runtime.json" \
  'python3 tests/test_runtime_provenance.py' \
  'sed -i "s|BUNDLE_FILES = (\"manifest.json\", \"method/host_identity.json\", \"method/runtime.json\",|BUNDLE_FILES = (\"manifest.json\", \"method/host_identity.json\",|" lib/isedraf/launcher/store.py' \
  'FAILED|Error'

inject "PAM a bracketed control is collapsed to a single token" \
  'python3 tests/test_pam_adversarial.py' \
  'sed -i "s|        return model.BRACKETED, actions, text\[close + 1:\].strip(textbytes.SPACES), True|        return model.BRACKETED, None, text[close + 1:].strip(textbytes.SPACES), True|" lib/isedraf/pam/sources.py' \
  'FAILED|Error'

inject "PAM a numeric jump is stringified, losing the distinction from a named action" \
  'python3 tests/test_pam_adversarial.py' \
  'sed -i "s|                            \"action\": action if jump is None else jump})|                            \"action\": action})|" lib/isedraf/pam/sources.py' \
  'FAILED|Error'

inject "PAM a service target containing path separators is joined instead of refused" \
  'python3 tests/test_pam.py' \
  'sed -i "s|        if os.sep in service or service in (\"\", \".\", \"..\"):|        if False:|" lib/isedraf/pam/acquire.py' \
  'FAILED|Error'

# SSH lane. The defect that matters is structural: a parser returning correct
# keyword/value pairs while losing Match scope produces evidence that reads as
# authoritative and answers a question about no host.
inject "SSH Match scope is flattened into global declarations" \
  'python3 tests/test_ssh_adversarial.py' \
  'sed -i "s|                            scope=current_scope,|                            scope=model.GLOBAL,|" lib/isedraf/ssh/sources.py' \
  'FAILED|Error'

inject "SSH an included file is reset to GLOBAL instead of inheriting its Match" \
  'python3 tests/test_ssh_adversarial.py' \
  'sed -i "s|    current_scope, current_criteria, current_index = entry_scope|    current_scope, current_criteria, current_index = GLOBAL_SCOPE|" lib/isedraf/ssh/sources.py' \
  'FAILED|Error'

inject "SSH an include inherits the file's last Match rather than the scope at its own line" \
  'python3 tests/test_ssh_adversarial.py' \
  'sed -i "s|            entry = parent_map.get(node\[\"directive\"\]\[\"line\"\], sources.GLOBAL_SCOPE)|            entry = list(parent_map.values())[-1] if parent_map else sources.GLOBAL_SCOPE|" lib/isedraf/ssh/acquire.py' \
  'FAILED|Error'

inject "SSH an absolute Include escapes the collection root to the live host" \
  'python3 tests/test_ssh.py' \
  'sed -i "s|            return hostpath.under(self.root, target)|            return target|" lib/isedraf/ssh/acquire.py' \
  'FAILED|Error'

inject "SSH a hash inside a value is treated as an inline comment" \
  'python3 tests/test_ssh_adversarial.py' \
  'sed -i "s|    keyword, value = match.group(1), match.group(2).strip(_BLANKS)|    keyword, value = match.group(1), match.group(2).split(\"#\")[0].strip(_BLANKS)|" lib/isedraf/ssh/sources.py' \
  'FAILED|Error'

inject "SSH only the first of two duplicate directives is recorded" \
  'python3 tests/test_ssh_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
s = s.replace("    status, reason = _status(graph, records, malformed, surface)", "    seen = set()\n    records = [r for r in records if r.get(\"keyword\") is None or (r[\"keyword\"] not in seen and not seen.add(r[\"keyword\"]))]\n    status, reason = _status(graph, records, malformed, surface)", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

# ARCH-02 blind spots. The coverage map showed login-policy with no fixture-escape
# mutation and PAM with no redaction mutation, while sudo and SSH had both. Tests existed
# for each; a test nobody has tried to break is a weaker claim than one that has been.
inject "LOGINPOLICY an unparsed line is retained verbatim instead of digested" \
  'python3 tests/test_loginpolicy_adversarial.py' \
  'sed -i "s|                record\[\"key_raw\"\] = None|                pass|" lib/isedraf/loginpolicy/acquire.py' \
  'FAILED|Error'

inject "LOGINPOLICY a source path escapes the collection root" \
  'python3 tests/test_loginpolicy_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/loginpolicy/acquire.py"); s = p.read_text()
s = s.replace("    yield os.path.join(root, main)", "    yield os.path.join(root + \"-outside\", main)", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "PAM an unparsed rule line is retained verbatim instead of digested" \
  'python3 tests/test_pam_adversarial.py' \
  'sed -i "s|reason=\"first field is not a PAM rule type\")|reason=text)|" lib/isedraf/pam/sources.py' \
  'FAILED|Error'

inject "LOGINPOLICY a refused source is dropped from completeness like an absent one" \
  'python3 tests/test_loginpolicy.py' \
  'sed -i "s|              and s.get(\"detail\") == hostio.NOT_FOUND\]|]|" lib/isedraf/loginpolicy/acquire.py' \
  'FAILED|Error'

# Login-policy lane. The defect this domain can produce is subtle: a correct parser
# applied to the wrong grammar yields well-formed, well-provenanced, wrong evidence.
inject "LOGINPOLICY one profile is applied to every source family" \
  'python3 tests/test_loginpolicy.py' \
  'sed -i "s|PROFILES = {LOGIN_DEFS: LoginDefs(), PWQUALITY: PwQuality(), FAILLOCK: Faillock()}|PROFILES = {LOGIN_DEFS: LoginDefs(), PWQUALITY: LoginDefs(), FAILLOCK: LoginDefs()}|" lib/isedraf/loginpolicy/model.py' \
  'FAILED|Error'

inject "LOGINPOLICY limits.conf is forced through the key/value parser" \
  'python3 tests/test_loginpolicy.py' \
  'sed -i "s|    if family == model.LIMITS:|    if False:|" lib/isedraf/loginpolicy/acquire.py' \
  'FAILED|Error'

inject "LOGINPOLICY a cross-source effective value is computed" \
  'python3 tests/test_loginpolicy_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/loginpolicy/acquire.py"); s = p.read_text()
s = s.replace("    status, reason = _status(sources_meta)", "    for r in records:\n        r[\"effective\"] = r.get(\"value\")\n    status, reason = _status(sources_meta)", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "LOGINPOLICY a fragment filename rule is decided by the enumerator" \
  'python3 tests/test_loginpolicy.py' \
  'sed -i "s|    return name.endswith(\".conf\")|    return True|" lib/isedraf/loginpolicy/model.py' \
  'FAILED|Error'

# Sudo lane. The adversarial worker found the first one on first contact: an absolute
# include path under a fixture root resolved against the LIVE filesystem, so a fixture run
# would have read the machine executing it. The rest are the silent simplifications - a
# dropped negation inverts a policy, a misplaced tag misreports which command needs a
# password, and a generic directory listing includes the .bak files sudoers ignores.
inject "SUDO an absolute include escapes the collection root to the live host" \
  'python3 tests/test_sudo.py' \
  'sed -i "s|            return hostpath.under(self.root, target)|            return target|" lib/isedraf/sudo/acquire.py' \
  'FAILED|Error'

inject "SUDO a negation is dropped, inverting the policy" \
  'python3 tests/test_sudo_adversarial.py' \
  'sed -i "s|        negated = not negated|        negated = False|" lib/isedraf/sudo/sources.py' \
  'FAILED|Error'

inject "SUDO a command tag is attached to every command instead of from its position" \
  'python3 tests/test_sudo_adversarial.py' \
  'sed -i "s|        commands.append({\"command\": item\[\"value\"\], \"negated\": item\[\"negated\"\],|        commands.append({\"command\": item[\"value\"], \"negated\": item[\"negated\"],|;s|                         \"tags\": list(active)})|                         \"tags\": []})|" lib/isedraf/sudo/sources.py' \
  'FAILED|Error'

inject "SUDO the generic enumerator decides includedir membership instead of sudoers" \
  'python3 tests/test_sudo_adversarial.py' \
  'sed -i "s|    return \".\" not in name and not name.endswith(\"~\")|    return True|" lib/isedraf/sudo/model.py' \
  'FAILED|Error'

inject "SUDO an unparsed policy line is retained verbatim instead of digested" \
  'python3 tests/test_sudo_adversarial.py' \
  'sed -i "s|    record\[\"reason\"\] = \"line does not match any known sudoers construct\"|    record[\"reason\"] = text|" lib/isedraf/sudo/sources.py' \
  'FAILED|Error'

inject "SUDO an absent runas is filled in with the root default" \
  'python3 tests/test_sudo_adversarial.py' \
  'sed -i "s|    runas_users = runas_groups = None|    runas_users, runas_groups = [{\"value\": \"root\", \"negated\": False}], None|" lib/isedraf/sudo/sources.py' \
  'FAILED|Error'

# ARCH-01 artifact freshness. One artifact was already stale when this gate was written -
# the I/O map predated the gate it records - and it was found by hand. Two failures are
# gated: the code moving without the artifact, and the artifact being edited to describe an
# architecture someone wished existed.
inject "ARCH-01 a committed architecture artifact drifts from the code" \
  'python3 scripts/ci/check_architecture_artifacts.py' \
  'printf "\nisedraf.invented,lib/invented.py,f,NETWORK,socket,no\n" >> docs/development/architecture/generated/07_io_side_effects.csv' \
  'no longer matches its generator|freshness gate FAILED'

inject "ARCH-01 a diagram is edited to describe an architecture that does not exist" \
  'python3 scripts/ci/check_architecture_artifacts.py' \
  'sed -i "s|REPORT - report.model|REPORT - collects its own evidence|" docs/development/architecture/generated/04_evidence_flow.mmd' \
  'no longer matches its generator|freshness gate FAILED'

inject "ARCH-01 a shared primitive imports a domain module" \
  'python3 scripts/ci/check_architecture.py' \
  'sed -i "s|^from . import result|from . import result\nfrom ..accounts import model as _domain|" lib/isedraf/shared/compare.py' \
  'must not know their consumers|architecture gate FAILED'

inject "ARCH-01 a pure module acquires from the host" \
  'python3 scripts/ci/check_architecture.py' \
  'printf "\ndef _leak(p):\n    return open(p).read()\n" >> lib/isedraf/shared/keyvalue.py' \
  'pure module|architecture gate FAILED'

inject "ARCH-01 a network path appears in production code" \
  'python3 scripts/ci/check_architecture.py' \
  'printf "\nimport socket\ndef _reach():\n    return socket.socket()\n" >> lib/isedraf/shared/bounded.py' \
  'no network requests|architecture gate FAILED'

inject "ARCH-01 the renderer acquires instead of rendering committed evidence" \
  'python3 scripts/ci/check_architecture.py' \
  'sed -i "s|^from .profile import IDENTITY_DISCLAIMER|from .profile import IDENTITY_DISCLAIMER\nfrom ..accounts import acquire as _acq|" lib/isedraf/report/model.py' \
  'never collect new evidence|architecture gate FAILED'

inject "ARCH-01 the status vocabulary is defined in a second place" \
  'python3 scripts/ci/check_architecture.py' \
  'printf "\nCOLLECTED = \"COLLECTED\"\n" >> lib/isedraf/shared/result.py' \
  'defined in more than one place|not isedraf.status|architecture gate FAILED'

# S3 comparison. Absence is directional: an incomplete side blocks claims AGAINST that
# side and nothing else. Getting this wrong produces an accusation manufactured from a gap
# in our own reading - a rule reported as "declared but not active" when it may simply sit
# in the part of the active policy we could not read.
inject "S3 a partial active side still permits a DECLARED_ONLY claim" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                           DECLARED_ONLY if active_complete else COUNTERPART_UNKNOWN,|                           DECLARED_ONLY,|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 a partial declared side still permits an ACTIVE_ONLY claim" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                ACTIVE_ONLY if declared_complete else COUNTERPART_UNKNOWN,|                ACTIVE_ONLY,|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 duplicates are collapsed by keying on identity" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|        groups\[key\].append(record)|        groups[key] = [record]|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 an ambiguous pairing is guessed instead of declared ambiguous" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|    if len(d_list) > 1 or len(a_list) > 1:|    if False:|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 an order-sensitive comparator is served by identity grouping" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|    if comparator.order_sensitive:|    if False:|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 comparator semantics change without changing the provenance digest" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|    SEMANTIC_FIELDS = (\"name\", \"version\", \"order_sensitive\", \"equivalence_contract\",|    SEMANTIC_FIELDS = (\"name\",  #|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

# S5 bounded enumeration. The distinction that matters is a requested boundary being
# obeyed versus a safety cap firing: one is the answer to the question asked, the other is
# a short answer presented as a complete one.
inject "S5 the safety cap fires but the result is reported complete" \
  'python3 tests/test_shared_bounded.py' \
  'sed -i "s|        LIMIT_REACHED: True,|        LIMIT_REACHED: False,|" lib/isedraf/shared/bounded.py' \
  'FAILED|Error'

# S3 tri-state. The mounts lane proved a boolean equal() forces an undecidable pair into
# MODIFIED - a confident mismatch manufactured from missing evidence. Each mutation below
# re-collapses one of the four uncertainty classes back into another.
inject "S3 ignores explicit universe completeness and reads status instead" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    declared_complete = bool(declared_universe_complete)\n    active_complete = bool(active_universe_complete)\n"
assert old in s, "mutation anchor miss"
new = ("    declared_complete = declared.status == result.COLLECTED\n"
       "    active_complete = active.status == result.COLLECTED\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "S3 treats a NOT_TESTED source as always bounding an incomplete universe" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    declared_complete = bool(declared_universe_complete)\n"
assert old in s, "mutation anchor miss"
new = ("    declared_complete = bool(declared_universe_complete) and (\n"
       "        declared.status != result.NOT_TESTED)\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "S3 treats a COLLECTED source as always bounding a complete universe" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    declared_complete = bool(declared_universe_complete)\n"
assert old in s, "mutation anchor miss"
new = ("    declared_complete = bool(declared_universe_complete) or (\n"
       "        declared.status == result.COLLECTED)\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "S3 gives universe completeness a silent default again" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "            declared_universe_complete, active_universe_complete):\n"
assert old in s, "mutation anchor miss"
new = ("            declared_universe_complete=None, active_universe_complete=None):\n"
       "    if declared_universe_complete is None:\n"
       "        declared_universe_complete = declared.status == result.COLLECTED\n"
       "    if active_universe_complete is None:\n"
       "        active_universe_complete = active.status == result.COLLECTED\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "S3 the provenance-schema contract vanishes from the comparator digest" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                       \"provenance_contract\")|                       )|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 the completeness contract vanishes from the comparator digest" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|\"completeness_contract\",|#|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 multiplicity groups are paired positionally with zip" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    if len(d_list) > 1 or len(a_list) > 1:\n"
assert old in s, "mutation anchor miss"
new = ("    if False:\n"
       "        pass\n"
       "    if len(d_list) > 1 or len(a_list) > 1:\n"
       "        for _d, _a in zip(d_list, a_list):\n"
       "            items.append(_item(key, _d, _a,\n"
       "                               _relationship(comparator, _d, _a),\n"
       "                               declared_complete, active_complete))\n"
       "        return items\n")
p.write_text(s.replace(old, new, 1))
PYX' \
  'FAILED|Error'

inject "S3 multiplicity groups are sorted and then paired positionally" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    if len(d_list) > 1 or len(a_list) > 1:\n"
assert old in s, "mutation anchor miss"
new = ("    if len(d_list) > 1 or len(a_list) > 1:\n"
       "        _k = lambda r: sorted(str(v) for v in r.values())\n"
       "        for _d, _a in zip(sorted(d_list, key=_k), sorted(a_list, key=_k)):\n"
       "            items.append(_item(key, _d, _a,\n"
       "                               _relationship(comparator, _d, _a),\n"
       "                               declared_complete, active_complete))\n"
       "        return items\n")
p.write_text(s.replace(old, new, 1))
PYX' \
  'FAILED|Error'

inject "S3 an ambiguous pairing degrades acquisition coverage" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    if acquired:\n        coverage, reason = COMPLETE, None\n"
assert old in s, "mutation anchor miss"
new = ("    if acquired and not [\n"
       "            i for i in items if i[\"relationship\"] == AMBIGUOUS]:\n"
       "        coverage, reason = COMPLETE, None\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "S3 the pairing contract vanishes from the comparator digest" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                       \"pairing_contract\",|                       |" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 an undecidable pair is reported as a mismatch" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                    UNKNOWN: EQUIVALENCE_UNKNOWN}|                    UNKNOWN: MODIFIED}|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 an undecidable pair is reported as a match" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                    UNKNOWN: EQUIVALENCE_UNKNOWN}|                    UNKNOWN: MATCHED}|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 equivalence uncertainty is collapsed into absence uncertainty" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|                    UNKNOWN: EQUIVALENCE_UNKNOWN}|                    UNKNOWN: COUNTERPART_UNKNOWN}|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S3 an undecidable pair degrades acquisition coverage to PARTIAL" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    if acquired:\n        coverage, reason = COMPLETE, None\n"
assert old in s, "mutation anchor miss"
new = ("    if acquired and not [\n"
       "            i for i in items if i[\"relationship\"] == EQUIVALENCE_UNKNOWN]:\n"
       "        coverage, reason = COMPLETE, None\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "S3 a comparator verdict outside the contract is coerced instead of refused" \
  'python3 tests/test_shared_compare.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/compare.py"); s = p.read_text()
old = "    if verdict not in _RELATIONSHIP_OF:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n").replace(
    "    return _RELATIONSHIP_OF[verdict]\n",
    "    return _RELATIONSHIP_OF.get(verdict, MODIFIED)\n"))
PYX' \
  'FAILED|Error'

inject "S3 the equivalence contract vanishes from the comparator digest" \
  'python3 tests/test_shared_compare.py' \
  'sed -i "s|\"equivalence_contract\",|#|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "S5 obeying the requested depth is reported as incomplete" \
  'python3 tests/test_shared_bounded.py' \
  'sed -i "s|        DEPTH_BOUNDARY: False,|        DEPTH_BOUNDARY: True,|" lib/isedraf/shared/bounded.py' \
  'FAILED|Error'

inject "S5 undecodable filenames collapse into one identity" \
  'python3 tests/test_shared_bounded.py' \
  'sed -i "s|    return sorted(names, key=textbytes.original_bytes)|    return sorted(n.encode(\"utf-8\",\"replace\").decode(\"utf-8\") for n in names)|" lib/isedraf/shared/bounded.py' \
  'FAILED|Error'

inject "S5 a symlink is followed out of the requested universe" \
  'python3 tests/test_shared_bounded.py' \
  'sed -i "s|            if entry_type == \"DIRECTORY\" and not is_link:|            if entry_type == \"DIRECTORY\" or is_link:|" lib/isedraf/shared/bounded.py' \
  'FAILED|Error'

inject "S5 entries collected before a failure are discarded" \
  'python3 tests/test_shared_bounded.py' \
  'sed -i "s|                source_path=directory, event=kind))|                source_path=directory, event=kind)); del entries[:]|" lib/isedraf/shared/bounded.py' \
  'FAILED|Error'

# S4 file metadata. Following a symlink and reporting the target as though it were the
# requested object is the defect this primitive exists to prevent, and claiming a digest
# belongs to metadata it was not collected with is the second.
inject "S4 a symlink is followed and the target reported as the requested object" \
  'python3 tests/test_shared_filemeta.py' \
  'sed -i "s|        info = os.lstat(hostio.os_path(path))|        info = os.stat(hostio.os_path(path))|" lib/isedraf/shared/filemeta.py' \
  'FAILED|Error'

inject "S4 metadata is discarded when the content digest cannot be collected" \
  'python3 tests/test_shared_filemeta.py' \
  'sed -i "s|        record\[\"digest_status\"\] = DIGEST_UNREADABLE|        record.clear(); record[\"digest_status\"] = DIGEST_UNREADABLE|" lib/isedraf/shared/filemeta.py' \
  'FAILED|Error'

inject "S4 a replaced object is digested as though it were the one measured" \
  'python3 tests/test_shared_filemeta.py' \
  'sed -i "s|        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):|        if False:|" lib/isedraf/shared/filemeta.py' \
  'FAILED|Error'

inject "S4 a timestamp is collected and becomes available as a creation date" \
  'python3 tests/test_shared_filemeta.py' \
  'sed -i "s|        \"nlink\": info.st_nlink,|        \"nlink\": info.st_nlink, \"ctime\": info.st_ctime,|" lib/isedraf/shared/filemeta.py' \
  'FAILED|Error'

# S1 key/value. The framework preserves declarations; resolving them is the domain's job.
# Collapsing a duplicate here would leave a later resolver nothing to explain, and a
# retention policy applied after serialization is not a retention policy.
inject "S1 a duplicate declaration is silently collapsed" \
  'python3 tests/test_shared_keyvalue.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/keyvalue.py"); s = p.read_text()
s = s.replace("    _mark_duplicates(records, anomalies, source)", "    _mark_duplicates(records, anomalies, source)\n    records = list({(r.get(\"section\"), r.get(\"key\")): r for r in records}.values())", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "S1 the retention policy is bypassed and the raw value is stored" \
  'python3 tests/test_shared_keyvalue.py' \
  'sed -i "s|        stored, retention = result.retained(value, profile.retention(|        stored, retention = (value, None) if True else result.retained(value, profile.retention(|" lib/isedraf/shared/keyvalue.py' \
  'FAILED|Error'

inject "S1 an unknown key is treated as a parse error" \
  'python3 tests/test_shared_keyvalue.py' \
  'sed -i "s|    if malformed and malformed == len(records):|    if True:|" lib/isedraf/shared/keyvalue.py' \
  'FAILED|Error'

inject "S1 inline comments are stripped regardless of the profile" \
  'python3 tests/test_shared_keyvalue.py' \
  'sed -i "s|    if not profile.inline_comments:|    if False:|" lib/isedraf/shared/keyvalue.py' \
  'FAILED|Error'

inject "S2 the engine decides completeness instead of the adapter" \
  'python3 tests/test_shared_include_graph.py' \
  'sed -i "s|                if a.get(\"event\") and adapter.affects_completeness(a)]|                if a.get(\"event\")]|" lib/isedraf/shared/include_graph.py' \
  'FAILED|Error'

inject "S2 a zero-match wildcard is conflated with a missing literal target" \
  'python3 tests/test_shared_include_graph.py' \
  'sed -i "s|                        event=NO_MATCH if glob else MISSING_TARGET))|                        event=MISSING_TARGET))|" lib/isedraf/shared/include_graph.py' \
  'FAILED|Error'

inject "S2 a missing include target is silently ignored" \
  'python3 tests/test_shared_include_graph.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/shared/include_graph.py"); s = p.read_text()
s = s.replace("""                if not matches:""", """                if False:""", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "S2 an include cycle is not detected" \
  'python3 tests/test_shared_include_graph.py' \
  'sed -i "s|        if real in visiting:|        if False:|" lib/isedraf/shared/include_graph.py' \
  'FAILED|Error'

inject "S2 the graph is sorted, destroying expansion order" \
  'python3 tests/test_shared_include_graph.py' \
  'sed -i "s|    status, reason = _status(nodes, anomalies, adapter)|    nodes.sort(key=lambda n: n[\"path\"])\n    status, reason = _status(nodes, anomalies, adapter)|" lib/isedraf/shared/include_graph.py' \
  'FAILED|Error'

# The project-wide absence invariant, both directions. Violated three times in three
# shapes now - this join, PAM cycle-versus-diamond, login-policy dropping a refused
# family - so both failure modes are mutated here rather than only the obvious one.
inject "W1D a counterpart that exists but is refused is reported as an absence" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if not _domain_complete(shadow_result):|    if shadow_result[\"status\"] == model.NOT_TESTED and not shadow_result[\"parsed\"]:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D a partially read counterpart supports an absence claim" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if not _domain_complete(shadow_result):|    if shadow_result[\"status\"] in (model.ERROR,):|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# Acquisition truth. An identifier that does not survive being read is the worst class of
# defect this tool can have: everything downstream - hash, baseline, delta, report - would
# be about a host that does not exist. These three cover the regression and both halves of
# the representation.
inject "W1D a lossy reader silently rewrites an undecodable account name" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    return _interpret(relative, _exec.read_file_lossless(path))|    return _interpret(relative, _exec.read_file(path))|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D an undecodable identifier is guessed instead of reported as undecodable" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|        return None, model.NAME_UNDECODABLE, textbytes.hex_of(raw), True|        return raw.encode(\"utf-8\",\"replace\").decode(\"utf-8\"), model.NAME_UNDECODABLE, textbytes.hex_of(raw), True|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "W1D the exact identifier bytes are discarded" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|\"name_bytes_hex\": rec\[\"name_bytes_hex\"\],|\"name_bytes_hex\": None,|g" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# W1-D contract review rulings. Five mutations, one per ruling, so a future change that
# quietly reverses an owner decision cannot pass. The absence invariant gets two: it is
# the one most likely to be "simplified" back into a nullable field.
inject "W1D a readable empty source is downgraded to PARTIAL" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|return {\"source\": relative, \"status\": model.COLLECTED, \"reason\": None,\n                \"detail\": outcome.detail, \"parsed\": parsed}|X|" lib/isedraf/accounts/acquire.py; python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
s = s.replace("""        return {"source": relative, "status": model.COLLECTED, "reason": None,
                "detail": outcome.detail, "parsed": parsed}

    if parsed.malformed_count:""", """        return {"source": relative, "status": model.PARTIAL, "reason": "SOURCE_EMPTY",
                "detail": outcome.detail, "parsed": parsed}

    if parsed.malformed_count:""", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "W1D a partial counterpart source still yields an absence claim" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if not _domain_complete(shadow_result):|    if shadow_result[\"status\"] in (model.NOT_TESTED, model.ERROR):|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D an orphan is claimed from an incompletely read passwd source" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    passwd_complete = _domain_complete(passwd_result)|    passwd_complete = passwd_result[\"parsed\"] is not None|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D GECOS is promoted to baseline-bound STATE" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    \"gecos\": OBSERVATION,|    \"gecos\": STATE,|" lib/isedraf/accounts/model.py' \
  'FAILED|Error'

inject "W1D an unrecognized hash scheme leaks raw password-field material" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            scheme = model.HASH_SCHEMES.get(match.group(1),|            scheme = model.HASH_SCHEMES.get(match.group(1), match.group(1)) or (|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

# Hardening lane (owner, 2026-09-24): account files parsed as glibc reads them, and a
# truncated read is never complete evidence. One mutation per hardening item.
inject "HARD-1 a non-ASCII blank before # hides an account again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|        line = raw.split(\"\\\\x00\", 1)\[0\].lstrip(_C_SPACE)|        line = raw.split(\"\\\\x00\", 1)[0].lstrip()|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-2 account files are split with splitlines again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    segments = text.split(\"\\\\n\")|    segments = text.splitlines()|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-3 an id glibc rejects no longer forces PARTIAL" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            # glibc drops a line whose uid or gid it cannot read, so the record is not|            rec[\"malformed\"] = True; malformed -= 1  # mutated|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-4 a signed id is no longer read as glibc reads it" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if i < len(value) and value\[i\] in \"+-\":|    if i < len(value) and value[i] in \"-\":|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-5 a shadow line glibc rejects becomes the joined record" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|                    shadow_index\[key\] = _UNCERTAIN if uncertain else rec|                    shadow_index[key] = rec|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "HARD-6 a name is printed into a duplicate anomaly (owner ruling N3)" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|                    \"the same %s (%d bytes) appears at lines %d and %d\"|                    repr(rec.get(\"name\")) + \" the same %s (%d bytes) appears at lines %d and %d\"|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-N3 an orphan shadow record carries its name text" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            ({\"line\": shadow_index\[k\]\[\"line\"\], \"name_length\": len(k) // 2}|            ({\"line\": shadow_index[k][\"line\"], \"name_length\": len(k) // 2, \"name\": shadow_index[k][\"name\"]}|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "HARD-7 a truncated read is returned as complete" \
  'python3 tests/test_hostio.py' \
  'sed -i "s|        if total >= limit and os.read(fd, 1):|        if False:|" lib/isedraf/hostio.py' \
  'FAILED|Error'

# Hardening red team: one mutation per finding fixed.
inject "HARD-F1 shadow field 9 is no longer validated" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|        if parts\[8\] != \"\":|        if False:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-F2 group members keep the blanks glibc strips" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            m = m.lstrip(_C_SPACE)|            m = m|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-F3 -0 is no longer uid 0" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if (sign == \"-\" and number != 0) or number > UID_MAX:|    if sign == \"-\" or number > UID_MAX:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "HARD-F5 the shadow join uses the decoded name again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            relation = _shadow_relation(rec\[\"name_bytes_hex\"\], shadow_result, shadow_index)|            relation = _shadow_relation(rec[\"name\"], shadow_result, shadow_index)|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "HARD-F10 a FIFO is read instead of refused" \
  'python3 tests/test_hostio.py' \
  'sed -i "s|        if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):|        if False:|" lib/isedraf/hostio.py' \
  'FAILED|Error'

inject "HARD-N4 an incomplete inventory read no longer makes the subdomain PARTIAL" \
  'python3 tests/test_inventory.py' \
  'sed -i "s|        if not outcome.ok and outcome.detail in (TRUNCATED, IO_ERROR, PERMISSION_DENIED,|        if False and outcome.detail in (TRUNCATED, IO_ERROR, PERMISSION_DENIED,|" lib/isedraf/inventory/collectors.py' \
  'FAILED|Error'

inject "HARD-N6 orphans of undecodable groups are deduplicated on the decoded name" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|(g\[\"name_bytes_hex\"\], member)|(g[\"name\"], member)|g" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# Differential harness (owner ruling N1/N2): the recorded glibc corpus catches each class.
inject "DIFF-N1 a blank-prefixed line without its terminator is trusted again" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        uncertain = raw\[:1\] in _C_SPACE and raw\[:1\] != \"\" and (|        uncertain = False and (|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "DIFF-N2 a later shadow line is joined past a malformed first one" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|                    shadow_index\[key\] = _UNCERTAIN if uncertain else rec|                    if not uncertain: shadow_index[key] = rec|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# DIFF-PM (a "+"/"-" name joined to shadow) was removed with its guard at the Lane B rebase:
# the compat-aware parser never makes a record from a "+"/"-" line in any NSS mode, so no
# account name can start with one. W1D-9 and IQ-036 injections cover that boundary.

# Final re-check R3 (the harness now compares initgroups and empty names).
inject "DIFF-R3-1 a commented group entry initgroups still reads is skipped again" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        if not line or (commented and not (entry_comments and \":\" in line)):|        if not line or commented:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "DIFF-R3-2 an empty account name is trusted again" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|    if parts\[0\] != \"\":|    if True:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

# Two layers since R4 (the guard, and a malformed group's members blanked): both removed.
inject "HARD-R3-3 a malformed group line yields orphan members" \
  'python3 tests/test_accounts.py' \
  'sed -i -e "s|            if g\[\"group_anomalies\"\]:|            if False:|" -e "s|                group\[\"explicit_members\"\] = \[\]|                pass|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "HARD-R3-3b a malformed account line yields an orphan primary gid" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            if a\[\"passwd_anomalies\"\]:|            if False:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# Re-check R4: untrusted record text never reaches STATE; permission refusal is not absence.
inject "HARD-R4-1 a malformed group record keeps its text in STATE" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|                _redact_untrusted(group, ())|                pass|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "HARD-R4-2 a malformed account record keeps its text in STATE" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|                _redact_untrusted(account, (\"home\", \"shell\", \"gecos\"))|                pass|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "HARD-R4-3 an unreadable inventory source reads as absence again" \
  'python3 tests/test_inventory.py' \
  'sed -i "s|outcome.detail in (TRUNCATED, IO_ERROR, PERMISSION_DENIED,|outcome.detail in (TRUNCATED, IO_ERROR,|" lib/isedraf/inventory/collectors.py' \
  'FAILED|Error'

# Batch 3 NSS and hostname lane (NSS_HOSTNAME_LANE_CONTRACT.md). One mutation per
# boundary the contract freezes.
inject "NSS service order is lost to a sort" \
  'python3 tests/test_nss.py' \
  'sed -i "s|^        if not entries:$|        entries.sort(key=lambda e: e[\"service\"])\n        if not entries:|" lib/isedraf/nss/sources.py' \
  'FAILED|Error'

inject "NSS identity topology is classified as STATE" \
  'python3 tests/test_nss.py' \
  'sed -i "s|    \"identity_nss_topology\": PROVENANCE,|    \"identity_nss_topology\": STATE,|" lib/isedraf/nss/model.py' \
  'FAILED|Error'

inject "NSS an unclassified service is assumed to be local files" \
  'python3 tests/test_nss.py' \
  'sed -i "s|    return SERVICE_CLASS.get(service, UNKNOWN)|    return SERVICE_CLASS.get(service, LOCAL_FILES)|" lib/isedraf/nss/model.py' \
  'FAILED|Error'

inject "NSS identity digest covers presentation (line numbers)" \
  'python3 tests/test_nss.py' \
  'sed -i "s|        item = {\"database\": rec\[\"database\"\], \"entries\": rec\[\"entries\"\],|        item = {\"database\": rec[\"database\"], \"entries\": rec[\"entries\"], \"line\": rec[\"line\"],|" lib/isedraf/nss/acquire.py' \
  'FAILED|Error'

inject "HOSTNAME a short name is treated as equal to its FQDN" \
  'python3 tests/test_hostname.py' \
  'sed -i "s|    return (model.EQUAL if value == active\[\"value\"\] else model.DIFFERENT), None|    return (model.EQUAL if value.split(\".\")[0] == active[\"value\"].split(\".\")[0] else model.DIFFERENT), None|" lib/isedraf/hostname/sources.py' \
  'FAILED|Error'

inject "HOSTNAME a template is compared as if it were a name" \
  'python3 tests/test_hostname.py' \
  'sed -i "s|    if model.TEMPLATE_CHARACTER in value:|    if False:|" lib/isedraf/hostname/sources.py' \
  'FAILED|Error'

# Red-team pass 1 on the NSS and hostname lane: one mutation per reproduced finding.
inject "RT-F6 a shadow directive's override text is retained" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    keep_text = not problems and keep_override_text|    keep_text = True|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "RT-F5 leading blanks hide a compat directive again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|        line = raw.split(\"\\\\x00\", 1)\[0\].lstrip(_C_SPACE)|        line = raw.split(\"\\\\x00\", 1)[0]|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "RT-F1 nsswitch.conf is split with splitlines again" \
  'python3 tests/test_nss.py' \
  'sed -i "s|    for number, line in enumerate(text.split(\"\\\\n\"), start=1):|    for number, line in enumerate(text.splitlines(), start=1):|" lib/isedraf/nss/sources.py' \
  'FAILED|Error'

inject "RT-F2 a second action bracket is merged into the first" \
  'python3 tests/test_nss.py' \
  'sed -i "s|                elif previous_bracket:|                elif False:|" lib/isedraf/nss/sources.py' \
  'FAILED|Error'

inject "RT-F4 the compat pseudo-databases leave identity scope" \
  'python3 tests/test_nss.py' \
  'sed -i "s|\"passwd_compat\", \"group_compat\", \"shadow_compat\", \"netgroup\")|)|" lib/isedraf/nss/model.py' \
  'FAILED|Error'

inject "RT-F9 the NSS collector follows a symlink out of the root" \
  'python3 tests/test_nss.py' \
  'sed -i "s|    if not _contained(root, path):|    if False:|" lib/isedraf/nss/acquire.py' \
  'FAILED|Error'

inject "RT-F10 an invalid DNS hostname is compared" \
  'python3 tests/test_hostname.py' \
  'sed -i "s|    if not _valid_dns_name(value):|    if False:|" lib/isedraf/hostname/sources.py' \
  'FAILED|Error'

# Red-team pass 2 on the NSS and hostname lane. (The FIFO fix, #13, has no injection: the
# harness has no timeout, so a reverted fix would hang it rather than fail it.)
inject "RT2-2 an invalid line elsewhere no longer moves the identity digest" \
  'python3 tests/test_nss.py' \
  'sed -i "s|             \"unsupported_anywhere\": _unsupported_anywhere(parsed.records)}),|             \"unsupported_anywhere\": []}),|" lib/isedraf/nss/acquire.py' \
  'FAILED|Error'

inject "RT2-3 a blank after ! is accepted again" \
  'python3 tests/test_nss.py' \
  'sed -i "s|(!?)(\[A-Za-z\]+)|(!?)[ ]*([A-Za-z]+)|" lib/isedraf/nss/sources.py' \
  'FAILED|Error'

inject "RT2-4 a line whose colon comes later is dropped again" \
  'python3 tests/test_nss.py' \
  'sed -i "s|        if not sep or any(c in database.strip(_WHITESPACE) for c in _WHITESPACE):|        if not sep:|" lib/isedraf/nss/sources.py' \
  'FAILED|Error'

inject "RT2-6 a directive name is no longer validated" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    elif raw_name and not _DIRECTIVE_NAME.match(raw_name):|    elif False:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

# Red-team pass 3 on the NSS and hostname lane.
inject "RT3-F2 an include no longer withdraws absence claims" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    return result\[\"status\"\] == model.COLLECTED and not _includes(result)|    return result[\"status\"] == model.COLLECTED|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "RT3-F1 numeric directive overrides are no longer checked" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if any(i < len(overrides) and _shape(overrides\[i\]) == \"OTHER\" for i in positions):|    if False:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "RT3-F4 colons after the database name are kept as a service" \
  'python3 tests/test_nss.py' \
  'sed -i "s|        rest = rest.lstrip(_WHITESPACE + \":\")|        rest = rest|" lib/isedraf/nss/sources.py' \
  'FAILED|Error'

inject "F6 compat directive order no longer enters the source digest" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|        out\[rel\] = \[{\"local\": _local_key(item, index\[rel\], label\[rel\])} if kind == \"local\"|        out[rel] = [None if kind == \"local\"|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "M2 shadow ageing integers no longer enter the source digest" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if d.get(\"ageing_values\") is not None:|    if False:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P5-H2 an out-of-range ageing integer is accepted as valid" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    elif any(i < len(overrides) and _shape(overrides\[i\]) == \"INTEGER\"|    elif False and any(i < len(overrides) and _shape(overrides[i]) == \"INTEGER\"|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "P6-5 a malformed local record enters the topology by name" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if (name is not None and not record.get(\"malformed\")|    if (name is not None|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# W1-D §9 clarification (owner, 2026-09-24): compat directives are not accounts. One
# mutation per boundary the ruling set.
inject "W1D-9 a compat directive is parsed as an account again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if line\[:1\] not in (\"+\", \"-\"):|    if True:|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "W1D-9 a valid compat directive forces PARTIAL" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|            malformed += 1 if directive\[\"malformed\"\] else 0|            malformed += 1|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "W1D-9 a compat directive retains its password field raw" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|        \"password_field_state\": _password_state(parts\[1\]) if len(parts) > 1 else None,|        \"password_field_state\": parts[1] if len(parts) > 1 else None,|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

# Owner ruling IQ-036: the meaning of "+"/"-" lines depends on the resolved NSS mode.
inject "IQ-036 files together with compat is taken as compat" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|if nss_model.LOCAL_FILES in classes|if False|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "IQ-036 no NSS context is guessed to be compat" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|context = dict({rel: model.NSS_MODE_NOT_ASSERTED for rel in _NSS_DATABASE},|context = dict({rel: model.NSS_COMPAT for rel in _NSS_DATABASE},|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "IQ-036 compat syntax is read as directives under every NSS mode" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        if mode == model.NSS_COMPAT:|        if True:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "IQ-036 a local record after a compat INCLUDE is trusted as resolved locally" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|    later = \[rec for rec in parsed.records if rec\[\"line\"\] > min(includes)\]|    later = []|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# Red team pass 6, P6-2/P6-3: names the topology may not print keep text-free references.
inject "P6-2 unprintable topology names collapse to one marker again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    return {\"ref\": ref} if ref is not None else \"INVALID_OR_UNDECODABLE_NAME\"|    return \"INVALID_OR_UNDECODABLE_NAME\"|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P6-3 malformed NAME directives of one length collide again" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|                item\[\"name_ref\"\] = ref|                pass|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# Red team pass 7: compat around the NSS topology and around local lines.
inject "P7-F1 initgroups reading /etc/group literally no longer withdraws compat" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        if lines and (len(lines) != 1 or lines\[0\].get(\"semantics\") != nss_model.KNOWN|        if False and (len(lines) != 1 or lines[0].get(\"semantics\") != nss_model.KNOWN|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P7-F2 a local line after an EXCLUDE naming it is confident again" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|            _local_after_exclude(r, rel, parsed)|            pass|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P7-F3 the shadow join trusts a compat-uncertain record" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|                    shadow_index\[key\] = _UNCERTAIN if uncertain else rec|                    shadow_index[key] = _UNCERTAIN if rec[\"malformed\"] else rec|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P7-F4 records after compat syntax in an unknown NSS mode are confident" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        if mode == model.NSS_MODE_NOT_ASSERTED:|        if False:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P7-F5 undecodable override text is kept as text and breaks serialization" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        overrides = \[\"hex:\" + textbytes.hex_of(v) if textbytes.has_surrogates(v) else v|        overrides = [v|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

# Owner ruling IQ-037: collection truth and effective-resolution truth are separate facts.
inject "IQ-037 an unknown identity service leaves NSS complete" \
  'python3 tests/test_nss.py' \
  'sed -i "s|        if unknown:|        if False:|" lib/isedraf/nss/acquire.py' \
  'FAILED|Error'

inject "IQ-037 a file NSS never reads is claimed effective" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        state = model.FILES_INACTIVE|        state = model.FILES_ACTIVE|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "IQ-037 a plain files database hides behind NOT_ASSERTED" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        state = model.FILES_ACTIVE|        state = model.FILES_NOT_ASSERTED|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "IQ-037 an unknown module beside files is inferred harmless" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    if nss_model.UNKNOWN in classes:|    if False:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# Red team pass 8.
inject "P8-N1 a compat map that is the local file is taken as compat" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|                         \& {nss_model.LOCAL_FILES, nss_model.COMPAT, nss_model.UNKNOWN}):|                         \& set()):|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P8-N3 initgroups in a different mode from group is trusted" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|                      or _mode_of(lines\[0\]) != context\[GROUP\]):|                      or _mode_of(lines[0]) == model.NSS_COMPAT and False):|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P8-N2 a later same-name record stands in for a line glibc resolves" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|        _shadowed_by_earlier_line(results\[rel\])|        pass|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "P8-N4 undecodable record text is kept as text and breaks serialization" \
  'python3 tests/test_glibc_differential.py' \
  'sed -i "s|    return \"hex:\" + textbytes.hex_of(value) if textbytes.has_surrogates(value) else value|    return value|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "P8-L2 EXCLUDE override text is kept" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    keep_text = not problems and keep_override_text and line\[:1\] == \"+\"|    keep_text = not problems and keep_override_text|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

# GA track, CLI truth (SCOPE-077): a usage error must never exit with INCOMPLETE's code.
inject "GA-CLI-1 a usage error exits 2 again" \
  'python3 tests/test_cli.py' \
  'sed -i "s|        self.exit(USAGE_OR_ENGINE, |        self.exit(2, |" lib/isedraf/cli.py' \
  'FAILED|Error'

# RC1 rehearsal: a refused `sudo isedraf` wrote root-owned bytecode into /usr/lib/isedraf.
inject "RC1-LAUNCH-1 the launcher lets the interpreter write bytecode again" \
  'python3 tests/test_launcher.py' \
  'sed -i "s|exec \"\$PY\" -B -c|exec \"\$PY\" -c|" bin/isedraf' \
  'FAILED|Error'

# GA track, `isedraf audit`: one committed run, reported only after the ledger commits it.
inject "GA-AUDIT-1 the report follows the newest directory, not the ledger" \
  'python3 tests/test_audit.py' \
  'sed -i "s|    name = records\[-1\]\[\"snapshot_id\"\]|    name = sorted(os.listdir(os.path.join(root, \"snapshots\")))[-1]|" lib/isedraf/report/model.py' \
  'FAILED|Error'

inject "GA-AUDIT-2 audit sections are bound but never written into the bundle" \
  'python3 tests/test_audit.py' \
  'sed -i "s|        for name, data in sorted(built\[\"sections\"\].items()):|        for name, data in []:|" lib/isedraf/snapshot.py' \
  'FAILED|Error'

inject "GA-AUDIT-3 a collector exception text is recorded in its section" \
  'python3 tests/test_audit.py' \
  'sed -i "s|            reason = \"COLLECTOR_ERROR: %s raised %s\" % (name, type(exc).__name__)|            reason = \"COLLECTOR_ERROR: %s\" % exc|" lib/isedraf/audit.py' \
  'FAILED|Error'

inject "GA-AUDIT-4 a partial audit run is reported COMPLETE" \
  'python3 tests/test_audit.py' \
  'sed -i "s|    statuses += \[completeness_status(n, s) for n, s in (audit_sections or {}).items()\]|    statuses += []|" lib/isedraf/report/model.py' \
  'FAILED|Error'

# D-116 (STORE-026/027): the user-mode production store.
inject "A015-1 a remote filesystem is accepted for a production commit" \
  'python3 tests/test_stateroot.py' \
  'sed -i "s|    if fstype in UNSUITABLE_FILESYSTEMS or family in UNSUITABLE_FILESYSTEMS:|    if False:|" lib/isedraf/stateroot.py' \
  'FAILED|Error'

inject "A015-2 a filesystem of unknown semantics is accepted" \
  'python3 tests/test_stateroot.py' \
  'sed -i "s|    if fstype not in SUITABLE_FILESYSTEMS:|    if False:|" lib/isedraf/stateroot.py' \
  'FAILED|Error'

inject "A015-3 a permissive evidence store is used" \
  'python3 tests/test_stateroot.py' \
  'sed -i "s|    if stat.S_IMODE(info.st_mode) != 0o700:|    if False:|" lib/isedraf/stateroot.py' \
  'FAILED|Error'

inject "A015-4 the verifier accepts any state_root literal" \
  'python3 tests/test_stateroot.py' \
  'sed -i "s|    if core.get(\"state_root\") not in stateroot.STATE_ROOT_CLASSES:|    if False:|" lib/isedraf/verify.py' \
  'FAILED|Error'

# Report 0.1 (D-117): host text is data, never markup; the evidence boundary is stated.
inject "GA-HTML-1 the HTML report stops escaping host values" \
  'python3 tests/test_report_html.py' \
  'sed -i "s|    return (text.replace(\"&\", \"&amp;\").replace(\"<\", \"&lt;\").replace(\">\", \"&gt;\")|    return (text|" lib/isedraf/report/render.py' \
  'FAILED|Error'

inject "GA-HTML-2 the unprivileged banner no longer says NOT_TESTED is not a pass" \
  'python3 tests/test_report_html.py' \
  'sed -i "s|NOT_TESTED does not mean those controls passed; it means they were not |observed |" lib/isedraf/report/layout.py' \
  'FAILED|Error'

# GA lifecycle proof: the package version and the evidence's engine_version agree.
inject "GA-PKG-2 packages are built from a tree with uncommitted changes" \
  'bash packaging/build.sh' \
  'echo "uncommitted" >> README.md' \
  'uncommitted changes; packages are built from a commit only'

inject "GA-PKG-1 VERSION is bumped without ENGINE_VERSION" \
  'python3 scripts/ci/check_packaging.py' \
  'echo 9.9.9-test > VERSION' \
  'ENGINE_VERSION in lib/isedraf/__init__.py'

# W1-D account source contract. Nine mutations, one per contract boundary that a later
# collector could quietly cross. Each targets a branch the contract exists to protect:
# the parser must stay pure, the join must keep "unread" distinct from "absent", and no
# policy label may be manufactured from a UID, a shell or a group name.
inject "W1D shadow that was never read is reported as COLLECTED" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|if all(s == model.COLLECTED for s in statuses):|if True:|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D an unread shadow source is rendered as an absent shadow record" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|return model.RECORD_SOURCE_NOT_COLLECTED|return model.RECORD_ABSENT_FROM_COLLECTED_SOURCE|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D the password hash is retained in the normalized record" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|return {\"lock_prefix\": lock, \"content\": content, \"hash_scheme\": scheme}|return {\"lock_prefix\": lock, \"content\": content, \"hash_scheme\": scheme, \"raw\": raw}|" lib/isedraf/accounts/sources.py' \
  'FAILED|Error'

inject "W1D a duplicate username is silently resolved by a dictionary" \
  'python3 tests/test_accounts.py' \
  'python3 - <<PYX
import re, pathlib
p = pathlib.Path("lib/isedraf/accounts/sources.py")
s = p.read_text()
s = s.replace("    _duplicates(records, \"name\", \"uid\", anomalies)\n    return ParsedSource(",
              "    _duplicates(records, \"name\", \"uid\", anomalies)\n    records = list({r[\"name\"]: r for r in records}.values())\n    return ParsedSource(", 1)
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "W1D a UID threshold manufactures a system/human classification" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|\"shadow\": None,|\"shadow\": None, \"human\": (rec[\"uid\"] or 0) >= 1000,|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D a nologin shell manufactures an inactive classification" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|\"shadow\": None,|\"shadow\": None, \"inactive\": rec[\"shell\"] == \"/usr/sbin/nologin\",|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D a group named sudo manufactures a privilege verdict" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|\"group_anomalies\": rec\[\"anomalies\"\],|\"group_anomalies\": rec[\"anomalies\"], \"privileged\": rec[\"name\"] in (\"sudo\", \"wheel\", \"admin\"),|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D a home directory timestamp becomes an account creation time" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|\"shadow\": None,|\"shadow\": None, \"created_at\": rec[\"line\"],|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

inject "W1D a fixture-root parser reaches the live /etc" \
  'python3 tests/test_accounts.py' \
  'sed -i "s|    path = os.path.join(root, relative)|    path = os.path.join(root, relative)\n    if not os.path.exists(path): path = os.path.join(\"/\", relative)|" lib/isedraf/accounts/acquire.py' \
  'FAILED|Error'

# ROOTPATH. The same live-host fallthrough as the injection above, reached from the other
# direction: not a reader that gives up and retries at "/", but a path expression that
# lets `..` walk out of the collection root. Both lanes carried the expression
# independently before it was extracted, and reverting either one must be observed.
inject "ROOTPATH containment is string-prefix arithmetic again" \
  'python3 tests/test_hostpath.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/hostpath.py"); s = p.read_text()
old = "    return candidate_parts[:len(root_parts)] == root_parts\n"
assert old in s, "mutation anchor miss"
new = ("    base = os.path.normpath(root)\n"
       "    return candidate.startswith(base + os.sep) or candidate == base\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "ROOTPATH containment accepts a sibling whose name extends the root" \
  'python3 tests/test_hostpath.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/hostpath.py"); s = p.read_text()
old = "    return candidate_parts[:len(root_parts)] == root_parts\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return os.path.normpath(candidate).startswith(os.path.normpath(root))\n"))
PYX' \
  'FAILED|Error'

inject "ROOTPATH the host path is normalised after the join instead of before" \
  'python3 tests/test_hostpath.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/hostpath.py"); s = p.read_text()
old = ("    normalized = os.path.normpath(HOST_ROOT + host_path.lstrip(HOST_ROOT))\n"
       "    return os.path.normpath(os.path.join(root, normalized.lstrip(HOST_ROOT)))\n")
assert old in s, "mutation anchor miss"
new = "    return os.path.normpath(os.path.join(root, host_path.lstrip(HOST_ROOT)))\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|escaped to'

inject "ROOTPATH containment is achieved by clamping, destroying the host meaning" \
  'python3 tests/test_hostpath.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/hostpath.py"); s = p.read_text()
old = "    return os.path.normpath(os.path.join(root, normalized.lstrip(HOST_ROOT)))\n"
assert old in s, "mutation anchor miss"
new = ("    joined = os.path.normpath(os.path.join(root, host_path.lstrip(HOST_ROOT)))\n"
       "    base = os.path.normpath(root)\n"
       "    if joined != base and not joined.startswith(base + os.sep):\n"
       "        return base\n"
       "    return joined\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "ROOTPATH the sudo lane returns to its own rooted-path arithmetic" \
  'python3 tests/test_sudo_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = "return hostpath.under(self.root, target)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "return os.path.join(self.root, target.lstrip(chr(47)))"))
PYX' \
  'FAILED|outside the collection root'

inject "ROOTPATH the ssh lane returns to its own rooted-path arithmetic" \
  'python3 tests/test_ssh_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "return hostpath.under(self.root, target)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "return os.path.join(self.root, target.lstrip(chr(47)))"))
PYX' \
  'FAILED|outside the collection root'

inject "ROOTPATH a relative include target is allowed to climb out of the root" \
  'python3 tests/test_sudo_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = ("        return hostpath.beneath(\n"
       "            self.root, os.path.join(os.path.dirname(parent), target))\n")
assert old in s, "mutation anchor miss"
new = "        return os.path.join(os.path.dirname(parent), target)\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|outside the collection root'

# AUTHORIZED_KEYS. The lane's whole discipline is refusing to say more than it observed,
# so the injections attack the refusals rather than the parsing. Each one turns an honest
# "I do not know" into a confident answer, which is the only way this lane can be wrong in
# a way that matters.
# R1.5-P. The contract's whole content is that a machine can tell WHY coverage is
# incomplete without parsing English. Every mutation here restores a form of the defect
# that was measured: the distinction computed and then destroyed.
# D-115. The binding exists so that an auxiliary artifact cannot be swapped for another
# valid one. Each mutation removes one of the reasons it cannot.
inject "D-115 an auxiliary artifact is no longer opened during verification" \
  'python3 tests/test_auxiliary_binding.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/verify.py"); s = p.read_text()
old = "        if digest != snapshot_mod.auxiliary_digest(data):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n"))
PYX' \
  'FAILED|Error'

inject "D-115 the auxiliary binding is dropped from manifest_core" \
  'python3 tests/test_auxiliary_binding.py' \
  'sed -i "s|        \"auxiliary_artifacts\": dict(auxiliary or {}),|        \"auxiliary_artifacts\": {},|" lib/isedraf/snapshot.py' \
  'FAILED|Error'

inject "D-115 method/host_identity.json goes back to being unbound" \
  'python3 tests/test_auxiliary_binding.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/snapshot.py"); s = p.read_text()
old = "    auxiliary = {\"method/host_identity.json\": auxiliary_digest(method)}\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    auxiliary = {}\n"))
PYX' \
  'FAILED|Error'

inject "D-115 an unbound artifact present in the bundle is silently ignored" \
  'python3 tests/test_auxiliary_binding.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/verify.py"); s = p.read_text()
old = "        if present:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n"))
PYX' \
  'FAILED|is in the bundle and is not bound|Error'

inject "D-115 auxiliary content leaks into the host-state hash" \
  'python3 tests/test_auxiliary_binding.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/canonical.py"); s = p.read_text()
old = "DOMAIN_AUXILIARY_ARTIFACT = \"ISEDRAF:AUXILIARY-ARTIFACT:V1\"\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "DOMAIN_AUXILIARY_ARTIFACT = DOMAIN_STATE\n"))
PYX' \
  'FAILED|Error'

inject "D-115 the registry becomes a recursive directory walk" \
  'python3 tests/test_auxiliary_binding.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/snapshot.py"); s = p.read_text()
old = ("AUXILIARY_ARTIFACTS = (\"coverage/evidence_limits.json\", \"method/host_identity.json\",\n"
       "                       \"method/runtime.json\")\n")
assert old in s, "mutation anchor miss"
new = ("AUXILIARY_ARTIFACTS = (\"coverage/evidence_limits.json\", \"method/host_identity.json\",\n"
       "                       \"method/runtime.json\", \"coverage/.nfs-swap\")\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "R15P an inventory command failure becomes a privilege limitation" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/__init__.py"); s = p.read_text()
old = "            outcome = (coverage.READ_OK if status == COLLECTED\n"
assert old in s, "mutation anchor miss"
new = "            outcome = (coverage.READ_OK if status == COLLECTED\n                       else coverage.PERMISSION_DENIED if status == ERROR\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "R15P a missing inventory tool is reported as an authority problem" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|else coverage.NOT_SUPPORTED if status == NOT_TESTED|else coverage.PERMISSION_DENIED if status == NOT_TESTED|" lib/isedraf/inventory/__init__.py' \
  'FAILED|Error'

inject "R15P NOT_SUPPORTED migrates into the file-io vocabulary" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|^READ_OK = \"READ_OK\"|READ_OK = \"READ_OK\"\nNOT_SUPPORTED = \"NOT_SUPPORTED\"|" lib/isedraf/hostio.py' \
  'FAILED|Error'

inject "R15P an unproducible elevated acquisition mode returns to the vocabulary" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "MODES = (MODE_CURRENT_IDENTITY, MODE_SUPERVISOR_FIXED_OPERATION)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "MODE_ELEVATED = \"ELEVATED\"\nMODES = (MODE_CURRENT_IDENTITY, MODE_SUPERVISOR_FIXED_OPERATION, MODE_ELEVATED)\n"))
PYX' \
  'FAILED|Error'

inject "R15P a completeness count starts reading the acquisition mode" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "        \"complete_sources\": len([s for s in ordered\n                                 if not s[\"affects_completeness\"]]),\n"
assert old in s, "mutation anchor miss"
new = "        \"complete_sources\": (len(ordered) if acquisition_mode else len(\n            [s for s in ordered if not s[\"affects_completeness\"]])),\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "CQ-1 the absence rule reads source status again" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "def absence_claim_allowed(universe):\n"
assert old in s, "mutation anchor miss"
s = s.replace(old, "def absence_claim_allowed(universe, status=COLLECTED):\n")
s = s.replace("    return universe in (UNIVERSE_COMPLETE, UNIVERSE_NOT_APPLICABLE)\n",
              "    return status == COLLECTED and universe in (UNIVERSE_COMPLETE, UNIVERSE_NOT_APPLICABLE)\n")
s = s.replace("absence_claim_allowed(universe),", "absence_claim_allowed(universe, status),")
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "CQ-1 the two absence authorities disagree again" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|    return universe in (UNIVERSE_COMPLETE, UNIVERSE_NOT_APPLICABLE)|    return universe == UNIVERSE_NOT_APPLICABLE|" lib/isedraf/coverage.py' \
  'FAILED|Error'

inject "CQ-3 the S3 scalar reclaims the R1.5-P coverage key" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|        \"comparison_input_coverage\": coverage,|        \"coverage\": coverage,|" lib/isedraf/shared/compare.py' \
  'FAILED|Error'

inject "CQ-3 an R1.5-P producer degrades its coverage list to a scalar" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
old = "        \"coverage\": [\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        \"coverage\": \"COMPLETE\", \"coverage_entries\": [\n", 1))
PYX' \
  'FAILED|Error'

inject "R15P a refusal is reported without saying access was the cause" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|    return outcome == PERMISSION_DENIED|    return False|" lib/isedraf/coverage.py' \
  'FAILED|Error'

inject "R15P an absent source invents a privilege requirement" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "    if outcome != PERMISSION_DENIED:\n        return ACCESS_NONE\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if outcome == READ_OK:\n        return ACCESS_NONE\n"))
PYX' \
  'FAILED|Error'

inject "R15P an incompletely observed source is allowed to support an absence claim" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "    return universe in (UNIVERSE_COMPLETE, UNIVERSE_NOT_APPLICABLE)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return True\n"))
PYX' \
  'FAILED|Error'

inject "R15P a perfect read of an unresolved universe permits an absence claim" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|    return universe in (UNIVERSE_COMPLETE, UNIVERSE_NOT_APPLICABLE)|    return universe in (UNIVERSE_COMPLETE, UNIVERSE_NOT_APPLICABLE, UNIVERSE_INCOMPLETE)|" lib/isedraf/coverage.py' \
  'FAILED|Error'

inject "R15P the shadow access outcome is dropped before serialization again" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
old = "                            coverage.OP_FILE_READ, reason=r[\"reason\"],"
assert old in s, "mutation anchor miss"
new = "                            coverage.OP_FILE_READ, reason=r[\"reason\"],"
s = s.replace("coverage.source(\"accounts\", rel, r[\"status\"], r[\"detail\"],",
              "coverage.source(\"accounts\", rel, r[\"status\"], coverage.NOT_FOUND,")
p.write_text(s)
PYX' \
  'FAILED|Error'

inject "R15P the coverage digest stops distinguishing two visibilities" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "\"access_outcome\", \"source_universe\", \"universe_reasons\"))"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"source_universe\", \"universe_reasons\"))"))
PYX' \
  'FAILED|Error'

inject "R15P a coverage comparison starts asserting a host-state delta" \
  'python3 tests/test_coverage.py' \
  'sed -i "s|\"host_state_delta\": \"NOT_ESTABLISHED_BY_COVERAGE_COMPARISON\",|\"host_state_delta\": \"HOST_CHANGED\",|" lib/isedraf/coverage.py' \
  'FAILED|Error'

inject "R15P the report stops saying no mode makes an incomplete run complete" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "    if manifest[\"limitations\"]:\n        out.append(\n            \"This collection is incomplete over its requested evidence universe. No \"\n"
assert old in s, "mutation anchor miss"
new = "    if False:\n        out.append(\n            \"This collection is incomplete over its requested evidence universe. No \"\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "R15P the renderer goes back to parsing the English reason" \
  'python3 tests/test_coverage.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "    limited = [s for s in manifest[\"limitations\"] if s[\"privilege_limited\"]]\n"
assert old in s, "mutation anchor miss"
new = "    limited = [s for s in manifest[\"limitations\"]\n               if \"permission denied\" in (s[\"reason\"] or \"\").lower()]\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "AK the conventional path is invented when no declaration was observed" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "        plan[\"universe_reasons\"].append(model.NO_DECLARATION_OBSERVED)\n        return plan\n"
assert old in s, "mutation anchor miss"
new = ("        declarations = [{\"value\": \".ssh/authorized_keys\", \"scope\": \"GLOBAL\",\n"
       "                         \"match_index\": None, \"match_criteria\": None,\n"
       "                         \"source_path\": None, \"source_line\": None,\n"
       "                         \"ordinal\": None}]\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "AK a Match-scoped declaration is flattened into global scope" \
  'python3 tests/test_authorizedkeys.py' \
  'sed -i "s|            \"scope\": record.get(\"scope\"),|            \"scope\": \"GLOBAL\",|" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

inject "AK a successful read is allowed to make the source universe complete" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "    plan[\"source_universe\"] = (model.UNIVERSE_COMPLETE if not ordered\n                               else model.UNIVERSE_INCOMPLETE)\n"
assert old in s, "mutation anchor miss"
new = ("    read = [c for c in plan[\"candidates\"]\n"
       "            if c.get(\"observation\") == model.FILE_READ]\n"
       "    plan[\"source_universe\"] = (model.UNIVERSE_COMPLETE if read or not ordered\n"
       "                               else model.UNIVERSE_INCOMPLETE)\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "IQ-042 the report hides a recorded evidence limitation" \
  'python3 tests/test_evidence_limits.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "    for s in manifest.get(\"limitations\", []):\n        impact = []\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    for s in manifest.get(\"limitations\", []):\n        if s.get(\"privilege_limited\"):\n            continue\n        impact = []\n"))
PYX' \
  'FAILED|Error'

inject "IQ-042 the evidence-limits writer silently omits a partial section" \
  'python3 tests/test_evidence_limits.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/audit.py"); s = p.read_text()
old = "        section = sections.get(name) or {}\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "        if section.get(\"collection_status\") == \"PARTIAL\":\n            continue\n"))
PYX' \
  'FAILED|Error'

inject "IQ-042 the evidence-limits writer emits an authority schema 2 does not admit" \
  'python3 tests/test_evidence_limits.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "    out.update({\"collector\": dict(collector), \"acquisition_mode\": mode,\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    out.update({\"collector\": dict(collector), \"acquisition_mode\": \"ROOT\",\n"))
PYX' \
  'FAILED|Error'

inject "IQ-042 an audit section loses its CMP-020 method identity" \
  'python3 tests/test_audit.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/audit.py"); s = p.read_text()
old = "                          \"method\": dict(METHODS[name]),\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, ""))
PYX' \
  'FAILED|Error'

inject "P4 the supervisor performs an operation that is not enabled" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/contracts.py"); s = p.read_text()
old = "    if contract is None or contract[\"status\"] != IMPLEMENTED:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if contract is None:\n", 1))
PYX' \
  'FAILED|Error'

inject "P4 the supervisor accepts a caller argument after the identifier" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/protocol.py"); s = p.read_text()
old = "        text = line[:-1].decode(\"ascii\")\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        text = line[:-1].decode(\"ascii\").split(\" \")[0]\n", 1))
PYX' \
  'FAILED|Error'

inject "P4 the supervisor follows a symlinked target" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = " | os.O_NOFOLLOW"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

inject "P4 the supervisor returns output past the contract bound" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "            if total > bound:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P4 the supervisor ignores the operation timeout" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "            if _elapsed() > deadline:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P4 a fixed executable inherits the caller environment" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "env=dict(contracts.EXEC_ENVIRONMENT)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "env=dict(os.environ)", 1))
PYX' \
  'FAILED|Error'

inject "P4 a nonzero exit counts as a completed operation" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "    if returncode != 0:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P4 an untrusted executable is run" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "        return b\"UNTRUSTED_EXECUTABLE\"\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        return None\n", 1))
PYX' \
  'FAILED|Error'

inject "P4 the engine accepts a supervisor answer with an extra field" \
  'python3 tests/test_supervisor.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/protocol.py"); s = p.read_text()
old = "sorted(body) != sorted(FIELDS)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "not set(FIELDS) <= set(body)", 1))
PYX' \
  'FAILED|Error'

inject "P4 the supervisor imports an engine parser" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "from isedraf.supervisor import contracts\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "from isedraf.accounts import sources  # noqa: F401\nfrom isedraf.supervisor import contracts\n", 1))
PYX' \
  'imports isedraf.accounts'

inject "P4 a supervisor contract drifts from the registry" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/contracts.py"); s = p.read_text()
old = "        \"output_bound_bytes\": 1048576,\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        \"output_bound_bytes\": 2097152,\n", 1))
PYX' \
  'the registry has'

# D-124. The Full Audit implementation semantics: a STANDARD_AUDIT source never carries an
# operation_id, the supervisor mode is admitted only with an IMPLEMENTED operation, and
# IMPLEMENTED means reachable in production, one vertical slice first.
inject "D-124 a current-identity source records an operation_id" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import json, pathlib, sys
sys.path.insert(0, "lib")
from isedraf import canonical
p = pathlib.Path("tests/fixtures/evidence_limits/v2/valid/unprivileged-run.json")
m = json.loads(p.read_text())
m["sources"][0]["operation_id"] = "read_shadow_v1"
m["limitations"] = [s for s in m["sources"] if s["affects_completeness"]]
p.write_bytes(canonical.canonical_bytes(m))
PYX' \
  'should conform: ELIM-008|evidence limits schema gate FAILED'

inject "D-124 the operation_id coupling stops firing" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_evidence_limits_schema.py"); s = p.read_text()
old = "        elif oid is not None:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        elif False:\n"))
PYX' \
  'should violate ELIM-008|evidence limits schema gate FAILED'

inject "D-124 the admission rule ignores an IMPLEMENTED operation" \
  'python3 scripts/ci/check_evidence_limits_schema.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_evidence_limits_schema.py"); s = p.read_text()
old = "    return [m for m in vocab[\"acquisition_mode\"] if m != SUPERVISOR or implemented]\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return [m for m in vocab[\"acquisition_mode\"] if m != SUPERVISOR]\n"))
PYX' \
  'evidence limits schema gate FAILED'

inject "D-124 an operation is IMPLEMENTED that its section never requests" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
old = "SHADOW_OPERATION = \"read_shadow_v1\"\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "SHADOW_OPERATION = \"read_shadow_\" + \"v1\"\n", 1))
PYX' \
  'never requests it by its exact identifier'

# D-124 extended 2026-10-09 (AUTH-025 amended): one new operation at a time. Implementation
# state is the registry; validation is the owner's frozen admission block; release mode refuses
# an unvalidated operation and the release workflow must run it before building.
inject "AUTH-025 an operation becomes IMPLEMENTED out of turn" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/privileged_operations.json"); d = json.loads(p.read_text())
for o in d["operations"]:
    if o["operation_id"] == "inspect_mount_namespaces_v1":
        o["status"] = "IMPLEMENTED"
p.write_text(json.dumps(d, indent=2))
PYX' \
  'inspect_mount_namespaces_v1 is IMPLEMENTED out of turn'

inject "AUTH-025 next_candidate disagrees with the frozen order" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/architecture/FULL_AUDIT_AUTHORITY_MODEL.md"); s = p.read_text()
old = "  \"next_candidate\": null\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "  \"next_candidate\": \"read_shadow_v1\"\n", 1))
PYX' \
  'is not the first unvalidated operation in the order'

inject "AUTH-025 an operation is recorded validated out of order" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/architecture/FULL_AUDIT_AUTHORITY_MODEL.md"); s = p.read_text()
old = "  \"validated\": [\"read_shadow_v1\", \"read_sudoers_graph_v1\", \"read_sshd_declared_config_v1\",\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "  \"validated\": [\"read_shadow_v1\", \"read_sshd_declared_config_v1\", \"read_sudoers_graph_v1\",\n", 1))
PYX' \
  'is not a prefix of the admission order'

inject "AUTH-025 the release workflow stops running release mode" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path(".github/workflows/release-candidate.yml"); s = p.read_text()
old = "        run: python3 scripts/ci/check_privileged_operations.py --release\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        run: true\n", 1))
PYX' \
  'does not run .python3 scripts/ci/check_privileged_operations.py --release. before it builds'

inject "AUTH-025 the out-of-turn rule stops firing" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_privileged_operations.py"); s = p.read_text()
old = "        if oid != candidate:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'admission self-test: an operation out of turn was accepted'

inject "AUTH-025 next_candidate stops being held to the order" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_privileged_operations.py"); s = p.read_text()
old = "    if candidate != first_unvalidated:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'admission self-test: a next_candidate that is not the first unvalidated operation was accepted'

inject "AUTH-025 validated records stop being held to the order" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_privileged_operations.py"); s = p.read_text()
old = "    if validated != order[:len(validated)]:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'admission self-test: a validated record out of order was accepted'

inject "AUTH-025 a validated operation need not be IMPLEMENTED" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_privileged_operations.py"); s = p.read_text()
old = "        if status.get(oid) != \"IMPLEMENTED\":\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'admission self-test: a validated operation that is not IMPLEMENTED was accepted'

inject "AUTH-025 release mode stops refusing an unvalidated operation" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_privileged_operations.py"); s = p.read_text()
old = "    if release:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'admission self-test: a release with an unvalidated operation was accepted'

# v0.2 P5a (D-124). The run mode is recorded by the route and held by the verifier.
inject "P5 the audit route stops recording its run mode" \
  'python3 tests/test_run_mode.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/cli.py"); s = p.read_text()
old = "run_mode=stateroot.RUN_MODE_OF_CLASS[state_root_class],"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "run_mode=None,", 1))
PYX' \
  'FAILED|Error'

inject "P5 the verifier accepts a run mode that does not pair with its class" \
  'python3 tests/test_run_mode.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/verify.py"); s = p.read_text()
old = "        elif run_mode != stateroot.RUN_MODE_OF_CLASS.get(core.get(\"state_root\")):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        elif False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the verifier accepts a supervisor source outside FULL_AUDIT" \
  'python3 tests/test_run_mode.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/verify.py"); s = p.read_text()
old = "            if run_mode != stateroot.FULL_AUDIT:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the verifier accepts an operation_id without a supervisor acquisition" \
  'python3 tests/test_run_mode.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/verify.py"); s = p.read_text()
old = "        elif oid is not None:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        elif False:\n", 1))
PYX' \
  'FAILED|Error'

# D-124 (extended, AUTH-026): a capability is a candidate before it is ever granted, and
# CAP_KILL is never one; the engine timeout is RuntimeMaxSec=.
inject "AUTH-026 CAP_KILL becomes a capability candidate" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/architecture/FULL_AUDIT_AUTHORITY_MODEL.md"); s = p.read_text()
old = "  \"capability_candidates\": [\"CAP_DAC_READ_SEARCH\","
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "  \"capability_candidates\": [\"CAP_KILL\", \"CAP_DAC_READ_SEARCH\","))
PYX' \
  'both a capability candidate and excluded'

# D-124 (extended, AUTH-027): CAP_CHOWN was measured not required and cannot return as a
# candidate of the current design.
inject "AUTH-027 CAP_CHOWN returns as a capability candidate" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/architecture/FULL_AUDIT_AUTHORITY_MODEL.md"); s = p.read_text()
old = "  \"capability_candidates\": [\"CAP_DAC_READ_SEARCH\","
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "  \"capability_candidates\": [\"CAP_CHOWN\", \"CAP_DAC_READ_SEARCH\","))
PYX' \
  'measured not required'

# v0.2 P5b-0 (AUTH-023): 66 and 67 each have one meaning in every run mode.
inject "P5 lock contention falls back to the engine-error code" \
  'python3 tests/test_stateroot.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/cli.py"); s = p.read_text()
old = "        return RUN_IN_PROGRESS\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        return USAGE_OR_ENGINE\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 an unsuitable user store falls back to the engine-error code" \
  'python3 tests/test_stateroot.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/cli.py"); s = p.read_text()
old = "        suitable, reason = stateroot.storage_suitability(existing)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "        if not suitable:\n            return USAGE_OR_ENGINE\n", 1))
PYX' \
  'FAILED|Error'

# v0.2 P5b-1 (AUTH-022, AUTH-027): the store is validated, never repaired or created at
# runtime; promotion takes only what the engine may produce.
inject "P5 the launcher accepts a state root of the wrong owner or mode" \
  'python3 tests/test_launcher_store.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/store.py"); s = p.read_text()
old = "    if (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != mode:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the launcher accepts a missing state root" \
  'python3 tests/test_launcher_store.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/store.py"); s = p.read_text()
old = "    if _conforms(root, True, 0o700, OWNER_UID, OWNER_GID) is None:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if _conforms(root, True, 0o700, OWNER_UID, OWNER_GID) is None and False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 promotion accepts a hard-linked staged file" \
  'python3 tests/test_launcher_store.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/store.py"); s = p.read_text()
old = "        if st.st_nlink != 1:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 promotion accepts an undeclared staged entry" \
  'python3 tests/test_launcher_store.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/store.py"); s = p.read_text()
old = "            raise PromotionRefused(\"undeclared staged entry %s\" % name)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            pass\n", 1))
PYX' \
  'FAILED|Error'

# v0.2 P5b-2 (AUTH-020): the engine proves its reduction; its command is constant.
inject "P5 the engine ignores a non-empty bounding set" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/fullaudit.py"); s = p.read_text()
old = "CAPABILITY_SETS = (\"CapInh\", \"CapPrm\", \"CapEff\", \"CapBnd\", \"CapAmb\")\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "CAPABILITY_SETS = (\"CapInh\", \"CapPrm\", \"CapEff\", \"CapAmb\")\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the engine runs without no-new-privileges" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/fullaudit.py"); s = p.read_text()
old = "    if fields.get(\"NoNewPrivs\") != [\"1\"]:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the engine command loses no-new-privileges" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/engine.py"); s = p.read_text()
old = "\"--bounding-set=-all\", \"--no-new-privs\","
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"--bounding-set=-all\",", 1))
PYX' \
  'FAILED|Error'

inject "P5 the engine inherits the launcher environment" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/engine.py"); s = p.read_text()
old = "    return subprocess.Popen(list(ARGV), cwd=staging, env=dict(ENVIRONMENT),"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return subprocess.Popen(list(ARGV), cwd=staging, env=dict(os.environ),", 1))
PYX' \
  'FAILED|Error'

# v0.2 P5b-3 (AUTH-019 to AUTH-027): the Full Audit route.
inject "P5 the outer entry accepts arguments after audit" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "list(argv) != [\"audit\"]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "list(argv)[:1] != [\"audit\"]", 1))
PYX' \
  'FAILED|Error'

inject "P5 the unit creates the state root through StateDirectory" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "    \"ReadWritePaths=-/var/lib/isedraf\",\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    \"StateDirectory=isedraf\",\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the unit bounding set gains CAP_CHOWN" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "CAPABILITY_BOUNDING_SET = \"CAP_DAC_READ_SEARCH"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "CAPABILITY_BOUNDING_SET = \"CAP_CHOWN CAP_DAC_READ_SEARCH", 1))
PYX' \
  'FAILED|Error'

inject "P5 the launcher promotes while an engine process remains" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/unit.py"); s = p.read_text()
old = "                if left:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the launcher promotes the bundle of a failed engine" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/unit.py"); s = p.read_text()
old = "                if code not in (OK, INCOMPLETE):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the launcher honours the development state root under sudo" \
  'python3 tests/test_launcher.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("bin/isedraf"); s = p.read_text()
old = "        echo \"isedraf: ISEDRAF_STATE_ROOT is refused under sudo or root (PRIV-004).\" >&2\n        exit 70\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        :\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the staging cleanup inherits the launcher environment" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/engine.py"); s = p.read_text()
old = "    return subprocess.run(list(CLEAN_ARGV), cwd=staging, env=dict(ENVIRONMENT),"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return subprocess.run(list(CLEAN_ARGV), cwd=staging, env=dict(os.environ),", 1))
PYX' \
  'FAILED|Error'

# v0.2 P5b-4 (AUTH-026, AUTH-027, D-60): the package declares the state root and the account;
# no maintainer script repairs or creates the root.
inject "P5 the deb postinst creates the state root" \
  'python3 scripts/ci/check_packaging.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("packaging/deb/postinst"); s = p.read_text()
old = "exit 0\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "mkdir -m 0700 /var/lib/isedraf\nexit 0\n", 1))
PYX' \
  'mutates files or accounts'

inject "P5 the deb stages the state root as payload again" \
  'python3 scripts/ci/check_packaging.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("packaging/build.sh"); s = p.read_text()
old = "install -D -m 0644 packaging/sysusers/isedraf.conf"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "install -d -m 0700 /var/lib/isedraf-staged-as-payload; " + old, 1).replace("isedraf-staged-as-payload", "isedraf", 1))
PYX' \
  'stages /var/lib/isedraf as payload'

inject "AUTH-027 the deb postinst guard forgets dangling symlinks" \
  'python3 scripts/ci/check_packaging.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("packaging/deb/postinst"); s = p.read_text()
old = " && [ ! -L /var/lib/isedraf ]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'mutates files or accounts|exactly once'

# D-124 (AUTH-027 refined 2026-10-08): the RPM declares the root %ghost and creates it only
# when nothing exists at the path; it never repairs an existing object.
inject "AUTH-027 the rpm %post repairs an existing state root" \
  'python3 scripts/ci/check_packaging.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("packaging/rpm/isedraf.spec.in"); s = p.read_text()
old = "%ghost %dir %attr(0700,root,root) /var/lib/isedraf\n"
assert old in s, "mutation anchor miss"
s = s.replace("%files\n", "chmod 0700 /var/lib/isedraf || :\n\n%files\n", 1)
p.write_text(s)
PYX' \
  'mutates files or accounts'

inject "AUTH-027 the rpm guard forgets dangling symlinks" \
  'python3 scripts/ci/check_packaging.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("packaging/rpm/isedraf.spec.in"); s = p.read_text()
old = " && [ ! -L /var/lib/isedraf ]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'mutates files or accounts|exactly once'

inject "AUTH-027 the rpm declares the state root as payload again" \
  'python3 scripts/ci/check_packaging.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("packaging/rpm/isedraf.spec.in"); s = p.read_text()
old = "%ghost %dir %attr(0700,root,root) /var/lib/isedraf\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "%dir %attr(0700,root,root) /var/lib/isedraf\n", 1))
PYX' \
  'never payload truth|declares /var/lib/isedraf as payload'

# v0.2 P5c (AUTH-017, AUTH-024): read_shadow_v1, the first privileged vertical slice.
inject "P5 the accounts section ignores the supervisor channel" \
  'python3 tests/test_shadow_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
old = "    results[SHADOW] = (acquire_supervised(channel) if channel is not None\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    results[SHADOW] = (acquire_supervised(channel) if False\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 a supervisor-acquired source loses its operation_id" \
  'python3 tests/test_shadow_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
old = "                            operation_id=r.get(\"operation_id\"))"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                            operation_id=None)", 1))
PYX' \
  'FAILED|Error'

inject "P5 a refused operation is reported as an unreadable file" \
  'python3 tests/test_shadow_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/accounts/acquire.py"); s = p.read_text()
old = "        if outcome == coverage.NOT_SUPPORTED:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the evidence-limits entry ignores the record authority" \
  'python3 tests/test_shadow_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/coverage.py"); s = p.read_text()
old = "    mode = record.get(\"acquisition_mode\", acquisition_mode)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    mode = acquisition_mode\n", 1))
PYX' \
  'FAILED|Error'

inject "P5 the engine stops handing its channel to the collectors" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/fullaudit.py"); s = p.read_text()
old = "    sections, run_status = audit.collect(\"/\", channel=channel, sandboxed=True)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    sections, run_status = audit.collect(\"/\", sandboxed=True)\n", 1))
PYX' \
  'FAILED|Error'

# v0.2 P6 fixes (IQ-053, IQ-054): the sandbox is never the host; a failing helper is not silence.
# AUTH-029 (read_sudoers_graph_v1): the frame carries facts only and is decoded strictly; the
# performer never opens a link; the engine alone interprets, from the frame alone.
inject "AUTH-029 the performer opens a symlinked entry" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "    if stat.S_ISLNK(info.st_mode):\n        return frame.item(frame.ENTRY, name, frame.SYMLINK, _lstat_fields(info))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        return frame.item(frame.ENTRY, name, frame.SYMLINK, _lstat_fields(info))\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-029 the frame lets a non-read item carry content" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/frame.py"); s = p.read_text()
old = "    if content and outcome != READ_OK:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-029 the decoder tolerates trailing bytes" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/frame.py"); s = p.read_text()
old = "    if at != len(data):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-029 the frame admits a collection status as an acquisition outcome" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/frame.py"); s = p.read_text()
old = "                        TRUNCATED, IO_ERROR)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                        TRUNCATED, IO_ERROR, \"COLLECTED\")\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-029 the Full Audit engine reads sudoers itself" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = "    if channel is not None:\n        return _collect_supervised(channel)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        return _collect_supervised(channel)\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-029 an include outside the surface is reported absent" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = "            return []\n        return [target]\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            return []\n        return []\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-029 a listing the supervisor could not make reads as empty" \
  'python3 tests/test_sudoers_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = "        if outcome != frame.READ_OK:\n            # IQ-046 (1): a listing the supervisor"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if outcome != frame.READ_OK and False:\n            # IQ-046 (1): a listing the supervisor", 1))
PYX' \
  'FAILED|Error'

# Report truth F1-F5 (2026-10-10): what the Full Audit report says.
inject "F1 the privilege line shows the store class again" \
  'python3 tests/test_report_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/views.py"); s = p.read_text()
old = "    level = (\"FULL_AUDIT\" if ident.get(\"run_mode\") == \"FULL_AUDIT\"\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    level = (ident.get(\"state_root_class\") if ident.get(\"run_mode\") == \"FULL_AUDIT\"\n", 1))
PYX' \
  'FAILED|Error'

inject "F2 the Markdown report drops the SSH dimensions" \
  'python3 tests/test_report_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/layout.py"); s = p.read_text()
old = "            for label, status, detail in s.get(\"dimensions\") or []:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            for label, status, detail in []:\n", 1))
PYX' \
  'FAILED|Error'

inject "F3 the dimensions share one status" \
  'python3 tests/test_report_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/sections.py"); s = p.read_text()
old = "    return [(\"Declared configuration\", d_status, d_detail),\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    d_status = r_status\n    return [(\"Declared configuration\", d_status, d_detail),\n", 1))
PYX' \
  'FAILED|Error'

inject "F4 the authority summary assumes CURRENT_IDENTITY" \
  'python3 tests/test_report_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "        elif mode == \"CURRENT_IDENTITY\":\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        elif True:\n", 1))
PYX' \
  'FAILED|Error'

inject "F5 the authorized-keys limit is not stated" \
  'python3 tests/test_report_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "                        + ([FULL_AUDIT_KEYS_LIMITATION]\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                        + ([]\n", 1))
PYX' \
  'FAILED|Error'

# D-83 (2026-10-10): governance files change only with the owner's manifest.
inject "D-83 a governance file changes without the manifest" \
  'python3 scripts/ci/check_governance.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/runtime-imports.allow"); s = p.read_text()
old = "argparse\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "argparse\nsocket\n", 1))
PYX' \
  'changed without an owner update of the manifest'

# D-83, IQ-069 (2026-10-12): a release export may omit CLAUDE.md, and only a release export.
# The engineering cases need CLAUDE.md to exist; the export cases need the export marker.
NEXT_REQUIRES=CLAUDE.md
inject "D-83 CLAUDE.md is deleted from an engineering tree" \
  'python3 scripts/ci/check_governance.py' \
  'rm -f CLAUDE.md' \
  'CLAUDE.md is listed but missing'

NEXT_REQUIRES=CLAUDE.md
inject "D-83 an export marker is honoured in an engineering tree" \
  'python3 scripts/ci/check_governance.py' \
  'python3 - <<PYX
import hashlib, pathlib
rels = ("docs/development/GOVERNANCE_MANIFEST.sha256", "scripts/ci/release_surface.txt")
pathlib.Path("docs/development/PUBLIC_EXPORT.sha256").write_text("".join(
    "%s  %s\n" % (hashlib.sha256(pathlib.Path(r).read_bytes()).hexdigest(), r) for r in rels))
pathlib.Path("CLAUDE.md").unlink()
PYX' \
  'valid only in a release export, never in the engineering repository'

NEXT_REQUIRES=docs/development/PUBLIC_EXPORT.sha256
inject "D-83 a release export marker no longer binds the manifest" \
  'python3 scripts/ci/check_governance.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/development/PUBLIC_EXPORT.sha256"); s = p.read_text()
p.write_text(("0" if s[0] != "0" else "1") + s[1:])
PYX' \
  'does not bind this tree'

NEXT_REQUIRES=docs/development/PUBLIC_EXPORT.sha256
inject "D-83 a release export omits a governance file it publishes" \
  'python3 scripts/ci/check_governance.py' \
  'rm -f lib/isedraf/exitcodes.json' \
  'lib/isedraf/exitcodes.json is listed but missing'

# D-83, IQ-069: the gate's own export rule cannot quietly stop checking the release surface.
inject "D-83 the export context stops requiring the excluded paths to be absent" \
  'python3 scripts/ci/check_governance.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("scripts/ci/check_governance.py"); s = p.read_text()
old = "        if (root / rel).exists() or (root / rel).is_symlink():\n            problems.append"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n            problems.append", 1))
PYX' \
  'governance self-test: case'

# OUT-001 (2026-10-10): exit codes have one source.
inject "OUT-001 a constant drifts from exitcodes.json" \
  'python3 scripts/ci/check_exitcodes.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/exitcodes.py"); s = p.read_text()
old = "STATE_ROOT_UNUSABLE = 67"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "STATE_ROOT_UNUSABLE = 68", 1))
PYX' \
  'is not a reachable code of that name'

# AUTH-032 (2026-10-10): the read-only report route.
inject "AUTH-032 an undeclared snapshot entry is read" \
  'python3 tests/test_report_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "            raise Refused(\"undeclared entry %s in snapshot %s\" % (name, sid))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            continue\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the report reads a store mid-promotion" \
  'python3 tests/test_report_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "        with _ReadOnlyLock(root):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        with open(os.devnull):\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 an unverified store is rendered" \
  'python3 tests/test_report_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "        if problems:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the renderer accepts a name outside the bundle" \
  'python3 tests/test_report_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "match.group(2) not in store.BUNDLE_FILES"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "False", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the verification scope is not stated" \
  'python3 tests/test_report_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "        model_obj[\"identity_evidence\"][\"verification\"][\"scope\"] = scope(earlier)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 report --save is admitted under root" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportforms.py"); s = p.read_text()
old = "(\"report\", \"--html\"): \"html\"}"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "(\"report\", \"--html\"): \"html\", (\"report\", \"--save\"): \"markdown\"}", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the report unit can write the store" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "REPORT_PROPERTIES = tuple(p for p in PROPERTIES if not p.startswith(\"ReadWritePaths=\"))"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "REPORT_PROPERTIES = PROPERTIES", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a framework named by the operator is admitted under root (D-65)" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "reportforms.admitted(argv) is None"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "reportforms.admitted(argv[:2]) is None", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a framework report without a pack is rendered as a plain one (D-65)" \
  'python3 tests/test_report_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "reportunit.NO_REPORT, \"sudo isedraf report\"))\n            return USAGE_OR_ENGINE\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "reportunit.NO_REPORT, \"sudo isedraf report\"))\n", 1))
PYX' \
  'FAILED|Error'

# IQ-063 (2026-10-10): an interrupted Full Audit is never committed afterwards; a committed one
# keeps its snapshot and its code.
inject "IQ-063 systemd-run shares the terminal session" \
  'python3 tests/test_launcher_relay.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "                            start_new_session=True)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                            start_new_session=False)", 1))
PYX' \
  'FAILED|Error'

inject "IQ-063 a committed run is reported as interrupted" \
  'python3 tests/test_launcher_relay.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "    if code in COMMITTED:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-063 a failed stop request is not retried" \
  'python3 tests/test_launcher_relay.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "            if stop(proc):\n                stopped.append(True)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            stop(proc)\n            stopped.append(True)\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-063 a stop just before the commit is ignored" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/unit.py"); s = p.read_text()
old = "                try:\n                    if _stop:\n                        raise _Interrupted()\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                try:\n                    if False:\n                        raise _Interrupted()\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-063 an engine ending mid-response crashes the launcher" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/unit.py"); s = p.read_text()
old = "    except OSError:\n        pass        # the engine ended mid-exchange"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    except ZeroDivisionError:\n        pass        # the engine ended mid-exchange", 1))
PYX' \
  'FAILED|Error'

inject "IQ-063 a late stop can still kill an exiting run" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/unit.py"); s = p.read_text()
old = "    signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)\n    return code"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return code", 1))
PYX' \
  'FAILED|Error'

inject "IQ-063 the unit stops with a clean-exit signal" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "    \"KillSignal=SIGUSR2\",\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

# GOV-002 test inclusion (2026-10-10): a test file run by nothing in make check is caught.
inject "GOV-002 a test file is dropped from check-tests" \
  'python3 scripts/ci/check_test_inclusion.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("Makefile"); s = p.read_text()
old = "python3 tests/test_mounts_adversarial.py"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "true", 1))
PYX' \
  'test_mounts_adversarial.py is run by nothing'

# AUTH-031 (resolve_sshd_effective_config_v1): the global effective configuration only, fail
# closed, raw bytes kept, repeated-directive order kept (IQ-064), Match never claimed resolved.
inject "AUTH-031 exit 0 with empty stdout is accepted" \
  'python3 tests/test_sshd_effective.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "            if not data:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-031 an unparseable line is tolerated" \
  'python3 tests/test_sshd_effective.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "            elif bad_line is not None:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            elif False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-031 repeated-directive order is dropped" \
  'python3 tests/test_sshd_effective.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "\"occurrence\": seen.get(keyword, 0)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"occurrence\": 0", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-031 the connection context is claimed resolved" \
  'python3 tests/test_sshd_effective.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "\"connection_context\": {\"status\": result.NOT_TESTED,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"connection_context\": {\"status\": result.COLLECTED,", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-031 the raw stdout is not kept byte-for-byte" \
  'python3 tests/test_sshd_effective.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "base64.b64encode(data)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "base64.b64encode(data.strip())", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-031 the report stops saying Match is not resolved" \
  'python3 tests/test_sshd_effective.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/report/sections.py"); s = p.read_text()
old = "\"hostname\": _hostname, \"ssh\": _ssh, \"time\": _time,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"hostname\": _hostname, \"time\": _time,", 1))
PYX' \
  'FAILED|Error'

# AUTH-030 (read_sshd_declared_config_v1): the fixed surface from the frame; everything outside it
# read by the engine as itself and labelled so; never a discovered path to the supervisor.
inject "AUTH-030 an include outside the surface is not read by the engine" \
  'python3 tests/test_sshd_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "            self.own.add(path)\n            return hostio.read_file_lossless(path)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            self.own.add(path)\n            return hostio.Outcome(ok=False, reason=\"SOURCE_UNREADABLE\", source=path, detail=coverage.IO_ERROR)\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-030 an engine-read source is labelled with the operation" \
  'python3 tests/test_sshd_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "        supervised = surface is not None and node[\"path\"] not in surface.own\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        supervised = surface is not None\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-030 the Full Audit engine reads /etc/ssh itself" \
  'python3 tests/test_sshd_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "    if channel is not None:\n        return _with_effective(_collect_supervised(channel), _resolve_effective(channel))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        return _with_effective(_collect_supervised(channel), _resolve_effective(channel))\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-030 the drop-in glob stops filtering names" \
  'python3 tests/test_sshd_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "                if fnmatch.fnmatchcase(n, name)]\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                if True]\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-030 a drop-in directory the supervisor could not list reads as empty" \
  'python3 tests/test_sshd_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "        if self.listing != frame.READ_OK:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-030 a symlinked drop-in is no longer recorded as not followed" \
  'python3 tests/test_sshd_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/ssh/acquire.py"); s = p.read_text()
old = "        if outcome == frame.SYMLINK and path not in self.unfollowed:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

# IQ-058: `@include` and `@includedir` are directives, never malformed policy records.
inject "IQ-058 the sudo parser counts an @includedir directive as a malformed record again" \
  'python3 tests/test_sudo_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/sources.py"); s = p.read_text()
old = "        if stripped.startswith(\"#\") or _AT_DIRECTIVE.match(stripped):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if stripped.startswith(\"#\"):\n", 1))
PYX' \
  'FAILED|Error'

# IQ-057 (AUTH-029): a symlink in a fixture's sudoers.d is observed, never dereferenced.
inject "IQ-057 a fixture sudoers.d symlink is dereferenced again" \
  'python3 tests/test_sudo.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = "            if entry.get(\"is_symlink\") and not self._live():\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n", 1))
PYX' \
  'FAILED|Error'

# IQ-055 (owner ruling A): in Full Audit the host table is PID 1's, read by the engine with no
# capability; the sandbox's own table is never read; space only where the device matches.
inject "IQ-055 Full Audit reads the sandbox's own mount table as host mounts" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/mounts/acquire.py"); s = p.read_text()
old = "    return hostpath.under(root, HOST_MOUNTINFO if sandboxed else MOUNTINFO)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return hostpath.under(root, MOUNTINFO)\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-055 Full Audit storage reads the sandbox's own mounts table" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "        mounts = reads.lines(os.path.join(root, \"proc/1/mounts\"))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        mounts = reads.lines(os.path.join(root, \"proc/self/mounts\"))\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-055 an unreadable host table is reported as no filesystems" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "        if not (mounts.ok and info.ok):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-055 space is measured because the path matches, not the device" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "        if os.fstat(fd).st_dev != device:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "IQ-055 mounts and mountinfo that disagree still lend a device" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "    if [(textbytes.words(line, blanks=\" \") + [None, None])[1] for line in mounts] != points:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P6 a failing optional helper leaves time silently collected" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "        if not tracking.ok:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P6 Full Audit executes a helper whose domain transition NNP forbids" \
  'python3 tests/test_full_audit_truth.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "            _label_type(selinux_label(chronyc)) in NNP_TRANSITION_LABELS:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            _label_type(selinux_label(chronyc)) in NNP_TRANSITION_LABELS and False:\n", 1))
PYX' \
  'FAILED|Error'

inject "P6 the Full Audit engine stops telling collectors they are sandboxed" \
  'python3 tests/test_reduction.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/fullaudit.py"); s = p.read_text()
old = "channel=channel, sandboxed=True)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "channel=channel, sandboxed=False)", 1))
PYX' \
  'FAILED|Error'

# D-124 (AUTH-028): the frozen Full Audit bounding set is exactly the REQUIRED set; a
# candidate is not enough to enter it.
inject "AUTH-028 the launcher bounding set gains a candidate that is not required" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "CAPABILITY_BOUNDING_SET = \"CAP_DAC_READ_SEARCH CAP_SETGID CAP_SETPCAP CAP_SETUID\"\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "CAPABILITY_BOUNDING_SET = \"CAP_DAC_READ_SEARCH CAP_SETGID CAP_SETPCAP CAP_SETUID CAP_SYS_PTRACE\"\n", 1))
PYX' \
  'not exactly the REQUIRED'

inject "AUTH-028 the REQUIRED set drifts from the measured route" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("docs/architecture/FULL_AUDIT_AUTHORITY_MODEL.md"); s = p.read_text()
old = "  \"capability_required\": [\"CAP_DAC_READ_SEARCH\", \"CAP_SETGID\", \"CAP_SETPCAP\", \"CAP_SETUID\"],"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "  \"capability_required\": [\"CAP_DAC_READ_SEARCH\", \"CAP_SETGID\", \"CAP_SETUID\"],", 1))
PYX' \
  'not the measured route|not exactly the REQUIRED'

inject "IQ-043 a collected audit section loses its registry entry" \
  'python3 scripts/docs/current_state.py check' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/project_status.json"); d = json.loads(p.read_text())
del d["capabilities"]["users_groups"]
p.write_text(json.dumps(d, indent=2) + "\n")
PYX' \
  'audit section accounts has 0|generation REFUSED'

inject "IQ-043 a reachable capability is marked PLANNED again" \
  'python3 scripts/docs/current_state.py check' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/project_status.json"); d = json.loads(p.read_text())
d["capabilities"]["sudo_privilege"]["status"] = "PLANNED"
d["capabilities"]["sudo_privilege"]["evidence"] = None
p.write_text(json.dumps(d, indent=2) + "\n")
PYX' \
  'a reachable capability is IMPLEMENTED|generation REFUSED'

inject "IQ-043 a zombie registry entry names a surface that does not exist" \
  'python3 scripts/docs/current_state.py check' \
  'python3 - <<PYX
import json, pathlib
p = pathlib.Path("scripts/ci/project_status.json"); d = json.loads(p.read_text())
d["capabilities"]["firewall_audit"] = {"status": "IMPLEMENTED", "evidence": "lib/isedraf/audit.py",
    "reachable_from": ["firewall"], "audit_section": "firewall", "authority": "CURRENT_IDENTITY",
    "full_audit_gain": "NONE"}
p.write_text(json.dumps(d, indent=2) + "\n")
PYX' \
  'does not expose|does not exist|generation REFUSED'

inject "AK IQ-046 an unread sshd_config is said to carry no declaration again" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "        if unseen:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n"))
PYX' \
  'FAILED|Error'

inject "PAM IQ-046 a failed pam.d listing leaves no coverage entry again" \
  'python3 tests/test_pam.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/pam/acquire.py"); s = p.read_text()
old = "    _coverage.extend(_listing_coverage(directory, listing))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, ""))
PYX' \
  'FAILED|Error'

inject "INVENTORY IQ-046 an unmeasurable mount is skipped silently again" \
  'python3 tests/test_inventory.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "                reads.unmeasured(target, exc)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                pass\n"))
PYX' \
  'FAILED|Error'

inject "INVENTORY IQ-046 a refusal is guessed as an I/O error again" \
  'python3 tests/test_inventory.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "        if self.denied and kw.get(\"access_outcome\") is None:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n"))
PYX' \
  'FAILED|Error'

inject "INVENTORY IQ-054 a failing chronyc leaves time silently collected again" \
  'python3 tests/test_time_helper.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "        if not tracking.ok:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "LOGINPOLICY IQ-046 an unlistable fragment directory is dropped silently again" \
  'python3 tests/test_loginpolicy.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/loginpolicy/acquire.py"); s = p.read_text()
old = "    if listing.status != result.COLLECTED:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n"))
PYX' \
  'FAILED|Error'

inject "SUDO IQ-046 an unlistable includedir reads as an empty one again" \
  'python3 tests/test_sudo.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/sudo/acquire.py"); s = p.read_text()
old = "        if listing.status != result.COLLECTED and bounded.ROOT_MISSING not in events:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n"))
PYX' \
  'FAILED|Error'

inject "AK IQ-044 a denied lstat is recorded as an absent file again" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "        if (examined.reason or \"\").startswith(\"SOURCE_ABSENT:\"):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if True:\n"))
PYX' \
  'FAILED|Error'

inject "AK an unknown token is guessed away instead of stopping the candidate" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "        else:\n            unexpanded = \"%\" + token\n            break\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        else:\n            out.append(account.get(\"name\") or \"\")\n"))
PYX' \
  'FAILED|Error'

inject "AK a key comment is retained in the evidence" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/sources.py"); s = p.read_text()
old = "    record[\"comment_present\"] = bool(comment and comment.strip())\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "    record[\"comment\"] = comment\n"))
PYX' \
  'FAILED|Error'

inject "AK an option value is retained without a retention decision" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/sources.py"); s = p.read_text()
old = "            entry[\"value\"] = value if decision == RETAIN_VALUE else None\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            entry[\"value\"] = value\n"))
PYX' \
  'FAILED|Error'

inject "AK a declared candidate escapes the collection root" \
  'python3 tests/test_authorizedkeys.py' \
  'sed -i "s|        candidate\[.path.\] = hostpath.under(root, expanded)|        candidate[chr(112)+chr(97)+chr(116)+chr(104)] = expanded|" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

# AK. Found by the independent adversarial pass, not by the lane that wrote the code.
# hostpath is lexical and cannot see a home that IS a symlink out of the collection root:
# the path is contained and open() reads the collector's own machine.
# AK / IQ-014. The owner ruling permits a Match-scoped candidate to be READ and forbids
# it from becoming effective. These two mutations are the promotion it forbids: one turns
# a conditional candidate into an unconditional one, the other lets a run where every
# file happened to be readable answer a question R1.5 never asks.
inject "AK a conditional candidate is promoted to unconditional" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = ("        \"applicability\": (model.UNRESOLVED_MATCH_SCOPED\n"
       "                          if declaration.get(\"scope\") == \"MATCH\"\n"
       "                          else model.UNCONDITIONAL),\n")
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        \"applicability\": model.UNCONDITIONAL,\n"))
PYX' \
  'FAILED|Error'

inject "AK complete candidate acquisition is reported as a known effective source set" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "        \"effective_source_universe\": model.EFFECTIVE_NOT_EVALUATED,\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        \"effective_source_universe\": model.UNIVERSE_COMPLETE,\n"))
PYX' \
  'FAILED|Error'

inject "AK the effectiveness axis is dropped from the evidence entirely" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'sed -i "/record\[.effective_source.\] = model.EFFECTIVE_NOT_EVALUATED/d" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

inject "AK a key record loses the applicability that conditions it" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'sed -i "s|        record\[.declaration_applicability.\] = candidate\[.applicability.\]|        record[chr(100)+\"eclaration_applicability\"] = model.UNCONDITIONAL|" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

inject "AK the containment check refuses everything at the production root" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "    return hostpath.contains(hostio.resolved(root), hostio.resolved(path))\n"
assert old in s, "mutation anchor miss"
new = ("    _b = os.path.realpath(root)\n"
       "    return os.path.realpath(path).startswith(_b + os.sep)\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "AK a symlinked home escapes the collection root at open() time" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "    return hostpath.contains(hostio.resolved(root), hostio.resolved(path))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return True\n"))
PYX' \
  'FAILED|outside the collection root|leaked'

inject "AK the upstream reason is absorbed instead of carried" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'sed -i "s|\"upstream_reason\": getattr(ssh_evidence, \"reason\", None)|\"upstream_reason\": None|" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

inject "AK a declared type the blob contradicts is reported as OK" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/sources.py"); s = p.read_text()
old = "        else model.PARSE_OK if blob_type == key_type\n        else model.PARSE_KEY_TYPE_MISMATCH)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        else model.PARSE_OK)\n"))
PYX' \
  'FAILED|Error'

inject "AK an undecodable home is repaired instead of used exactly" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "    return {\"host\": host, \"rooted\": hostpath.under(root, host)}\n"
assert old in s, "mutation anchor miss"
new = ("    host = host.encode(\"utf-8\", \"surrogateescape\").decode(\"utf-8\", \"replace\")\n"
       "    return {\"host\": host, \"rooted\": hostpath.under(root, host)}\n")
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

inject "AK the candidate loses the scope that conditions it" \
  'python3 tests/test_authorizedkeys_adversarial.py' \
  'sed -i "s|        \"scope\": declaration.get(\"scope\"),|        \"scope\": None,|" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

inject "AK the lane grows a second passwd acquisition path" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/acquire.py"); s = p.read_text()
old = "from . import model, sources\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "from ..accounts import sources as _passwd  # /etc/passwd\n"))
PYX' \
  'FAILED|Error'

inject "AK a comma inside a quoted option value splits it into two options" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/sources.py"); s = p.read_text()
old = "        if character == \",\" and not quoted:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if character == \",\":\n"))
PYX' \
  'FAILED|Error'

inject "AK the key fingerprint stops matching what ssh-keygen prints" \
  'python3 tests/test_authorizedkeys.py' \
  'sed -i "s|    digest = hashlib.sha256(blob).digest()|    digest = hashlib.sha256(blob + b\"x\").digest()|" lib/isedraf/authorizedkeys/sources.py' \
  'FAILED|Error'

inject "AK a glob that matched nothing is reported as a missing file" \
  'python3 tests/test_authorizedkeys.py' \
  'sed -i "s|        candidate\[.observation.\] = model.GLOB_NO_MATCH$|        candidate[chr(111)+chr(98)+chr(115)+chr(101)+chr(114)+chr(118)+chr(97)+chr(116)+chr(105)+chr(111)+chr(110)] = model.FILE_ABSENT|" lib/isedraf/authorizedkeys/acquire.py' \
  'FAILED|Error'

inject "AK a malformed line is dropped instead of recorded" \
  'python3 tests/test_authorizedkeys.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/authorizedkeys/sources.py"); s = p.read_text()
old = "        if record[\"parse_status\"] != model.PARSE_OK:\n            malformed += 1\n        records.append(record)\n"
assert old in s, "mutation anchor miss"
new = "        if record[\"parse_status\"] != model.PARSE_OK:\n            malformed += 1\n            continue\n        records.append(record)\n"
p.write_text(s.replace(old, new))
PYX' \
  'FAILED|Error'

# GOV-001. layer_of() returned "external" for anything unlisted and rule 1 skipped it, so
# the four Batch 2 domain lanes were exempt from the layering rule for a whole batch and
# nothing said so. An unlisted module must be refused, not excused.
inject "GOV-001 a production module belongs to no layer" \
  'python3 scripts/ci/check_architecture.py' \
  'mkdir -p lib/isedraf/unplaced && printf "VALUE = 1\n" > lib/isedraf/unplaced/thing.py && git add -A' \
  'belongs to no layer'

# IQ-011. The previous sample described a retired storage schema for three versions and
# nothing noticed, because no gate compared a published document against the evidence it
# came from. These two prove the sample cannot drift from its evidence in either
# direction: the document edited by hand, and the evidence changed underneath it.
inject "IQ-011 the published sample drifts from the evidence it is generated from" \
  'python3 scripts/docs/sample_report.py check' \
  'sed -i "s/| Kernel subsystem |/| Class |/" docs/reference/samples/SAMPLE_REPORT.md' \
  'SAMPLE_REPORT.md|does not match the committed evidence'

inject "IQ-011 the committed evidence changes without the sample being regenerated" \
  'python3 scripts/docs/sample_report.py check' \
  'python3 - <<PYX
import json
p = "docs/reference/samples/evidence/collected_inventory.json"
d = json.load(open(p))
d["subdomains"]["storage"]["data"]["devices"][0]["queue_rotational"] = False
json.dump(d, open(p, "w"))
PYX' \
  'SAMPLE_REPORT|does not match the committed evidence'

# GOV-001. The coverage gate used to verify only what was DECLARED, so an undeclared
# gate passed by not being mentioned. These two prove it now reconciles the declaration
# against the directory in both directions.
inject "GOV-001 a gate script is added that nothing declares or runs" \
  'python3 scripts/ci/check_gate_coverage.py' \
  'printf "import sys\nsys.exit(0)\n" > scripts/ci/check_orphan_example.py && git add -A' \
  'does not account for|gate coverage FAILED'

inject "GOV-001 a declared gate script is deleted from the tree" \
  'python3 scripts/ci/check_gate_coverage.py' \
  'git rm -q --cached scripts/ci/check_sbom.py && rm -f scripts/ci/check_sbom.py' \
  'does not exist|gate coverage FAILED'

# D-114 / STORAGE-SEMANTICS-001. The retired storage vocabulary survived in a published
# sample report for three schema versions, because every gate read the source and none
# read the documentation. These three prove the gate now reads the whole surface: a
# device record carrying the retired value, a device table whose column hides the source,
# and the retired enum constant returning to the engine.
inject "D-114 a published document reports a storage device type of ROTATIONAL" \
  'python3 scripts/ci/check_storage_vocabulary.py' \
  'printf "%s\n" "{\"name\": \"sda\", \"type\": \"ROTATIONAL\"}" > docs/reference/PLATFORM_COMPATIBILITY.md' \
  'retired value|storage vocabulary gate FAILED'

inject "D-114 a storage table column says Class instead of naming its kernel source" \
  'python3 scripts/ci/check_storage_vocabulary.py' \
  'printf "%s\n%s\n" "| Device | Size | Class | Model |" "|---|---|---|---|" > docs/reference/PLATFORM_COMPATIBILITY.md' \
  'Class/Type column|storage vocabulary gate FAILED'

inject "D-114 the retired DEVICE_SOLID_STATE constant returns to the engine" \
  'python3 scripts/ci/check_storage_vocabulary.py' \
  'printf "%s\n" "DEVICE_SOLID_STATE = \"SOLID_STATE\"" >> lib/isedraf/inventory/collectors.py' \
  'retired storage vocabulary|storage vocabulary gate FAILED'

# D-86. The deb and the rpm are built by two different implementations. Dropping a
# document from one of them must be caught by comparing them, not by anyone remembering.
inject "D-86 the rpm and the deb ship different documentation" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("packaging/rpm/isedraf.spec.in"); s = p.read_text()
old = "install -m 0644 docs/operator/STORAGE_AND_OUTPUTS.md"
assert old in s, "mutation anchor miss"
head, sep, tail = s.partition(old)
p.write_text(head + tail.split("\n", 1)[1].split("\n", 1)[1])
PYX' \
  'ship DIFFERENT documentation'

# IQ-073: the rpm copied the whole lib/isedraf tree and shipped two files the deb did not.
# Going back to the whole-tree copy must be caught by the runtime payload comparison.
inject "IQ-073 the rpm ships runtime files the deb does not" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("packaging/rpm/isedraf.spec.in"); s = p.read_text()
old = "install -D -m 0644 lib/isedraf/catalog/native_controls.json \\\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "cp -a lib/isedraf/. %{buildroot}%{_prefix}/lib/isedraf/\ninstall -D -m 0644 lib/isedraf/catalog/native_controls.json \\\n", 1))
PYX' \
  'ship DIFFERENT runtime files'

# D-129 (owner ruling 2026-11-14): both packages record the commit they were built from, in
# the same file. A deb whose record names no commit must be caught by the payload gate.
inject "D-129 a package does not record its source commit" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'sed -i "s|^install -m 0644 \"\$SOURCE_RECORD\" |: > \"\$SOURCE_RECORD.none\"; install -m 0644 \"\$SOURCE_RECORD.none\" |" packaging/build.sh' \
  'the source record'

# The comparison was by basename until the guides moved into docs/ (0.1.0, 2026-09-29): it
# failed identical payloads, and it could never see a guide installed in the wrong
# directory. It now compares paths relative to the doc directory.
inject "D-86 the rpm installs a guide outside docs/" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; bash scripts/ci/check_package_payload.sh' \
  'sed -i "s|%{_docdir}/isedraf/docs/\$guide.md|%{_docdir}/isedraf/\$guide.md|" packaging/rpm/isedraf.spec.in' \
  'ship DIFFERENT documentation'

# PUBLIC-OPS-001 structured. YAML sat outside the prose scan because prose patterns fire
# on every legitimate `permissions: contents: read`. But YAML carries exactly what the
# rule exists to prevent, so EXACT identifiers are scanned in every file type instead -
# no false positives by construction.
inject "PUBLIC-OPS-001 a private repository identifier appears in a workflow" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\n# mirror of itcmsgr/isedraf-dev\n" >> .github/workflows/governance.yml' \
  'forbidden operational identifier|PUBLIC-OPS-001'

inject "PUBLIC-OPS-001 a private registry path appears in a tracked file" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nSee PROVIDERS_LICENSE for details.\n" >> docs/reference/GLOSSARY.md' \
  'forbidden operational identifier|PUBLIC-OPS-001'

# An exclusion must mean "absent from release artifacts", not "unscanned". Its subject is
# an excluded FILE, so in a public checkout - where those files do not exist - breaking the
# exclusion changes nothing and the injection cannot fire. Declared with next_requires so
# it is a stated SKIP there rather than an unexpected non-firing, which would fail public
# CI for doing exactly the right thing. This breaks
# the EXPORT's reading of the exclusion list while leaving the list itself intact - so
# the paths are still DECLARED excluded and are no longer REMOVED, which is the failure
# mode an exclusion list actually has.
next_requires "CLAUDE.md"
inject "PUBLIC-OPS-001 an excluded path is declared but no longer removed" \
  'bash scripts/ci/release_export.sh >/dev/null 2>&1; python3 scripts/ci/check_privacy.py --scope release' \
  'sed -i "s|sed -n .s/\^\!//p.|sed -n /__NEVER__/p|" scripts/ci/release_export.sh' \
  'excluded from the release surface|present in the export|privacy gate FAILED'

# PUBLIC-OPS-001. The public repository published an unresolved finding about its own
# private engineering environment: a vendor name, an App id with permissions, the private
# repository's attack surface and the remediation steps. Found at 0 views and 0 clones.
inject "PUBLIC-OPS-001 a public document names a private-repository weakness" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nThe private engineering repository allows force-push to main.\n" >> docs/reference/GLOSSARY.md' \
  'protection weakness|PUBLIC-OPS-001'

inject "PUBLIC-OPS-001 a public document exposes private-repository integration scope" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nAn external service has access to the private engineering repository.\n" >> docs/reference/GLOSSARY.md' \
  'access or integration scope|PUBLIC-OPS-001'

inject "PUBLIC-OPS-001 an external App identifier and its permissions are published" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nThe app id 46505 requests contents: read on every repository.\n" >> docs/reference/GLOSSARY.md' \
  'App identifier or permission detail|PUBLIC-OPS-001'

inject "PUBLIC-OPS-001 remediation instructions for an integration are published" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nGo to Settings -> Applications, then Installed GitHub Apps, to fix this.\n" >> docs/reference/GLOSSARY.md' \
  'remediation instructions|PUBLIC-OPS-001'

# D-90. The blocking privacy scope must cover everything the source tarball ships, which
# is every tracked file. Removing a tree from the surface list must fail, not silently
# shrink the scope that blocks - that is how scripts/ and tests/ went unguarded.
inject "D-90 a shipped tree is dropped from the blocking privacy surface" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'sed -i "/^scripts\/\*\*$/d" scripts/ci/release_surface.txt' \
  'UNCOVERED|privacy gate FAILED'

# D-86/GOV-002. An SBOM is a claim about bytes. These injections mutate the GENERATOR,
# not the document, so what is proven falsifiable is the pipeline a release actually runs.
# The rpm case is the sharp one: rpm's own recorded per-file digests are a second,
# independent account of the same package, so the gate is not grading its own homework.
inject "D-86 the SBOM omits a file that is in the package" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; python3 scripts/ci/check_sbom.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/generate_sbom.py"); s = p.read_text()
old = "            if not path.is_file():"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if not path.is_file() or path.name == \"cli.py\":", 1))
PYX' \
  'does not list it|SBOM accuracy gate FAILED'

inject "D-86 the SBOM binds to a digest that is not the artifact" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; python3 scripts/ci/check_sbom.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/generate_sbom.py"); s = p.read_text()
old = "    artifact_digest = sha256_file(artifact)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    artifact_digest = \"0\" * 64", 1))
PYX' \
  'states artifact sha256|SBOM accuracy gate FAILED'

inject "D-86 the SBOM presents the interpreter as bundled rather than external" \
  'git add -A >/dev/null 2>&1; git -c user.name=falsifiable -c user.email=falsifiable@invalid commit -qm mutation >/dev/null 2>&1; bash packaging/build.sh 2>&1; python3 scripts/ci/check_sbom.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/generate_sbom.py"); s = p.read_text()
old = "            \"filesAnalyzed\": False,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            \"filesAnalyzed\": True,", 1))
PYX' \
  'as if this package contained it|SBOM accuracy gate FAILED'

# D-89. The status page drifted until it said no product code existed while three
# commands worked. Two injections: a claim with no evidence behind it, and a page that
# stopped matching its own registry.
inject "D-89 the status registry claims a capability whose evidence is absent" \
  'python3 scripts/docs/current_state.py check' \
  'python3 - <<'"'"'PYX'"'"'
import json, pathlib
p = pathlib.Path("scripts/ci/project_status.json"); d = json.loads(p.read_text())
d["capabilities"]["report_pdf"] = {"status": "IMPLEMENTED", "evidence": "lib/isedraf/report/pdf.py"}
p.write_text(json.dumps(d, indent=2) + "\n")
PYX' \
  'evidence .* does not exist|generation REFUSED'

inject "D-89 the generated status page is edited by hand" \
  'python3 scripts/docs/current_state.py check' \
  'printf "\n\nISEDRAF is production ready.\n" >> docs/CURRENT_STATE.md' \
  'is stale'

# C-06 / C-01 / D-88. Fourteen gates guarded the evidence and none guarded the prose: the
# README claimed actions were pinned with "no tag exceptions" beside a mutable tag, a
# certification matrix carried two corpus digests, and the status page said no product
# code existed. Four injections, because the four failures look nothing alike.
inject "C-06 competitive framing naming an external project" \
  'python3 scripts/ci/check_docs_truth.py' \
  'printf "\nISEDRAF is a replacement for osquery in this role.\n" >> docs/reference/GLOSSARY.md' \
  'COMPETITIVE_FRAMING'

# G2 (2026-11-21): the two test suites of make check, each proven able to fail.
inject "GOV-002 a production test fails and check-tests still passes" \
  'make check-tests' \
  'sed -i "1i assert False, \"injected test failure\"" tests/test_identity.py' \
  'injected test failure'

inject "NORM-039 the corpus generator fails and the cross-version check still passes" \
  'bash scripts/vectors/crossversion.sh' \
  'sed -i "1i raise SystemExit(3)" scripts/vectors/generate.py' \
  'could not generate the corpus'

inject "G2 a target joins make check without being classified" \
  'python3 scripts/ci/check_gate_coverage.py' \
  'sed -i "s/^check: /check: check-unclassified /" Makefile' \
  'not classified'

# D-130 (2026-11-21): the native criteria catalogue is generated, consistent and formula-free.
inject "D-130 the criteria catalogue is edited by hand" \
  'python3 scripts/ci/check_native_catalog.py' \
  'sed -i "2s/Restricted/Limited/" docs/reference/NATIVE_CRITERIA.csv' \
  'stale or edited by hand'

inject "D-130 a registry text would run as a spreadsheet formula" \
  'python3 scripts/ci/check_native_catalog.py' \
  'sed -i "0,/\"title\": \"/s/\"title\": \"/\"title\": \"=/" lib/isedraf/catalog/native_controls.json' \
  'runs as a formula'

inject "D-130 a criterion is missing from the catalogue" \
  'python3 scripts/ci/check_native_catalog.py' \
  'sed -i "\$d" docs/reference/NATIVE_CRITERIA.csv' \
  'the catalogue lists'

# 2026-11-21 (v0.6 documentation alignment): stale prose under a status that contradicts it.
inject "C-01 an IMPLEMENTED document says nothing is implemented" \
  'python3 scripts/ci/check_docs_truth.py' \
  'printf "\nNothing here is implemented.\n" >> docs/development/CI_INVENTORY.md' \
  'STATUS_CONTRADICTION'

inject "C-01 a record of a published release still says PLANNING" \
  'python3 scripts/ci/check_docs_truth.py' \
  'sed -i "0,/^Status: .*/s//Status: PLANNING/" docs/development/V0_5_RELEASE_ACCEPTANCE.md' \
  'RELEASED_STILL_PLANNING'

# C-01. The .git branch added for worktree support is a new code path, and a new code
# path in a gate is a new way for the gate to stop discriminating. A .git reference that
# genuinely does not exist must still fail, in a clone and in a worktree alike.
inject "C-01 a document names a git path that does not exist" \
  'python3 scripts/ci/check_docs_truth.py' \
  'printf "\nSee \140.git/no-such-thing\140 for details.\n" >> docs/roadmap/ROADMAP.md' \
  'DANGLING_REFERENCE'

inject "C-01 a document names a repository file that does not exist" \
  'python3 scripts/ci/check_docs_truth.py' \
  'printf "\nSee the guide in \`docs/reference/NO_SUCH_GUIDE.md\` for details.\n" >> docs/reference/GLOSSARY.md' \
  'DANGLING_REFERENCE'

inject "D-88 a third-party action is pinned to a mutable tag" \
  'python3 scripts/ci/check_docs_truth.py' \
  'sed -i "s|actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0|actions/setup-python@v5|" .github/workflows/governance.yml' \
  'MUTABLE_ACTION_PIN'

inject "D-88 a document quotes a stale corpus digest as authoritative" \
  'python3 scripts/ci/check_docs_truth.py' \
  'printf "\nThe corpus digest is \`deadbeefdeadbeefdeadbeef\`.\n" >> docs/reference/GLOSSARY.md' \
  'STALE_DIGEST'

# D-90: a pre-publication audit found an SSH fingerprint and a verbatim ssh_config stanza
# inside docs/ after two rounds of grepping had declared the tree clean. The answer to a
# missed leak is a gate, not more grepping.
inject "D-90 an operator identifier reaches the publication surface" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nSee 172.31.255.7 for the internal host.\n" >> docs/reference/GLOSSARY.md  # privacy:planted-fixture' \
  'REAL_OPERATOR_IDENTIFIER'

inject "D-90 a private key path is committed into docs" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'printf "\nKey at ~/.ssh/id_ed25519_release for deploys.\n" >> docs/reference/GLOSSARY.md  # privacy:planted-fixture' \
  'SSH_PRIVATE_KEY_PATH'

# W1-C1 -> D-114. An optical drive reports rotational=0 exactly like an SSD, and
# classifying on that alone put a QEMU DVD-ROM in the first published sample as
# SOLID_STATE. The branch this used to mutate no longer exists: D-114 retired the whole
# classification chain. STORAGE-SEMANTICS-002 says such an injection is REPLACED by one
# protecting the corrected model, not deleted - the concern survives, the mechanism
# changed. The peripheral type is now the evidence, and it must be recorded and scoped.
inject "D-114 the SCSI peripheral type is dropped from the observation" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "                \"scsi_peripheral_type\": peripheral,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "                \"scsi_peripheral_type\": None,", 1))
PYX' \
  'scsi_peripheral_type|FAILED'

inject "D-114 the peripheral type leaks outside the SCSI family" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "            if subsystem == \"scsi\" and scsi_type.ok:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if scsi_type.ok:", 1))
PYX' \
  'leaked into|FAILED'

# W1-C1: the report tells its reader that incomplete observations explain themselves.
inject "SCOPE-022 an incomplete collection carries no reason" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/model.py"); s = p.read_text()
old = "    if requires_reason(status) and not reason:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:"))
PYX' \
  'ValueError not raised|requires a reason'

# W1-C2: the report must never claim the inventory is snapshot-bound. This is the one
# way a presentation layer can quietly manufacture an evidentiary claim.
inject "SNAP-021 report binds inventory to the frozen snapshot hash" \
  'python3 tests/test_report.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "            \"collection_id\": art[\"core\"][\"collection_id\"],"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, old + "\n            \"manifest_hash\": identity.get(\"manifest_hash\"),\n            \"snapshot_id\": identity.get(\"snapshot_id\"),"))
PYX' \
  'manifest_hash|snapshot_id'

# W1-C2: assessment metadata is presentation. If it can reach evidence, the same
# collection rendered for two audiences stops being the same collection.
inject "report assessment metadata leaks into evidence" \
  'python3 tests/test_report.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "    art = inventory_artifact or run_inventory_artifact(inventory, identity)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if assessment:\n        identity[\"prepared_for\"] = assessment.get(\"customer\")\n" + old))
PYX' \
  'identity_evidence|AssertionError'

# W1-C1: the noise test is the acceptance condition for inventory. If a stable fact can
# drift between two immediate collections without the test failing, the whole
# state/observation classification is decorative.
inject "SCOPE-045 an inventory field is left unclassified" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/collectors.py"); s = p.read_text()
old = "    return reads.subdomain(model.COLLECTED, data, method=\"/proc/cpuinfo\","
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    data[\"unclassified_extra\"] = 1\n" + old))
PYX' \
  'unclassified inventory fields'

inject "SCOPE-063 a hardware observation is treated as stable state" \
  'python3 tests/test_inventory.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/inventory/model.py"); s = p.read_text()
old = "    \"time.uptime_seconds\": VOLATILE_OBSERVATION,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    \"time.uptime_seconds\": HARDWARE_OBSERVATION,"))
PYX' \
  'non-volatile inventory fields changed|uptime_seconds'

# D-12: the production floor is worth nothing as a sentence. Two injections - one API
# the grammar cannot see, one syntax the grammar can - because they fail differently.
inject "D-12 production code uses an API newer than the runtime floor" \
  'python3 scripts/ci/check_python_floor.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/verify.py"); s = p.read_text()
old = "\nimport os\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\nimport os\nimport subprocess\n\n\ndef _probe():\n    return subprocess.run([\"true\"], capture_output=True)\n"))
PYX' \
  'capture_output.*requires Python 3.7'

inject "D-12 production code uses syntax newer than the runtime floor" \
  'python3 scripts/ci/check_python_floor.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/identity.py"); s = p.read_text()
old = "def method_object():"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "def _walrus_probe(v):\n    if (n := len(v)) > 0:\n        return n\n    return 0\n\n\ndef method_object():"))
PYX' \
  'syntax is newer than Python 3.6'

inject "D-12 shell syntax error" \
  'make check-shell' \
  'printf "\nif then fi\n" >> scripts/ci/check_paths.sh' \
  'syntax error'

next_requires "docs/architecture/MASTER_INDEX.md"
inject "D-68 frozen artifact modified after manifest" \
  'bash scripts/ci/check_freeze.sh' \
  'mkdir -p docs/architecture/freeze && sha256sum docs/architecture/MASTER_INDEX.md > docs/architecture/freeze/TEST.sha256 && printf "\ndrift\n" >> docs/architecture/MASTER_INDEX.md' \
  'digest mismatch'

# IQ-029: the hook reverted to checking the working tree it was run from. The snapshot is
# still built and then ignored, which is the realistic regression: nothing looks removed.
inject "IQ-029 pre-commit validates the working tree instead of the committed content" \
  'bash scripts/ci/check_precommit_index.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("git-hooks/pre-commit"); t = p.read_text()
p.write_text(t.replace("cd \"$snapdir\" || exit 1", "cd \"$root\" || exit 1"))
PYX' \
  'the hook PASSED and git committed'

# IQ-034 / D-84: an allowlist, not a denylist. Each closure criterion is one injection.
inject "D-84 runtime imports a module that is not on the allowlist" \
  'python3 scripts/ci/check_runtime_imports.py' \
  'printf "\nimport ctypes\n" >> lib/isedraf/ids.py' \
  'not in the D-84 allowlist'

inject "D-84 runtime imports a forbidden network module" \
  'python3 scripts/ci/check_runtime_imports.py' \
  'printf "\nimport socket\n" >> lib/isedraf/ids.py' \
  'imports forbidden module'

inject "D-84 the allowlist permits a forbidden module" \
  'python3 scripts/ci/check_runtime_imports.py' \
  'printf "urllib\n" >> lib/isedraf/runtime-imports.allow' \
  'permits forbidden module'

inject "D-84 runtime import allowlist deleted" \
  'python3 scripts/ci/check_runtime_imports.py' \
  'rm -f lib/isedraf/runtime-imports.allow' \
  'failing closed'

inject "D-84 runtime import allowlist malformed" \
  'python3 scripts/ci/check_runtime_imports.py' \
  'printf "not a module\n" >> lib/isedraf/runtime-imports.allow' \
  'malformed allowlist line'

inject "D-84 dynamic import bypasses the allowlist" \
  'python3 scripts/ci/check_runtime_imports.py' \
  'printf "\n__import__(\"os\")\n" >> lib/isedraf/ids.py' \
  'dynamic import via __import__'

# Z-18: deleting the corpus must fail the gate, not silently disable it.
inject "NORM-039 golden corpus deleted entirely (Z-18)" \
  'bash scripts/vectors/check.sh' \
  'rm -rf test-vectors/w1a/v1' \
  'golden corpus is release-blocking'

inject "NORM-039 golden vector mutated by one byte" \
  'bash scripts/vectors/check.sh' \
  'printf "x" >> test-vectors/w1a/v1/01-valid-machine-id/expected/host-id.txt' \
  'regenerated vectors differ'

# D-115 gave the verifier a SECOND, independent path to a corrupted method object: the
# auxiliary binding recomputes method.canonical's digest from its bytes. Disabling the
# method-literal check alone therefore no longer causes acceptance - the redundancy is
# welcome, and it made this injection stop proving its claim. It now disables BOTH, so
# what is falsified is "the verifier detects a corrupted method object" rather than "this
# one line exists".
inject "Z-14 verifier accepts a corrupted artifact" \
  'bash scripts/vectors/negative_test.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p=pathlib.Path("scripts/vectors/verify.py"); s=p.read_text()
old = "    if meth != METHOD_LITERAL:"
assert old in s, "mutation anchor miss"
s = s.replace(old, "    if False:")
aux = "            unframe_check(D_AUXILIARY, rd(artifact), digest[7:],"
assert aux in s, "auxiliary anchor miss"
s = s.replace(aux, "            pass  # disabled\n            _skip(D_AUXILIARY, rd(artifact), digest[7:],")
p.write_text(s)
PYX' \
  'verifier ACCEPTED'

# ---- corpus certification mutations ---------------------------------------------------
# Each removes the governing behaviour from the reference implementation AND REGENERATES
# the corpus, so every digest, sidecar and envelope in the mutated tree is self-consistent.
# The byte-compare therefore passes and the only thing left that can fail is the semantic
# assertion named in the evidence pattern. A mutation caught by a checksum proves that the
# checksum works; it says nothing about whether the requirement is certified.
inject "NORM-035 canonical serializer replaced by a naive one (Z-02)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "    return _ser(v).encode(\"utf-8\") + b\"\\n\""
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    import json as _j\n"
    "    return _j.dumps(v, ensure_ascii=False, sort_keys=True, separators=(\",\", \":\"),"
    " allow_nan=False).encode(\"utf-8\") + b\"\\n\""))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'NORM-035 requires the escape'

inject "IDENT-003 all-zero identity guard removed (Z-06)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "if t == \"0\" * 32 or t == \"uninitialized\":"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if t == \"uninitialized\":"))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'independent parse says ERROR'

inject "IDENT-004 over-long read guard removed (Z-03)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "if len(raw) > 4096:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:"))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'IDENT-004 selects'

inject "NORM-038 one domain made a prefix of another (Z-10)" \
  'bash scripts/vectors/check.sh' \
  'grep -rl "ISEDRAF:STATE:V1" docs/architecture/SNAPSHOT_BASELINE_DELTA_MODEL.md scripts/vectors/generate.py scripts/vectors/verify.py | xargs sed -i "s|ISEDRAF:STATE:V1|ISEDRAF:HOST-ID|g" && rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'NORM-038 VIOLATED'

inject "NORM-037 set-like field enters W1-A unordered (Z-11)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "    core = {"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    core = {\"aa_unordered_set\": [2, 1],\n", 1))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'NORM-037 TRIGGER'

# ---- Z-08: SNAP-023, the three ways the host_id rule can be broken --------------------
inject "SNAP-023 host_id null on a COLLECTED snapshot (Z-08)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "\"schema_version\": 1, \"host_id\": host_id,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"schema_version\": 1, \"host_id\": None,"))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'COLLECTED with host_id null'

inject "SNAP-023 host_id string on a non-COLLECTED snapshot (Z-08)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "host_id, state_hash = None, None"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "host_id, state_hash = \"sha256:\" + \"b\" * 64, None"))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'SHALL be null for every non-COLLECTED'

inject "SNAP-023 host_id key omitted from manifest_core (Z-08)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "    core_c = canonical_bytes(core)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    core.pop(\"host_id\")\n    core_c = canonical_bytes(core)"))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'manifest_core has no host_id key'

# ---- Z-13: NORM-036-first precedence restored -----------------------------------------
# The mutated parser preserves non-UTF-8 bytes instead of letting IDENT-003 reject them,
# so the malformed machine-id becomes COLLECTED identity state - the exact second
# "conforming" outcome the frozen text used to permit.
inject "NORM-042 generic byte preservation overrides IDENT-003 (Z-13)" \
  'bash scripts/vectors/check.sh' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/vectors/generate.py"); s = p.read_text()
old = "    except UnicodeDecodeError:\n        return None, \"SYNTAX_REJECTED\"\n"
assert old in s, "mutation anchor miss"
new = ("    except UnicodeDecodeError:\n"
       "        import base64 as _b64\n"
       "        return \"__isedraf_encoding:base64:\" + _b64.b64encode(body).decode(\"ascii\"), None\n")
p.write_text(s.replace(old, new))
PYX
rm -rf test-vectors/w1a/v1/*/expected && python3 scripts/vectors/generate.py' \
  'NORM-042 VIOLATED|NORM-042 TRIGGER'

# Z-12. Proves the matrix DECLARATION is load-bearing: delete the 3.9 lane and the
# coverage gate must refuse, rather than the absence being noticed by nobody.
inject "NORM-039 Python 3.9 lane removed from the CI matrix (Z-12)" \
  'python3 scripts/ci/check_gate_coverage.py' \
  "sed -i \"s|\\['3.9', '3.12'\\]|['3.12']|\" .github/workflows/governance.yml" \
  'CI declares no Python 3.9 lane'

# Z-12. And that a lane which boots an interpreter but never runs the vectors is refused.
inject "NORM-039 matrix lane no longer runs the certification command (Z-12)" \
  'python3 scripts/ci/check_gate_coverage.py' \
  'sed -i "s|make check-vectors check-vectors-negative|make help|" .github/workflows/governance.yml' \
  'no CI job both declares a python-version matrix'

inject "D-93 missing Assisted-by trailer" \
  'bash git-hooks/commit-msg /tmp/sd_msg_a' \
  'printf "subject\n\nbody\n" > /tmp/sd_msg_a' \
  'commit-msg: add' \
  external

inject "D-93 AI Co-Authored-By trailer present" \
  'bash git-hooks/commit-msg /tmp/sd_msg_b' \
  'printf "subject\n\nAssisted-by: none\nCo-Authored-By: Claude <x@anthropic.com>\n" > /tmp/sd_msg_b' \
  'remove the AI' \
  external

# DOC-PUBLIC-UX-001. The gate is REPORT-ONLY until DOC-PUBLIC-01, so its discriminating
# power lives in the self-test, which is never report-only. A disabled rule, an enforce
# mode that no longer fails, and a reused rule list that silently disappears must each
# be caught.
inject "DOC-PUBLIC-UX-001 paragraph-length rule disabled" \
  'python3 scripts/docs/public_ux.py --self-test' \
  'sed -i "s/if w > lim\[/if False and w > lim[/" scripts/docs/public_ux.py' \
  'public documentation UX self-test FAILED'

inject "DOC-PUBLIC-UX-001 enforce mode no longer fails on a finding" \
  'python3 scripts/docs/public_ux.py --self-test' \
  'sed -i "s/return 1, out/return 0, out/" scripts/docs/public_ux.py' \
  'enforce mode must exit 1'

inject "DOC-PUBLIC-UX-001 a reused framing term list disappears" \
  'python3 scripts/docs/public_ux.py' \
  'sed -i "s/^FORBIDDEN = /FORBIDDEN_TERMS = /" scripts/docs/doclint.py' \
  'cannot load its rules'


# D-127 (v0.4 slice 1): each injection breaks one guarantee of the DEV baseline slice -
# class first, strict completeness, integrity of every field, order kept, silent method
# change, applicability, CMP-030, no implicit default, exit 5, no implicit replacement.
inject "D-127 a snapshot of a class that is not admitted becomes a baseline" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if store_class not in ADMITTED_CLASSES or core.get(\"state_root\") != store_class:\n        raise ApprovalRefused(BASELINE_CLASS_NOT_ADMITTED"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:\n        raise ApprovalRefused(BASELINE_CLASS_NOT_ADMITTED", 1))
PYX' \
  'FAILED|Error'

inject "D-127 an incomplete required section is approved" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if status != COLLECTED:\n            blocking.append("
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:\n            blocking.append(", 1))
PYX' \
  'FAILED|Error'

inject "D-127 revision fields are trusted once the digest matches" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if artifact_bytes(expected) != raw:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-127 a missing baselines/current is not an integrity failure" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if current is None:\n            raise IntegrityFailure(BASELINE_POINTER_MISSING"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:\n            raise IntegrityFailure(BASELINE_POINTER_MISSING", 1))
PYX' \
  'FAILED|Error'

inject "D-127 the projection sorts entities and hides a reorder" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/projection.py"); s = p.read_text()
old = "for i, item in enumerate(items)]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "for i, item in enumerate(items)]; lists[key].sort(key=canonical.canonical_bytes)", 1))
PYX' \
  'FAILED|Error'

inject "D-127 a method change with identical state is reported as a change" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if b_state == n_state:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if b_state == n_state and not changed:", 1))
PYX' \
  'FAILED|Error'

inject "D-127 another host is compared" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if new_core.get(\"host_id\") != revision[\"host_id\"]:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-127 a section not COLLECTED is compared" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "if b_status != COLLECTED or n_status != COLLECTED:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-127 an unclassified field is silently dropped" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/projection.py"); s = p.read_text()
old = "raise NotProjectable(UNCLASSIFIED_FIELD, \"%s: field %r has no classification\"\n                             % (section, name))"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "continue", 1))
PYX' \
  'FAILED|Error'

inject "D-127 a baseline that does not verify exits 64, not 5" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/cli.py"); s = p.read_text()
old = "err.write(visible(\"isedraf: baseline integrity failure, nothing was written: %s\\n\" % exc))\n        return TOOL_INTEGRITY_FAILURE\n    except stateroot.StateRootError as exc:\n        err.write(visible(\"isedraf: %s\\n\" % exc))\n        return STATE_ROOT_UNUSABLE\n    except Exception as exc:                          # pragma: no cover - engine failure\n        err.write(visible(\"isedraf: engine error: %s\\n\" % exc))\n        return USAGE_OR_ENGINE\n    progress.end()\n    evaluated ="
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "err.write(visible(\"isedraf: baseline integrity failure, nothing was written: %s\\n\" % exc))\n        return USAGE_OR_ENGINE\n    except stateroot.StateRootError as exc:\n        err.write(visible(\"isedraf: %s\\n\" % exc))\n        return STATE_ROOT_UNUSABLE\n    except Exception as exc:                          # pragma: no cover - engine failure\n        err.write(visible(\"isedraf: engine error: %s\\n\" % exc))\n        return USAGE_OR_ENGINE\n    progress.end()\n    evaluated =", 1))
PYX' \
  'FAILED|Error'

inject "D-127 a second approval silently replaces the baseline" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/approve.py"); s = p.read_text()
old = "if current is not None or (not complete_recorded"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False and (not complete_recorded", 1))
PYX' \
  'FAILED|Error'


# D-128 (v0.4 slice 2): the system-store baseline route. Each injection breaks one
# guarantee of the root side (AUTH-034) or of a system reader that sees baseline records.
inject "D-128 the root side accepts the approver's action without deriving its own" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/baselineunit.py"); s = p.read_text()
old = "if got[ACTION_NAME] != action.encode(\"ascii\"):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-128 the root side writes an artifact whose fields it did not check" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/baselineunit.py"); s = p.read_text()
old = "if any(a != b for a, b in checks):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:", 1))
PYX' \
  'FAILED|Error'

inject "D-128 a system reader takes the last ledger record as the latest run" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "runs = [c for c in cores if c.get(\"event\") == SNAPSHOT_COMMITTED]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "runs = list(cores)", 1))
PYX' \
  'FAILED|Error'

inject "D-128 a complete system baseline is approved again" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/baselineunit.py"); s = p.read_text()
old = "if pointer is not None:\n            raise AlreadyApproved("
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "if False:\n            raise AlreadyApproved(", 1))
PYX' \
  'FAILED|Error'

inject "D-128 sudo isedraf baseline approve accepts a named snapshot" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "and tuple(argv) not in (EVALUATE_INVOCATION, BASELINE_INVOCATION)):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "and tuple(argv)[:2] not in (EVALUATE_INVOCATION, BASELINE_INVOCATION)):", 1))
PYX' \
  'FAILED|Error'

inject "D-128 an interrupted system approval is completed only for the latest run" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/approver.py"); s = p.read_text()
old = "complete_recorded=True)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "complete_recorded=False)", 1))
PYX' \
  'FAILED|Error'

inject "D-128 a system baseline that does not verify exits 64, not 5" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/evaluator.py"); s = p.read_text()
old = "            return TOOL_INTEGRITY_FAILURE"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            return USAGE_OR_ENGINE", 1))
PYX' \
  'FAILED|Error'

inject "D-128 a reader computes the evaluation identity without the baseline" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/record.py"); s = p.read_text()
old = "    if record_core is None:\n        return None, None"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if True:\n        return None, None", 1))
PYX' \
  'FAILED|Error'

inject "D-128 the report reads run metadata from a ledger record instead of the manifest" \
  'python3 tests/test_baseline.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/report/model.py"); s = p.read_text()
old = "        \"host_id\": manifest_core.get(\"host_id\"),"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        \"host_id\": record_core.get(\"host_id\"),", 1))
PYX' \
  'FAILED|Error'

# --- D-129 (v0.5 register H6, H7): one command table ---------------------------------------
inject "D-129 a command record's exit codes drift from exitcodes.json" \
  'python3 scripts/ci/check_commands.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/commands.py"); s = p.read_text()
old = "\"exits\": {\"isedraf explain\": (0, 64, 70)},"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"exits\": {\"isedraf explain\": (0, 64)},", 1))
PYX' \
  'FAIL'

inject "D-129 the command table claims a sudo form the root route does not admit" \
  'python3 scripts/ci/check_commands.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/commands.py"); s = p.read_text()
old = "\"exit_notes\": {0: \"the criterion was explained, or the packs were listed (none too)\"},\n        \"sudo_forms\": (),"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"exit_notes\": {0: \"the criterion was explained, or the packs were listed (none too)\"},\n        \"sudo_forms\": ((\"explain\",),),", 1))
PYX' \
  'FAIL'

inject "D-129 the command reference is edited by hand" \
  'python3 scripts/docs/cli_reference.py check' \
  'printf "\nA hand-written option: --pdf\n" >> docs/reference/CLI.md' \
  'stale'

inject "D-129 a missing argument falls back to the bare argparse error" \
  'python3 tests/test_commands.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/cli.py"); s = p.read_text()
old = "leaf.add_argument(argument[\"name\"], nargs=\"?\", default=None,"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "leaf.add_argument(argument[\"name\"],", 1))
PYX' \
  'FAILED|Error'

# --- D-129 (v0.5 H1, H2, H3; AUTH-019 as amended for v0.5): help on both routes ------------
inject "D-129 bare isedraf is a usage error again" \
  'python3 tests/test_commands.py' \
  'sed -i "s|    ((), \"start\"),|    ((\"--start\",), \"start\"),|" lib/isedraf/commands.py' \
  'FAILED|Error'

inject "D-129 the root route answers help only after the privilege check" \
  'python3 scripts/ci/check_commands.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/outer.py"); s = p.read_text()
old = "    helped = answer_help(argv)\n    if helped is not None:\n        return helped\n"
assert s.count(old) == 1, "mutation anchor miss"
s = s.replace(old, "", 1)
anchor = "    problem = unsafe_install()\n"
assert s.count(anchor) == 1, "mutation anchor miss"
p.write_text(s.replace(anchor, old + anchor, 1))
PYX' \
  'answer the help forms before geteuid'

inject "D-129 the launcher fallback refusal drifts from the root route" \
  'python3 scripts/ci/check_commands.py' \
  'sed -i "s|  sudo isedraf evaluate           its evaluation\" |  sudo isedraf evaluate           evaluation\" |" bin/isedraf' \
  'bin/isedraf does not print the refusal line'

# --- D-129 (v0.5 P2): the audit summary ----------------------------------------------------
inject "D-129 the audit summary leaves out an area that was not collected" \
  'python3 tests/test_summary.py' \
  'sed -i "s|               and completeness_status(n, sections.get(n)) != COLLECTED\]|               and completeness_status(n, sections.get(n)) == ERROR]|" lib/isedraf/summary.py' \
  'FAILED|Error'

inject "D-129 the audit summary sends every incomplete area to Full Audit" \
  'python3 tests/test_summary.py' \
  'sed -i "s|            if name in FULL_AUDIT_READS and store_class != \"SYSTEM_PRODUCTION\":|            if store_class != \"SYSTEM_PRODUCTION\":|" lib/isedraf/summary.py' \
  'FAILED|Error'

# --- D-129 (v0.5 D1): documented commands are real command forms --------------------------
inject "D-129 a guide documents a command option that does not exist" \
  'python3 scripts/ci/check_commands.py' \
  'printf "\n\`\`\`sh\nisedraf report --pdf\n\`\`\`\n" >> docs/REPORT_GUIDE.md' \
  'does not parse with the command table'

# --- D-129 (v0.5 P4, P5): the Full Audit summary and the approval display ------------------
inject "D-129 the Full Audit engine claims a commit the launcher has not made" \
  'python3 tests/test_summary.py' \
  'sed -i "s|    out = wrap(\"\", \"Committed: one run, %s.\" % state if committed else|    out = wrap(\"\", \"Committed: one run, %s.\" % state if True else|" lib/isedraf/summary.py' \
  'FAILED|Error'

inject "D-129 the approval is shown only after it was written" \
  'python3 tests/test_summary.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/approve.py"); s = p.read_text()
old = "    if before_write is not None:\n        before_write(obj)\n"
assert s.count(old) == 1, "mutation anchor miss"
s = s.replace(old, "", 1)
tail = "    return commit(root, store_class, action, obj, raw, digest), obj\n"
assert s.count(tail) == 1, "mutation anchor miss"
p.write_text(s.replace(tail, "    done = commit(root, store_class, action, obj, raw, digest)\n" + old + "    return done, obj\n", 1))
PYX' \
  'FAILED|Error'

# --- D-129 (v0.5 R1): isedraf list ----------------------------------------------------------
inject "D-129 isedraf list shows snapshot directories the ledger does not record" \
  'python3 tests/test_list.py' \
  'sed -i "s|            for c in cores if c.get(\"event\") == ledger.EVENT_SNAPSHOT_COMMITTED\]|            for c in cores if c.get(\"event\") == ledger.EVENT_SNAPSHOT_COMMITTED] + [{\"snapshot_id\": d, \"collected_at\": \"?\", \"state_root\": \"?\"} for d in ledger.unledgered_snapshots(root)]|" lib/isedraf/listing.py' \
  'FAILED|Error'

inject "D-129 isedraf list skips the personal store check" \
  'python3 tests/test_list.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/cli.py"); s = p.read_text()
anchor = "        found = listing.collect(root)\n"
i = s.index("def cmd_list")
j = s.index("    if state_root_class == stateroot.USER_PRODUCTION:\n", i)
k = s.index("    try:\n" + anchor, j)
p.write_text(s[:j] + s[k:])
PYX' \
  'FAILED|Error'

# --- STORE-016 (v0.5): ledger recovery -------------------------------------------------------
inject "STORE-016 the ledger write does not check its byte count" \
  'python3 tests/test_ledger_recovery.py' \
  'sed -i "s|    if written != len(data):|    if False:|" lib/isedraf/ledger.py' \
  'FAILED|Error'

inject "STORE-016 the recovery drops the torn tail instead of keeping it" \
  'python3 tests/test_ledger_recovery.py' \
  'sed -i "s|^    if before_rename is not None:$|    os.truncate(os.path.join(root, LEDGER_DIRECTORY, torn[\"segment\"]), torn[\"verified_length\"])\n    if before_rename is not None:|" lib/isedraf/ledger.py' \
  'FAILED|Error'

inject "STORE-016 a damaged earlier record is accepted" \
  'python3 tests/test_ledger_recovery.py' \
  'sed -i "s|            if _sealed(core)\[2\] != record_hash:|            if False:|" lib/isedraf/ledger.py' \
  'FAILED|Error'

inject "STORE-016 the recovery record is written in place, not staged" \
  'python3 tests/test_ledger_recovery.py' \
  'sed -i "s|    staging = os.path.join(root, \"tmp\", \"ledger-recovery-\" + name)|    staging = final|" lib/isedraf/ledger.py' \
  'FAILED|Error'

inject "STORE-016 a read-only route reads past an unrecovered tail" \
  'python3 tests/test_ledger_recovery.py' \
  'sed -i "s|^    if torn is not None:$|    if False:|" lib/isedraf/launcher/reportunit.py' \
  'FAILED|Error'

inject "STORE-016 a run appends without recovering the ledger first" \
  'python3 tests/test_ledger_recovery.py' \
  'sed -i "s|^            refused = _recover_ledger(root, state_root_class, err)$|            refused = None|" lib/isedraf/cli.py' \
  'FAILED|Error'

# --- AUTH-035 (D-129 point 12): the read-only system-store listing --------------------------
inject "AUTH-035 the list unit gets write access to the store" \
  'python3 tests/test_list_route.py' \
  'sed -i "s|    return _systemd_run(\"isedraf-list-\", run_id, REPORT_PROPERTIES) + \[|    return _systemd_run(\"isedraf-list-\", run_id, PROPERTIES) + [|" lib/isedraf/launcher/outer.py' \
  'FAILED|Error'

inject "AUTH-035 the system listing opens evaluation artifacts" \
  'python3 tests/test_list_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/listunit.py"); s = p.read_text()
old = "    evaluations = [{\"evaluation_id\": n, \"identity_only\": True}\n"
assert s.count(old) == 1, "mutation anchor miss"
p.write_text(s.replace(old, "    for n in _names(os.path.join(root, \"evaluations\"), record.EVL_RE):\n        try:\n            os.close(os.open(os.path.join(root, \"evaluations\", n, \"manifest.json\"), os.O_RDONLY))\n        except OSError:\n            pass\n" + old, 1))
PYX' \
  'FAILED|Error'

inject "D-129 H9 a sudo-entered account gets the bare refusal" \
  'python3 tests/test_list_route.py' \
  'sed -i "s|^        refuse(PRIVILEGE_REFUSED, SUDO_SESSION, err)$|        pass|" lib/isedraf/launcher/outer.py' \
  'FAILED|Error'

inject "D-129 H8 a refusal drops its reason token" \
  'python3 tests/test_list_route.py' \
  'sed -i "s|    lines += wrap(\"  reason: \", \"%s: %s\" % (token, parts\[0\]), 10)|    lines += wrap(\"  reason: \", parts[0], 10)|" lib/isedraf/summary.py' \
  'FAILED|Error'

# --- STORE-016, STORE-022 (D-129 Q4): the free-space preflight -----------------------------
inject "STORE-022 the user route collects without the free-space preflight" \
  'python3 tests/test_space.py' \
  'sed -i "s|^        space.preflight(root)$|        pass|" lib/isedraf/cli.py' \
  'FAILED|Error'

inject "STORE-022 the preflight keeps no headroom for a recovery record" \
  'python3 tests/test_space.py' \
  'sed -i "s|    if free < estimate + RECOVERY_RESERVE:|    if free < estimate:|" lib/isedraf/space.py' \
  'FAILED|Error'

inject "STORE-022 a disk that fills during the commit is reported as an engine error" \
  'python3 tests/test_space.py' \
  'sed -i "s|        if space.out_of_space(exc):|        if False:|" lib/isedraf/cli.py' \
  'FAILED|Error'

inject "STORE-022 the Full Audit launcher skips the free-space preflight" \
  'python3 tests/test_space.py' \
  'sed -i "s|^        space.preflight(root)$|        pass|" lib/isedraf/launcher/unit.py' \
  'FAILED|Error'

# --- D-129 (v0.5 register C1): bash completion from the command table ----------------------
inject "D-129 the bash completion is edited by hand" \
  'python3 scripts/docs/bash_completion.py check' \
  'printf "complete -W \"--pdf\" isedraf\n" >> packaging/completion/isedraf.bash' \
  'stale'

inject "D-129 the completion offers every option to every command" \
  'python3 tests/test_completion.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib, subprocess
p = pathlib.Path("scripts/docs/bash_completion.py"); s = p.read_text()
old = "options = \" \".join([\"--help\"] + [o[\"flag\"] for o in record[\"options\"]])"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "options = \" \".join([\"--help\"] + [o[\"flag\"] for r in commands.COMMANDS for o in r[\"options\"]])", 1))
subprocess.check_call(["python3", "-B", "scripts/docs/bash_completion.py", "generate"])
PYX' \
  'FAILED|Error'

inject "D-129 the completion offers names for a snapshot argument" \
  'python3 tests/test_completion.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib, subprocess
p = pathlib.Path("scripts/docs/bash_completion.py"); s = p.read_text()
old = "    # COMPLETE_NONE and COMPLETE_SNAPSHOT: nothing is offered.\n    return [\x27:\x27]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    return [\x27_isedraf_paths -f\x27]", 1))
subprocess.check_call(["python3", "-B", "scripts/docs/bash_completion.py", "generate"])
PYX' \
  'FAILED|Error'

# --- IQ-071: archive members are checked before the SBOM generator extracts them ------------
inject "IQ-071 the SBOM generator extracts archive members unchecked" \
  'python3 tests/test_sbom_unpack.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("scripts/ci/generate_sbom.py"); s = p.read_text()
old = "tf.extractall(str(target), members=safe_members(tf))"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "tf.extractall(str(target))", 1))
PYX' \
  'FAILED|Error'

# --- NORM-034, NORM-035 (v0.8 lane A): one strict JSON reader for every evidence read -------
inject "NORM-034 the strict reader keeps the last of two duplicate keys" \
  'python3 tests/test_strictjson.py' \
  'sed -i "s|        if key in out:|        if False:|" lib/isedraf/strictjson.py' \
  'FAILED|Error'

inject "NORM-034 the strict reader accepts NaN and Infinity" \
  'python3 tests/test_strictjson.py' \
  'sed -i "s|    decoder = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_constant,|    decoder = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=float,|" lib/isedraf/strictjson.py' \
  'FAILED|Error'

inject "NORM-034 the strict reader accepts floats in canonical evidence" \
  'python3 tests/test_strictjson.py' \
  'sed -i "s|parse_float=_finite_float if allow_floats else _refuse_float,|parse_float=_finite_float,|" lib/isedraf/strictjson.py' \
  'FAILED|Error'

inject "NORM-035 the strict reader accepts data after the value" \
  'python3 tests/test_strictjson.py' \
  'sed -i "s|    if text\[end:\].strip(_WHITESPACE):|    if False:|" lib/isedraf/strictjson.py' \
  'FAILED|Error'

inject "EVAL-003 evaluate reads a section with the permissive reader" \
  'python3 tests/test_strictjson.py' \
  'sed -i -e "s|section = strictjson.loads(data\[path\], expect=None)|section = __import__(\"json\").loads(data[path].decode(\"utf-8\"))|" -e "s|strictjson.loads(data\[needs\[0\]\], expect=None)|__import__(\"json\").loads(data[needs[0]].decode(\"utf-8\"))|" lib/isedraf/evaluate/run.py' \
  'FAILED|Error'

inject "STORE-024 a ledger record is read with the permissive reader" \
  'python3 tests/test_strictjson.py' \
  'sed -i "s|                row = strictjson.loads(line, expect=None)|                row = __import__(\"json\").loads(line.decode(\"utf-8\"))|" lib/isedraf/ledger.py' \
  'FAILED|Error'

inject "SNAP-020 the snapshot manifest is read with the permissive reader" \
  'python3 tests/test_strictjson.py' \
  'sed -i "s|        envelope = strictjson.loads(raw)$|        envelope = __import__(\"json\").loads(raw)|" lib/isedraf/verify.py' \
  'FAILED|Error'

# --- v0.8 lane C: the audit subsystem section, declared level (owner GO 2026-12-20) ----------
inject "AUDITSYS an unread rule source is answered as no lock (REC-003)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "0,/    if unread:/s//    if False:/" lib/isedraf/auditsys/answers.py' \
  'FAILED|Error'

inject "AUDITSYS rule order is discarded by the parser (C-4)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|    return \[(number, parse_rule_line(line)) for number, line in _lines(text)|    return sorted([(0, parse_rule_line(line)) for number, line in _lines(text)|; s|            if not _comment_or_blank(line)\]|            if not _comment_or_blank(line)], key=lambda x: x[1][\"normalized\"])|" lib/isedraf/auditsys/sources.py' \
  'FAILED|Error'

inject "AUDITSYS raw rule text is hashed as state (C-4, SCOPE-045)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|\"rule.line\": PROVENANCE, \"rule.raw\": OBSERVATION,|\"rule.line\": PROVENANCE, \"rule.raw\": STATE,|" lib/isedraf/auditsys/model.py' \
  'FAILED|Error'

inject "AUDITSYS a never rule is not marked as suppressing records" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|            record\[\"exclusion\"\] = first != \"-d\" and (action == \"never\" or which == \"exclude\")|            record[\"exclusion\"] = first != \"-d\" and which == \"exclude\"|" lib/isedraf/auditsys/sources.py' \
  'FAILED|Error'

inject "AUDITSYS the coverage section changes the Standard Audit exit code (OD-V08-AU-11)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|    if name in COVERAGE_ONLY_SECTIONS and isinstance(evidence, dict):|    if False:|" lib/isedraf/status.py' \
  'FAILED|Error'

inject "AUDITSYS a writer that omits sections/auditsys.json verifies (D-115)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|    if (audit_run and auditsys_section not in seen|    if (False and auditsys_section not in seen|" lib/isedraf/verify.py' \
  'FAILED|Error'

# The report model names the owner froze on 2026-12-22.
inject "a frozen personal data field of the report model is reclassified" \
  'python3 tests/test_report_model_freeze.py' \
  'sed -i "s|(\"target.fqdn\", FQDN)|(\"target.fqdn\", FREE_TEXT)|" lib/isedraf/report/personal.py' \
  'FAILED|Error'

# --- v0.8 lane merge: D1 (page 3 reads the audit subsystem section), D2, D3 ------------------
inject "D-135 Audit & Visibility ignores the levels the audit subsystem section recorded (D1)" \
  'python3 tests/test_report_model_v2.py' \
  'sed -i "s|^        if status in AREA_STATUSES:|        if False:|" lib/isedraf/report/views.py' \
  'FAILED|Error'

inject "AUDITSYS joined reasons keep each full stop before the separator (D2)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|^    while text.endswith(\".\") or text.endswith(\";\") or text.endswith(\",\"):|    while False:|" lib/isedraf/shared/text.py' \
  'FAILED|Error'

inject "REPORT a reason that ends a sentence is ended a second time (D6)" \
  'python3 tests/test_report_pages.py' \
  'sed -i "s|^    text = clause(text)$|    return text + \".\"|" lib/isedraf/shared/text.py' \
  'FAILED|Error'

inject "AUDITSYS an unread configuration is compared as NOT_APPLICABLE (D3)" \
  'python3 tests/test_auditsys.py' \
  'sed -i "s|^    if not examined or not rule_sets:|    if False:|" lib/isedraf/auditsys/acquire.py' \
  'FAILED|Error'

inject "LOGINPOLICY a source reason names the path and not what happened to it (D7)" \
  'python3 tests/test_loginpolicy.py' \
  'sed -i "s|(\"%s: %s does not exist.\" % (outcome.reason, path)|(\"%s: %s\" % (outcome.reason, path)|" lib/isedraf/loginpolicy/acquire.py' \
  'FAILED|Error'

inject "REPORT an image is embedded without being checked (OD-V08-13)" \
  'python3 tests/test_report_logo.py' \
  'sed -i "s|return PREFIX + encode(checked(png))|return PREFIX + encode(png)|" lib/isedraf/report/logo.py' \
  'FAILED|Error'

inject "LOGINPOLICY an absent fixed file supports no absence claim (OD-V08-9)" \
  'python3 tests/test_loginpolicy.py' \
  'sed -i "s/if status == result.COLLECTED or absent/if status == result.COLLECTED/" lib/isedraf/loginpolicy/acquire.py' \
  'FAILED|Error'

inject "REPORT a section that was not collected leaves the limitations (OD-V08-10)" \
  'python3 tests/test_evidence_limits.py' \
  'sed -i "s/== \"NOT_REPORTED\" and section.get(\"collection_status\") == \"COLLECTED\"/== \"NOT_REPORTED\"/" lib/isedraf/report/views.py' \
  'FAILED|Error'

inject "REPORT a reading level that hides the named page shows the Overview" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s|^        for lid in away:|        for lid in []:|" lib/isedraf/report/render.py' \
  'FAILED|Error'

inject "REPORT a count nobody could make is not zero (NORM-034)" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s|len(keys) if keys or sure else None|len(keys)|" lib/isedraf/report/views.py' \
  'FAILED|Error'

inject "REPORT an unevaluated criterion shows no expected state (CMP-001)" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s|    if result not in (\"FAIL\", \"MANUAL_REVIEW\"):|    if False:|" lib/isedraf/report/views.py' \
  'FAILED|Error'

inject "REPORT a failed verification is said on every page" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s|^        w(alerts)|        w(alerts if page[\"number\"] == 1 else \"\")|" lib/isedraf/report/render.py' \
  'FAILED|Error'

inject "D-90 a sample report that names the building machine is written" \
  'python3 tests/test_release_samples.py' \
  'sed -i "s|^    if found:|    if False:|" scripts/docs/release_samples.py' \
  'FAILED|Error'

inject "FRAMEWORK an item without native evidence cannot claim support (D-112)" \
  'python3 tests/test_report_frameworks.py' \
  'sed -i "s|elif (relationship == NO_NATIVE_EVIDENCE) == bool(native or areas):|elif False:|" lib/isedraf/report/frameworks.py' \
  'FAILED|Error'

inject "FRAMEWORK a reference-only pack may not carry a title (D-112)" \
  'python3 tests/test_report_frameworks.py' \
  'sed -i "s|for k in sorted(set(row) - _REFERENCE_ITEM_FIELDS)\]|for k in []]|" lib/isedraf/report/frameworks.py' \
  'FAILED|Error'

inject "FRAMEWORK a reference without a native criterion or area is refused (D-112)" \
  'python3 tests/test_report_frameworks.py' \
  'sed -i "s|if not row\[\"criteria\"\] and not row\[\"areas\"\]:|if False:|" lib/isedraf/report/frameworks.py' \
  'FAILED|Error'

inject "FRAMEWORK a pack list that cannot be read is not an empty one (D-112)" \
  'python3 tests/test_report_frameworks.py' \
  'sed -i "s|    except FileNotFoundError:|    except OSError:|" lib/isedraf/report/frameworks.py' \
  'FAILED|Error'

inject "CSV a cell a spreadsheet would run is guarded (OUT-016)" \
  'python3 tests/test_report_frameworks.py' \
  'sed -i "s|if text.startswith(_CSV_GUARDED):|if False:|" lib/isedraf/report/render.py' \
  'FAILED|Error'

inject "XLSX a cell is not plain text (OUT-016)" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s|t=\"inlineStr\"|t=\"str\"|" lib/isedraf/report/workbook.py' \
  'FAILED|Error'

inject "XLSX a character XML forbids is not made visible (OUT-013)" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s|(0x00, 0x08), (0x0b, 0x1f), ||" lib/isedraf/shared/text.py' \
  'FAILED|Error'

inject "XLSX a workbook over the row limit is cut" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s|^        if len(out) + HEADER_ROW > MAX_ROWS:|        if False:|" lib/isedraf/report/workbook.py' \
  'FAILED|Error'

inject "XLSX a workbook is written to a terminal" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s|^    if not args.save and out.isatty():|    if False:|" lib/isedraf/report/workbook.py' \
  'FAILED|Error'

inject "XLSX a saved report of another model version is accepted" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s|^        if not OLDEST_SCHEMA <= version|        if not 0 <= version|" lib/isedraf/report/workbook.py' \
  'FAILED|Error'

inject "XLSX a saved report that was edited is accepted" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s|^    if m\[\"report_identity\"\].get(\"content_digest\") != .*|    if False:|" lib/isedraf/report/workbook.py' \
  'FAILED|Error'

inject "AUDITSYS an empty rule listing is read as no rules loaded (REC-003)" \
  'python3 tests/test_auditsys_kernel.py' \
  'sed -i "s|^    if not lines:|    if False:|" lib/isedraf/auditsys/kernel.py' \
  'FAILED|Error'

inject "AUDITSYS a second spelling of a loaded rule is called a difference (C-4)" \
  'python3 tests/test_auditsys_kernel.py' \
  'sed -i "s|^    if unsure:|    if False:|" lib/isedraf/auditsys/kernel.py' \
  'FAILED|Error'

inject "AUDITSYS rules in another order count as the same rules (C-4)" \
  'python3 tests/test_auditsys_kernel.py' \
  'sed -i "s|^            out\[\"order_differs\"\] = True|            pass|" lib/isedraf/auditsys/kernel.py' \
  'FAILED|Error'

# D-135: the declared audit configuration operation and the audit-control probe, whose
# queries are not admitted; these prove the tests and the gate hold their exact surface.
inject "D-135 the probe unit gets a second capability" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|=CAP_AUDIT_CONTROL\",|=CAP_AUDIT_CONTROL CAP_SETPCAP\",|" lib/isedraf/launcher/probe.py' \
  'FAILED|Error'

inject "D-135 the probe unit loses no-new-privileges" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'sed -i "/^    \"NoNewPrivileges=yes\",$/d" lib/isedraf/launcher/probe.py' \
  'does not have exactly NoNewPrivileges=yes'

inject "D-135 an audit-control query gets another argument vector" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'sed -i "s|\"fixed_argv\": \[\"-s\"\],|\"fixed_argv\": [\"-e\", \"0\"],|" lib/isedraf/supervisor/contracts.py' \
  'not its D-135 query'

inject "D-135 the main unit gets the audit-control capability" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|= \"CAP_DAC_READ_SEARCH CAP_SETGID|= \"CAP_AUDIT_CONTROL CAP_DAC_READ_SEARCH CAP_SETGID|" lib/isedraf/launcher/outer.py' \
  'FAILED|Error'

inject "D-135 a probe query runs although it is not admitted" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|^                        if contract\[\"status\"\] == IMPLEMENTED))|                        ))|" lib/isedraf/supervisor/contracts.py' \
  'FAILED|Error'

inject "D-137 the hand-over trusts a directory others can write" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s#if st.st_uid != OWNER_UID or st.st_mode \& (stat.S_IWGRP | stat.S_IWOTH):#if False:#" lib/isedraf/launcher/probe.py' \
  'FAILED|Error'

inject "D-137 the hand-over writes into a file that is already there" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s#os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW#os.O_WRONLY | os.O_CREAT#" lib/isedraf/launcher/probe.py' \
  'FAILED|Error'

inject "D-137 the hand-over reads a file that failed its check" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|^        if not _conforms(fd):|        if False:|" lib/isedraf/launcher/probe.py' \
  'FAILED|Error'

inject "D-135 a stop during the probe still starts the audit" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|^        if received is not None:|        if False:|" lib/isedraf/launcher/outer.py' \
  'FAILED|Error'

inject "D-135 a refused capability is reported as a tool failure" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|^        if any(words in text.lower() for words in _REFUSED):|        if False:|" lib/isedraf/auditsys/acquire.py' \
  'FAILED|Error'

inject "D-135 the declared operation is requested while it is PLANNED" \
  'python3 tests/test_audit_config_operation.py' \
  'sed -i "s#if channel is None or contracts.enabled(CONFIG_OPERATION) is None:#if channel is None:#" lib/isedraf/auditsys/acquire.py' \
  'FAILED|Error'

inject "D-135 the declared operation follows a linked base directory" \
  'python3 tests/test_audit_config_operation.py' \
  'python3 - <<PYX
import pathlib
p = pathlib.Path("lib/isedraf/supervisor/perform.py"); s = p.read_text()
old = "os.open(_target(base), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "os.open(_target(base), os.O_RDONLY | os.O_DIRECTORY\n", 1))
PYX' \
  'FAILED|Error'

inject "D-135 a failed operation reads as an empty configuration" \
  'python3 tests/test_audit_config_operation.py' \
  'sed -i "s|^        if self.failure is not None:|        if False:|" lib/isedraf/auditsys/acquire.py' \
  'FAILED|Error'

inject "D-135 a Full Audit that could not read the audit configuration counts as complete" \
  'python3 tests/test_audit_config_operation.py' \
  'sed -i "s|^                if found != COLLECTED:|                if False:|" lib/isedraf/status.py' \
  'FAILED|Error'

inject "D-135 the report does not say how the kernel was asked" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|^    if asked:|    if False:|" lib/isedraf/report/sections.py' \
  'FAILED|Error'

inject "AUTH-028 the gate admits the audit-control capability in any launcher file" \
  'python3 tests/test_audit_probe.py' \
  'sed -i "s|(path.relative_to(launcher).as_posix(), node.value) == PROBE_PROPERTY|node.value == PROBE_PROPERTY[1]|" scripts/ci/check_privileged_operations.py' \
  'FAILED|Error'

inject "v0.9 a run log line takes a name outside the closed vocabulary" \
  'python3 tests/test_progress.py' \
  'sed -i "s|^        raise OutsideVocabulary(\"a name outside the closed vocabulary\")|        pass|" lib/isedraf/progress.py' \
  'FAILED|Error'

inject "v0.9 a unit marker names a step outside the vocabulary" \
  'python3 tests/test_progress.py' \
  'sed -i "s|^    if event not in MARKER_EVENTS or step not in TITLES:|    if event not in MARKER_EVENTS:|" lib/isedraf/progress.py' \
  'FAILED|Error'

inject "v0.9 an audit that committed nothing is called completed" \
  'python3 tests/test_progress.py' \
  'sed -i "s|^        if code == 2 and (self.operation != \"audit\" or self.committed):|        if code == 2:|" lib/isedraf/progress.py' \
  'FAILED|Error'

inject "v0.9 progress goes to standard output" \
  'python3 tests/test_followed.py' \
  'sed -i "s|^ERROR_STREAM = 2|ERROR_STREAM = 1|" lib/isedraf/followed.py' \
  'FAILED|Error'

inject "v0.9 a signal is acted on in the middle of the commit" \
  'python3 tests/test_followed.py' \
  'sed -i "s|^            self.before, self.run.held = self.run.held, True|            self.before = self.run.held|" lib/isedraf/progress.py' \
  'FAILED|Error'

inject "D-140 a reference to a part named with a dot cannot be followed" \
  'python3 tests/test_report_model_v2.py' \
  'sed -i "s/for n in range(len(parts), 0, -1)/for n in (1,)/" lib/isedraf/report/views.py' \
  'FAILED|Error'

inject "D-141 an imported store gets a run log" \
  'python3 tests/test_runlog.py' \
  'sed -i "s|^ADMITTED_CLASSES = (stateroot.DEV, .*|ADMITTED_CLASSES = stateroot.STATE_ROOT_CLASSES|" lib/isedraf/runlog.py' \
  'FAILED|Error'

inject "D-141 the unit of a Full Audit no longer names its steps" \
  'python3 tests/test_progress.py' \
  'sed -i "s|^UNIT_MARKERS_ADMITTED = True|UNIT_MARKERS_ADMITTED = False|" lib/isedraf/progress.py' \
  'FAILED|Error'

inject "D-141 an old log is removed without a check of what it is" \
  'python3 tests/test_runlog.py' \
  'sed -i "s/^        if stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_nlink == 1:/        if True:/" lib/isedraf/runlog.py' \
  'FAILED|Error'

inject "D-141 a run removes its own log after the clock was set back" \
  'python3 tests/test_runlog.py' \
  'sed -i "s/^        older = \[name for name in _own_logs(directory, uid) if name != new\]/        older = _own_logs(directory, uid)/" lib/isedraf/runlog.py' \
  'FAILED|Error'

inject "D-141 a report made from a file writes a log into the store" \
  'python3 tests/test_followed.py' \
  'sed -i "s/^    logged = runlog.ADMITTED_CLASSES and .*/    logged = True/" lib/isedraf/followed.py' \
  'FAILED|Error'

inject "D-137 the run log opens a file that is already there" \
  'python3 tests/test_runlog.py' \
  'sed -i "s/os.O_CREAT | os.O_EXCL/os.O_CREAT/" lib/isedraf/runlog.py' \
  'FAILED|Error'

inject "D-137 the run log trusts a directory with another mode" \
  'python3 tests/test_runlog.py' \
  'sed -i "s/ or stat.S_IMODE(st.st_mode) != 0o700:/:/" lib/isedraf/runlog.py' \
  'FAILED|Error'

inject "D-135 the log window is requested while it is PLANNED" \
  'python3 tests/test_audit_log_window.py' \
  'sed -i "s#if contract is None or channel is None:#if channel is None:#" lib/isedraf/auditsys/observe.py' \
  'FAILED|Error'

inject "D-135 the log window reads another directory" \
  'python3 scripts/ci/check_privileged_operations.py' \
  'sed -i "s#\"directory\": \"/var/log/audit\"#\"directory\": \"/var/log\"#" lib/isedraf/supervisor/contracts.py' \
  'reads a log window but not exactly'

inject "D-137 the log window follows a linked log file" \
  'python3 tests/test_audit_log_window.py' \
  'sed -i "/^def _open_member/,/^def _unchanged/{s#follow_symlinks=False#follow_symlinks=True#;s#| os.O_NOFOLLOW ##}" lib/isedraf/supervisor/perform.py' \
  'FAILED|Error'

inject "D-135 a rotation while the log files are opened is not noticed" \
  'python3 tests/test_audit_log_window.py' \
  'sed -i "s#if _unchanged(dir_fd, names, opened):#if True:#" lib/isedraf/supervisor/perform.py' \
  'FAILED|Error'

inject "D-135 a parser failure quotes what was read" \
  'python3 tests/test_audit_log_window.py' \
  'sed -i "s#nothing of it is used.\" % type(exc).__name__, coverage.READ_OK#nothing of it is used.\" % exc, coverage.READ_OK#" lib/isedraf/auditsys/observe.py' \
  'FAILED|Error'

inject "D-76 no loaded rule reads as nothing recorded" \
  'python3 tests/test_recording.py' \
  'sed -i "s#return NO_RULE_NEEDED, \[\]#return NOT_CONFIGURED, []#" lib/isedraf/recording/rules.py' \
  'FAILED|Error'

inject "D-76 rules that were not read become an observation" \
  'python3 tests/test_recording.py' \
  'sed -i "s#if source.get(\"status\") != COLLECTED or #if #" lib/isedraf/recording/observations.py' \
  'FAILED|Error'

# v0.9: the comparison of two committed runs.
inject "CMP-031 evidence that was lost is compared as if it were empty" \
  'python3 tests/test_compare.py' \
  'sed -i "s|^    if old\[.status.\] != COLLECTED or new\[.status.\] != COLLECTED:|    if False:|" lib/isedraf/compare/delta.py' \
  'FAILED|Error'

inject "CMP-021 a changed method reads as a change of the host" \
  'python3 tests/test_compare.py' \
  'sed -i "s|^    if old\[.state_hash.\] != new\[.state_hash.\] and old\[.method.\] != new\[.method.\]:|    if False:|" lib/isedraf/compare/delta.py' \
  'FAILED|Error'

inject "SCOPE-045 a mount number the kernel gives anew is state" \
  'python3 tests/test_compare.py' \
  'sed -i "s|\"mount_id\": OBSERVATION|\"mount_id\": STATE|" lib/isedraf/baseline/parts.py' \
  'FAILED|Error'

inject "CMP-030 two runs of different hosts are compared" \
  'python3 tests/test_compare.py' \
  'sed -i "s|^    if host != _collected_host(core):|    if False:|" lib/isedraf/compare/runs.py' \
  'FAILED|Error'

inject "CMP-031 a result after NOT_EVALUATED is called a new finding" \
  'python3 tests/test_compare.py' \
  'sed -i "s|^    if before == NOT_EVALUATED:|    if False:|" lib/isedraf/compare/findings.py' \
  'FAILED|Error'

inject "v0.9 a credential in a recorded option is shown" \
  'python3 tests/test_compare.py' \
  'sed -i "s|^        out = SECRET_OPTION.sub(_option, out)|        pass|" lib/isedraf/compare/delta.py' \
  'FAILED|Error'

# --- D-140, D-142: the wider baseline profile, the earlier run, the JSON form with frameworks --
inject "BASE-021 a new approval is made under the profile of v0.4" \
  'python3 tests/test_baseline_profile.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/profile.py"); s = p.read_text()
old = "DEFAULT = V0_9\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "DEFAULT = V0_4\n", 1))
PYX' \
  'FAILED|Error'

inject "BASE-021 an evaluation takes the profile from the release and not from the baseline" \
  'python3 tests/test_baseline_profile.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/evaluate/record.py"); s = p.read_text()
old = "baseline_profile.approved_under(record_core.get(\"manifest_hash\"),\n                                               record_core.get(\"revision_hash\"))"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "baseline_profile.default()", 1))
PYX' \
  'FAILED|Error'

inject "BASE-027 an optional part that was not collected joins the baseline" \
  'python3 tests/test_baseline_profile.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "        if _trackable(facts):\n            sections[name] = _entry(name, facts[0], facts[2], facts[3])\n    if blocking:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if facts[2] is not None:\n            sections[name] = _entry(name, facts[0], facts[2], facts[3])\n    if blocking:", 1))
PYX' \
  'FAILED|Error'

inject "BASE-027 an approval does not name what it does not track" \
  'python3 tests/test_baseline_profile.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/summary.py"); s = p.read_text()
old = "    for row in not_tracked:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    for row in ():\n", 1))
PYX' \
  'FAILED|Error'

inject "BASE-027 a comparison does not name what the baseline does not track" \
  'python3 tests/test_baseline_profile.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "= not_tracked(revision, base_core, base_data)"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "= []", 1))
PYX' \
  'FAILED|Error'

inject "BASE-011 an artifact that leaves a tracked part out verifies" \
  'python3 tests/test_baseline_profile.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/revision.py"); s = p.read_text()
old = "        elif _trackable(facts):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        elif False:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-034 the root side accepts any tracked name" \
  'python3 tests/test_baseline_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/baselineunit.py"); s = p.read_text()
old = "(tracked_conform(obj.get(\"tracked_sections\"), packaged), True),"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "(True, True),", 1))
PYX' \
  'FAILED|Error'

inject "SCOPE-045 a class of a baseline part changes without its vectors" \
  'python3 tests/test_baseline_vectors.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/baseline/parts.py"); s = p.read_text()
old = "\"options_raw\": OBSERVATION, \"dump\""
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"options_raw\": STATE, \"dump\"", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the earlier run is of another host" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "SAME_RUN_KIND = (\"host_id\", \"state_root\", \"run_mode\")"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "SAME_RUN_KIND = (\"state_root\", \"run_mode\")", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the earlier run is of another run mode" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "SAME_RUN_KIND = (\"host_id\", \"state_root\", \"run_mode\")"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "SAME_RUN_KIND = (\"host_id\", \"state_root\")", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the earlier manifest is not the one the ledger binds" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "sid == reported or found != record.get(\"manifest_hash\")"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "sid == reported", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the search for an earlier run has no bound" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "runs[:-1][-EARLIER_EXAMINED:]"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "runs[:-1]", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 an older run takes the place of one that cannot be read" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "            if not out:\n                return []\n            continue\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            continue\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the frame with an earlier run passes the bound" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "            if len(data) <= FRAME_LIMIT:"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if True:", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 an earlier run that does not verify is taken as verified" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "            out.append((record[\"snapshot_id\"], exc.token))\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            out.append((record[\"snapshot_id\"], None))\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a second run that the ledger does not name is accepted" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "    if set(r[\"snapshot_id\"] for r in ledgered) != set(others):\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "D-142 the root JSON form with frameworks leaves their items out" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportforms.py"); s = p.read_text()
old = "\"all\"): \"json-frameworks\","
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "\"all\"): \"json\",", 1))
PYX' \
  'FAILED|Error'

inject "D-142 the root JSON form takes the name of one framework" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportforms.py"); s = p.read_text()
old = "(\"report\", \"--json\", \"--framework\", \"all\"): \"json-frameworks\",\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "(\"report\", \"--json\", \"--framework\", \"all\"): \"json-frameworks\",\n                      (\"report\", \"--json\", \"--framework\", \"NIST-CSF\"): \"json-frameworks\",\n", 1))
PYX' \
  'FAILED|Error'

inject "D-142 the root JSON is not accepted as a source for the workbook" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "        model_obj[\"report_identity\"][\"content_digest\"] = report.model.content_digest(model_obj)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

# --- D-136: offline collection, import and export ------------------------------------------
inject "D-136 the offline script stops saying that items failed" \
  'python3 tests/test_offline_collector.py' \
  'sed -i "s#^  if (( \${\#PROBLEMS\[@\]} > 0 )); then#  if false; then#" lib/isedraf/offline/script.py' \
  'FAILED|Error'

inject "D-136 a password hash stays in the bundle" \
  'python3 tests/test_offline_collector.py' \
  'sed -i "s#^reduce_shadow() { .*#reduce_shadow() { cat; }#" lib/isedraf/offline/script.py' \
  'FAILED|Error'

inject "D-136 a source the native collectors read is not in the offline register" \
  'python3 tests/test_offline_collector.py' \
  'sed -i "s#mounts.MOUNTINFO.lstrip#mounts.FSTAB.lstrip#" lib/isedraf/offline/definitions.py' \
  'FAILED|Error'

inject "D-136 an import accepts a member that fails its digest" \
  'python3 tests/test_import_bundle.py' \
  'sed -i "s#^        if (entry\[\"bytes\"\] != len(found\[path\])#        if (False and entry[\"bytes\"] != len(found[path])#; s#^                or entry\[\"sha256\"\] != .*#                or False):#" lib/isedraf/importer/bundle.py' \
  'FAILED|Error'

inject "D-136 an import accepts items of two hosts" \
  'python3 tests/test_import_bundle.py' \
  'sed -i "s#result\[\"host_id\"\] == header\[\"host_id\"\]#True#" lib/isedraf/importer/bundle.py' \
  'FAILED|Error'

inject "D-136 an import keeps a password hash" \
  'python3 tests/test_import_bundle.py' \
  'sed -i "s#^    if not ok:#    if False:#" lib/isedraf/importer/bundle.py' \
  'FAILED|Error'

inject "D-136 an item that was not read replays as absent" \
  'python3 tests/test_import_store.py' \
  'sed -i "s#^    bundles.DENIED: (\"SOURCE_UNREADABLE\", hostio.PERMISSION_DENIED),#    bundles.DENIED: (\"SOURCE_ABSENT\", hostio.NOT_FOUND),#" lib/isedraf/importer/replay.py' \
  'FAILED|Error'

inject "D-136 IMPORTED evidence can become a baseline" \
  'python3 tests/test_import_store.py' \
  'sed -i "s#^    if core.get(\"state_root\") == \"IMPORTED\":.*#    if False:#" lib/isedraf/baseline/revision.py' \
  'FAILED|Error'

inject "D-136 a sanitized export leaves without its scan" \
  'python3 tests/test_export.py' \
  'sed -i "s#^        worker.scan(name, rendered.*#        pass#" lib/isedraf/export/sanitize.py' \
  'FAILED|Error'

# --- D-140 items 5, 7 and 8, D-143: history, a named run, a sanitized copy, evolution --------
inject "D-143 a finding is compared by its count alone" \
  'python3 tests/test_compare.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/compare/evolution.py"); s = p.read_text()
old = "    if added and removed:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if added and removed and len(added) == len(removed):\n", 1))
PYX' \
  'FAILED|Error'

inject "D-143 what the evidence does not decide any more is an improvement" \
  'python3 tests/test_compare.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/compare/evolution.py"); s = p.read_text()
old = "    elif removed and not open_added:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    elif removed:\n", 1))
PYX' \
  'FAILED|Error'

inject "D-143 a partly read area is compared" \
  'python3 tests/test_compare.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/compare/evolution.py"); s = p.read_text()
old = "not in (None,) + tuple(collected):"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "is False:", 1))
PYX' \
  'FAILED|Error'

inject "D-143 a finding nobody evaluated any more has no evolution" \
  'python3 tests/test_compare.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/compare/findings.py"); s = p.read_text()
old = "        return evolution.lost(old)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        return None\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a run that was not carried is called absent" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "compare_with=since, handed_over=True"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "compare_with=since", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the history is not carried" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "        if len(out) == EARLIER_CARRIED:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if len(out) == 1:\n", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a named run of another host is compared" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "            if asked:\n                raise Refused(\"%s: %s is not a run of the same"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "            if False:\n                raise Refused(\"%s: %s is not a run of the same", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a named run that is too large is left out in silence" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportunit.py"); s = p.read_text()
old = "[] if since is None else None"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "[]", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 a named run that does not verify is replaced" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "        if since is not None and since not in "
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False and since not in ", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 any text is a run identifier" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/reportforms.py"); s = p.read_text()
old = "        if not run_name(since):\n            return None\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 an identifier ends with a line break" \
  'python3 tests/test_launcher_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/ids.py"); s = p.read_text()
old = "[0-9a-f]{16}\\Z"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "[0-9a-f]{16}$", 1))
PYX' \
  'FAILED|Error'

inject "AUTH-032 the sanitized form writes the original" \
  'python3 tests/test_report_route.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/launcher/renderer.py"); s = p.read_text()
old = "        if sanitized:\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "        if False:\n", 1))
PYX' \
  'FAILED|Error'

inject "D-140 a sanitized copy is labelled as evidence" \
  'python3 tests/test_export.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/export/package.py"); s = p.read_text()
old = "    if kind == SANITIZED:\n        reasons.append("
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "    if False:\n        reasons.append(", 1))
PYX' \
  'FAILED|Error'

inject "D-140 the names of the earlier run are not learned" \
  'python3 tests/test_export.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/export/sanitize.py"); s = p.read_text()
old = "    worker.learn(earlier)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

inject "D-136 the name of a drop-in file stays" \
  'python3 tests/test_export.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/export/sanitize.py"); s = p.read_text()
old = "        self._drop_ins(evidence)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "", 1))
PYX' \
  'FAILED|Error'

inject "D-136 a name without an ASCII letter is taken for an own word" \
  'python3 tests/test_export.py' \
  'python3 - <<'"'"'PYX'"'"'
import pathlib
p = pathlib.Path("lib/isedraf/export/sanitize.py"); s = p.read_text()
old = "_WORD = re.compile(\"[%s]+\" % _W)\n"
assert old in s, "mutation anchor miss"
p.write_text(s.replace(old, "_WORD = re.compile(\"[A-Za-z0-9_]+\")\n", 1))
PYX' \
  'FAILED|Error'

inject "D-136 a run that is not evidence is exported as evidence" \
  'python3 tests/test_export.py' \
  'sed -i "s#\"label\": NOT_EVIDENCE if reasons else EVIDENCE#\"label\": EVIDENCE#" lib/isedraf/export/package.py' \
  'FAILED|Error'

inject "D-136 an import is compared with a run of another store" \
  'python3 tests/test_offline_route.py' \
  'sed -i "s#^    if None in stores or stores.*#    if False:#" lib/isedraf/compare/command.py' \
  'FAILED|Error'

# The adversarial review of 0.9.0: the offline route, the export and what a reader sees.
inject "D-136 one object that two items see refuses the bundle" \
  'python3 tests/test_import_store.py' \
  'sed -i "s#^            if self.placed.get(relative) == what:#            if False:#" lib/isedraf/importer/replay.py' \
  'FAILED|Error'

inject "D-136 the journal directory is not in the offline register" \
  'python3 tests/test_import_store.py' \
  'sed -i "s#^              journal.PERSISTENT_DIRECTORY),#              journal.RUNTIME_DIRECTORY),#" lib/isedraf/offline/definitions.py' \
  'FAILED|Error'

inject "D-136 the bytes of a changed account name are not replaced" \
  'python3 tests/test_export.py' \
  'sed -i "s/^            coded = .*/            coded = False/" lib/isedraf/export/sanitize.py' \
  'FAILED|Error'

inject "D-136 the host of a mounted file system is not replaced" \
  'python3 tests/test_export.py' \
  'sed -i "s#self._remote(self._shapes(text))#self._shapes(text)#; s#^        self._remote_hosts(#        str(#" lib/isedraf/export/sanitize.py' \
  'FAILED|Error'

inject "D-136 the scan accepts a host name nobody learned" \
  'python3 tests/test_export.py' \
  'sed -i "s#^        for start, _end in self.dotted(plain):#        for start, _end in []:#" lib/isedraf/export/sanitize.py' \
  'FAILED|Error'

inject "OUT-013 human text sends control characters to the terminal" \
  'python3 tests/test_summary.py' \
  'sed -i "s#TOKEN.findall(prose.visible(text))#TOKEN.findall(text)#" lib/isedraf/summary.py' \
  'FAILED|Error'

inject "OUT-013 a Markdown report holds control characters" \
  'python3 tests/test_summary.py' \
  'sed -i "s#^    return prose.visible(\(.*\)) *\$#    return \1#" lib/isedraf/report/render.py' \
  'FAILED|Error'

inject "OUT-012 the page of a report holds no policy against script" \
  'python3 tests/test_report_html.py' \
  'sed -i "s#http-equiv=.Content-Security-Policy. ##" lib/isedraf/report/render.py' \
  'the page holds no policy'

inject "OUT-013 a value of the host is markup in a Markdown report" \
  'python3 tests/test_report_html.py' \
  'sed -i "s#for found, written in _MD_TEXT:#for found, written in ():#" lib/isedraf/report/render.py' \
  'markup of the host is active'

inject "STORE-026 a report is made from a store that others can open" \
  'python3 tests/test_report_html.py' \
  'sed -i "s#if from_json is None and _class == stateroot.USER_PRODUCTION:#if False:#" lib/isedraf/cli.py' \
  'test_a_store_that_others_can_open_is_refused'

inject "D-136 a refused directory inside a refused one is left behind" \
  'python3 tests/test_import_store.py' \
  'sed -i "s#for relative in sorted(self.locked):#for relative in self.locked:#" lib/isedraf/importer/replay.py' \
  'FAILED|Error'

inject "D-136 an error of the placeholder tree leaves the store behind" \
  'python3 tests/test_import_store.py' \
  'sed -i "s#^        except (OSError, ValueError):.*#        except OSError:#" lib/isedraf/importer/replay.py' \
  'FAILED|Error'

inject "D-136 a credential stays in the bundle" \
  'python3 tests/test_offline_collector.py' \
  'sed -i "s#^  if \[\[ -n \$v \]\]; then out+=.*#  out+=\$v#" lib/isedraf/offline/script.py' \
  'FAILED|Error'

inject "D-136 an import accepts a credential or a comment" \
  'python3 tests/test_import_bundle.py' \
  'sed -i "s#^        ok = reductions.reduce(reduction, content) == content#        ok = True#" lib/isedraf/importer/bundle.py' \
  'FAILED|Error'

inject "D-136 a normal answer of a program is called a failure" \
  'python3 tests/test_offline_collector.py' \
  'sed -i "s#\$EXIT != 0 \&\& -z \$said#\$EXIT != 0#" lib/isedraf/offline/script.py' \
  'FAILED|Error'

inject "D-90 an address in a framework pack hides behind the paragraph-number rule" \
  'python3 scripts/ci/check_privacy.py --scope release' \
  'sed -i "0,/\"not_covered\": \"/s//\"not_covered\": \"5.2.10.$((1)) /" frameworks/ADAE*/pack.json' \
  'UNCLASSIFIED|REAL_OPERATOR'

# The adversarial review of 0.9.0: criteria and the workbook.
inject "ISE-SSH-008 does not know the word sshd -T prints for QUIET" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s#^QUIET_LEVELS = (\"SILENT\", #QUIET_LEVELS = (#" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-PRIV-004 takes the first use_pty of a line" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s#isinstance(f\[1\], int) else -1, f\[5\]))#isinstance(f[1], int) else -1, f[2]))#" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "ISE-PRIV-002 takes the first authenticate setting of a line" \
  'python3 tests/test_criteria_priv.py' \
  'sed -i "s#^            e\[1\]\[5\] if isinstance(e\[1\]\[5\], int) else -1, e\[0\]))\[1\]#            e[1][5] if isinstance(e[1][5], int) else -1))[1]#" lib/isedraf/evaluate/criteria.py' \
  'FAILED|Error'

inject "ISE-PRIV-003 passes a rule that holds only exclusions" \
  'python3 tests/test_criteria_v09.py' \
  'sed -i "s#not by_alias and not only:#not by_alias:#" lib/isedraf/evaluate/criteria_v09.py' \
  'FAILED|Error'

inject "XLSX a repeated reference is copied before it is counted" \
  'python3 tests/test_report_workbook.py' \
  'sed -i "s#^        if self.left\[what\] < 0:#        if False:#" lib/isedraf/report/workbook.py' \
  'FAILED|Error'

# --- the first page, the print header and the baseline matrix (D-140, D-143) ----------------
inject "D-143 a finding that worsened is not on the first page" \
  'python3 tests/test_compare.py' \
  'sed -i "s#^    rows.append(\[\"Findings that worsened\", _material_rows.*#    pass#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "D-143 a report without a comparison says that nothing worsened" \
  'python3 tests/test_compare.py' \
  'sed -i "s#\"unknown\": None}\$#\"unknown\": []}#; s#\"first_finding\": failed\[0\] if failed else None, \"worsened\": None#\"first_finding\": failed[0] if failed else None, \"worsened\": []#; s#\"new\": None,\$#\"new\": [],#" lib/isedraf/report/overview.py' \
  'FAILED|Error'

inject "D-140 the baseline matrix passes over a part" \
  'python3 tests/test_compare.py' \
  'sed -i "s#^            if part.area == area:#            if part.area == area and part.name != \"mounts.active\":#" lib/isedraf/baseline/coverage.py' \
  'FAILED|Error'

inject "D-140 the baseline matrix calls a part tracked that the approved run did not hold" \
  'python3 tests/test_compare.py' \
  'sed -i "s#^    if name in tracked:#    if True:#" lib/isedraf/baseline/coverage.py' \
  'FAILED|Error'

inject "D-136 the domain stays beside the pseudonym of a host" \
  'python3 tests/test_export.py' \
  'sed -i "s#^        text = self._related(self._shapes(self._bytes(text)))#        text = self._shapes(self._bytes(text))#; s#^        for match in _PARTLY.finditer(plain):#        for match in ():#" lib/isedraf/export/sanitize.py' \
  'FAILED|Error'

inject "D-140 the baseline matrix of another host says that nothing was held" \
  'python3 tests/test_compare.py' \
  'sed -i "s#^        tracked = (set(the_profile.*#        tracked = (set(comparison.get(\"sections\") or {})#" lib/isedraf/baseline/coverage.py' \
  'FAILED|Error'

inject "D-143 a finding of both runs is listed as new" \
  'python3 tests/test_compare.py' \
  'sed -i "s# and not both(r))\$#)#" lib/isedraf/report/overview.py' \
  'FAILED|Error'

inject "D-143 a finding evaluated before is shown without its last known result" \
  'python3 tests/test_compare.py' \
  'sed -i "s#^        if row.get(\"last_known_result\"):.*#        if False:#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "D-143 the number of a partly read area stands without that remark" \
  'python3 tests/test_compare.py' \
  'sed -i "s#^        if n is not None and cid in (r.get(\"findings_partly_read\").*#        if False:#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "OUT-020 a printed sheet does not say that verification failed" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#^        out.append(VERIFICATION_FAILED)#        pass#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "OUT-020 the sheets and the page of an imported report are not marked" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#^    if (m.get(\"identity_evidence\") or {}).get(\"import_provenance\"):\$#    if False:#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "D-136 VERIFIED in a sanitized copy is said of the copy" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#^    said = views.before_export(m) if state == views.VERIFIED else None#    said = None#" lib/isedraf/report/layout.py' \
  'FAILED|Error'

inject "NORM-040 the audit reason names a list of levels that is empty" \
  'python3 tests/test_audit_log_window.py' \
  'sed -i "s#^    if short:\$#    if True:#" lib/isedraf/auditsys/acquire.py' \
  'FAILED|Error'

inject "REC-005 a printed list is cut without saying so" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#^    more, marked = total > most, .*#    more, marked = False, False#" lib/isedraf/report/brief.py' \
  'FAILED|Error'

inject "REC-005 a printed sheet holds more than fits on it" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#^        if height(blocks) <= room:#        if True:#" lib/isedraf/report/brief.py' \
  'FAILED|Error'

inject "REC-005 a failed criterion is on no printed sheet" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#if others else \[\]))\$#if False else []))#" lib/isedraf/report/brief.py' \
  'FAILED|Error'

inject "OUT-020 the short print does not carry the warnings of the report" \
  'python3 tests/test_report_scenarios.py' \
  'sed -i "s#^            for spans in layout.page_alerts(report)\]\$#            for spans in []]#" lib/isedraf/report/render.py' \
  'FAILED|Error'

inject "SCOPE-022 a path is turned into bytes by the locale of the user" \
  'python3 tests/test_locale_independence.py Paths' \
  'sed -i "s#^    return path.encode(.utf-8., .surrogateescape.) if .*#    return path#" lib/isedraf/hostio.py' \
  'FAILED|Error'

inject "SCOPE-022 the locale of the user reaches the engine" \
  'python3 tests/test_locale_independence.py EveryLocale' \
  'sed -i "/^unset LANGUAGE\$/,/^export LC_ALL\$/d" bin/isedraf' \
  'FAILED|Error'

inject "STORE-027 the mount table is compared as text, not as bytes" \
  'python3 tests/test_locale_independence.py Mounts' \
  'sed -i "s#^        mount = _unescape(fields\[4\])#        mount = _unescape(fields[4]).decode(\"utf-8\", \"replace\").encode()#" lib/isedraf/stateroot.py' \
  'FAILED|Error'

inject "SCOPE-022 a line of a host file ends where str.splitlines() ends it" \
  'python3 tests/test_locale_independence.py Lines' \
  'sed -i "s#^    found = text.split(.*#    found = text.splitlines() or [\"\"]#" lib/isedraf/textbytes.py' \
  'FAILED|Error'

inject "SCOPE-022 a user name in Greek capitals is taken for a sudo alias" \
  'python3 tests/test_locale_independence.py Words' \
  'sed -i "s#^    elif _ALIAS_NAME.match(value):#    elif value.isupper():#" lib/isedraf/sudo/sources.py' \
  'FAILED|Error'

inject "OUT-020 a package named like a host stops every sanitized copy" \
  'python3 tests/test_export.py Sanitized' \
  'sed -i "s#^        for package in software.get(.packages.) or ():#        for package in ():#" lib/isedraf/export/sanitize.py' \
  'IDENTIFIER_SCAN_HIT'

rm -f /tmp/sd_msg_a /tmp/sd_msg_b
harness_summary
