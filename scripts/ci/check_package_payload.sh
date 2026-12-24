#!/usr/bin/env bash
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Inspect what is INSIDE the built packages, not what we meant to put there.
# Implements: D-86, D-90, GOV-002, EXEC-016
#
# A clean source tree is not a correct package. The DEB staged the payload to
# /usr/isedraf instead of /usr/lib/isedraf, where the launcher looks: it built, it
# installed, and the command did nothing. Nothing in the source tree was wrong.
#
# This unpacks each artifact and checks the bytes a user actually receives.
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="git,ar,tar,rpm,python3,mktemp"
# =============================================================================
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel)"; cd "$ROOT" || exit 2
DIST="${1:-$ROOT/dist}/packages"
FAIL=0
bad() { echo "  FAIL  $*" >&2; FAIL=1; }
ok()  { echo "  OK    $*"; }

[ -d "$DIST" ] || { echo "  FAIL  no built packages at $DIST — run packaging/build.sh" >&2; exit 1; }

# A gate that passes when there is nothing to inspect is not a gate. The build creates
# dist/packages before it stages anything, so a build that dies half way leaves an empty
# directory — and an earlier version of this script walked it, matched no glob, and
# reported success. Count first, judge second.
shopt -s nullglob
count_deb=("$DIST"/*.deb); count_rpm=("$DIST"/*.rpm); count_tgz=("$DIST"/*.tar.gz)
[ "${#count_deb[@]}" -gt 0 ] || bad "no .deb in $DIST — the build produced nothing to verify"
[ "${#count_tgz[@]}" -gt 0 ] || bad "no source tarball in $DIST"
if command -v rpmbuild >/dev/null 2>&1 && [ "${#count_rpm[@]}" -eq 0 ]; then
    bad "rpmbuild is available but no .rpm was produced"
fi
# The deb is assembled from $STAGE by packaging/build.sh; the rpm is assembled by the
# spec's own %install section from the source tarball. Two implementations of "what goes
# in the package" WILL drift - and they had: the rpm shipped two documents where the deb
# shipped four, so an EL user received half the documentation a Debian user did. Nothing
# in either tree was wrong. Comparing the two payloads against each other is the only
# thing that catches it.
DEB="$(find "$DIST" -maxdepth 1 -name '*.deb' ! -name '*latest*' | head -1)"
RPM="$(find "$DIST" -maxdepth 1 -name '*.rpm' ! -name '*latest*' | head -1)"
if [ -n "$DEB" ] && [ -n "$RPM" ] && command -v rpm >/dev/null 2>&1; then
    D="$(mktemp -d)"
    # `copyright` is excluded because it is Debian's licence MECHANISM, not documentation:
    # DEP-5 at /usr/share/doc/<pkg>/copyright is where a .deb states its licence, and an
    # .rpm states the same thing in its `License:` metadata field instead. Requiring both
    # formats to carry both mechanisms would be parity for its own sake. Everything else
    # must still match exactly.
    # Paths relative to the doc directory, regular files only. Basenames were compared
    # until 0.1.0 shipped its guides in docs/: tar lists that directory as "docs/" and
    # rpm as "docs", so identical payloads compared unequal - and a basename comparison
    # could never see a guide installed in the wrong directory.
    ar p "$DEB" data.tar.gz 2>/dev/null | tar tz 2>/dev/null \
        | sed -n 's|^\./||; s|^usr/share/doc/isedraf/||p' | grep -v '/$' \
        | grep -v '^copyright$' | grep -v '^$' | sort -u > "$D/deb"
    rpm -qp --qf '[%{FILEMODES:perms} %{FILENAMES}\n]' "$RPM" 2>/dev/null \
        | sed -n 's|^-[^ ]* /usr/share/doc/isedraf/||p' | sort -u > "$D/rpm"
    if cmp -s "$D/deb" "$D/rpm"; then
        ok "deb and rpm ship the same $(wc -l < "$D/deb" | tr -d ' ') documentation files"
    else
        bad "deb and rpm ship DIFFERENT documentation:"
        diff "$D/deb" "$D/rpm" | sed 's/^/          /' >&2
    fi
    # D-130: the catalogue and every criterion page it links are in the package.
    want="docs/reference/NATIVE_CRITERIA.csv"
    for p in docs/reference/criteria/ISE-*.md; do want="$want $p"; done
    for w in $want; do
        grep -qx "$w" "$D/deb" || bad "deb: $w is not installed (D-130 offline catalogue)"
    done
    # IQ-073: the same comparison for the runtime payload. The rpm copied the whole
    # lib/isedraf tree and so shipped two files the deb did not; no gate saw it.
    ar p "$DEB" data.tar.gz 2>/dev/null | tar tz 2>/dev/null \
        | sed -n 's|^\./||; s|^usr/lib/isedraf/||p' | grep -v '/$' | grep -v '^$' \
        | sort -u > "$D/deblib"
    rpm -qp --qf '[%{FILEMODES:perms} %{FILENAMES}\n]' "$RPM" 2>/dev/null \
        | sed -n 's|^-[^ ]* /usr/lib/isedraf/||p' | sort -u > "$D/rpmlib"
    if [ -s "$D/deblib" ] && cmp -s "$D/deblib" "$D/rpmlib"; then
        ok "deb and rpm ship the same $(wc -l < "$D/deblib" | tr -d ' ') runtime files"
    else
        bad "deb and rpm ship DIFFERENT runtime files:"
        diff "$D/deblib" "$D/rpmlib" | sed 's/^/          /' >&2
    fi
    # D-129 (v0.5 C1, K1): both formats ship the bash completion generated from the command
    # table, byte for byte the committed file.
    COMP=usr/share/bash-completion/completions/isedraf
    # deb members are listed without a leading "./" and rpm's with one; match either.
    ar p "$DEB" data.tar.gz 2>/dev/null | tar xzO --wildcards "*$COMP" > "$D/debcomp" 2>/dev/null
    (cd "$D" && rpm2cpio "$RPM" 2>/dev/null | cpio -i --quiet --to-stdout "./$COMP" \
        > "$D/rpmcomp" 2>/dev/null)
    if [ -s "$D/debcomp" ] && cmp -s "$D/debcomp" packaging/completion/isedraf.bash \
            && cmp -s "$D/debcomp" "$D/rpmcomp"; then
        ok "deb and rpm ship the same generated bash completion"
    else
        bad "the bash completion is missing from a package or differs from packaging/completion/isedraf.bash"
    fi
    # D-129 (owner ruling 2026-11-14): both formats record the one commit they were built from.
    # v0.7 (owner, 2026-11-28, option A): the record is two regular files with the same bytes,
    # the primary one outside the documentation (excludedocs drops doc files). Both paths, in
    # both formats, must hold identical bytes that name the commit this checkout is at.
    SRC=usr/share/isedraf/SOURCE
    DOCSRC=usr/share/doc/isedraf/SOURCE
    for p in "$SRC" "$DOCSRC"; do
        n=$(echo "$p" | tr '/' '_')
        ar p "$DEB" data.tar.gz 2>/dev/null | tar xzO --wildcards "*$p" > "$D/deb$n" 2>/dev/null
        (cd "$D" && rpm2cpio "$RPM" 2>/dev/null | cpio -i --quiet --to-stdout "./$p" \
            > "$D/rpm$n" 2>/dev/null)
    done
    p1=$(echo "$SRC" | tr '/' '_'); p2=$(echo "$DOCSRC" | tr '/' '_')
    head_commit=$(git rev-parse HEAD 2>/dev/null)
    named=$(sed -n 's/^source commit: //p' "$D/deb$p1")
    if grep -Eq '^source commit: [0-9a-f]{40}$' "$D/deb$p1" && cmp -s "$D/deb$p1" "$D/rpm$p1" \
            && cmp -s "$D/deb$p1" "$D/deb$p2" && cmp -s "$D/deb$p1" "$D/rpm$p2" \
            && { [ -z "$head_commit" ] || [ "$named" = "$head_commit" ]; }; then
        ok "deb and rpm record the same source commit at /$SRC and /$DOCSRC, identical bytes ($(echo "$named" | cut -c1-12))"
    else
        bad "the source record is missing from /$SRC or /$DOCSRC in a package, differs between them or between deb and rpm, or does not name this checkout's commit"
    fi
    rm -rf "$D"
fi

[ "$FAIL" -eq 0 ] || { echo "  package payload gate FAILED" >&2; exit 1; }

# Anything here in a payload means a private or generated artifact escaped the build.
#
# The disposable-lab compatibility records under docs/compatibility/records/ are NOT on
# this list: they are the evidence behind the published platform claims, they describe
# machines that were destroyed after each campaign, and the privacy audit classified them
# as safe. A gate that forbids the evidence for a claim it also requires teaches people to
# disable it.
# CLAUDE.md, CONTRIBUTING.md and the development docs are PUBLIC by owner decision and
# ship in the git repository and the source tarball. They must not reach the RUNTIME
# payload: a package installs what the tool needs to run plus the documentation a user
# was meant to read, and contributor guardrails are neither. Verified, not assumed -
# they are absent today and this keeps them absent.
FORBIDDEN_PAYLOAD_DOCS='(^|/)(CLAUDE|CONTRIBUTING|CODE_OF_CONDUCT|AI_ASSISTED_DEVELOPMENT|CHANGELOG)\.md$'
FORBIDDEN_PATHS='(^|/)planning/|(^|/)\.git/|GITHUB_CONNECT|isedraf-w1c|\.pyc$|__pycache__|(^|/)usr/isedraf/|(^|/)dist/|id_ed25519|id_rsa|\.ssh/'
REQUIRED='usr/bin/isedraf usr/lib/isedraf/cli.py usr/lib/isedraf/identity.py usr/lib/isedraf/inventory/collectors.py usr/lib/isedraf/report/model.py usr/lib/isedraf/catalog/native_controls.json usr/lib/isedraf/catalog/verification.json usr/lib/isedraf/report/guidance.json usr/lib/isedraf/report/assets/isedraf-header-2x.png usr/lib/isedraf/report/assets/isedraf-sidebar-2x.png'

check_listing() {   # check_listing <label> <file-with-one-path-per-line>
    local label="$1" listing="$2" missing=""
    for required in $REQUIRED; do
        grep -qE "(^|/)${required}$" "$listing" || missing="$missing $required"
    done
    [ -z "$missing" ] || bad "$label: missing from payload:$missing"
    if grep -qE "$FORBIDDEN_PATHS" "$listing"; then
        bad "$label: forbidden content in payload:"
        grep -E "$FORBIDDEN_PATHS" "$listing" | sed 's/^/          /' >&2
    fi
    if grep -qE "$FORBIDDEN_PAYLOAD_DOCS" "$listing"; then
        bad "$label: development documentation in the runtime payload:"
        grep -E "$FORBIDDEN_PAYLOAD_DOCS" "$listing" | sed 's/^/          /' >&2
    fi
    # The launcher resolves <prefix>/lib/isedraf from its own location.
    grep -qE "(^|/)usr/isedraf/" "$listing" \
        && bad "$label: payload installs to /usr/isedraf; the launcher looks in /usr/lib/isedraf"
    [ "$FAIL" -eq 0 ] && ok "$label: layout correct, no forbidden content"
}

# ---- DEB --------------------------------------------------------------------------------
for deb in "$DIST"/*.deb; do
    [ -e "$deb" ] || continue
    case "$deb" in *latest*) continue;; esac
    T="$(mktemp -d)"
    ar p "$deb" data.tar.gz 2>/dev/null | tar tz > "$T/list" 2>/dev/null \
        || { bad "$(basename "$deb"): data.tar.gz unreadable"; rm -rf "$T"; continue; }
    check_listing "deb $(basename "$deb")" "$T/list"
    ar p "$deb" control.tar.gz 2>/dev/null | tar xzO ./control > "$T/control" 2>/dev/null
    grep -q "^Architecture: all$" "$T/control" \
        || bad "deb: Architecture is not 'all'; the payload has nothing architecture-specific"
    grep -q "^Depends: python3" "$T/control" || bad "deb: no python3 dependency declared"
    rm -rf "$T"
done

# ---- RPM --------------------------------------------------------------------------------
if command -v rpm >/dev/null 2>&1; then
    for pkg in "$DIST"/*.rpm; do
        [ -e "$pkg" ] || continue
        case "$pkg" in *latest*) continue;; esac
        T="$(mktemp -d)"
        rpm -qlp "$pkg" 2>/dev/null | sed 's|^/||' > "$T/list"
        check_listing "rpm $(basename "$pkg")" "$T/list"
        arch="$(rpm -qp --queryformat '%{ARCH}' "$pkg" 2>/dev/null)"
        [ "$arch" = "noarch" ] || bad "rpm: BuildArch is '$arch', expected noarch"
        # RPM's generator re-adds this on its own, and it breaks EL8, which ships no
        # /usr/bin/python3 and runs ISEDRAF on its vendor interpreter.
        # IQ-018: captured first; `rpm | grep -q` under pipefail could report "ok" on SIGPIPE.
        requires="$(rpm -qp --requires "$pkg" 2>/dev/null)"
        if grep -qx "/usr/bin/python3" <<<"$requires"; then
            bad "rpm: an unconditional /usr/bin/python3 requirement reappeared — it would"
            bad "      force a runtime onto EL8 hosts that already have a working one"
        else
            ok "rpm: no unconditional /usr/bin/python3 requirement"
        fi
        rm -rf "$T"
    done
fi

# ---- source tarball ----------------------------------------------------------------------
for tgz in "$DIST"/*.tar.gz; do
    [ -e "$tgz" ] || continue
    case "$tgz" in *latest*) continue;; esac
    T="$(mktemp -d)"
    tar tzf "$tgz" > "$T/list" 2>/dev/null || { bad "tarball unreadable"; rm -rf "$T"; continue; }
    if grep -qE "$FORBIDDEN_PATHS" "$T/list"; then
        bad "tarball: forbidden content:"
        grep -E "$FORBIDDEN_PATHS" "$T/list" | sed 's/^/          /' >&2
    else
        ok "tarball $(basename "$tgz"): no forbidden content"
    fi
    rm -rf "$T"
done

[ "$FAIL" -eq 0 ] || { echo "  package payload gate FAILED" >&2; exit 1; }
echo "  OK    package payloads verified"
