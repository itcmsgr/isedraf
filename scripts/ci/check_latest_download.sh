#!/usr/bin/env bash
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: After a release is published, prove that the README's download links work.
# Implements: D-88
#
# Downloads each fixed-name file as an anonymous user would and compares it with the SHA256SUMS
# of the same release, and with the versioned file it is a copy of. A release that was
# published without the fixed names, or with other bytes under them, fails here. Run by a
# person after publication; not part of make check, which needs no network.
#
# meta:type="release-check"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="a temporary directory only"
# meta:binaries="git,curl,sha256sum,awk,mktemp"
# =============================================================================
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)" || exit 2
BASE="https://github.com/itcmsgr/isedraf/releases/latest/download"
WORK="$(mktemp -d)" || exit 2
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 2
curl -fsSLO "$BASE/SHA256SUMS" || { echo "  FAIL  SHA256SUMS cannot be downloaded" >&2; exit 1; }
FAIL=0
LIST="$(git -C "$HERE" show HEAD:packaging/downloads.tsv | awk -F'\t' '$1 !~ /^#/ && NF == 3 {print $1}')"
[ -n "$LIST" ] || { echo "  FAIL  no download names to check" >&2; exit 2; }
for name in $LIST; do
    if ! curl -fsSLO "$BASE/$name"; then
        echo "  FAIL  $name cannot be downloaded" >&2; FAIL=1; continue
    fi
    got="$(sha256sum "$name" | awk '{print $1}')"
    want="$(awk -v n="$name" '$2 == n {print $1}' SHA256SUMS)"
    copies="$(awk -v d="$got" '$1 == d' SHA256SUMS | wc -l)"
    if [ "$got" != "$want" ]; then
        echo "  FAIL  $name does not match SHA256SUMS" >&2; FAIL=1
    elif [ "$copies" -lt 2 ]; then
        echo "  FAIL  $name is not the same file as a versioned package" >&2; FAIL=1
    else
        echo "  OK    $name $got"
    fi
done
exit "$FAIL"
