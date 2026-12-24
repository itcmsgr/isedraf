#!/usr/bin/env bash
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Build the release artifacts — tarball, .deb, .rpm and SHA256SUMS.build.
# Implements: EXEC-016, D-12, D-84
#
# ARCHITECTURE-INDEPENDENT BY CONSTRUCTION. The payload is Python standard library with
# no compiled component, so the DEB is `Architecture: all` and the RPM is `noarch`: one
# artifact installs on x86_64 and aarch64 alike. Nothing here cross-compiles because
# there is nothing to compile.
#
# The .deb is assembled with `ar` and `tar` rather than dpkg-deb, so the build needs no
# Debian tooling and runs on any host - which is the same reason the product itself has
# no runtime dependencies.
#
# meta:type="tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="dist/ only"
# meta:binaries="git,tar,gzip,ar,sha256sum,rpmbuild"
# =============================================================================
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel)"; cd "$ROOT" || exit 2
# The rights of what is written here come from this line, not from the person who builds: with
# another umask three entries of the DEB's control archive had other rights, and so other bytes.
umask 022

VERSION="$(tr -d '[:space:]' < VERSION)"
# Debian orders `~` BEFORE the release, so 0.1.0~alpha1 < 0.1.0. RPM needs the same
# ordering expressed differently: version 0.1.0 with release 0.alpha1.
DEB_VERSION="${VERSION/-/\~}"
RPM_VERSION="${VERSION%%-*}"
RPM_RELEASE="0.${VERSION#*-}"
[ "$RPM_RELEASE" = "0.$VERSION" ] && RPM_RELEASE="1"
# D-129 (owner ruling 2026-11-14): a development build (VERSION ending in -dev) carries the
# source commit in its package version, so two builds are never mistaken for each other or
# for a published release. The commit time (UTC, from the commit, not the clock) comes first
# so successive builds upgrade in order; both formats order it below every prerelease and
# release of the same version: 0.5.0~dev.<time>.g<commit> < 0.5.0~rc1 < 0.5.0 (deb); rpm
# version 0.5.0 with release 0.<label>.<time>.g<commit>, label "dev", below 0.rc1 and 1.
SOURCE_COMMIT="$(git rev-parse --verify 'HEAD^{commit}')" || die "no commit to build from"
COMMIT_TIME="$(date -u -d "@$(git log -1 --pretty=%ct)" +%Y%m%d%H%M%S)" || die "commit time"
case "$VERSION" in
    *-dev)
        DEV_BUILD="$COMMIT_TIME.g${SOURCE_COMMIT:0:12}"
        DEB_VERSION="$DEB_VERSION.$DEV_BUILD"
        RPM_RELEASE="$RPM_RELEASE.$DEV_BUILD" ;;
esac
DIST="$ROOT/dist"
STAGE="$DIST/stage"
MAINTAINER="Antonios Voulvoulis / ITCMS <contact@itcms.gr>"
DESCRIPTION="Linux host evidence and assurance tool"

say() { echo "  $*"; }
die() { echo "  FAIL  $*" >&2; exit 1; }

rm -rf "$DIST"; mkdir -p "$DIST/packages"

# ---- 1. the payload, assembled once and shared by every artifact ----------------------
# The .deb payload is staged from the working tree, while the .rpm is built from a
# `git archive HEAD` tarball. With uncommitted changes the two formats of one build carried
# DIFFERENT code - an "alpha2" rpm holding alpha1 (GA lifecycle proof, 2026-09-28). Both
# must come from one committed source, so a tree with changes to tracked files is refused.
[ -z "$(git status --porcelain --untracked-files=no)" ] \
    || die "the working tree has uncommitted changes; packages are built from a commit only, so the deb and rpm carry the same code"
# SNAP-020 embeds ENGINE_VERSION in the code as "the VERSION file verbatim", and it is
# written into every snapshot manifest as provenance. A package whose VERSION was bumped
# without the engine constant installs as one version and stamps another into evidence
# (found by the GA lifecycle proof, 2026-09-28). Refuse to build that.
ENGINE_VERSION="$(sed -n 's/^ENGINE_VERSION = "\([^"]*\)".*/\1/p' lib/isedraf/__init__.py)"
[ "$ENGINE_VERSION" = "$VERSION" ] \
    || die "VERSION is $VERSION but lib/isedraf/__init__.py ENGINE_VERSION is ${ENGINE_VERSION:-missing}; they must match (SNAP-020)"
say "staging payload for $VERSION"
install -d -m 0755 "$STAGE/usr/bin" "$STAGE/usr/lib/isedraf" \
                   "$STAGE/usr/share/doc/isedraf"
install -m 0755 bin/isedraf "$STAGE/usr/bin/isedraf"
# AUTH-027 (D-124, refined 2026-10-08): the Full Audit state root is NOT payload - dpkg
# replaces an existing file or dangling symlink with a payload directory. The postinst
# creates it only when nothing exists at the path; the runtime validates it.
# D-60 as amended by AUTH-012: the isedraf account is declared by a sysusers file.
install -D -m 0644 packaging/sysusers/isedraf.conf "$STAGE/usr/lib/sysusers.d/isedraf.conf"
# git ls-files, so an untracked scratch file can never be shipped by accident.
for f in $(git ls-files 'lib/isedraf/*.py' 'lib/isedraf/**/*.py'); do
    # $STAGE/usr/lib/isedraf/... - an earlier version stripped "lib/" and installed to
    # /usr/isedraf, where the launcher does not look. The package built, installed, and
    # then did nothing.
    install -D -m 0644 "$f" "$STAGE/usr/$f" || die "staging $f"
done
# D-125: the native control catalog is data the runtime reads (evaluate, explain, report), so
# it ships with the code. The loop above stages Python only; the RPM copies the whole tree.
install -D -m 0644 lib/isedraf/catalog/native_controls.json \
    "$STAGE/usr/lib/isedraf/catalog/native_controls.json" || die "staging the native control catalog"
# D-134: where each criterion was verified, read by `isedraf explain`; with the code, not the
# documentation, so that an RPM installed without documentation still has it.
install -D -m 0644 lib/isedraf/catalog/verification.json \
    "$STAGE/usr/lib/isedraf/catalog/verification.json" || die "staging the verification matrix"
# ISR-TASK-005: the report knowledge base (administrator guidance), read by `isedraf report`.
install -D -m 0644 lib/isedraf/report/guidance.json \
    "$STAGE/usr/lib/isedraf/report/guidance.json" || die "staging the report knowledge base"
# D-112, OD-08: a framework pack is payload only when it is in frameworks/, where check_licensing.py
# admits nothing without a recorded rights review. None there means none shipped.
for f in $(git ls-files 'frameworks/*/pack.json'); do
    install -D -m 0644 "$f" "$STAGE/usr/lib/isedraf/frameworks/$(basename "$(dirname "$f")").json" \
        || die "staging the framework pack $f"
done
# OD-V08-13: the two ISEDRAF logo renditions the HTML report embeds.
for f in isedraf-header-2x.png isedraf-sidebar-2x.png; do
    install -D -m 0644 "lib/isedraf/report/assets/$f" \
        "$STAGE/usr/lib/isedraf/report/assets/$f" || die "staging the report logo $f"
done
find "$STAGE/usr/lib/isedraf" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null
find "$STAGE" -name '*.pyc' -delete 2>/dev/null
install -m 0644 LICENSE "$STAGE/usr/share/doc/isedraf/LICENSE" 2>/dev/null || true
install -m 0644 README.md "$STAGE/usr/share/doc/isedraf/README.md"
# Debian's licence mechanism is /usr/share/doc/<pkg>/copyright in DEP-5 format, and the
# package shipped none: the RPM declared `License: MPL-2.0` in its metadata while the DEB
# said nothing anywhere a tool could read. A licence the packaging format cannot express
# is a licence a package manager cannot report.
install -m 0644 packaging/deb/copyright "$STAGE/usr/share/doc/isedraf/copyright"
install -m 0644 docs/reference/PLATFORM_COMPATIBILITY.md \
    "$STAGE/usr/share/doc/isedraf/PLATFORM_COMPATIBILITY.md"
install -m 0644 docs/operator/STORAGE_AND_OUTPUTS.md \
    "$STAGE/usr/share/doc/isedraf/STORAGE_AND_OUTPUTS.md"
# The README links its five guides as docs/<GUIDE>.md; installing them at the same relative
# path keeps those links working in an installed copy (GA v0.1 public docs).
install -d -m 0755 "$STAGE/usr/share/doc/isedraf/docs"
for guide in GETTING_STARTED EVIDENCE_MODEL AUDITOR_GUIDE AUDITING_ISEDRAF REPORT_GUIDE SECURITY_AND_LIMITATIONS; do
    install -m 0644 "docs/$guide.md" "$STAGE/usr/share/doc/isedraf/docs/$guide.md"
done
# D-129 (v0.5 K1): the command reference generated from the command table, offline, and the
# bash completion generated from the same table. bash-completion loads the file on demand
# from this directory; without that package the file is simply never read (no dependency).
install -m 0644 docs/reference/CLI.md "$STAGE/usr/share/doc/isedraf/docs/CLI.md"
# D-130 (v0.6): the native criteria catalogue and one page per criterion, offline, at the paths the
# catalogue's documentation column names (docs/reference/...), relative to this directory.
install -D -m 0644 docs/reference/NATIVE_CRITERIA.csv \
    "$STAGE/usr/share/doc/isedraf/docs/reference/NATIVE_CRITERIA.csv" || die "staging the catalogue"
for page in docs/reference/criteria/ISE-*.md; do
    install -D -m 0644 "$page" "$STAGE/usr/share/doc/isedraf/$page" || die "staging $page"
done
install -D -m 0644 packaging/completion/isedraf.bash \
    "$STAGE/usr/share/bash-completion/completions/isedraf" || die "staging the bash completion"
# The source record: which commit both packages were built from. One file, written once and
# shipped by the deb and the rpm alike (the rpm receives it as Source1).
SOURCE_RECORD="$DIST/SOURCE"
{ echo "ISEDRAF $VERSION"
  echo "source commit: $SOURCE_COMMIT"
  echo "commit time: $(date -u -d "@$(git log -1 --pretty=%ct)" +%Y-%m-%dT%H:%M:%SZ)"
  echo "deb version: $DEB_VERSION"
  echo "rpm version: $RPM_VERSION-$RPM_RELEASE"
} > "$SOURCE_RECORD" || die "source record"
# v0.7 (owner, 2026-11-28, option A): the record, written once above, is installed as two
# regular files with the same bytes. /usr/share/isedraf/SOURCE is the primary path: it is not
# documentation, so a host that excludes documentation at install (openSUSE:
# rpm.install.excludedocs = yes) still has it. /usr/share/doc/isedraf/SOURCE stays for existing
# tools and guides. No link: the SBOM unpacker admits regular files and directories only (IQ-071).
install -D -m 0644 "$SOURCE_RECORD" "$STAGE/usr/share/isedraf/SOURCE" || die "staging the source record"
install -m 0644 "$SOURCE_RECORD" "$STAGE/usr/share/doc/isedraf/SOURCE" || die "staging the source record"

# D-17/D-86: bytecode is never shipped.
# IQ-018: captured, not piped into `grep -q` (under pipefail SIGPIPE could skip it).
stray_bytecode="$(find "$STAGE" -name '*.pyc' -o -name '__pycache__')"
[ -z "$stray_bytecode" ] || die "bytecode found in the staged payload (D-86)"
# The launcher resolves <prefix>/lib/isedraf from its own location. If the payload is
# not exactly there, the package installs cleanly and the command does nothing.
[ -f "$STAGE/usr/lib/isedraf/cli.py" ] || die "payload layout wrong: expected usr/lib/isedraf/cli.py"
[ -x "$STAGE/usr/bin/isedraf" ] || die "launcher missing or not executable"
[ ! -e "$STAGE/var/lib/isedraf" ] || die "state root staged as payload (AUTH-027)"
say "payload: $(find "$STAGE" -type f | wc -l) files, layout verified"

# ---- 2. source tarball -----------------------------------------------------------------
TARBALL="$DIST/packages/isedraf-$VERSION.tar.gz"
git archive --format=tar --prefix="isedraf-$VERSION/" HEAD \
    | gzip -n9 > "$TARBALL" || die "git archive failed"
say "tarball: $(basename "$TARBALL")"

# ---- 3. DEB, assembled with ar and tar -------------------------------------------------
DEBROOT="$DIST/debroot"
rm -rf "$DEBROOT"; mkdir -p "$DEBROOT/DEBIAN"
cp -a "$STAGE/." "$DEBROOT/"
# Installed-Size, computed from the FILE SIZES rather than from `du`. `du -sk` reports
# DISK usage, which depends on the filesystem: the same payload measured 224 on btrfs
# and 260 on the runner's ext4, so the deb carried a property of the build machine's
# filesystem and could never reproduce across machines. Debian policy asks for an
# estimate in KiB; summing ceil(bytes/1024) per file is an estimate that depends only
# on the payload.
INSTALLED_KB=$(find "$DEBROOT/usr" -type f -printf '%s\n' \
    | awk '{ total += int(($1 + 1023) / 1024) } END { print total + 0 }')
sed -e "s|@VERSION@|$DEB_VERSION|g" -e "s|@MAINTAINER@|$MAINTAINER|g" \
    -e "s|@INSTALLED_SIZE@|$INSTALLED_KB|g" -e "s|@DESCRIPTION@|$DESCRIPTION|g" \
    packaging/deb/control.in > "$DEBROOT/DEBIAN/control" || die "deb control"
install -m 0755 packaging/deb/postinst "$DEBROOT/DEBIAN/postinst" || die "deb postinst"

# Sorted, in the C locale. `find` returns directory order, which is a property of the
# FILESYSTEM: the same payload produced the same 24 lines in a different sequence on
# btrfs and on ext4, so the control archive - and therefore the .deb - differed across
# machines while the payload was byte-identical.
#
# This is NORM-037 in the packaging rather than in the engine: a set-like field entered
# an artifact unordered. The engine has had a gate and an injection for that since W1-A;
# the package build did not.
( cd "$DEBROOT" && find usr -type f -print0 | LC_ALL=C sort -z \
    | xargs -0 sha256sum > DEBIAN/sha256sums ) || die "deb sha256sums"

DEB="$DIST/packages/isedraf_${DEB_VERSION}_all.deb"
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
echo "2.0" > "$TMPD/debian-binary"
# --sort=name and a fixed mtime: the same input must produce the same bytes, which is the
# same property the evidence engine is built around.
TARFLAGS="--sort=name --owner=root:0 --group=root:0 --mtime=@0 --format=gnu"
# shellcheck disable=SC2086
tar $TARFLAGS -czf "$TMPD/control.tar.gz" -C "$DEBROOT/DEBIAN" . || die "control.tar.gz"
# shellcheck disable=SC2086
tar $TARFLAGS -czf "$TMPD/data.tar.gz" -C "$DEBROOT" usr || die "data.tar.gz"
# `ar rcD` — DETERMINISTIC mode. Plain `ar rc` writes the current time, the builder's
# numeric uid and the builder's gid into every member header, so two builds of an
# identical tree produced different bytes, and the artifact carried the build account's
# UID to every person who downloaded it. Both were true of every package built so far.
( cd "$TMPD" && ar rcD "$DEB" debian-binary control.tar.gz data.tar.gz ) || die "ar"
say "deb: $(basename "$DEB")"

# ---- 4. RPM ------------------------------------------------------------------------------
# SOURCE_DATE_EPOCH is taken from the commit being built, not from the clock, so rpm's
# BUILDTIME and every packaged mtime are a property of the SOURCE rather than of the
# moment someone happened to run this. Without it the same tree produced a different
# .rpm every time, which makes "rebuild it yourself and compare" impossible.
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct 2>/dev/null || echo 0)"
export SOURCE_DATE_EPOCH
if command -v rpmbuild >/dev/null 2>&1; then
    RPMTOP="$DIST/rpmbuild"
    mkdir -p "$RPMTOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
    cp "$TARBALL" "$RPMTOP/SOURCES/"
    cp "$SOURCE_RECORD" "$RPMTOP/SOURCES/SOURCE"
    sed -e "s|@VERSION@|$RPM_VERSION|g" -e "s|@RELEASE@|$RPM_RELEASE|g" \
        -e "s|@FULLVERSION@|$VERSION|g" -e "s|@DESCRIPTION@|$DESCRIPTION|g" \
        packaging/rpm/isedraf.spec.in > "$RPMTOP/SPECS/isedraf.spec" || die "rpm spec"
    rpmbuild --define "_topdir $RPMTOP" --define "_sourcedir $RPMTOP/SOURCES" \
             --define "_buildhost isedraf-build" \
             --define "use_source_date_epoch_as_buildtime 1" \
             --define "clamp_mtime_to_source_date_epoch 1" \
             -bb "$RPMTOP/SPECS/isedraf.spec" >"$DIST/rpmbuild.log" 2>&1 \
        || { tail -20 "$DIST/rpmbuild.log" >&2; die "rpmbuild failed"; }
    found="$(find "$RPMTOP/RPMS" -name '*.rpm' | head -1)"
    [ -n "$found" ] || die "rpmbuild produced no package"
    cp "$found" "$DIST/packages/isedraf-$RPM_VERSION-$RPM_RELEASE.noarch.rpm"
    say "rpm: isedraf-$RPM_VERSION-$RPM_RELEASE.noarch.rpm"
else
    say "SKIP rpm: rpmbuild is not installed on this builder"
fi

# ---- 5. stable aliases, so a user never has to find a version number --------------------
# GitHub serves /releases/latest/download/<name> only for an EXACT asset name, so each
# artifact is published twice: once versioned and immutable for the record, once under a
# fixed name so one documented URL keeps working across every release.
( cd "$DIST/packages" || exit 1
  for f in isedraf_*_all.deb;        do [ -e "$f" ] && cp "$f" "isedraf-latest_all.deb"; done
  for f in isedraf-*.noarch.rpm;     do [ -e "$f" ] && cp "$f" "isedraf-latest.noarch.rpm"; done
  for f in isedraf-*.tar.gz;         do case "$f" in *latest*) continue;; esac
                                       [ -e "$f" ] && cp "$f" "isedraf-latest.tar.gz"; done
) 2>/dev/null

# ---- 5b. one download per system -----------------------------------------------------------
# What a user downloads: https://.../releases/latest/download/isedraf-debian12.deb and so on,
# the name of their own system and no version number. The packages are architecture- and
# distribution-independent, so every name is a byte-identical copy of the one .deb or .rpm.
# Kept outside dist/packages: these are names for people, not further artifacts.
mkdir -p "$DIST/downloads"
while IFS="$(printf '\t')" read -r name kind system; do
    case "$name" in ''|'#'*) continue;; esac
    case "$kind" in
        deb) src="$DIST/packages/isedraf-latest_all.deb" ;;
        rpm) src="$DIST/packages/isedraf-latest.noarch.rpm" ;;
        *) die "packaging/downloads.tsv: unknown kind for $name ($system)" ;;
    esac
    [ -e "$src" ] || continue
    cp "$src" "$DIST/downloads/$name" || die "download copy $name"
done < packaging/downloads.tsv

# ---- 5c. the sample reports: one invented host in the five report forms --------------------
python3 -B "$ROOT/scripts/docs/release_samples.py" "$DIST/samples" || die "the sample reports"

# ---- 6. SHA256SUMS.build — the local ground truth -----------------------------------------
# Named .build deliberately. The release workflow downloads the published assets back and
# regenerates SHA256SUMS from what a USER actually receives, then compares the two. A
# checksum computed only over what we uploaded cannot detect a corrupted upload.
( cd "$DIST/packages" && sha256sum ./* | sed 's| \./| |' > "$DIST/SHA256SUMS.build" )
# ---- 7. SBOM per artifact, from the FINAL package ------------------------------------------
# Generated here rather than only in the release workflow, so it is exercised on every
# local build instead of first running on the day it matters. Standard library only: a
# third-party SBOM generator would add a supply-chain dependency in order to document the
# absence of supply-chain dependencies.
# The `latest` aliases are byte-identical copies of the versioned artifacts and are skipped;
# an SBOM for each would be the same document twice under two names.
mkdir -p "$DIST/sbom"
for a in "$DIST"/packages/*; do
    case "$(basename "$a")" in *latest*|SHA256SUMS*) continue;; esac
    case "$a" in *.deb|*.rpm|*.tar.gz) ;; *) continue;; esac
    python3 "$ROOT/scripts/ci/generate_sbom.py" "$a" "$DIST/sbom/$(basename "$a").spdx.json" \
        || die "SBOM generation failed for $(basename "$a")"
done

say "artifacts:"
sed 's/^/    /' "$DIST/SHA256SUMS.build"
echo "  build complete: $DIST"
