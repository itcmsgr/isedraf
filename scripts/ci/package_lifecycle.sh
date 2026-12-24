#!/bin/sh
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: One package on one distribution: install, upgrade, Standard Audit, report, remove.
# Implements: D-90, D-12
#
# Runs as root INSIDE A DISPOSABLE CONTAINER, never on a workstation or a server: it adds an
# account and installs and removes packages. The package manager resolves the package's own
# dependencies; nothing is preinstalled for it. A container has no systemd, so this proves the
# Standard Audit route only; the Full Audit is proven on virtual machines.
#
# usage: package_lifecycle.sh NEW_PACKAGE [OLD_PACKAGE]
#
# meta:type="ci-gate"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root in a disposable container"
# meta:mutates="the container"
# meta:binaries="apt-get,dnf,zypper,setpriv"
# =============================================================================
set -u
NEW=${1:?usage: package_lifecycle.sh NEW_PACKAGE [OLD_PACKAGE]}
OLD=${2:-}
if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then
    echo "  FAIL  not a container; this script installs and removes packages" >&2; exit 2
fi
fail() { echo "  FAIL  $*" >&2; exit 1; }
ok() { echo "  OK    $*"; }

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -qq update >/dev/null || fail "apt-get update"
    add() { apt-get -qq -y install --no-install-recommends "$1" >/tmp/pm.log 2>&1; }
    drop() { apt-get -qq -y remove isedraf >/tmp/pm.log 2>&1; }
elif command -v dnf >/dev/null 2>&1; then
    # Without -q, which hides what the package says after its installation.
    add() { dnf -y install "$1" >/tmp/pm.log 2>&1; }
    drop() { dnf -q -y remove isedraf >/tmp/pm.log 2>&1; }
elif command -v zypper >/dev/null 2>&1; then
    # 106: a repository could not be refreshed. Accepted only when the package is installed.
    add() {
        # A mirror can refuse one file for a moment; three tries, then it is a failure.
        for _try in 1 2 3; do
            zypper -n -q install --allow-unsigned-rpm "$1" >/tmp/pm.log 2>&1; rc=$?
            if [ "$rc" -eq 0 ] || [ "$rc" -eq 106 ]; then break; fi
            sleep 10
        done
        [ "$rc" -eq 0 ] || { [ "$rc" -eq 106 ] && rpm -q isedraf >/dev/null; }
    }
    drop() { zypper -n -q remove isedraf >/tmp/pm.log 2>&1; }
else
    fail "no known package manager"
fi

if [ -n "$OLD" ]; then
    add "$OLD" || { tail -5 /tmp/pm.log >&2; fail "install of the previous release"; }
    ok "installed the previous release: $(isedraf --version 2>&1 | head -1)"
fi
add "$NEW" || { tail -5 /tmp/pm.log >&2; fail "install of the new package"; }
grep "ISEDRAF is ready" /tmp/pm.log >/dev/null || fail "the package manager showed no first steps"
ok "installed: $(isedraf --version 2>&1 | head -1)"
[ -d /var/lib/isedraf ] || fail "the package did not create /var/lib/isedraf"

# An ordinary account; written directly because minimal images have no useradd.
echo "lifecycle:x:4321:4321::/home/lifecycle:/bin/sh" >> /etc/passwd
echo "lifecycle:x:4321:" >> /etc/group
mkdir -m 0700 /home/lifecycle && chown 4321:4321 /home/lifecycle
# Not a dependency of the package; this script uses it, and one minimal image has none.
command -v setpriv >/dev/null 2>&1 || dnf -q -y install util-linux >/tmp/pm.log 2>&1 \
    || fail "setpriv is missing and cannot be installed"
as_user() { (cd /home/lifecycle && setpriv --reuid 4321 --regid 4321 --clear-groups \
    env -i HOME=/home/lifecycle PATH=/usr/bin:/bin LANG=C.UTF-8 "$@"); }

# 2 is an audit with areas that were not tested, the normal answer for an ordinary user.
as_user isedraf audit >/tmp/audit.out 2>&1; rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || { tail -15 /tmp/audit.out >&2; fail "isedraf audit ended with $rc"; }
ok "isedraf audit ended with $rc"
as_user isedraf evaluate >/tmp/evaluate.out 2>&1; rc=$?
case "$rc" in 0|1|2|3|6) ok "isedraf evaluate ended with $rc" ;;
    *) tail -15 /tmp/evaluate.out >&2; fail "isedraf evaluate ended with $rc" ;; esac
# 2: the report of a run with areas that were not fully collected.
as_user isedraf report --html >/tmp/report.html 2>/tmp/report.err; rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || { tail -5 /tmp/report.err >&2; fail "isedraf report --html ended with $rc"; }
tail -c 200 /tmp/report.html | tr -d '\n' | grep '</html>' >/dev/null || fail "the HTML report is not whole"
ok "isedraf report --html: $(wc -c </tmp/report.html) bytes"
as_user isedraf verify >/tmp/verify.out 2>&1 || { tail -15 /tmp/verify.out >&2; fail "isedraf verify"; }
ok "isedraf verify"

# Evidence of a Full Audit would be here. rpm removes its own directory when it is empty, so
# the question is whether a file in it survives the removal.
echo kept > /var/lib/isedraf/lifecycle-marker || fail "cannot write the marker"
drop || { tail -5 /tmp/pm.log >&2; fail "removal"; }
[ ! -e /usr/bin/isedraf ] || fail "the program is still there after removal"
[ "$(cat /var/lib/isedraf/lifecycle-marker 2>/dev/null)" = kept ] || fail "removal deleted evidence in /var/lib/isedraf"
ok "removed; the files in /var/lib/isedraf were kept"
