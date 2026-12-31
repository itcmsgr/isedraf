# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Installed packages, and the sources the package manager is set to fetch from (v0.10).
# Implements: D-66, D-82, SCOPE-022, SCOPE-045
#
# Facts only. The package manager's own local database is asked for the packages; its
# configuration files are read for the sources. No index is refreshed, no source is contacted,
# and nothing here says whether a version is current or has a known defect (D-08).
#
# A source address can carry a user name and a password. They are removed here, before anything is
# stored, together with the query of the address.
#
# meta:type="collector"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="dpkg-query,rpm (both optional, detected)"
# =============================================================================
"""Installed packages and configured package sources; nothing is contacted or refreshed."""
import os
import re

from . import model
from .. import coverage, textbytes
from ..hostio import (IO_ERROR, NOT_FOUND, OUTPUT_LIMIT, PERMISSION_DENIED, list_names, os_path,
                      read_file, recorded, run)

DPKG_STATUS = "var/lib/dpkg/status"
APT_LIST = "etc/apt/sources.list"
APT_DIRECTORY = "etc/apt/sources.list.d"
DNF_MAIN = ("etc/dnf/dnf.conf", "etc/yum.conf")
REPO_DIRECTORIES = ("etc/yum.repos.d", "etc/distro.repos.d", "etc/zypp/repos.d")
DPKG_QUERY = ("dpkg-query", "-W", "-f",
              "${binary:Package}\\t${Version}\\t${Architecture}\\t${db:Status-Abbrev}\\t"
              "${Maintainer}\\n")
RPM_QUERY = ("rpm", "-qa", "--qf",
             "%{NAME}\\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n")
QUERY_SECONDS = 30
DPKG, RPM = "dpkg", "rpm"
INSTALLED, INCOMPLETE = "INSTALLED", "INCOMPLETE"
# What the configuration says about signatures of a source. NOT_SET: neither the source nor the
# main configuration says it, so the program's own default applies, which differs by version.
REQUIRED, SWITCHED_OFF, NOT_SET, DEFAULT = "REQUIRED", "SWITCHED_OFF", "NOT_SET", "DEFAULT"
_YES = ("1", "yes", "true", "on", "enabled")
_NO = ("0", "no", "false", "off", "disabled")
MIRROR_LIST = re.compile(r"^mirror\+file:(?://)?/(etc/apt/.+)$")
_ADDRESS = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(?://([^/?#]*))?([^?#]*)")


def address(text):
    """{'url', 'host', 'credentials_removed'} of a source address, without account and query."""
    text = text.strip()
    found = _ADDRESS.match(text)
    if not found:
        return {"url": text.rsplit("@", 1)[-1].split("?", 1)[0], "host": None,
                "credentials_removed": "@" in text}
    scheme, authority, path = found.group(1).lower(), found.group(2), found.group(3)
    if authority is None:                                          # file:/srv, cdrom:[name]/
        first, slash, rest = path.partition("/")
        return {"url": "%s:%s%s%s" % (scheme, first.rsplit("@", 1)[-1], slash, rest), "host": None,
                "credentials_removed": "@" in first}
    account, at, place = authority.rpartition("@")
    host = place if place.startswith("[") else place.split(":", 1)[0]
    return {"url": "%s://%s%s" % (scheme, place, path), "host": host.lower() or None,
            "credentials_removed": bool(at)}


def _source(name, path, kind, places, enabled, signatures, detail=None):
    return {"name": name, "file": path, "kind": kind, "enabled": enabled,
            "signatures": signatures, "detail": detail or None, "mirror_list": None,
            "addresses": [address(p) for p in places]}


def parse_dpkg(text):
    """(packages, lines that could not be read). A removed package is not an installed one."""
    out, bad = [], 0
    for line in textbytes.lines(text):
        parts = line.split("\t")
        if len(parts) != 5 or not parts[0]:
            bad += 1 if line.strip() else 0
            continue
        state = parts[3].strip()[1:2]
        if state in ("n", "c"):
            continue
        out.append({"name": parts[0], "version": parts[1], "architecture": parts[2] or None,
                    "state": INSTALLED if state == "i" else INCOMPLETE,
                    # The name only: the address of a person is not needed to know the supplier.
                    "supplier": parts[4].split("<", 1)[0].strip() or None})
    return out, bad


def parse_rpm(text):
    out, bad = [], 0
    for line in textbytes.lines(text):
        parts = line.split("\t")
        if len(parts) != 4 or not parts[0]:
            bad += 1 if line.strip() else 0
            continue
        if parts[0] == "gpg-pubkey":                       # an imported key, not a program
            continue
        name, version, arch, vendor = [None if p in ("", "(none)") else p for p in parts]
        out.append({"name": name, "version": version, "architecture": arch, "state": INSTALLED,
                    "supplier": vendor})
    return out, bad


def _trust(value):
    return SWITCHED_OFF if (value or "").lower() in _YES else DEFAULT


def parse_sources_list(text, path):
    """The one-line format of sources.list(5). A line that is a comment is a source nobody uses."""
    out, bad = [], 0
    for raw in textbytes.lines(text):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        found = re.match(r"^(deb|deb-src)\s+(?:\[([^\]]*)\]\s+)?(cdrom:\[[^\]]*\]\S*|\S+)\s+(.+)$",
                         line)
        if not found:
            bad += 1
            continue
        options = dict(o.split("=", 1) for o in (found.group(2) or "").split() if "=" in o)
        out.append(_source(found.group(4).split()[0], path, found.group(1), [found.group(3)], True,
                           _trust(options.get("trusted")), " ".join(found.group(4).split())))
    return out, bad


def parse_deb822(text, path):
    """The .sources format: one stanza may name several types, addresses and suites."""
    out, bad, stanzas, fields, last = [], 0, [], {}, None
    for raw in textbytes.lines(text) + [""]:
        if raw.startswith("#"):
            continue
        if not raw.strip():
            stanzas += [fields] if fields else []
            fields, last = {}, None
        elif raw[0] in " \t" and last:
            fields[last] += " " + raw.strip()
        elif ":" in raw:
            last, value = raw.split(":", 1)
            last = last.strip().lower()
            fields[last] = value.strip()
        else:
            bad += 1
    for f in stanzas:
        if not f.get("types") or not f.get("uris"):
            bad += 1
            continue
        suites = f.get("suites", "").split()
        for kind in f["types"].split():
            out.append(_source(suites[0] if suites else kind, path, kind, f["uris"].split(),
                               f.get("enabled", "yes").lower() not in _NO,
                               _trust(f.get("trusted")),
                               " ".join(suites + f.get("components", "").split())))
    return out, bad


def _ini(text):
    """([(section, {key: value})], bad lines); an indented line continues the value before it."""
    out, bad, last = [], 0, None
    for raw in textbytes.lines(text):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and "]" in line:
            out.append((line[1:line.index("]")], {}))
            last = None
        elif raw[0] in " \t" and last and out:
            out[-1][1][last] += " " + line
        elif "=" in line and out:
            last, value = line.split("=", 1)
            last = last.strip().lower()
            out[-1][1][last] = value.strip()
        else:
            bad += 1
    return out, bad


def _signatures(values, main):
    for value in (values.get("pkg_gpgcheck"), values.get("gpgcheck"), main.get("pkg_gpgcheck"),
                  main.get("gpgcheck")):
        if value is not None:
            word = value.lower()
            return REQUIRED if word in _YES else SWITCHED_OFF if word in _NO else NOT_SET
    return NOT_SET


def parse_repo(text, path, main=None):
    sections, bad = _ini(text)
    out = []
    for name, values in sections:
        if name == "main":
            continue
        places = []
        for key in ("baseurl", "mirrorlist", "metalink"):
            places += [p for p in re.split(r"[\s,]+", values.get(key, "")) if p]
        out.append(_source(name, path, "rpm", places,
                           values.get("enabled", "1").lower() not in _NO,
                           _signatures(values, main or {}), values.get("name")))
    return out, bad


class _Files(object):
    """The configuration files read, and what kept one from being complete evidence."""

    def __init__(self, root):
        self.root, self.problems, self.denied, self.read = root, [], False, []

    def _failed(self, path, detail):
        if detail != NOT_FOUND:
            self.problems.append("/%s (%s)" % (path, detail))
            self.denied = self.denied or detail == PERMISSION_DENIED

    def text(self, path):
        outcome = read_file(os.path.join(self.root, path))
        if not outcome.ok:
            self._failed(path, outcome.detail)
            return None
        self.read.append("/" + path)
        return outcome.value

    def names(self, directory, endings):
        full = os.path.join(self.root, directory)
        try:
            return ["%s/%s" % (directory, n) for n in sorted(list_names(full))
                    if n.endswith(endings) and not n.startswith(".")]
        except PermissionError:
            self._failed(directory, PERMISSION_DENIED)
        except FileNotFoundError:
            pass
        except OSError:
            self._failed(directory, IO_ERROR)
        return []

    def parsed(self, path, parser, *more):
        text = self.text(path)
        if text is None:
            return []
        rows, bad = parser(text, "/" + path, *more)
        if bad:
            self.problems.append("/%s (%d line(s) not read)" % (path, bad))
        return rows


def parse_mirror_list(text):
    """The addresses of an apt mirror list: one a line, options after a blank. (addresses, bad)."""
    out, bad = [], 0
    for line in textbytes.lines(text):
        first = (textbytes.words(line, 1) or [""])[0]
        if not first or first.startswith("#"):
            continue
        place = address(first)
        if place["host"]:
            out.append(place)
        else:
            bad += 1
    return out, bad


def _follow_lists(files, sources):
    """A source can name a list of mirrors in place of a server, as the cloud images of Debian do.
    What is in the list is where the packages come from. Only a file below /etc/apt is read; any
    other list stays as the address it is."""
    for source in sources:
        places = []
        for place in source["addresses"]:
            path = MIRROR_LIST.match(place["url"])
            rows, bad = [], 0
            if path and ".." not in path.group(1).split("/"):
                text = files.text(path.group(1))
                rows, bad = parse_mirror_list(text) if text is not None else ([], 0)
            if bad:
                files.problems.append("/%s (%d line(s) not read)" % (path.group(1), bad))
            if rows:
                source["mirror_list"] = "/" + path.group(1)
            places += rows or [place]
        source["addresses"] = places
    return sources


def _apt_sources(files):
    out = files.parsed(APT_LIST, parse_sources_list)
    for path in files.names(APT_DIRECTORY, (".list", ".sources")):
        out += files.parsed(path, parse_sources_list if path.endswith(".list") else parse_deb822)
    return _follow_lists(files, out)


def _rpm_sources(files):
    main = {}
    for path in DNF_MAIN:
        text = files.text(path)
        if text is not None:
            main = dict(_ini(text)[0]).get("main", {})
            break
    if main.get("reposdir"):                  # another directory: named, not followed
        files.problems.append("/%s (reposdir names other directories)" % path)
    out = []
    for directory in REPO_DIRECTORIES:
        for path in files.names(directory, (".repo",)):
            out += files.parsed(path, parse_repo, main)
    return out


def _packages(manager, live):
    """(packages, None) or (None, reason)."""
    if not live:
        return None, "PACKAGES_NOT_ASKED: the package database is asked only on the live host"
    argv, parser = ((DPKG_QUERY, parse_dpkg) if manager == DPKG else (RPM_QUERY, parse_rpm))
    outcome = run(argv, timeout=QUERY_SECONDS)
    if not outcome.ok:
        return None, "PACKAGES_NOT_READ: %s gave no list of packages" % argv[0]
    if len(outcome.value.encode("utf-8")) >= OUTPUT_LIMIT:
        return None, "PACKAGES_NOT_READ: the list of %s is longer than this version reads" % argv[0]
    rows, bad = parser(outcome.value)
    if bad or not rows:
        return None, "PACKAGES_NOT_READ: the list of %s could not be read (%d line(s))" % (
            argv[0], bad)
    return sorted(rows, key=lambda r: (r["name"], r["version"], r["architecture"] or "")), None


def collect_software(root="/"):
    nothing = {"manager": None, "packages": None, "package_count": None, "sources": None}
    if recorded() is not None:
        return model.subdomain(model.NOT_TESTED, nothing, method="offline collection",
                               reason="NOT_COLLECTED_OFFLINE: the offline collection does not "
                                      "take the installed packages and their sources")
    debian = os.path.exists(os_path(os.path.join(root, DPKG_STATUS)))
    files = _Files(root)
    sources = _apt_sources(files) if debian else _rpm_sources(files)
    manager = DPKG if debian else RPM
    packages, reason = _packages(manager, root in ("/", ""))
    if not debian and packages is None and not files.read:
        return model.subdomain(model.NOT_TESTED, nothing, method="dpkg-query | rpm",
                               reason="NO_PACKAGE_MANAGER_READ: neither a dpkg nor an rpm host was "
                                      "recognised")
    reasons = [reason] if reason else []
    if files.problems:
        reasons.append("SOURCE_INCOMPLETE: %s" % ", ".join(files.problems))
    return model.subdomain(
        model.PARTIAL if reasons else model.COLLECTED,
        {"manager": manager, "packages": packages,
         "package_count": None if packages is None else len(packages),
         "sources": None if files.problems else sources},
        method="%s + %s" % (DPKG_QUERY[0] if debian else "rpm -qa",
                            "/etc/apt" if debian else "/etc/yum.repos.d"),
        dimension=model.DECLARED, reason="; ".join(reasons) or None,
        access_outcome=coverage.PERMISSION_DENIED if files.denied else None)
