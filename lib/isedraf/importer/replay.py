# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Answer the native collectors from a validated bundle, never from this machine.
# Implements: D-136, SCOPE-022
#
# The native parsers and collectors run unchanged on imported evidence: there is no second parser.
# hostio, filemeta and bounded ask the source below for every read, query and lstat. What the
# collectors ask of the filesystem themselves (is this a directory, which names are in it) is
# answered by a private tree of empty placeholders, so a call nobody thought of finds a
# placeholder or nothing, and never a file of the importing machine. No content is in that tree.
#
# A source the offline collection did not observe is answered as not observed. It is never answered
# as absent, because an absent file is evidence and an unread one is not.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Replay of a validated bundle."""
import errno
import os
import shutil
import stat

from .. import audit, coverage, hostio, identity
from ..offline import definitions
from ..status import NOT_TESTED
from . import bundle as bundles

OUTSIDE = "OUTSIDE_OFFLINE_UNIVERSE"
NOT_COLLECTED = "NOT_COLLECTED_OFFLINE"
_KNOWN = (bundles.COLLECTED, bundles.ABSENT, bundles.DENIED)
_NOTHING_THERE = b"not-followed-by-the-offline-collection"

# outcome -> (reason, detail) of a read that gives no content
_READS = {
    bundles.ABSENT: ("SOURCE_ABSENT", hostio.NOT_FOUND),
    bundles.DENIED: ("SOURCE_UNREADABLE", hostio.PERMISSION_DENIED),
    bundles.TRUNCATED: ("SOURCE_TRUNCATED", hostio.TRUNCATED),
    bundles.TIMED_OUT: ("SOURCE_UNREADABLE", hostio.IO_ERROR),
    bundles.FAILED: ("SOURCE_UNREADABLE", hostio.IO_ERROR),
    bundles.NOT_FOLLOWED: ("SYMLINK_NOT_FOLLOWED", coverage.NOT_SUPPORTED),
    bundles.NOT_RUN: (NOT_COLLECTED, coverage.NOT_SUPPORTED),
    bundles.LISTED: (NOT_COLLECTED, coverage.NOT_SUPPORTED),
}
# Sections whose own directory tests would read an unobserved place as an absent one.
_WITHHELD_WHEN_UNOBSERVED = ("time", "auditsys")


class Source(object):
    """The recorded source hostio serves from (hostio.serving)."""

    def __init__(self, bundle, tree):
        self.tree = tree
        self.answers, self.metadata, self.directories = {}, {}, {}
        self.commands, self.programs = {}, {}
        for item in definitions.ITEMS:
            result = bundle.items[item["item_id"]]
            if item["kind"] in (definitions.COMMAND, definitions.TOOL):
                self._program(item, result, bundle)
                continue
            path = os.fsencode(item["path"])
            if result["lstat"] is not None:
                self.metadata[path] = result["lstat"]
            if item["kind"] == definitions.DIRECTORY:
                self.directories[path] = result["outcome"]
                for entry in result["entries"] or ():
                    name = path + b"/" + bytes.fromhex(entry["name"])
                    if entry["lstat"] is not None:
                        self.metadata[name] = entry["lstat"]
                    self.answers[name] = (entry["outcome"], bundle.data.get(entry["data"]))
            else:
                self.answers[path] = (result["outcome"], bundle.data.get(result["data"]))

    def _program(self, item, result, bundle):
        name = item["argv"][0]
        if result["program"] is not None:
            self.programs[name] = result["program"]
        if item["kind"] == definitions.COMMAND:
            self.commands[tuple(item["argv"])] = (result, bundle.data.get(result["data"]))

    def _relative(self, path):
        """The path on the collected host, as bytes without its leading slash."""
        full = os.path.normpath(path)
        if full == self.tree or full.startswith(self.tree + os.sep):
            full = full[len(self.tree):]
        return os.fsencode(full).lstrip(b"/")

    def _outcome(self, relative):
        """(outcome, content) of a path, or None when nothing is known about it."""
        if relative in self.answers:
            return self.answers[relative]
        listing = self.directories.get(os.path.dirname(relative))
        if listing in (bundles.COLLECTED, bundles.ABSENT):
            return bundles.ABSENT, None         # the complete listing does not hold it
        if listing == bundles.DENIED:
            return bundles.DENIED, None
        return None

    def read(self, path, limit):
        found = self._outcome(self._relative(path))
        if found is None:
            return None, hostio.Outcome(ok=False, reason=OUTSIDE, source=path,
                                        detail=coverage.NOT_SUPPORTED)
        outcome, content = found
        if outcome == bundles.COLLECTED and content is not None:
            if len(content) <= limit:
                return content, None
            outcome = bundles.TRUNCATED
        reason, detail = _READS.get(outcome, _READS[bundles.NOT_RUN])
        return None, hostio.Outcome(ok=False, reason=reason, source=path, detail=detail)

    def lstat(self, path):
        return self.metadata.get(self._relative(path))

    def covers(self, directory):
        """Whether the offline collection established what this directory holds, or that it
        is absent or was refused."""
        return self.directories.get(self._relative(directory)) in _KNOWN

    def which(self, name):
        return self.programs.get(name)

    def run(self, argv):
        """The recorded output of exactly this command. Nothing is executed here."""
        result, content = self.commands.get(tuple(argv), (None, None))
        if result is not None and result["outcome"] == bundles.COLLECTED:
            return hostio.Outcome(value=content.decode("utf-8", "replace"),
                                  source=result["program"])
        absent = result is not None and result["outcome"] == bundles.ABSENT
        return hostio.Outcome(ok=False, reason="NOT_TESTED" if absent else "ERROR",
                              source=argv[0])

    def uname(self):
        values = [self.run(["uname", option]) for option in ("-r", "-m")]
        return hostio.Uname(*[v.value.strip() or None if v.ok else None for v in values])


# --- the placeholder tree ---------------------------------------------------------------------

class _Tree(object):
    """Empty placeholders under one private directory; every step is relative to a descriptor
    opened without following a link."""

    def __init__(self, base):
        self.base = base
        self.made = set([b""])
        self.locked = set()
        self.placed = {}                # path -> what stands there

    def _open(self, relative):
        fd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        for part in [p for p in relative.split(b"/") if p]:
            try:
                below = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                | os.O_CLOEXEC, dir_fd=fd)
            finally:
                os.close(fd)
            fd = below
        return fd

    def directory(self, relative):
        if relative in self.made:
            return
        parent, name = os.path.split(relative)
        self.directory(parent)
        fd = self._open(parent)
        try:
            os.mkdir(name, 0o700, dir_fd=fd)
        finally:
            os.close(fd)
        self.made.add(relative)

    def place(self, relative, mode=stat.S_IFREG, target=None):
        # Two items can see one object: a directory item its names, a file item its content.
        # They must have seen the same thing.
        what = (stat.S_IFMT(mode), target)
        if relative in self.placed or relative in self.made:
            if self.placed.get(relative) == what:
                return
            raise OSError(errno.EEXIST, "two items describe one path differently")
        parent, name = os.path.split(relative)
        self.directory(parent)
        fd = self._open(parent)
        try:
            if target is not None:
                os.symlink(target, name, dir_fd=fd)
            elif stat.S_ISREG(mode):
                os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                                 | os.O_CLOEXEC, 0o600, dir_fd=fd))
            else:
                os.mkfifo(name, 0o600, dir_fd=fd)       # exists, and is not a regular file
        finally:
            os.close(fd)
        self.placed[relative] = what

    def lock(self, relative):
        self.directory(relative)
        self.locked.add(relative)

    def close(self):
        """Refuse every access to the directories the collection was refused."""
        for relative in sorted(self.locked, reverse=True):      # what is inside comes first
            os.chmod(os.path.join(os.fsencode(self.base), relative), 0)

    def remove(self):
        for relative in sorted(self.locked):                    # what is outside comes first
            try:
                os.chmod(os.path.join(os.fsencode(self.base), relative), 0o700)
            except OSError:
                pass
        shutil.rmtree(self.base)


def _link(record):
    """Where the placeholder of a link leads: nowhere, or to the one target that is recorded."""
    return b"/dev/null" if record["reason"] == bundles.MASKED else _NOTHING_THERE


def _object(tree, relative, outcome, lstat, target=None, link=_NOTHING_THERE):
    """The placeholder of one object the collection saw, or knows it could not see."""
    if outcome == bundles.ABSENT:
        return
    if outcome == bundles.DENIED and lstat is None:
        tree.lock(os.path.dirname(relative))        # even its metadata was refused
        return
    mode = stat.S_IFREG if lstat is None else stat.S_IFMT(lstat["mode"])
    if stat.S_ISDIR(mode):
        tree.directory(relative)
    elif target is not None:
        tree.place(relative, target=target)
    elif stat.S_ISLNK(mode) and outcome != bundles.COLLECTED:
        tree.place(relative, target=link)
    elif stat.S_ISLNK(mode):
        tree.place(relative)                        # followed on the host; read from the record
    else:
        tree.place(relative, mode)


def _build(tree, bundle):
    for item in definitions.ITEMS:
        result, kind = bundle.items[item["item_id"]], item["kind"]
        if kind in (definitions.COMMAND, definitions.TOOL):
            continue
        relative = os.fsencode(item["path"])
        outcome, lstat = result["outcome"], result["lstat"]
        if kind != definitions.DIRECTORY:
            if kind == definitions.PRESENCE and outcome not in _KNOWN:
                continue                            # its section is withheld
            data = bundle.data.get(result["data"])
            _object(tree, relative, outcome, lstat,
                    target=data if kind == definitions.LINK else None, link=_link(result))
        elif outcome == bundles.COLLECTED:
            tree.directory(relative)
            for entry in result["entries"]:
                name = relative + b"/" + bytes.fromhex(entry["name"])
                if entry["lstat"] is not None and stat.S_ISLNK(entry["lstat"]["mode"]):
                    tree.place(name, target=_link(entry))
                elif name not in tree.made:
                    _object(tree, name, entry["outcome"] if entry["lstat"] is not None
                            else bundles.FAILED, entry["lstat"])
        elif outcome == bundles.DENIED:
            if lstat is not None and stat.S_ISDIR(lstat["mode"]):
                tree.lock(relative)
            else:
                tree.lock(os.path.dirname(relative))
    tree.close()


def _withheld(bundle):
    """{section: (status, reason)} of the sections whose collector must not run."""
    out = {"authorizedkeys": (NOT_TESTED, definitions.AUTHORIZED_KEYS_REASON)}
    for section in _WITHHELD_WHEN_UNOBSERVED:
        missing = [i["item_id"] for i in definitions.ITEMS
                   if section in i["sections"] and section == i["sections"][0]
                   and (bundle.items[i["item_id"]]["outcome"] not in _KNOWN
                        if i["kind"] in (definitions.DIRECTORY, definitions.PRESENCE)
                        else bundle.items[i["item_id"]]["outcome"] == bundles.NOT_RUN
                        and i["kind"] != definitions.FILE)]
        if missing:
            out[section] = (NOT_TESTED, "OFFLINE_ITEM_NOT_COLLECTED: %s was not observed by the "
                            "offline collection, so this section is not evaluated from the rest."
                            % ", ".join(missing))
    return out


def _host_paths(value, tree):
    """The same evidence with every path as the collected host names it."""
    if isinstance(value, str):
        return value.replace(tree + "/", "/").replace(tree, "/")
    if isinstance(value, dict):
        return dict((_host_paths(k, tree), _host_paths(v, tree)) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return [_host_paths(v, tree) for v in value]
    return value


def host_identity(bundle):
    """IDENT-004's outcome of the identity item."""
    result = bundle.items[definitions.ITEMS[0]["item_id"]]
    if result["outcome"] == bundles.COLLECTED:
        return identity.Identity.from_host_id(bundle.header["host_id"])
    if result["outcome"] in (bundles.ABSENT, bundles.NOT_RUN):
        return identity.Identity("NOT_TESTED", "SOURCE_ABSENT")
    if result["reason"] == "SYNTAX_REJECTED":
        return identity.Identity("ERROR", "SYNTAX_REJECTED")
    return identity.Identity("ERROR", "SOURCE_UNREADABLE")


def collect(bundle, workspace):
    """(sections, run status, evidence limits) of one validated bundle.

    `workspace` is a private directory of the import store; the placeholder tree is created
    in it exclusively and removed again whatever happens.
    """
    base = os.path.join(os.path.realpath(workspace), "replay-" + bundle.header["run_id"])
    os.mkdir(base, 0o700)
    tree = _Tree(base)
    try:
        try:
            _build(tree, bundle)
        except (OSError, ValueError):       # ValueError: a name or link text no path can hold
            raise bundles.BundleRefused(bundles.SEMANTICS_INVALID, "the items describe "
                                        "directories and files that cannot exist together")
        with hostio.serving(Source(bundle, base)):
            sections, status = audit.collect(base, withheld=_withheld(bundle))
            limits = audit.evidence_limits(sections, base)
    finally:
        tree.remove()
    return _host_paths(sections, base), status, _host_paths(limits, base)
