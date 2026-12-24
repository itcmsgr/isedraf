# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Read one evidence bundle strictly, or refuse it with a named reason.
# Implements: D-136, NORM-034
#
# The container is plain text: a first line, then for each member a MEMBER line and its base64
# text, then an END line. A Bash script can write it with coreutils and this module can read it
# with the permitted imports only; an archive format would need a module that is not permitted,
# and brings links, modes, owners and names of its own that a reader has to defend against. Here
# a member has a name from a fixed pattern, a size and nothing else, so a link or an outside path
# cannot be expressed.
#
# Order (each step refuses before the next one uses anything): file, size, framing, bounds, names,
# duplicates, manifest JSON and shape, digests and member list, every other JSON document and its
# shape, versions, register, then the meaning of the whole.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Strict reading of an offline evidence bundle."""
import base64
import binascii
import errno
import hashlib
import os
import re
import stat

from .. import strictjson
from ..offline import definitions, reduction as reductions, script

# --- refusal reasons, in the order they are checked -------------------------------------------
PATH_REJECTED = "BUNDLE_PATH_REJECTED"
TOO_LARGE = "BUNDLE_TOO_LARGE"
FRAMING_INVALID = "BUNDLE_FRAMING_INVALID"
BOUND_EXCEEDED = "BUNDLE_BOUND_EXCEEDED"
PATH_INVALID = "BUNDLE_PATH_INVALID"
DUPLICATE_MEMBER = "BUNDLE_DUPLICATE_MEMBER"
DIGEST_MISMATCH = "BUNDLE_DIGEST_MISMATCH"
MEMBER_MISSING = "BUNDLE_MEMBER_MISSING"
MEMBER_UNKNOWN = "BUNDLE_MEMBER_UNKNOWN"
JSON_INVALID = "BUNDLE_JSON_INVALID"
SCHEMA_INVALID = "BUNDLE_SCHEMA_INVALID"
VERSION_UNSUPPORTED = "BUNDLE_VERSION_UNSUPPORTED"
REGISTER_UNKNOWN = "BUNDLE_REGISTER_UNKNOWN"
MIXED_HOSTS = "BUNDLE_MIXED_HOSTS"
SEMANTICS_INVALID = "BUNDLE_SEMANTICS_INVALID"
NOT_REDUCED = "BUNDLE_NOT_REDUCED"
ALREADY_IMPORTED = "BUNDLE_ALREADY_IMPORTED"
TIME_EXCEEDED = "BUNDLE_TIME_EXCEEDED"      # at any step: the whole import has one deadline
REASONS = (PATH_REJECTED, TOO_LARGE, FRAMING_INVALID, BOUND_EXCEEDED, PATH_INVALID,
           DUPLICATE_MEMBER, DIGEST_MISMATCH, MEMBER_MISSING, MEMBER_UNKNOWN, JSON_INVALID,
           SCHEMA_INVALID, VERSION_UNSUPPORTED, REGISTER_UNKNOWN, MIXED_HOSTS,
           SEMANTICS_INVALID, NOT_REDUCED, ALREADY_IMPORTED, TIME_EXCEEDED)

# --- bounds --------------------------------------------------------------------------------
MAX_FILE = 64 * 1024 * 1024         # the bundle as a file
MAX_DECODED = 32 * 1024 * 1024      # every member together
MAX_MEMBERS = 8192
MAX_LINE = 160                      # any line; the format needs 76 and a short header
MAX_JSON = 4 * 1024 * 1024
MAX_DEPTH = 6
MAX_STRING = 1024
MAX_NAME = 255                      # bytes of one file name
LINE = 76

BUNDLE_JSON, MANIFEST_JSON = "BUNDLE.json", "MANIFEST.json"
_HEADER = re.compile(r"\AMEMBER ([^ ]{1,100}) ([0-9]{1,9}) ([0-9]{1,9})\Z")
_MAGIC = re.compile(re.escape(script.FORMAT) + r" [0-9]{1,6}\Z")
_END = re.compile(r"\AEND ([0-9]{1,6})\Z")
_PATH = re.compile(r"\A(?:BUNDLE\.json|MANIFEST\.json"
                   r"|items/OFF-[A-Z]{3,12}-[0-9]{3}(?:\.json|(?:\.[0-9]{4})?\.out))\Z")
_DIGEST = re.compile(r"\A[0-9a-f]{64}\Z")
_HOST_ID = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"\A[0-9a-f]{32}\Z")
_TIME = re.compile(r"\A20[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
                   r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z\Z")
_VERSION = re.compile(r"\A[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-(?:dev|alpha|beta|rc)[0-9]{0,4})?\Z")
_TOKEN = re.compile(r"\A[A-Z][A-Z_]{2,40}\Z")
_ZONE = re.compile(r"\Azoneinfo/[0-9A-Za-z_+./-]{1,200}\Z")
_HEX = re.compile(r"\A(?:[0-9a-f]{2}){1,%d}\Z" % MAX_NAME)

# --- outcomes -------------------------------------------------------------------------------
COLLECTED, ABSENT, DENIED, FAILED = "collected", "absent", "denied", "failed"
TIMED_OUT, TRUNCATED = "timed_out", "truncated"
NOT_FOLLOWED, NOT_RUN, LISTED = "not_followed", "not_run", "listed"
OUTCOMES = (ABSENT, COLLECTED, DENIED, FAILED, NOT_FOLLOWED, NOT_RUN, TIMED_OUT, TRUNCATED)
MASKED = "MASKED"                   # the reason of NOT_FOLLOWED for a link to /dev/null
ENTRY_OUTCOMES = (COLLECTED, LISTED, DENIED, FAILED, NOT_FOLLOWED, TIMED_OUT, TRUNCATED)

_TEXT, _NULL = str, type(None)
_BUNDLE_FIELDS = {
    "schema_version": int, "format": _TEXT, "collector_version": _TEXT,
    "collector_script": (_TEXT, _NULL), "collection_method": _TEXT, "register_version": int,
    "register_digest": _TEXT, "run_id": _TEXT, "host_id": (_TEXT, _NULL), "started": _TEXT,
    "finished": _TEXT, "collected_as_root": bool, "counts": dict}
_MANIFEST_FIELDS = {"schema_version": int, "members": list}
_MEMBER_FIELDS = {"path": _TEXT, "sha256": _TEXT, "bytes": int}
_ITEM_FIELDS = {
    "schema_version": int, "run_id": _TEXT, "host_id": (_TEXT, _NULL), "item_id": _TEXT,
    "outcome": _TEXT, "reason": (_TEXT, _NULL), "exit_code": (int, _NULL), "started": _TEXT,
    "seconds": int, "program": (_TEXT, _NULL), "bytes": int, "data": (_TEXT, _NULL),
    "lstat": (dict, _NULL), "entries": (list, _NULL)}
_ENTRY_FIELDS = {"name": _TEXT, "outcome": _TEXT, "reason": (_TEXT, _NULL), "bytes": int,
                 "data": (_TEXT, _NULL), "lstat": (dict, _NULL)}
_LSTAT_FIELDS = {"mode": int, "uid": int, "gid": int, "size": int}


class BundleRefused(Exception):
    """The bundle is not accepted; nothing was written. reason is one of REASONS."""

    def __init__(self, reason, detail):
        Exception.__init__(self, "%s: %s" % (reason, detail))
        self.reason, self.detail = reason, detail


class Bundle(object):
    """One validated bundle: the header object, the items in register order, and their data."""

    __slots__ = ("digest", "header", "items", "data")

    def __init__(self, digest, header, items, data):
        self.digest, self.header, self.items, self.data = digest, header, items, data


def read(path):
    """The bytes of the bundle file. A link, a special file or an oversized one is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        why = "is a symbolic link" if exc.errno == errno.ELOOP else "cannot be opened (%s)" % (
            errno.errorcode.get(exc.errno, "error"))
        raise BundleRefused(PATH_REJECTED, "the bundle %s" % why)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleRefused(PATH_REJECTED, "the bundle is not a regular file")
        if info.st_size > MAX_FILE:
            raise BundleRefused(TOO_LARGE, "the bundle has %d bytes, more than %d"
                                % (info.st_size, MAX_FILE))
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > MAX_FILE:
                raise BundleRefused(TOO_LARGE, "the bundle has more than %d bytes" % MAX_FILE)
            chunks.append(chunk)
    except OSError as exc:
        raise BundleRefused(PATH_REJECTED, "the bundle cannot be read (%s)"
                            % errno.errorcode.get(exc.errno, "error"))
    finally:
        os.close(fd)


# --- framing --------------------------------------------------------------------------------

def _lines(raw):
    """Every line without its LF, as ASCII text, checked for length."""
    start, number = 0, 0
    while start < len(raw):
        number += 1
        end = raw.find(b"\n", start, start + MAX_LINE + 1)
        if end < 0:
            if len(raw) - start > MAX_LINE:
                raise BundleRefused(BOUND_EXCEEDED, "line %d is longer than %d characters"
                                    % (number, MAX_LINE))
            raise BundleRefused(FRAMING_INVALID, "the bundle ends inside line %d" % number)
        try:
            yield number, raw[start:end].decode("ascii")
        except UnicodeDecodeError:
            raise BundleRefused(FRAMING_INVALID, "line %d is not ASCII text" % number)
        start = end + 1


def _decode(text, declared, path):
    try:
        data = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        raise BundleRefused(FRAMING_INVALID, "%s is not base64" % path)
    if base64.b64encode(data).decode("ascii") != text:
        raise BundleRefused(FRAMING_INVALID, "%s is not in canonical base64 form" % path)
    if len(data) != declared:
        raise BundleRefused(FRAMING_INVALID, "%s has %d bytes, not the %d it declares"
                            % (path, len(data), declared))
    return data


def members(raw):
    """{path: bytes} of a complete bundle, in file order."""
    lines = _lines(raw)
    first = next(lines, None)
    if first is None or first[1] != script.MAGIC:
        if first is not None and _MAGIC.match(first[1]):
            raise BundleRefused(VERSION_UNSUPPORTED, "the bundle has another format version; "
                                "this engine reads version 1")
        raise BundleRefused(FRAMING_INVALID, "the file is not an ISEDRAF evidence bundle")
    out, total = {}, 0
    for number, line in lines:
        end = _END.match(line)
        if end:
            if int(end.group(1)) != len(out):
                raise BundleRefused(FRAMING_INVALID, "the end mark counts %s members, the "
                                    "bundle holds %d" % (end.group(1), len(out)))
            if next(lines, None) is not None:
                raise BundleRefused(FRAMING_INVALID, "there is data after the end mark")
            return out
        head = _HEADER.match(line)
        if head is None:
            raise BundleRefused(FRAMING_INVALID, "line %d is neither a member nor the end mark"
                                % number)
        path, declared, encoded = head.group(1), int(head.group(2)), int(head.group(3))
        if len(out) >= MAX_MEMBERS:
            raise BundleRefused(BOUND_EXCEEDED, "more than %d members" % MAX_MEMBERS)
        total += declared
        if total > MAX_DECODED or encoded > MAX_FILE:
            raise BundleRefused(BOUND_EXCEEDED, "the members hold more than %d bytes"
                                % MAX_DECODED)
        if not _PATH.match(path):
            raise BundleRefused(PATH_INVALID, "line %d names a member this format does not have"
                                % number)
        if path in out:
            raise BundleRefused(DUPLICATE_MEMBER, "%s occurs twice" % path)
        parts, left = [], encoded
        while left > 0:
            number, line = next(lines, (number, None))
            if line is None or len(line) != min(left, LINE):
                raise BundleRefused(FRAMING_INVALID, "%s does not have the length it declares"
                                    % path)
            parts.append(line)
            left -= len(line)
        out[path] = _decode("".join(parts), declared, path)
    raise BundleRefused(FRAMING_INVALID, "the bundle has no end mark; it is incomplete")


# --- documents ------------------------------------------------------------------------------

def _document(data, path, fields):
    try:
        obj = strictjson.loads(data, max_bytes=MAX_JSON, max_depth=MAX_DEPTH,
                               max_string=MAX_STRING, max_members=MAX_MEMBERS)
    except strictjson.StrictJSONError as exc:
        raise BundleRefused(JSON_INVALID, "%s: %s" % (path, exc.reason))
    return _shape(obj, fields, path)


def _shape(obj, fields, where):
    try:
        strictjson.require(obj, fields, where=where, exact=True)
    except strictjson.StrictJSONError as exc:
        raise BundleRefused(SCHEMA_INVALID, str(exc))
    for name, value in obj.items():
        if isinstance(value, int) and not isinstance(value, bool) and not (
                0 <= value < 2 ** 63):
            raise BundleRefused(SCHEMA_INVALID, "%s[%r] is out of range" % (where, name))
    return obj


def _schema(ok, detail):
    if not ok:
        raise BundleRefused(SCHEMA_INVALID, detail)


def _matches(pattern, value):
    return value is None or pattern.match(value) is not None


def _check_manifest(found):
    raw = found.get(MANIFEST_JSON)
    if raw is None:
        raise BundleRefused(MEMBER_MISSING, "%s is missing" % MANIFEST_JSON)
    manifest = _document(raw, MANIFEST_JSON, _MANIFEST_FIELDS)
    if manifest["schema_version"] != 1:
        raise BundleRefused(VERSION_UNSUPPORTED, "the member list has schema %d"
                            % manifest["schema_version"])
    listed = {}
    for entry in manifest["members"]:
        _shape(entry, _MEMBER_FIELDS, MANIFEST_JSON + " member")
        _schema(_PATH.match(entry["path"]) and _DIGEST.match(entry["sha256"]),
                "%s names a member in a form this format does not have" % MANIFEST_JSON)
        if entry["path"] in listed:
            raise BundleRefused(DUPLICATE_MEMBER, "%s is listed twice" % entry["path"])
        listed[entry["path"]] = entry
    for path in sorted(listed):
        if path not in found or path == MANIFEST_JSON:
            raise BundleRefused(MEMBER_MISSING, "%s is listed and not in the bundle" % path)
    for path in sorted(found):
        if path != MANIFEST_JSON and path not in listed:
            raise BundleRefused(MEMBER_UNKNOWN, "%s is in the bundle and not listed" % path)
    for path, entry in sorted(listed.items()):
        if (entry["bytes"] != len(found[path])
                or entry["sha256"] != hashlib.sha256(found[path]).hexdigest()):
            raise BundleRefused(DIGEST_MISMATCH, "%s is not the member its list describes" % path)


def _check_header(found):
    if BUNDLE_JSON not in found:
        raise BundleRefused(MEMBER_MISSING, "%s is missing" % BUNDLE_JSON)
    header = _document(found[BUNDLE_JSON], BUNDLE_JSON, _BUNDLE_FIELDS)
    if header["schema_version"] != 1:
        raise BundleRefused(VERSION_UNSUPPORTED, "%s has schema %d"
                            % (BUNDLE_JSON, header["schema_version"]))
    _schema(header["format"] == script.FORMAT, "%s names another format" % BUNDLE_JSON)
    _schema(header["collection_method"] in script.METHODS, "the collection method is unknown")
    _schema(_VERSION.match(header["collector_version"]), "the collector version is malformed")
    _schema(_RUN_ID.match(header["run_id"]) and _matches(_HOST_ID, header["host_id"])
            and _matches(_DIGEST, header["collector_script"])
            and _HOST_ID.match(header["register_digest"]), "an identifier is malformed")
    _schema(_TIME.match(header["started"]) and _TIME.match(header["finished"]),
            "a collection time is malformed")
    _shape(header["counts"], dict((name, int) for name in OUTCOMES), "counts")
    if (header["register_version"], header["register_digest"]) != (
            definitions.REGISTER_VERSION, definitions.register_digest()):
        raise BundleRefused(REGISTER_UNKNOWN, "the bundle was made from another collection list "
                            "(collector %s); generate the script with this version and collect "
                            "again" % header["collector_version"])
    return header


def _check_lstat(value, where):
    if value is not None:
        _shape(value, _LSTAT_FIELDS, where)
        _schema(value["mode"] < 2 ** 16 and value["uid"] < 2 ** 32 and value["gid"] < 2 ** 32
                and stat.S_IFMT(value["mode"]) != 0, "%s is out of range" % where)


def _check_item(raw, path, item):
    result = _document(raw, path, _ITEM_FIELDS)
    if result["schema_version"] != 1:
        raise BundleRefused(VERSION_UNSUPPORTED, "%s has schema %d"
                            % (path, result["schema_version"]))
    _schema(result["item_id"] == item["item_id"], "%s describes another item" % path)
    _schema(result["outcome"] in OUTCOMES, "%s has an unknown outcome" % path)
    _schema(_matches(_TOKEN, result["reason"]) and _TIME.match(result["started"])
            and _RUN_ID.match(result["run_id"]) and _matches(_HOST_ID, result["host_id"])
            and _matches(_PATH, result["data"]), "%s has a malformed value" % path)
    _schema(result["exit_code"] is None or result["exit_code"] < 256,
            "%s has an exit status out of range" % path)
    _check_lstat(result["lstat"], path + " lstat")
    for entry in result["entries"] or ():
        _shape(entry, _ENTRY_FIELDS, path + " entry")
        _schema(entry["outcome"] in ENTRY_OUTCOMES and _HEX.match(entry["name"])
                and _matches(_TOKEN, entry["reason"]) and _matches(_PATH, entry["data"]),
                "%s has an entry with a malformed value" % path)
        _check_lstat(entry["lstat"], path + " entry lstat")
    return result


# --- meaning --------------------------------------------------------------------------------

def _refuse(ok, detail, reason=SEMANTICS_INVALID):
    if not ok:
        raise BundleRefused(reason, detail)


def _masked_only_where_it_can_be(item, record):
    """Whether MASKED, when a record has it, belongs to a link of an item that knows it."""
    return record["reason"] != MASKED or (
        record["outcome"] == NOT_FOLLOWED and item["follow"] == list(definitions.MASK)
        and record["lstat"] is not None and stat.S_ISLNK(record["lstat"]["mode"]))


def _check_meaning(item, result, found, used):
    ident, kind, outcome = item["item_id"], item["kind"], result["outcome"]
    held = {}
    follows = item["follow"] and item["follow"] != list(definitions.MASK)

    def data(record, expected, where):
        """The record's data member: its fixed name, its size, its bound, once."""
        if record["data"] is None:
            _refuse(record["bytes"] == 0, "%s has a size and no data" % where)
            return
        _refuse(record["data"] == expected and expected in found,
                "%s names data that is not its own" % where)
        content = found[expected]
        _refuse(record["bytes"] == len(content), "%s has another size than its data" % where)
        _refuse(len(content) <= item["max_bytes"], "%s is over its bound" % where)
        used.add(expected)
        _check_reduced(item, content, where)
        held[expected] = content

    regular = result["lstat"] is not None and stat.S_ISREG(result["lstat"]["mode"])
    link = result["lstat"] is not None and stat.S_ISLNK(result["lstat"]["mode"])
    directory = result["lstat"] is not None and stat.S_ISDIR(result["lstat"]["mode"])
    has_data = result["data"] is not None
    data(result, "items/%s.out" % ident, ident)
    if kind in (definitions.COMMAND, definitions.TOOL):
        _refuse(result["lstat"] is None, "%s is a command with file metadata" % ident)
        names = ["%s/%s" % (d, item["argv"][0]) for d in definitions.hostio.SEARCH_DIRS]
        _refuse(result["program"] in names if outcome not in (ABSENT, NOT_RUN)
                else result["program"] is None, "%s names another program" % ident)
    else:
        _refuse(result["program"] is None, "%s is a file with a program" % ident)
        if outcome in (ABSENT, NOT_RUN):
            _refuse(result["lstat"] is None, "%s is %s and has metadata" % (ident, outcome))
    if outcome == COLLECTED:
        expected = {definitions.FILE: regular or link, definitions.DIRECTORY: directory,
                    definitions.PRESENCE: result["lstat"] is not None,
                    definitions.LINK: result["lstat"] is not None}.get(kind, True)
        _refuse(expected, "%s was collected from another kind of object" % ident)
        _refuse(has_data == (kind in (definitions.FILE, definitions.COMMAND)
                             or (kind == definitions.LINK and link)),
                "%s has data where none belongs, or none where it does" % ident)
        # A status other than 0 is an answer only with the exact text the register names for it.
        _refuse(kind != definitions.COMMAND or result["exit_code"] == 0 or (
            item["answer"] is not None and [result["exit_code"], held[result["data"]].decode(
                "latin-1").rstrip("\n")] == item["answer"]),
                "%s was collected from a command that failed" % ident)
        _refuse(not (link and kind == definitions.FILE and not follows),
                "%s was read through a link that is not followed" % ident)
    else:
        _refuse(not has_data, "%s was not collected and has data" % ident)
    _refuse((result["entries"] is not None)
            == (kind == definitions.DIRECTORY and outcome == COLLECTED),
            "%s has entries where none belong, or none where they do" % ident)
    _refuse(_masked_only_where_it_can_be(item, result), "%s is masked and is not a link that can "
            "be" % ident)
    seen = set()
    _refuse(len(result["entries"] or ()) <= (item["max_entries"] or 0),
            "%s has more entries than its bound" % ident)
    for number, entry in enumerate(result["entries"] or (), start=1):
        where = "%s entry %d" % (ident, number)
        name = binascii.unhexlify(entry["name"])
        _refuse(name not in (b".", b"..") and b"/" not in name and b"\0" not in name,
                "%s is not a file name" % where, PATH_INVALID)
        _refuse(name not in seen, "%s has a name that occurs twice" % where, DUPLICATE_MEMBER)
        seen.add(name)
        data(entry, "items/%s.%04d.out" % (ident, number), where)
        _refuse(_masked_only_where_it_can_be(item, entry), "%s is masked and is not a link that "
                "can be" % where)
        _refuse((entry["data"] is not None) == (entry["outcome"] == COLLECTED),
                "%s has data where none belongs, or none where it does" % where)
        if entry["outcome"] in (COLLECTED, LISTED, NOT_FOLLOWED):
            _refuse(entry["lstat"] is not None, "%s has no metadata" % where)
        if entry["outcome"] == COLLECTED:
            mode = entry["lstat"]["mode"]
            _refuse(stat.S_ISREG(mode) or (stat.S_ISLNK(mode) and follows),
                    "%s was read from another kind of object" % where)
    return held


_STATES = None


def _password_states():
    """Every form a reduced password field can have, from the classifier's own table."""
    global _STATES
    if _STATES is None:
        schemes = sorted(script.accounts_model.HASH_SCHEMES) + ["other"]
        forms = ["", "*", "x"] + ["$%s$" % s for s in schemes]
        _STATES = frozenset(forms) | frozenset("!" + f for f in forms)
    return _STATES


def _check_reduced(item, content, where):
    """What the collected host had to remove is not here (D-136): a password field holds a
    state and nothing else, comment lines are empty, an option that carries a credential has the
    marker for its value, the machine identity is an identifier and a time zone link names a
    zone. A bundle another tool wrote, or one edited by hand, is refused rather than cleaned."""
    reduction = item["reduction"]
    text = content.decode("utf-8", "surrogateescape")
    ok = True
    if item["kind"] == definitions.LINK:
        ok = _ZONE.match(text) is not None and ".." not in text
    elif reduction in reductions.FORMATS:
        ok = reductions.reduce(reduction, content) == content
    elif reduction == definitions.HOST_ID:
        ok = _HOST_ID.match(text) is not None
    elif reduction in (definitions.PASSWD, definitions.GROUP, definitions.SHADOW):
        colons = {definitions.PASSWD: 6, definitions.GROUP: 3, definitions.SHADOW: 8}[reduction]
        for line in text.split("\n"):
            fields = line.split(":")
            if len(fields) == 1:
                ok = ok and (line in ("", "#", "MALFORMED", "+%") or line[0] in "+-")
                ok = ok and "$" not in line[:-1]
            else:
                ok = ok and len(fields) == colons + 1 and fields[1] in _password_states()
                ok = ok and "$" not in fields[0][:-1]
                if reduction == definitions.SHADOW:
                    ok = ok and all(c in "0123456789+- " for f in fields[2:] for c in f)
    elif reduction == definitions.OS_RELEASE:
        ok = all(line in ("", "#") or line.split("=")[0] in
                 ("ID", "VERSION_ID", "PRETTY_NAME", "ID_LIKE") for line in text.split("\n"))
    elif reduction == definitions.NAMESERVERS:
        ok = all(line in ("", "#") or line.startswith("nameserver ")
                 for line in text.split("\n"))
    elif reduction == definitions.CPUINFO:
        ok = all(line in ("", "-") or line.startswith(
            ("vendor_id", "model name", "physical id", "cpu cores", "flags"))
            for line in text.split("\n"))
    elif reduction == definitions.LINK_LAYER:
        ok = re.search(r'"(?:address|broadcast|permaddr)":"[^"]', text) is None
    if not ok:
        raise BundleRefused(NOT_REDUCED, "%s holds content that must not leave the collected "
                            "host" % where)


def parse(raw):
    """The validated Bundle of these bytes. Raises BundleRefused; writes nothing."""
    if len(raw) > MAX_FILE:
        raise BundleRefused(TOO_LARGE, "the bundle has more than %d bytes" % MAX_FILE)
    found = members(raw)
    _check_manifest(found)
    header = _check_header(found)
    results = []
    for item in definitions.ITEMS:
        path = "items/%s.json" % item["item_id"]
        if path not in found:
            raise BundleRefused(MEMBER_MISSING, "%s is missing" % path)
        results.append((item, _check_item(found[path], path, item)))
    used = set(["items/%s.json" % item["item_id"] for item in definitions.ITEMS]
               + [BUNDLE_JSON, MANIFEST_JSON])
    data = {}
    for item, result in results:
        _refuse(result["run_id"] == header["run_id"], "%s belongs to another collection"
                % item["item_id"], MIXED_HOSTS)
        # The very first item derives the host identifier; every item carries it.
        _refuse(result["host_id"] == header["host_id"], "%s belongs to another host"
                % item["item_id"], MIXED_HOSTS)
        data.update(_check_meaning(item, result, found, used))
    for path in sorted(set(found) - used):
        raise BundleRefused(MEMBER_UNKNOWN, "%s belongs to no item" % path)
    first = results[0][1]
    stated = data.get("items/%s.out" % first["item_id"])
    _refuse((None if stated is None else stated.decode("ascii")) == header["host_id"],
            "the host identifier is not the one the identity item holds", MIXED_HOSTS)
    counts = dict((name, 0) for name in OUTCOMES)
    for _item, result in results:
        counts[result["outcome"]] += 1
    _refuse(counts == header["counts"], "the outcome counts are not those of the items")
    _refuse(header["started"] <= header["finished"], "the collection ends before it begins")
    _refuse(all(header["started"] <= r["started"] <= header["finished"] for _i, r in results),
            "an item was collected outside the collection's own time")
    _refuse(sum(len(v) for v in data.values()) <= definitions.TOTAL_LIMIT,
            "the items hold more than their bound together")
    return Bundle("sha256:" + hashlib.sha256(raw).hexdigest(), header,
                  dict((item["item_id"], result) for item, result in results), data)


def load(path):
    return parse(read(path))
