# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The one strict JSON reader for every evidence and state read path.
# Implements: NORM-034, NORM-035, EVAL-003, BASE-008
#
# Every artifact ISEDRAF reads back was written by a canonical writer (canonical.py) or is
# installed data. Python's json module is more permissive than that: it keeps the LAST of
# two duplicate keys, accepts NaN and Infinity, turns 1e400 into inf, accepts lone UTF-16
# surrogates, and has no bound on size or nesting. A reader that tolerates what no writer
# of ours can produce cannot tell damage from evidence, so every such input is refused
# here, by name (NORM-034: duplicate keys are rejected on parsing; no floats; integers in
# the signed 64-bit range. NORM-035: UTF-8, no BOM).
#
# The module is pure: it takes bytes and returns objects. Callers read the file, under
# their own bounds, and pass the bytes. Rejections raise StrictJSONError, a ValueError,
# so every caller that already refused unreadable JSON with `except ValueError` refuses
# this input through the same path, with the same exit code. Valid input parses to the
# same object json.loads returns, in the same key order.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""Strict, bounded JSON parsing with named rejection reasons, and a light shape check."""
import json

# --- rejection reasons: one name per class, carried by every StrictJSONError ---------------
TOO_LARGE = "JSON_TOO_LARGE"                 # more bytes than the caller's bound
NOT_UTF8 = "JSON_NOT_UTF8"                   # the bytes are not strict UTF-8
BOM = "JSON_BOM"                             # a UTF-8 byte order mark (NORM-035)
SYNTAX = "JSON_SYNTAX"                       # not JSON at all, or empty
TRAILING_DATA = "JSON_TRAILING_DATA"         # a value followed by more than whitespace
DUPLICATE_KEY = "JSON_DUPLICATE_KEY"         # NORM-034: rejected on parsing
NON_FINITE = "JSON_NON_FINITE"               # NaN, Infinity, -Infinity, or 1e400
FLOAT = "JSON_FLOAT"                         # NORM-034: no floats in canonical data
INTEGER_RANGE = "JSON_INTEGER_RANGE"         # NORM-034: outside [-2^63, 2^63-1]
LONE_SURROGATE = "JSON_LONE_SURROGATE"       # a \\uD800-\\uDFFF escape with no pair
DEPTH = "JSON_DEPTH"                         # containers nested deeper than the bound
STRING_LENGTH = "JSON_STRING_LENGTH"         # one string or key longer than the bound
MEMBERS = "JSON_MEMBERS"                     # one object or array larger than the bound
TOP_LEVEL_TYPE = "JSON_TOP_LEVEL_TYPE"       # e.g. a list where an object is required
# --- shape (require) -----------------------------------------------------------------------
MISSING_KEY = "JSON_MISSING_KEY"
WRONG_TYPE = "JSON_WRONG_TYPE"
UNKNOWN_KEY = "JSON_UNKNOWN_KEY"

REASONS = (TOO_LARGE, NOT_UTF8, BOM, SYNTAX, TRAILING_DATA, DUPLICATE_KEY, NON_FINITE, FLOAT,
           INTEGER_RANGE, LONE_SURROGATE, DEPTH, STRING_LENGTH, MEMBERS, TOP_LEVEL_TYPE,
           MISSING_KEY, WRONG_TYPE, UNKNOWN_KEY)

# --- default bounds. A caller with a tighter bound of its own passes it. -------------------
# Each is far above anything a canonical writer of ours produces: the largest stored file
# is a ledger segment (ledger.SEGMENT_BOUND, 64 MiB, read line by line); a section is
# assembled from bounded reads (hostio.OUTPUT_LIMIT is 1 MiB per command). The defaults
# exist so that no read is unbounded, not to shape the evidence.
MAX_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 64
MAX_STRING = 8 * 1024 * 1024                 # characters, keys included
MAX_MEMBERS = 1000000                        # per object or array

_INT64_MIN = -(2 ** 63)
_INT64_MAX = 2 ** 63 - 1
_WHITESPACE = " \t\n\r"                      # RFC 8259 insignificant whitespace, as json uses
_UTF8_BOM = b"\xef\xbb\xbf"
_TYPE_NAMES = {dict: "object", list: "array", str: "string", int: "integer",
               bool: "boolean", float: "number", type(None): "null"}


class StrictJSONError(ValueError):
    """The bytes are not JSON this reader accepts. `reason` is one of REASONS."""

    def __init__(self, reason, detail):
        ValueError.__init__(self, "%s: %s" % (reason, detail))
        self.reason = reason
        self.detail = detail


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise StrictJSONError(DUPLICATE_KEY, "duplicate object key %r" % (key[:80],))
        out[key] = value
    return out


def _constant(name):
    raise StrictJSONError(NON_FINITE, "%s is not a JSON number" % name)


def _refuse_float(text):
    raise StrictJSONError(FLOAT, "the number %s is not an integer" % text[:40])


def _finite_float(text):
    value = float(text)
    if value in (float("inf"), float("-inf")) or value != value:
        raise StrictJSONError(NON_FINITE, "the number %s is not finite" % text[:40])
    return value


def _int64(text):
    # NORM-034. More than 19 digits is out of range before conversion, so no interpreter
    # limit on long integer strings is ever reached.
    if len(text.lstrip("-")) > 19:
        raise StrictJSONError(INTEGER_RANGE, "an integer of %d digits is outside the "
                              "signed 64-bit range" % len(text.lstrip("-")))
    value = int(text)
    if not (_INT64_MIN <= value <= _INT64_MAX):
        raise StrictJSONError(INTEGER_RANGE, "an integer is outside the signed 64-bit range")
    return value


def _type_name(value):
    return _TYPE_NAMES.get(type(value), type(value).__name__)


def _walk(value, max_depth, max_string, max_members, surrogates):
    """Bounds and value rules over the parsed tree. Iterative: no recursion limit."""
    stack = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict) or isinstance(node, list):
            depth += 1
            if depth > max_depth:
                raise StrictJSONError(DEPTH, "nested deeper than %d" % max_depth)
            if len(node) > max_members:
                raise StrictJSONError(MEMBERS, "a container holds %d members, more than %d"
                                      % (len(node), max_members))
            if isinstance(node, dict):
                for key, child in node.items():
                    _string(key, max_string, surrogates)
                    stack.append((child, depth))
            else:
                for child in node:
                    stack.append((child, depth))
        elif isinstance(node, str):
            _string(node, max_string, surrogates)


def _string(s, max_string, surrogates):
    if len(s) > max_string:
        raise StrictJSONError(STRING_LENGTH, "a string of %d characters, more than %d"
                              % (len(s), max_string))
    if surrogates:
        try:
            s.encode("utf-8")
        except UnicodeEncodeError:
            raise StrictJSONError(LONE_SURROGATE, "a string holds an unpaired surrogate")


def loads(data, expect=dict, max_bytes=MAX_BYTES, max_depth=MAX_DEPTH,
          max_string=MAX_STRING, max_members=MAX_MEMBERS, allow_floats=False, int64=True):
    """The JSON value of `data` (bytes), or StrictJSONError naming why not.

    expect: the required top-level type (dict, list, or None for any value).
    allow_floats: only for input no canonical writer produced (an operator's own file);
    a finite float is then accepted, a non-finite one never. int64: enforce NORM-034's
    integer range (on by default; only such operator input turns it off).
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("strictjson.loads takes bytes, not %s" % type(data).__name__)
    if len(data) > max_bytes:
        raise StrictJSONError(TOO_LARGE, "%d bytes, more than %d" % (len(data), max_bytes))
    if bytes(data[:3]) == _UTF8_BOM:
        raise StrictJSONError(BOM, "the bytes begin with a UTF-8 byte order mark")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJSONError(NOT_UTF8, "byte %d is not UTF-8" % exc.start)
    decoder = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_constant,
                               parse_float=_finite_float if allow_floats else _refuse_float,
                               parse_int=_int64 if int64 else int, strict=True)
    start = len(text) - len(text.lstrip(_WHITESPACE))
    try:
        value, end = decoder.raw_decode(text, start)
    except json.JSONDecodeError as exc:
        raise StrictJSONError(SYNTAX, "%s at line %d column %d" % (exc.msg, exc.lineno,
                                                                   exc.colno))
    except RecursionError:
        raise StrictJSONError(DEPTH, "nested deeper than %d" % max_depth)
    except StrictJSONError:
        raise
    except ValueError as exc:                       # e.g. an interpreter integer-digit limit
        raise StrictJSONError(SYNTAX, str(exc)[:200])
    if text[end:].strip(_WHITESPACE):
        raise StrictJSONError(TRAILING_DATA, "data after the JSON value at character %d" % end)
    if expect is not None and not (type(value) is expect):
        raise StrictJSONError(TOP_LEVEL_TYPE, "the top-level value is %s, not %s"
                              % (_type_name(value), _TYPE_NAMES.get(expect, expect.__name__)))
    _walk(value, max_depth, max_string, max_members, "\\u" in text)
    return value


def require(obj, fields, where="object", exact=False):
    """Minimal shape check for a parsed object; returns it, or raises StrictJSONError.

    fields: {key: type or tuple of types}. A bool is never accepted as an int unless bool
    is named; type(None) admits null. exact: refuse keys `fields` does not name.
    Not a schema engine: nested shapes are checked by calling require again.
    """
    if not isinstance(obj, dict):
        raise StrictJSONError(WRONG_TYPE, "%s is %s, not an object" % (where, _type_name(obj)))
    for key in sorted(fields):
        if key not in obj:
            raise StrictJSONError(MISSING_KEY, "%s has no %r" % (where, key))
        types = fields[key] if isinstance(fields[key], tuple) else (fields[key],)
        value = obj[key]
        if isinstance(value, bool) and bool not in types:
            ok = False
        else:
            ok = isinstance(value, types)
        if not ok:
            raise StrictJSONError(WRONG_TYPE, "%s[%r] is %s, not %s" % (
                where, key, _type_name(value),
                " or ".join(_TYPE_NAMES.get(t, t.__name__) for t in types)))
    if exact:
        extra = sorted(set(obj) - set(fields))
        if extra:
            raise StrictJSONError(UNKNOWN_KEY, "%s has unexpected key(s) %s"
                                  % (where, ", ".join(repr(k) for k in extra[:5])))
    return obj
