# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: One definition of "this text did not decode", used everywhere it matters.
# Implements: SCOPE-045, NORM-035
#
# ARCH-01 found three copies of the same expression - in accounts/sources.py,
# shared/bounded.py and shared/keyvalue.py - each deciding independently what an
# undecodable identifier is. The logic was identical in all three, which is precisely why
# it was worth consolidating: three copies of a rule do not drift on the day they are
# written, they drift on the day one of them is fixed.
#
# The rule matters more than its size. An account name, a filename and a configuration
# key that are not valid UTF-8 must all be treated the same way: the text is not repaired,
# the bytes are preserved exactly, and a replacement character - which is a DIFFERENT
# identifier - never takes the original's place.
#
# Pure: takes text, returns facts. No filesystem, no subprocess, no network.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""Undecodable bytes, line ends, blanks and digits in text read off a Linux host."""
import re

UTF8 = "UTF8"
UNDECODABLE = "UNDECODABLE"


def has_surrogates(text):
    """True when `text` carries bytes that did not decode as UTF-8.

    Readers use errors="surrogateescape", which maps each undecodable byte to a lone
    surrogate and maps it back exactly. Those surrogates cannot appear in canonical JSON
    (NORM-035), which is deliberate: a caller must decide explicitly how to represent an
    undecodable identifier rather than letting one slip into canonical state.
    """
    if text is None:
        return False
    return any(0xD800 <= ord(character) <= 0xDFFF for character in text)


def original_bytes(text):
    """The exact bytes the host held, recovered from a surrogateescape decode."""
    return text.encode("utf-8", "surrogateescape")


def hex_of(text):
    """Lossless, canonically representable identity for any identifier."""
    return "".join("%02x" % byte for byte in bytearray(original_bytes(text)))


def encoding_of(text):
    return UNDECODABLE if has_surrogates(text) else UTF8


# --- the characters that carry the grammar of a host file ---------------------------------------
# str.splitlines() also ends a line at a form feed, U+0085 and U+2028; str.split(), str.strip()
# and \s also accept a no-break space; str.isdigit(), \d and int() accept the digits of every
# script. The programs that read these files do none of that, so a comment that holds U+2028
# became a rule the host does not have. Text read off a host is taken apart with these only.
BLANKS = " \t"                          # sudoers, fstab
SSHD_BLANKS = " \t\r"
SYSTEMD_BLANKS = " \t\n\r"
SPACES = " \t\n\r\f\v"                # C isspace() in the C locale


def lines(text):
    """The lines of a file: ended by a newline only, without one final carriage return."""
    found = text.split("\n")
    if not found[-1]:
        found.pop()
    return [line[:-1] if line.endswith("\r") else line for line in found]


def systemd_lines(text):
    """The lines of a systemd settings file, where a carriage return and a NUL end one too."""
    return lines(text.replace("\r\n", "\n").replace("\r", "\n").replace("\0", "\n"))


def words(text, most=0, blanks=SPACES):
    """The words between blanks; after `most` splits the rest stays one word."""
    return [word for word in re.split("[%s]+" % blanks, text.strip(blanks), maxsplit=most)
            if word]


def digits(text):
    """True for one or more ASCII digits and nothing else."""
    return bool(text) and not text.strip("0123456789")


def number(text, signs=""):
    """The integer a field of 1 to 18 ASCII digits holds, after one of `signs`; or None."""
    body = text[1:] if text and text[0] in signs else text
    return int(text) if digits(body) and len(body) <= 18 else None
