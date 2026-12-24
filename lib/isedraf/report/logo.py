# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The only images a report may carry: checked PNG files, embedded.
# Implements: OUT-013, D-117
#
# The HTML report is one file with no external resource, so a logo is embedded as a data: URI.
# One narrow form is allowed (owner, 2026-12-22): a PNG under 64 KiB whose structure was
# checked here. Ancillary chunks (text, EXIF, time, animation) are dropped, so an image does
# not carry its author's metadata into a report. The pixels are not decoded.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Check a PNG, read the packaged ISEDRAF renditions, and write the one allowed <img> source."""
import base64
import binascii
import errno
import os
import stat
import struct

SIGNATURE = b"\x89PNG\r\n\x1a\n"
LIMIT = 64 * 1024          # a logo is smaller than this, before and after the check
MAX_SIDE = 4096            # pixels; bounds what a viewer has to allocate
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
HEADER, SIDEBAR = "isedraf-header-2x.png", "isedraf-sidebar-2x.png"

# colour type -> the bit depths the PNG format allows for it
DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
KEPT = (b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND")
PREFIX = "data:image/png;base64,"


class LogoError(ValueError):
    """The bytes are not an image a report may carry."""


def _chunks(data):
    """[(kind, whole chunk bytes, body)], each length and CRC checked, nothing after IEND."""
    out, pos = [], len(SIGNATURE)
    while pos < len(data):
        if pos + 12 > len(data):
            raise LogoError("is truncated")
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        end = pos + 12 + length
        if end > len(data):
            raise LogoError("is truncated")
        body = data[pos + 8:end - 4]
        if binascii.crc32(kind + body) & 0xffffffff != struct.unpack(">I", data[end - 4:end])[0]:
            raise LogoError("has a damaged chunk")
        out.append((kind, data[pos:end], body))
        pos = end
        if kind == b"IEND":
            break
    if not out or out[-1][0] != b"IEND" or pos != len(data):
        raise LogoError("does not end where a PNG ends")
    return out


def checked(data):
    """The PNG with only the chunks that make the picture, or LogoError."""
    if len(data) >= LIMIT:
        raise LogoError("is not under %d bytes" % LIMIT)
    if data[:len(SIGNATURE)] != SIGNATURE:
        raise LogoError("is not a PNG file")
    chunks = _chunks(data)
    kinds = [kind for kind, _whole, _body in chunks]
    if kinds[0] != b"IHDR" or kinds.count(b"IHDR") != 1 or len(chunks[0][2]) != 13:
        raise LogoError("has no valid PNG header")
    if b"IDAT" not in kinds:
        raise LogoError("has no image data")
    for kind in kinds:
        # An upper-case first letter marks a chunk a reader must understand.
        if kind not in KEPT and not kind[0] & 0x20:
            raise LogoError("has an unknown critical chunk")
    width, height, depth, colour, compression, filtering, interlace = struct.unpack(
        ">IIBBBBB", chunks[0][2])
    if not (0 < width <= MAX_SIDE and 0 < height <= MAX_SIDE):
        raise LogoError("is not between 1 and %d pixels on each side" % MAX_SIDE)
    if depth not in DEPTHS.get(colour, ()) or compression or filtering or interlace > 1:
        raise LogoError("has no valid PNG header")
    if colour == 3 and b"PLTE" not in kinds:
        raise LogoError("has no palette")
    return SIGNATURE + b"".join(whole for kind, whole, _body in chunks if kind in KEPT)


def read(path):
    """The checked bytes of a PNG file: a regular file, not a symbolic link, bounded."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LogoError("is a symbolic link")
        raise LogoError("cannot be read (%s)" % os.strerror(exc.errno))
    try:
        # The descriptor, not the name, is what is checked and read.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise LogoError("is not a regular file")
        parts, left = [], LIMIT
        while left:
            part = os.read(fd, left)
            if not part:
                break
            parts.append(part)
            left -= len(part)
    except OSError as exc:
        raise LogoError("cannot be read (%s)" % os.strerror(exc.errno))
    finally:
        os.close(fd)
    return checked(b"".join(parts))


def encode(png):
    return base64.b64encode(png).decode("ascii")


def packaged(name):
    """The base64 text of an ISEDRAF rendition, or None when it is missing or damaged: a report
    is evidence first and is rendered with the name in text instead."""
    try:
        return encode(read(os.path.join(ASSETS, name)))
    except LogoError:
        return None


def source(text):
    """The data: URI of base64 PNG text; the text is decoded and checked again, because a
    renderer accepts no image it did not check."""
    try:
        png = base64.b64decode(text.encode("ascii"), validate=True)
    except (AttributeError, ValueError):
        raise LogoError("is not base64 text")
    return PREFIX + encode(checked(png))
