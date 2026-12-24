#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The report renditions of the ISEDRAF logo, made from docs/assets/isedraf.png (RUX-11).
# Implements: D-88, D-12
#
# Development tool, never imported by the runtime. Python standard library only (zlib, struct):
# no image package is installed for it. It decodes the 8-bit RGBA source, scales it by area
# averaging with premultiplied alpha (so transparent edges keep no dark fringe and the
# background stays transparent), and writes each rendition with the smallest per-row PNG
# filter. Heights keep the source aspect 1920:819 by rounding; the error of each is printed here
# and recorded in docs/assets/LOGO.md. `--check` rebuilds in memory and
# compares bytes and checksums; it never writes.
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="lib/isedraf/report/assets/*.png lib/isedraf/report/assets/SHA256SUMS"
# meta:binaries="python3"
# =============================================================================
"""usage: logo_renditions.py [--check]   (writes or checks lib/isedraf/report/assets/)"""
import hashlib
import os
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOURCE = os.path.join(ROOT, "docs", "assets", "isedraf.png")
OUT = os.path.join(ROOT, "lib", "isedraf", "report", "assets")
SIGNATURE = b"\x89PNG\r\n\x1a\n"
LIMIT = 64 * 1024
# (file, width): report header and sidebar, each at 1x and 2x.
RENDITIONS = (("isedraf-header-1x.png", 192), ("isedraf-header-2x.png", 384),
              ("isedraf-sidebar-1x.png", 160), ("isedraf-sidebar-2x.png", 320))


def chunks(data):
    if data[:8] != SIGNATURE:
        raise ValueError("not a PNG file")
    pos = 8
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        yield kind, data[pos + 8:pos + 8 + length]
        pos += 12 + length


def decode(data):
    """(width, height, rows of RGBA bytes) of an 8-bit RGBA, non-interlaced PNG."""
    header, idat = None, []
    for kind, body in chunks(data):
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat.append(body)
    width, height, depth, colour, _c, _f, interlace = header
    if (depth, colour, interlace) != (8, 6, 0):
        raise ValueError("source must be 8-bit RGBA, not interlaced")
    raw = zlib.decompress(b"".join(idat))
    stride, bpp = width * 4, 4
    rows, prev = [], bytearray(stride)
    pos = 0
    for _y in range(height):
        ftype = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if ftype == 1:
                line[i] = (line[i] + a) & 255
            elif ftype == 2:
                line[i] = (line[i] + b) & 255
            elif ftype == 3:
                line[i] = (line[i] + ((a + b) >> 1)) & 255
            elif ftype == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 255
        rows.append(line)
        prev = line
    return width, height, rows


def _weights(src, dst):
    """For each destination index, [(source index, weight)] of the box it covers."""
    scale = float(src) / dst
    out = []
    for d in range(dst):
        lo, hi = d * scale, (d + 1) * scale
        parts, s = [], int(lo)
        while s < hi and s < src:
            w = min(hi, s + 1) - max(lo, s)
            if w > 0:
                parts.append((s, w))
            s += 1
        out.append(parts)
    return out


def resample(width, height, rows, new_w, new_h):
    """Area-average scaling with premultiplied alpha; returns rows of RGBA bytes."""
    wx, wy = _weights(width, new_w), _weights(height, new_h)
    # Horizontal pass, premultiplied: per source row, new_w pixels of [r*a, g*a, b*a, a].
    horiz = []
    for line in rows:
        out = []
        for parts in wx:
            r = g = b = a = 0.0
            for s, w in parts:
                al = line[4 * s + 3] * w
                r += line[4 * s] * al
                g += line[4 * s + 1] * al
                b += line[4 * s + 2] * al
                a += al
            out.append((r, g, b, a))
        horiz.append(out)
    result = []
    for parts in wy:
        total = sum(w for _s, w in parts)
        line = bytearray()
        for x in range(new_w):
            r = g = b = a = 0.0
            for s, w in parts:
                pr, pg, pb, pa = horiz[s][x]
                r += pr * w
                g += pg * w
                b += pb * w
                a += pa * w
            area = total * (sum(w for _s, w in wx[x]))
            if a <= 0:
                line += b"\x00\x00\x00\x00"
                continue
            line += bytes((min(255, int(round(r / a))), min(255, int(round(g / a))),
                           min(255, int(round(b / a))), min(255, int(round(a / area)))))
        result.append(line)
    return result


def _filtered(line, prev, ftype):
    out = bytearray(len(line))
    for i in range(len(line)):
        a = line[i - 4] if i >= 4 else 0
        b = prev[i]
        c = prev[i - 4] if i >= 4 else 0
        if ftype == 0:
            pred = 0
        elif ftype == 1:
            pred = a
        elif ftype == 2:
            pred = b
        elif ftype == 3:
            pred = (a + b) >> 1
        else:
            p = a + b - c
            pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
            pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
        out[i] = (line[i] - pred) & 255
    return out


def encode(width, rows):
    raw, prev = bytearray(), bytearray(width * 4)
    for line in rows:
        best = None
        for ftype in range(5):
            f = _filtered(line, prev, ftype)
            cost = sum(v if v < 128 else 256 - v for v in f)
            if best is None or cost < best[0]:
                best = (cost, ftype, f)
        raw += bytes((best[1],)) + best[2]
        prev = line

    def chunk(kind, body):
        return (struct.pack(">I", len(body)) + kind + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff))
    ihdr = struct.pack(">IIBBBBB", width, len(rows), 8, 6, 0, 0, 0)
    return (SIGNATURE + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + chunk(b"IEND", b""))


def build():
    with open(SOURCE, "rb") as fh:
        width, height, rows = decode(fh.read())
    out = {}
    for name, new_w in RENDITIONS:
        exact = new_w * float(height) / width
        new_h = int(round(exact))
        png = encode(new_w, resample(width, height, rows, new_w, new_h))
        out[name] = (png, new_w, new_h, (new_h - exact) / exact * 100.0)
    return out


def sums(out):
    return "".join("%s  %s\n" % (hashlib.sha256(out[n][0]).hexdigest(), n) for n in sorted(out))


def main(argv):
    check = "--check" in argv[1:]
    out = build()
    problems = []
    for name, (png, w, h, err) in sorted(out.items()):
        print("  %s %dx%d %d bytes, aspect error %+.3f%%" % (name, w, h, len(png), err))
        if len(png) >= LIMIT:
            problems.append("%s is %d bytes, not under %d" % (name, len(png), LIMIT))
        path = os.path.join(OUT, name)
        if check:
            try:
                with open(path, "rb") as fh:
                    if fh.read() != png:
                        problems.append("%s does not reproduce" % name)
            except OSError:
                problems.append("%s is missing" % name)
    text = sums(out)
    if check:
        try:
            with open(os.path.join(OUT, "SHA256SUMS")) as fh:
                if fh.read() != text:
                    problems.append("SHA256SUMS does not match the renditions")
        except OSError:
            problems.append("SHA256SUMS is missing")
    elif not problems:
        os.makedirs(OUT, exist_ok=True)
        for name, (png, _w, _h, _e) in out.items():
            with open(os.path.join(OUT, name), "wb") as fh:
                fh.write(png)
        with open(os.path.join(OUT, "SHA256SUMS"), "w") as fh:
            fh.write(text)
    for p in problems:
        print("  FAIL  " + p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
