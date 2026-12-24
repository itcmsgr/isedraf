#!/usr/bin/env python3
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The logos a report may carry: which images are accepted, and how they are embedded.
# Implements: OUT-013, D-117
#
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""OD-V08-13: an embedded, checked PNG under 64 KiB, and no other image."""
import base64
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, HERE)

from isedraf.report import logo, personal, profile, render             # noqa: E402
import test_report_model_v2 as v2                                      # noqa: E402
import test_report_pages as pages_                                     # noqa: E402


def chunk(kind, body):
    return (struct.pack(">I", len(body)) + kind + body
            + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff))


def ihdr(width=2, height=2, depth=8, colour=6, interlace=0):
    return chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, depth, colour, 0, 0, interlace))


PIXELS = chunk(b"IDAT", zlib.compress(b"\0" * 18))
END = chunk(b"IEND", b"")
GOOD = logo.SIGNATURE + ihdr() + PIXELS + END


class Checked(unittest.TestCase):

    def test_a_plain_png_is_kept_as_it_is(self):
        self.assertEqual(logo.checked(GOOD), GOOD)

    def test_metadata_and_animation_are_dropped(self):
        noisy = (logo.SIGNATURE + ihdr() + chunk(b"tEXt", b"Author\0A. Person")
                 + chunk(b"eXIf", b"MM") + chunk(b"acTL", b"\0" * 8) + PIXELS + END)
        self.assertEqual(logo.checked(noisy), GOOD)

    def test_what_is_not_a_whole_png_is_refused(self):
        damaged = bytearray(GOOD)
        damaged[-14] ^= 1
        big = chunk(b"IDAT", b"\0" * logo.LIMIT)
        for name, data in {
                "empty": b"", "svg": b"<svg onload='x'/>", "jpeg": b"\xff\xd8\xff\xe0" + b"\0" * 40,
                "truncated": GOOD[:-5], "no end": GOOD[:-12], "trailing": GOOD + b"<script>",
                "damaged": bytes(damaged), "too large": logo.SIGNATURE + ihdr() + big + END,
                "no pixels": logo.SIGNATURE + ihdr() + END,
                "header late": logo.SIGNATURE + PIXELS + ihdr() + END,
                "two headers": logo.SIGNATURE + ihdr() + ihdr() + PIXELS + END,
                "zero width": logo.SIGNATURE + ihdr(width=0) + PIXELS + END,
                "huge": logo.SIGNATURE + ihdr(width=100000) + PIXELS + END,
                "bad depth": logo.SIGNATURE + ihdr(depth=3) + PIXELS + END,
                "no palette": logo.SIGNATURE + ihdr(colour=3) + PIXELS + END,
                "critical": logo.SIGNATURE + ihdr() + chunk(b"ABCD", b"") + PIXELS + END,
        }.items():
            with self.subTest(name):
                self.assertRaises(logo.LogoError, logo.checked, data)

    def test_the_renderer_checks_what_the_model_carries(self):
        self.assertEqual(logo.source(logo.encode(GOOD)), logo.PREFIX + logo.encode(GOOD))
        for text in (None, "", '"><script>', logo.encode(b"<svg/>"), logo.encode(GOOD) + "\n"):
            self.assertRaises(logo.LogoError, logo.source, text)


class Files(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def put(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def profile(self, **fields):
        return self.put("profile.json", json.dumps(fields).encode("utf-8"))

    def test_only_a_regular_file_is_read(self):
        path = self.put("good.png", GOOD)
        self.assertEqual(logo.read(path), GOOD)
        os.symlink(path, os.path.join(self.tmp, "link.png"))
        os.mkfifo(os.path.join(self.tmp, "fifo.png"))
        for name in ("link.png", "fifo.png", "missing.png", "."):
            with self.subTest(name):
                self.assertRaises(logo.LogoError, logo.read, os.path.join(self.tmp, name))

    def test_a_profile_names_the_logo_relative_to_itself(self):
        self.put("mark.png", GOOD)
        loaded = profile.load(self.profile(organization="Example", logo="mark.png"))
        self.assertEqual(sorted(loaded), ["logo", "organization"])
        self.assertEqual(base64.b64decode(loaded["logo"]["png_base64"]), GOOD)
        self.assertRegex(loaded["logo"]["sha256"], "^sha256:[0-9a-f]{64}$")
        self.assertIsNone(profile.load(self.profile(logo="")))

    def test_a_logo_that_cannot_be_used_is_an_error_not_an_omission(self):
        self.put("bad.png", b"GIF89a")
        for value in ("bad.png", "missing.png", 7, ["mark.png"], "a\0b"):
            with self.subTest(value):
                self.assertRaises(profile.ProfileError, profile.load, self.profile(logo=value))


class Embedded(pages_.Parity, unittest.TestCase):

    def images(self, page):
        return re.findall(r"<img [^>]+>", page)

    def test_the_isedraf_logo_is_in_the_menu_and_on_the_printed_cover(self):
        _md, page, _parsed = self.assert_pages(v2.sample_model())
        self.assertEqual(len(self.images(page)), 2)
        for name in (logo.SIDEBAR, logo.HEADER):
            self.assertIn(logo.PREFIX + logo.packaged(name), page)

    def test_the_organization_logo_reaches_every_format(self):
        m = v2.sample_model()
        digest = "sha256:" + "a" * 64
        m["assessment"] = {"organization": "Example",
                           "logo": {"png_base64": logo.encode(GOOD), "sha256": digest}}
        page = render.to_html(m)
        self.assertEqual(len(self.images(page)), 3)
        self.assertIn('alt="Organization logo"', page)
        self.assertTrue(any(personal.matches(p, ["assessment", "logo", "png_base64"])
                            for p, _cls in personal.FIELDS))

    def test_a_missing_rendition_leaves_the_name_in_text(self):
        kept, logo.ASSETS = logo.ASSETS, "/nonexistent"
        try:
            page = render.to_html(v2.sample_model())
        finally:
            logo.ASSETS = kept
        self.assertEqual(self.images(page), [])
        self.assertIn('<p class="brand">ISEDRAF</p>', page)


if __name__ == "__main__":
    unittest.main(verbosity=0)
