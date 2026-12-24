# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Take the pictures of the report gallery from real reports, and check the committed ones.
# Implements: D-88, D-89, D-90, C-01
#
# A picture of the product is a claim about the product. Each one is a screen of an HTML report
# that ISEDRAF itself rendered, of an invented server, and the register beside the pictures says
# which report, which version and which bytes. The check refuses a missing or changed picture, one
# that nothing shows, one without a description, a picture of another version than a release, text
# hidden in the file, and growth of the repository. It cannot read pixels: a person looks at every
# picture before it is committed.
#
# meta:type="generator"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="docs/assets/gallery/ (capture only)"
# meta:binaries="git, chromium (capture only)"
# =============================================================================

"""usage: report_gallery.py check
       report_gallery.py capture <chromium> <directory with week-1 to week-4>

capture runs on a build host, never as part of the product."""
import base64
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = pathlib.Path(
    subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
FOLDER = "docs/assets/gallery"
REGISTER = FOLDER + "/gallery.json"
GALLERY = "docs/REPORT_GALLERY.md"
PAGES = ("README.md", GALLERY)
HOST = "web01.example.test"
#: What marks a page that shows the pictures: its reader must learn that the server is invented.
SYNTHETIC = "invented server"
FILE_LIMIT, TOTAL_LIMIT = 400 * 1024, 3 * 1024 * 1024
SIZE = (1360, 900)
#: file name, report, reading level, element at the top of the picture.
SHOTS = (
    ("management-overview", "week-2", "management", ""),
    ("security-assessment", "week-2", "auditor", "results-by-area"),
    ("administrator-work-list", "week-2", "administrator", "worklist"),
    ("baseline-and-changes", "week-2", "administrator", "run-comparison"),
    ("what-was-resolved", "week-3", "administrator", "run-comparison"),
    ("audit-and-visibility", "week-4", "auditor", "audit-subsystem"),
    ("technical-evidence", "week-4", "auditor", "evidence"),
    ("knowledge-centre", "week-4", "auditor", "kc-reading-paths"),
    ("frameworks-draft", "week-4", "auditor", "framework-views"))
IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)|<img\b([^>]*)>")


def png(data):
    """(width, height, names of the chunks) of a PNG file."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    at, names = 8, []
    while at + 8 <= len(data):
        size, name = struct.unpack(">I4s", data[at:at + 8])
        names.append(name.decode("latin-1"))
        at += size + 12
    return struct.unpack(">II", data[16:24]) + (names,)


def images(text):
    """(description, target) of every picture of a Markdown page, written either way."""
    out = []
    for m in IMAGE.finditer(text):
        if m.group(2):
            out.append((m.group(1), m.group(2)))
        else:
            found = dict(re.findall(r'(\w+)="([^"]*)"', m.group(3)))
            out.append((found.get("alt", ""), found.get("src", "")))
    return out


def problems(register, files, pages, version):
    """What is wrong. files: name to bytes in the folder. pages: path to text."""
    out = []
    if register.get("synthetic") is not True or register.get("host") != HOST:
        out.append("the register does not say that the host is the invented %s" % HOST)
    if "-" not in version and register.get("version") != version:
        out.append("the pictures show version %s and this is release %s: take them again"
                   % (register.get("version"), version))
    listed = {row["file"]: row for row in register.get("pictures", [])}
    out += ["%s is in the folder and not in the register" % n for n in sorted(set(files) - set(listed))]
    for name, row in sorted(listed.items()):
        if name not in files:
            out.append("%s is in the register and not in the folder" % name)
            continue
        data = files[name]
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            out.append("%s is not the picture that was registered" % name)
        try:
            width, height, chunks = png(data)
        except (ValueError, struct.error):
            out.append("%s is not a PNG file" % name)
            continue
        if [width, height] != [row["width"], row["height"]]:
            out.append("%s has another size than the register says" % name)
        extra = sorted(set(chunks) - {"IHDR", "PLTE", "tRNS", "IDAT", "IEND", "sBIT", "sRGB", "gAMA", "pHYs"})
        if extra:
            out.append("%s carries more than a picture: %s" % (name, ", ".join(extra)))
        if len(data) > FILE_LIMIT:
            out.append("%s has %d bytes; the limit is %d" % (name, len(data), FILE_LIMIT))
    if sum(len(d) for d in files.values()) > TOTAL_LIMIT:
        out.append("the pictures together are over %d bytes" % TOTAL_LIMIT)
    for path, text in sorted(pages.items()):
        base, shown = os.path.dirname(path), 0
        for alt, target in images(text):
            if target.startswith(("http://", "https://")):
                continue
            where = os.path.normpath(os.path.join(base, target))
            if os.path.dirname(where) != FOLDER:
                continue
            shown += 1
            name = os.path.basename(where)
            if name not in listed:
                out.append("%s shows %s, which is not in the register" % (path, name))
            if len(alt) < 40:
                out.append("%s shows %s without a description that says what is in it" % (path, name))
            if "](%s)" % target not in text.replace("![%s](%s)" % (alt, target), "") \
                    and 'href="%s"' % target not in text:
                out.append("%s does not open %s at full size" % (path, name))
            if name == "frameworks-draft.png" and "DRAFT" not in alt.upper():
                out.append("%s shows framework mappings and does not call them a draft" % path)
        if shown and SYNTHETIC not in text:
            out.append("%s does not say %r beside its pictures" % (path, SYNTHETIC))
        if path == GALLERY:
            out += ["%s does not show %s" % (path, name) for name in sorted(listed)
                    if "gallery/" + name not in text]
            if "`%s`" % register.get("version") not in text:
                out.append("%s does not name version %s of its pictures" % (path, register.get("version")))
    return out


def self_test():
    """Each rule fires on one planted fault, and a good set passes."""
    def chunk(name, body=b""):
        return struct.pack(">I4s", len(body), name) + body + b"\0\0\0\0"
    good = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">II", 4, 3) + b"\x08\x02\0\0\0")
            + chunk(b"IDAT", b"x") + chunk(b"IEND"))
    alt = "The Management view of the report of an invented server"
    page = "`1.0.0` invented server [![%s](assets/gallery/a.png)](assets/gallery/a.png)" % alt

    def case(data=good, text=page, version="1.0.0", names=("a.png",), **change):
        row = {"file": "a.png", "sha256": hashlib.sha256(good).hexdigest(), "width": 4, "height": 3}
        row.update(change.pop("row", {}))
        register = dict({"synthetic": True, "host": HOST, "version": "1.0.0", "pictures": [row]}, **change)
        return problems(register, {n: data for n in names}, {GALLERY: text}, version)
    text_chunk = good[:-12] + chunk(b"tEXt", b"Author\0x") + chunk(b"IEND")
    bad = {
        "missing file": case(names=()), "unlisted file": case(names=("a.png", "b.png")),
        "changed file": case(data=good + b" "), "not a PNG": case(data=b"x"),
        "size": case(row={"width": 5}), "real host": case(host="srv1"), "not synthetic": case(synthetic=False),
        "old version": case(version="1.0.1"), "hidden text": case(data=text_chunk),
        "too large": case(data=good + b" " * FILE_LIMIT), "no description": case(text=page.replace(alt, "x")),
        "no full size": case(text=page.replace("](assets/gallery/a.png)](assets/gallery/a.png)",
                                               "](assets/gallery/a.png)](x)")),
        "not said": case(text=page.replace("invented server", "server")),
        "not shown": case(text="`1.0.0` invented server"), "unknown": case(text=page + page.replace("a.png", "z.png")),
        "version unnamed": case(text=page.replace("`1.0.0`", ""))}
    return (["a good set is refused: %s" % case()] if case() or case(version="1.0.1-rc1") else []) \
        + ["the fault %r is not found" % name for name, found in sorted(bad.items()) if not found]


def check():
    register = json.loads((ROOT / REGISTER).read_text(encoding="utf-8"))
    files = {p.name: p.read_bytes() for p in (ROOT / FOLDER).iterdir() if p.name != "gallery.json"}
    pages = {p: (ROOT / p).read_text(encoding="utf-8") for p in PAGES}
    found = ["self-test: " + line for line in self_test()]
    found += problems(register, files, pages, (ROOT / "VERSION").read_text().strip())
    for line in found:
        print("  FAIL  " + line, file=sys.stderr)
    if found:
        print("=== report gallery gate FAILED ===", file=sys.stderr)
        return 1
    print("  OK    %d pictures of the invented %s, version %s, %d KiB"
          % (len(files), HOST, register["version"], sum(map(len, files.values())) // 1024))
    return 0


def capture(chromium, folder):
    sys.path.insert(0, str(ROOT / "scripts" / "ci"))
    from report_browser_check import Browser
    target = ROOT / FOLDER
    target.mkdir(parents=True, exist_ok=True)
    rows, versions = [], set()
    with tempfile.TemporaryDirectory(dir=os.path.expanduser("~"), ignore_cleanup_errors=True) as profile:
        browser = Browser(chromium, profile)
        try:
            for name, report, level, anchor in SHOTS:
                path = os.path.abspath(os.path.join(folder, report, "frameworks.html"))
                with open(path, "rb") as fh:
                    source = fh.read()
                model = json.loads(pathlib.Path(folder, report, "full-audit-frameworks.json").read_text())
                versions.add(model["report"]["engine_version"])
                if HOST.encode() not in source or b"synthetic" not in source:
                    raise SystemExit("STOP: %s is not a report of the invented server" % path)
                browser.open(path, SIZE)
                browser.state(level, anchor)
                if anchor and not browser.js("!!document.getElementById(%r)" % anchor):
                    raise SystemExit("STOP: %s has no part %r" % (path, anchor))
                browser.js("(() => { const e = document.getElementById(%r); scrollTo(0, e ? "
                           "e.getBoundingClientRect().top + scrollY - 24 : 0) })()" % anchor)
                data = base64.b64decode(browser.call("Page.captureScreenshot", format="png")["data"])
                width, height, _chunks = png(data)
                (target / (name + ".png")).write_bytes(data)
                rows.append({"file": name + ".png", "report": report, "reading_level": level,
                             "report_sha256": hashlib.sha256(source).hexdigest(),
                             "sha256": hashlib.sha256(data).hexdigest(), "width": width, "height": height})
                print("%-26s %4dx%d %d bytes" % (name, width, height, len(data)))
        finally:
            browser.close()
    if len(versions) != 1:
        raise SystemExit("STOP: the reports come from more than one version: %s" % sorted(versions))
    (ROOT / REGISTER).write_text(json.dumps(
        {"synthetic": True, "host": HOST, "version": versions.pop(), "pictures": rows}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] in ([], ["check"]):
        sys.exit(check())
    if len(sys.argv) == 4 and sys.argv[1] == "capture":
        sys.exit(capture(sys.argv[2], sys.argv[3]))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
