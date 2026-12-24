# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Open rendered HTML reports in a real Chromium and check levels, links, contrast and wrapping.
# Implements: OUT-013, D-117
#
# meta:type="dev-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="the output directory"
# meta:binaries="python3 chromium"
# =============================================================================
"""usage: report_browser_check.py <chromium> <output directory> <report.html> [...]

Development only, on a build host; never part of the product. The browser is driven over
--remote-debugging-pipe, so no port is opened. The report has no script; the checks below are
evaluated by the browser's own debugger. Writes results.json, screenshots and PDF files."""
import base64
import json
import os
import re
import subprocess
import sys
import tempfile

LEVELS = ("management", "administrator", "auditor")
SIZES = {"desktop": (1440, 1000), "mobile": (390, 844)}

# One fact list per state: which pages show, which menu entry is active, and whether the warning
# of a report that does not verify is in view.
STATE = """(() => {
 const seen = e => e.getClientRects().length > 0;
 const base = getComputedStyle(document.querySelector('nav.menu')).backgroundColor;
 const alerts = [...document.querySelectorAll('.page-alert')];
 return {alert: !alerts.length || alerts.filter(seen).some(e => {
   const r = e.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight }),
  pages: [...document.querySelectorAll('main .page')].filter(seen).map(e => e.id),
  active: [...document.querySelectorAll('nav.menu li a')].filter(seen).filter(a =>
   !['rgba(0, 0, 0, 0)', base].includes(getComputedStyle(a).backgroundColor)).map(a =>
   a.getAttribute('href').slice(1))}})()"""

# Text contrast of everything on screen, against the nearest painted background.
CONTRAST = """(() => {
 const nums = c => c.match(/[\\d.]+/g).map(Number);
 const lum = c => { const v = c.slice(0, 3).map(x => { x /= 255;
  return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4 });
  return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2] };
 const back = e => { for (; e; e = e.parentElement) {
  const c = nums(getComputedStyle(e).backgroundColor); if (c.length < 4 || c[3] > 0) return c }
  return [255, 255, 255] };
 const bad = new Map(); let low = 99;
 for (const e of document.querySelectorAll('body *')) {
  if (!e.getClientRects().length || e.matches('input,style')) continue;
  if (![...e.childNodes].some(n => n.nodeType === 3 && n.data.trim())) continue;
  const a = lum(nums(getComputedStyle(e).color)), b = lum(back(e));
  const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  low = Math.min(low, ratio);
  if (ratio < 4.5) bad.set(e.tagName + '.' + e.className, ratio.toFixed(2)) }
 return {lowest: Number(low.toFixed(2)), below: [...bad]}})()"""

# Words outside code that the layout broke over lines, and content wider than the window.
WRAP = """(() => {
 const broken = new Set(), walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
 for (let n; n = walk.nextNode();) {
  const p = n.parentElement; if (!p.getClientRects().length || p.closest('code:not(.short),style,.ref')) continue;
  for (const m of n.data.matchAll(/[A-Za-z0-9_]+/g)) {
   if (m[0].length > 24) continue;
   const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
   const tops = new Set([...r.getClientRects()].filter(x => x.width > 0).map(x => Math.round(x.top)));
   // A long address may break anywhere.
   const url = [...n.data.matchAll(/https?:[^ ]+/g)].some(
     u => u.index <= m.index && m.index < u.index + u[0].length);
   if (tops.size > 1 && !url) broken.add(m[0]) } }
 return {broken: [...broken].slice(0, 20),
  overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth}})()"""


class Browser(object):
    """Chromium over a pair of pipes (file descriptors 3 and 4 in the child)."""

    def __init__(self, binary, profile):
        to_read, self.to = os.pipe()
        self.back, from_write = os.pipe()

        def wire():
            a, b = os.dup(to_read), os.dup(from_write)
            os.dup2(a, 3)
            os.dup2(b, 4)
        self.process = subprocess.Popen(
            [binary, "--headless=new", "--remote-debugging-pipe", "--no-first-run",
             "--disable-gpu", "--disable-background-networking", "--user-data-dir=" + profile,
             "about:blank"], preexec_fn=wire, close_fds=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(to_read)
        os.close(from_write)
        self.count, self.buffer, self.session = 0, b"", None
        target = self.call("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.call("Target.attachToTarget", targetId=target,
                                 flatten=True)["sessionId"]
        self.call("Page.enable")

    def close(self):
        """Ask the browser to end, so its helpers leave the profile before it is removed."""
        self.session = None
        try:
            self.call("Browser.close")
            self.process.wait(30)
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()

    def message(self):
        while b"\0" not in self.buffer:
            data = os.read(self.back, 1 << 20)
            if not data:
                raise RuntimeError("the browser ended")
            self.buffer += data
        raw, self.buffer = self.buffer.split(b"\0", 1)
        return json.loads(raw.decode("utf-8"))

    def call(self, method, **params):
        self.count += 1
        msg = {"id": self.count, "method": method, "params": params}
        if self.session:
            msg["sessionId"] = self.session
        data = json.dumps(msg).encode("utf-8") + b"\0"
        while data:
            data = data[os.write(self.to, data):]
        while True:
            reply = self.message()
            if reply.get("id") == self.count:
                if "error" in reply:
                    raise RuntimeError("%s: %s" % (method, reply["error"]))
                return reply["result"]

    def js(self, text):
        out = self.call("Runtime.evaluate", expression=text, returnByValue=True)
        if "exceptionDetails" in out:
            raise RuntimeError(json.dumps(out["exceptionDetails"])[:600])
        return out["result"].get("value")

    def open(self, path, size, dark=False):
        self.call("Emulation.setDeviceMetricsOverride", width=size[0], height=size[1],
                  deviceScaleFactor=1, mobile=False)
        self.call("Emulation.setEmulatedMedia", features=[
            {"name": "prefers-color-scheme", "value": "dark" if dark else "light"}])
        self.call("Page.navigate", url="about:blank")
        self.call("Page.navigate", url="file://" + path)
        for _ in range(400):
            if self.js("document.readyState === 'complete' && !!document.querySelector('main')"):
                return
        raise RuntimeError("not loaded: " + path)

    def state(self, level, target):
        self.js("document.getElementById('level-%s').click(); location.hash = '%s'"
                % (level, target))
        return self.js(STATE)

    def shot(self, path):
        size = self.call("Page.getLayoutMetrics")["cssContentSize"]
        data = self.call("Page.captureScreenshot", format="png", captureBeyondViewport=True,
                         clip={"x": 0, "y": 0, "width": size["width"], "scale": 1,
                               "height": min(size["height"], 6000)})["data"]
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(data))

    def pdf(self, path, backgrounds):
        data = base64.b64decode(self.call("Page.printToPDF", printBackground=backgrounds,
                                          preferCSSPageSize=True)["data"])
        with open(path, "wb") as fh:
            fh.write(data)
        return len(re.findall(rb"/Type\s*/Page\b", data))


def transitions(browser, path):
    """Every page and every internal anchor, reached at every level and then kept while
    the level changes, shows exactly one page and marks exactly that page in the menu."""
    browser.open(path, SIZES["desktop"])
    ids = browser.js("[...document.querySelectorAll('main [id]')].map(e => e.id)")
    owner = browser.js("Object.fromEntries([...document.querySelectorAll('main [id]')].map(e => "
                       "[e.id, e.closest('.page').id]))")
    hidden = browser.js("Object.fromEntries([...document.querySelectorAll('main .page')].map(e => "
                        "[e.id, [...e.classList].filter(c => c.startsWith('not-'))]))")
    faults, checked = [], 0
    for target in [""] + ids:
        for first in LEVELS:
            browser.state(first, target)
            for level in LEVELS:
                got = browser.state(level, target)
                page = owner.get(target, "page-overview")
                want = "page-overview" if "not-" + level in hidden[page] else page
                checked += 1
                if got["pages"] != [want] or got["active"] != [want] or not got["alert"]:
                    faults.append([first, level, target, got])
    return {"checked": checked, "faults": faults[:20], "fault_count": len(faults)}


def looks(browser, path, name, out):
    found = {}
    for size in sorted(SIZES):
        for dark in (False, True):
            browser.open(path, SIZES[size], dark)
            for level in LEVELS:
                pages = browser.js("[...document.querySelectorAll('main .page:not(.not-%s)')]"
                                   ".map(e => e.id)" % level)
                for page in pages:
                    browser.state(level, page)
                    key = "%s %s %s %s" % (size, "dark" if dark else "light", level, page)
                    contrast, wrap = browser.js(CONTRAST), browser.js(WRAP)
                    found[key] = {"contrast": contrast["lowest"], "below": contrast["below"],
                                  "broken": wrap["broken"], "overflow": wrap["overflow"]}
                    if level == "auditor" or page == "page-overview":
                        browser.js("scrollTo(0, 0)")
                        browser.shot(os.path.join(out, "%s-%s.png" % (name, key.replace(" ", "-"))))
    return found


def main(argv):
    if len(argv) < 4:
        sys.stderr.write(__doc__ + "\n")
        return 64
    binary, out, reports = argv[1], os.path.abspath(argv[2]), argv[3:]
    os.makedirs(out, exist_ok=True)
    results = {}
    with tempfile.TemporaryDirectory(dir=out, ignore_cleanup_errors=True) as profile:
        browser = Browser(binary, profile)
        try:
            version = browser.call("Browser.getVersion")["product"]
            for report in reports:
                path = os.path.abspath(report)
                name = os.path.splitext(os.path.basename(path))[0]
                one = {"transitions": transitions(browser, path),
                       "looks": looks(browser, path, name, out), "pdf_pages": {}}
                browser.open(path, SIZES["desktop"])
                for level in LEVELS:
                    browser.state(level, "")
                    for backgrounds in (True, False):
                        key = "%s-%s" % (level, "backgrounds" if backgrounds else "plain")
                        one["pdf_pages"][key] = browser.pdf(
                            os.path.join(out, "%s-%s.pdf" % (name, key)), backgrounds)
                results[name] = one
        finally:
            browser.close()
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump({"browser": version, "viewports": SIZES, "paper": "A4 (CSS @page)",
                   "reports": results}, fh, indent=1, sort_keys=True)
    bad = 0
    for name, one in sorted(results.items()):
        rows = one["looks"].values()
        faults = (one["transitions"]["fault_count"], sum(1 for r in rows if r["below"]),
                  sum(1 for r in rows if r["broken"]), sum(1 for r in rows if r["overflow"] > 0))
        bad += sum(faults)
        print("%s: %d transitions, %d wrong; views with low contrast %d, broken words %d, sideways "
              "overflow %d; PDF pages %s" % ((name, one["transitions"]["checked"]) + faults
                                             + (one["pdf_pages"],)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
