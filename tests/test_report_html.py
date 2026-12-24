# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Report 0.1 - a static, escaped HTML rendering of one committed audit run.
# Implements: OUT-013, D-117
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="a private temporary directory"
# meta:binaries="python3"
# =============================================================================
"""GA track: the first human report."""
import io
import os
import pathlib
import re
import shutil
import signal
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import audit, cli, exitcodes, identity                     # noqa: E402
from isedraf.report import profile, render                             # noqa: E402

HOSTILE = "<script>alert(1)</script>&x"


class HtmlReport(unittest.TestCase):

    def setUp(self):
        self.host = tempfile.mkdtemp()
        self.state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.host)
        self.addCleanup(shutil.rmtree, self.state)
        for rel, text in (("etc/machine-id", "3f9a1c0b7d2e4a68b5c6d7e8f9a0b1c2\n"),
                          ("etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"
                                         "alice:x:1000:1000:<b>Alice</b>:/home/alice:/bin/sh\n"),
                          ("etc/group", "root:x:0:\n"),
                          ("etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\n"),
                          ("proc/sys/kernel/hostname", HOSTILE + "\n")):
            path = os.path.join(self.host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        patcher = mock.patch.dict(os.environ,
                                  {"ISEDRAF_STATE_ROOT": os.path.join(self.state, "r")})
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def html(self, broken=None):
        with mock.patch.dict(audit.COLLECTORS, broken or {}):
            self.run_cli(["audit", "--root", self.host])
        with mock.patch("isedraf.inventory.collect", side_effect=AssertionError("collected")):
            code, out, err = self.run_cli(["report", "--html"])
        self.assertIn(code, (exitcodes.OK, exitcodes.INCOMPLETE), err)
        return out

    def test_the_banner_states_the_evidence_boundary(self):
        page = self.html()
        self.assertIn("PRIVILEGE LEVEL: UNPRIVILEGED", page)
        self.assertIn("OVERALL EVIDENCE: PARTIAL", page)
        self.assertIn("does not mean those controls passed", page)

    def test_every_section_is_present_with_its_status_and_evidence_reference(self):
        page = self.html()
        for name in audit.SECTIONS:
            self.assertIn('id="section-%s"' % name, page)
            self.assertIn("sections/%s.json" % name, page)
        self.assertRegex(page, r"sha256:[0-9a-f]{64}")

    def test_host_values_are_escaped(self):
        page = self.html()
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&amp;x", page)
        self.assertNotIn("<b>Alice</b>", page)

    def test_the_page_is_static_and_self_contained(self):
        page = self.html()
        self.assertNotIn("<script", page.lower())
        self.assertIsNone(re.search(r"(src|href)\s*=\s*[\"']?(https?:|//)", page))
        self.assertNotIn("@import", page)

    def test_host_values_are_escaped_in_the_printed_management_report_too(self):
        page = self.html()
        part = page[page.index('<div class="brief">'):page.index('<section class="page')]
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&amp;x", part)
        self.assertNotIn("<script", part)
        self.assertNotIn(' id="', part)

    def test_an_error_section_renders_its_reason(self):
        def boom(*a, **k):
            raise RuntimeError("detail")
        page = self.html(broken={"pam": boom})
        section = page[page.index('id="section-pam"'):]
        self.assertIn("ERROR", section[:2000])
        self.assertIn("COLLECTOR_ERROR", section[:2000])

    def limited(self, seconds=20):
        """Fail instead of waiting for ever."""
        def late(_signal, _frame):
            raise AssertionError("the read did not end")
        before = signal.signal(signal.SIGALRM, late)
        signal.alarm(seconds)
        self.addCleanup(signal.signal, signal.SIGALRM, before)
        self.addCleanup(signal.alarm, 0)

    def test_the_page_forbids_script_and_requests_itself(self):
        head = self.html().split("</head>")[0]
        policy = ('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                  'style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; '
                  'form-action \'none\'">')
        self.assertEqual(head.count(policy), 1, "OUT-012: the page holds no policy")
        self.assertLess(head.index(policy), head.index("<style>"))

    def test_a_value_of_the_host_is_no_markup_in_markdown(self):
        self.run_cli(["audit", "--root", self.host])
        _code, text, _err = self.run_cli(["report"])
        self.assertIn("alert(1)", text)
        self.assertIsNone(re.search(r"<(script|b)>", text), "markup of the host is active")
        spans = render._md_spans(["a [x](http://y) \\", ("code", "p`q"), ("strong", "<i>"),
                                  ("code", ""), ("code", "x y")], {})
        self.assertEqual(spans, "a [x]&#40;http://y) &#92;p&#96;q**&lt;i>**`x y`")

    def test_no_value_ends_its_cell_or_its_code_span(self):
        for value in ("\\|<img src=x>", "`<img src=x>", "a`", "\\", "[x](http://y)", "a|b\\"):
            for cell in (value, ("code", value), [("code", ""), " → ", ("code", value)]):
                row = render._md_cell(cell, {})
                self.assertNotIn("<", row, "markup of the host is active")
                self.assertNotIn("](", row, value)
                self.assertNotIn("\\\\|", row, value)
                self.assertFalse(row.endswith(("\\", "\\`")), (value, row))
                if not isinstance(cell, str):
                    self.assertEqual(row.count("`") % 2, 0, (value, row))

    @unittest.skipIf(os.geteuid() == 0, "root takes the other route")
    def test_a_store_that_others_can_open_is_refused(self):
        root = os.path.join(self.state, "isedraf")
        os.mkdir(root)
        os.chmod(root, 0o755)
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": self.state}):
            os.environ.pop("ISEDRAF_STATE_ROOT")
            code, out, err = self.run_cli(["report", "--html"])
        self.assertEqual((code, out), (64, ""), err)
        self.assertIn("STORE-026", err)

    def test_a_profile_is_one_regular_file_of_a_bounded_size(self):
        self.limited()
        pipe = os.path.join(self.state, "pipe")
        os.mkfifo(pipe)
        large = os.path.join(self.state, "large")
        with open(large, "wb") as fh:
            fh.truncate(profile.LIMIT + 1)
        for path, said in ((pipe, "not a regular file"), ("/dev/zero", "not a regular file"),
                           (large, "is larger than")):
            with self.assertRaises(profile.ProfileError) as caught:
                profile.load(path)
            self.assertIn(said, str(caught.exception))

    def test_a_pipe_in_the_place_of_a_file_does_not_block_a_run(self):
        self.limited()
        path = os.path.join(self.host, "etc", "machine-id")
        os.remove(path)
        os.mkfifo(path)
        self.assertEqual(identity.read_source(path), (None, "SOURCE_UNREADABLE"))


if __name__ == "__main__":
    unittest.main(verbosity=0)
