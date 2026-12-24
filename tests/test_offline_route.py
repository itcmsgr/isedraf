# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The offline commands work from the script to the export, and are refused under sudo.
# Implements: D-136, D-129, OUT-001
#
#
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temp-only"
# meta:binaries="python3"
# =============================================================================
"""D-136 command route."""
import contextlib
import importlib.util
import io
import json
from unittest import mock
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

import offline_fixtures as fx                                          # noqa: E402
from isedraf import cli, commands, stateroot, summary                  # noqa: E402
from isedraf.offline import forms, script                              # noqa: E402


def gate(name):
    path = os.path.join(HERE, "..", "scripts", "ci", name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def call(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class Route(unittest.TestCase):
    """Every offline command, through the command line."""

    def setUp(self):
        for patch in (mock.patch.object(stateroot, "storage_suitability",
                                        return_value=(True, None)),
                      mock.patch.dict(os.environ)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_command_gate_accepts_the_admitted_table(self):
        check = gate("check_commands")
        from isedraf.launcher import outer
        path = os.path.join(HERE, "..", "lib", "isedraf", "exitcodes.json")
        with open(path, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8"))
        problems = check.check(commands, cli.HANDLERS, data, check.root_forms(outer),
                               check._parser_selects(cli))
        self.assertEqual(problems, [])
        for record in forms.RECORDS:
            self.assertIn(record, commands.COMMANDS)
            self.assertIn(record["path"], cli.HANDLERS)
            text = commands.command_help(record)
            self.assertEqual([l for l in text.splitlines() if not summary.within_terminal(l)], [])

    @unittest.skipUnless(os.geteuid() != 0, "the route is refused under root")
    def test_from_the_script_to_the_export(self):
        host = fx.Host()
        self.addCleanup(host.close)
        os.environ.pop("SUDO_USER", None)
        os.environ.pop(stateroot.ENV_STATE_ROOT, None)
        os.environ["XDG_STATE_HOME"] = os.path.join(host.base, "state")
        self.assertEqual(call(["collector", "generate"]), (0, script.script(), ""))
        self.assertEqual(call(["collector", "generate", "--guide"])[1], script.guide())
        self.assertEqual(call(["imported", "list"])[0], 0)
        path = host.run()[2]
        code, out, err = call(["import", path, "--transferred-by", "A. Courier"])
        self.assertEqual((code, err), (2, ""), err)               # some areas are never offline
        sid = [w for w in out.split() if w.startswith("SDS-")][0].rstrip(",")
        long = [l for l in out.splitlines() if not summary.within_terminal(l) and "/" not in l
                and "sha256:" not in l]
        self.assertEqual(long, [])
        code, out, err = call(["import", path])
        self.assertEqual((code, out), (69, ""))
        self.assertIn("BUNDLE_ALREADY_IMPORTED", err)
        self.assertEqual(call(["import", os.path.join(host.base, "none")])[0], 69)
        self.assertIn(sid, call(["imported", "list"])[1])
        code, out, err = call(["imported", "evaluate", sid])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("ISE-ACCOUNT-001   : PASS", out)
        for form in ((), ("--json",), ("--html",), ("--csv",), ("--html", "--save"),
                     ("--xlsx", "--save")):
            code, out, err = call(["imported", "report", sid] + list(form))
            self.assertEqual((code, err), (2, ""))
        self.assertEqual(call(["imported", "report", "SDS-none"])[0], 64)
        self.assertEqual(call(["imported", "report", sid, "--html", "--csv"])[0], 64)
        self.assertEqual(call(["imported", "report", sid, "--framework", "none-such"])[0], 64)
        code, out, err = call(["compare", "--from", sid, "--to", "SDS-none"])
        self.assertEqual(code, 64)
        self.assertIn("IMPORTED_RUNS_NOT_ONE_HOST", err)
        self.assertEqual(call(["compare", "--to", sid])[0], 64)
        self.assertEqual(call(["export", sid])[0], 64)
        self.assertEqual(call(["export", "SDS-none", "--sanitized"])[0], 71)
        for kind in ("--sanitized", "--restricted"):
            code, out, err = call(["export", sid, kind])
            self.assertEqual((code, err), (0, ""), err)
            self.assertIn("NOT EVIDENCE", out)
        folder = call(["export", sid, "--sanitized"])[1].splitlines()[0]
        for name in os.listdir(folder):
            text = fx.raw(os.path.join(folder, name))
            for original in (b"jdoe", b"Jane", b"web01", b"192.0.2.17", b"A. Courier"):
                self.assertNotIn(original, text, name)

    def test_sudo_is_refused(self):
        os.environ["SUDO_USER"] = "jdoe"
        for argv in (["collector", "generate"], ["import", "x"], ["imported", "list"],
                     ["export", "SDS-x", "--sanitized"]):
            self.assertEqual(call(argv)[0], 70)


if __name__ == "__main__":
    unittest.main()
