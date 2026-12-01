# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: method/runtime.json - the interpreter that ran a collection, required by contract per run.
# Implements: D-133, D-115, SNAP-020
#
# The decisive case (owner, 2026-11-25): a new run whose manifest and ledger are consistent but whose
# writer never produced runtime.json is detected. Beside it: an older valid run still verifies and reads
# "not recorded"; two runs of the same host state under different Python versions both verify and
# compare UNCHANGED with no method change.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""D-133 point 4: runtime provenance."""
import json
import os
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tests"))

from isedraf import cli, exitcodes, ledger, report, snapshot, verify  # noqa: E402
from isedraf.launcher import store as launcher_store         # noqa: E402
from isedraf.report import model as report_model             # noqa: E402
from isedraf.report import render                            # noqa: E402
import test_baseline                                         # noqa: E402

RUNTIME = snapshot.RUNTIME_ARTIFACT


class VersionOrder(unittest.TestCase):

    def test_dev_alpha_beta_rc_and_release_in_order(self):
        order = ["0.6.0", "0.7.0-dev", "0.7.0-alpha1", "0.7.0-beta2", "0.7.0-rc1", "0.7.0-rc4",
                 "0.7.0", "0.7.1-dev", "0.10.0"]
        keys = [snapshot.version_key(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))

    def test_the_threshold(self):
        for v in ("0.1.0-alpha1", "0.5.0-rc4", "0.6.0", "0.6.1", "0.0.0"):
            self.assertFalse(snapshot.runtime_required(v), v)
        for v in ("0.7.0-dev", "0.7.0-rc1", "0.7.0", "1.0.0"):
            self.assertTrue(snapshot.runtime_required(v), v)

    def test_a_version_outside_the_grammar_is_held_to_the_contract(self):
        for v in ("test", "", None, "0.7", "0.7.0-dev+abc"):
            self.assertTrue(snapshot.runtime_required(v), v)


class TheRecord(unittest.TestCase):

    def test_implementation_and_full_version_only(self):
        r = snapshot.runtime_object()
        self.assertEqual(sorted(r), ["implementation", "schema_version", "version"])
        self.assertEqual(r["version"].split(".")[:2], [str(x) for x in sys.version_info[:2]])
        if sys.implementation.name == "cpython":
            self.assertEqual(r["implementation"], "CPython")
        self.assertNotIn(sys.executable, json.dumps(r))

    def test_the_full_audit_launcher_admits_it(self):
        self.assertIn(RUNTIME, launcher_store.BUNDLE_FILES)
        self.assertIn(RUNTIME, snapshot.AUXILIARY_ARTIFACTS)
        self.assertNotIn(RUNTIME, snapshot.REQUIRED_AUXILIARY)   # per run, never global


def without_runtime(real):
    """A writer that never produces runtime.json: manifest and ledger stay consistent."""
    def build(*args, **kwargs):
        kwargs["runtime"] = None
        return real(*args, **kwargs)
    return build


class Contract(test_baseline.Store):

    def snapshot_dir(self, sid):
        return os.path.join(self.store, "snapshots", sid)

    def test_a_new_run_binds_its_interpreter_and_verifies(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0-dev"):
            sid = self.audit()
        path = self.snapshot_dir(sid)
        with open(os.path.join(path, "manifest.json"), "rb") as fh:
            core = json.loads(fh.read())["manifest_core"]
        self.assertIn(RUNTIME, core["auxiliary_artifacts"])
        self.assertEqual(verify.verify_store(self.store), [])
        self.assertEqual(report_model.identity_evidence(self.store)["interpreter"],
                         "%s %s" % (snapshot.runtime_object()["implementation"],
                                    snapshot.runtime_object()["version"]))

    def test_the_decisive_case_a_writer_that_omitted_it_from_the_start(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0-dev"), \
                mock.patch.object(snapshot, "build", without_runtime(snapshot.build)):
            self.write_host()
            code, out, err = self.run_cli(["audit", "--root", self.host])
        # The run verifies its own commit and reports the omission as an engine failure,
        # never as a successful collection.
        self.assertEqual(code, exitcodes.USAGE_OR_ENGINE, out + err)
        self.assertIn("committed evidence failed verification", err)
        self.assertIn("method/runtime.json is required for a run written by "
                      "ISEDRAF 0.7.0-dev", err)
        sid = ledger.snapshot_records(self.store)[-1]["snapshot_id"]
        path = self.snapshot_dir(sid)
        self.assertFalse(os.path.exists(os.path.join(path, RUNTIME)))
        self.assertEqual(verify.verify_ledger(self.store), [])       # the chain is consistent
        problems = verify.verify_store(self.store)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("method/runtime.json is required for a run written by ISEDRAF 0.7.0-dev",
                      problems[0])

    def test_an_older_valid_run_verifies_and_reads_not_recorded(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.6.0"), \
                mock.patch.object(snapshot, "build", without_runtime(snapshot.build)):
            self.audit()
        self.assertEqual(verify.verify_store(self.store), [])
        ident = report_model.identity_evidence(self.store)
        self.assertIsNone(ident["interpreter"])
        committed = report.committed_run(self.store)
        model = report.build(self.store, committed["sections"]["inventory"]["evidence"],
                             audit_sections=committed["sections"],
                             audit_digests=committed["digests"])
        self.assertIn("| Interpreter | %s |" % render.INTERPRETER_NOT_RECORDED,
                      render.to_markdown(model))
        self.assertIn(render.INTERPRETER_NOT_RECORDED, render.to_html(model))

    def test_tampering_after_the_commit_is_detected(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0-dev"):
            sid = self.audit()
        full = os.path.join(self.snapshot_dir(sid), RUNTIME)
        with open(full, "wb") as fh:
            fh.write(b'{"implementation":"CPython","schema_version":1,"version":"9.9.9"}')
        self.assertTrue(any("does not match its binding" in p
                            for p in verify.verify_store(self.store)))
        os.remove(full)
        self.assertTrue(any("is missing or unreadable" in p
                            for p in verify.verify_store(self.store)))

    def test_another_python_changes_provenance_not_the_comparison(self):
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0-dev"), \
                mock.patch.object(snapshot, "runtime_object",
                                  lambda: {"schema_version": 1, "implementation": "CPython",
                                           "version": "3.6.8"}):
            first = self.audit()
            self.approve(first)
        with mock.patch.object(cli, "ENGINE_VERSION", "0.7.0-dev"), \
                mock.patch.object(snapshot, "runtime_object",
                                  lambda: {"schema_version": 1, "implementation": "CPython",
                                           "version": "3.12.3"}):
            second = self.audit()
        self.assertEqual(verify.verify_store(self.store), [])
        cores = []
        for sid in (first, second):
            with open(os.path.join(self.snapshot_dir(sid), "manifest.json"), "rb") as fh:
                cores.append(json.loads(fh.read())["manifest_core"])
        self.assertNotEqual(cores[0]["auxiliary_artifacts"][RUNTIME],
                            cores[1]["auxiliary_artifacts"][RUNTIME])
        self.assertEqual(cores[0]["sections"], cores[1]["sections"])     # same host state
        self.evaluate()
        changes = self.latest_changes()
        self.assertEqual(changes["changes"], [])
        self.assertTrue(changes["comparison_performed"])
        self.assertTrue(all(s["method_changed"] is False and s["result"] == "UNCHANGED"
                            for s in changes["sections"].values()), changes["sections"])
        self.assertEqual(ledger.snapshot_records(self.store)[-1]["snapshot_id"], second)


if __name__ == "__main__":
    unittest.main(verbosity=0)
