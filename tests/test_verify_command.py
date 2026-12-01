# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: isedraf verify - the personal store's internal integrity, read-only, without a lock.
# Implements: STORE-024, STORE-016, SNAP-014, SNAP-018, BASE-008, D-127
#
# Owner decisions 2026-11-28 (option A). Exit 0: every object the ledger binds verified (an
# absent store too). Exit 64: a proven integrity problem on a stable view, also beside a torn
# tail. Exit 66: no definitive result - the ledger changed while it was read, or the newest
# segment ends in an incomplete record. Every case: nothing under the store changes.
#
# SIMULATION, stated as such (owner, 2026-11-28): whether a real os.write can be seen half
# done by a reader is not shown here. The split-write cases write a record's bytes in two
# parts so that the CLI's answer to exactly those bytes is tested.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""isedraf verify (owner decision 2026-11-28, option A)."""
import os
import pathlib
import shutil
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tests"))

from isedraf import cli, exitcodes, ledger, snapshot, storecheck      # noqa: E402
from isedraf.baseline import approve as baseline_approve             # noqa: E402
import test_baseline                                                  # noqa: E402


def tree(base):
    """Every path under base with its bytes, mode, size and mtime: the 'nothing changed' proof."""
    out = []
    for top, dirs, files in sorted(os.walk(base)):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(top, name)
            st = os.lstat(path)
            data = b""
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, "rb") as fh:
                    data = fh.read()
            out.append((os.path.relpath(path, base), st.st_mode, st.st_size, st.st_mtime_ns,
                        data))
    return out


def flat(text):
    """The output with its line wrapping undone: assertions test words, not columns."""
    return " ".join(text.split())


def newest_segment(store):
    names = ledger.segment_names(store)
    return os.path.join(store, ledger.LEDGER_DIRECTORY, names[-1])


class Verify(test_baseline.Store):

    def verify(self, expect):
        before = tree(self.store) if os.path.lexists(self.store) else None
        code, out, err = self.run_cli(["verify"])
        self.assertEqual(code, expect, out + err)
        after = tree(self.store) if os.path.lexists(self.store) else None
        self.assertEqual(before, after, "isedraf verify changed the store")
        return flat(out + err)

    # -- 0 --------------------------------------------------------------------------------
    def test_an_absent_store_is_nothing_to_verify_and_stays_absent(self):
        parent = sorted(os.listdir(self.state))
        text = self.verify(exitcodes.OK)
        self.assertIn("Nothing to verify; objects verified: 0.", text)
        self.assertFalse(os.path.lexists(self.store))
        self.assertEqual(sorted(os.listdir(self.state)), parent)

    def test_a_clean_store_names_what_was_verified(self):
        first = self.audit()
        self.approve(first)
        self.audit()
        self.evaluate()
        text = self.verify(exitcodes.OK)
        self.assertIn("snapshots bound by the ledger: 2 verified", text)
        self.assertIn("baseline in force: BL-000001 verified", text)
        self.assertIn("evaluations/EVL-* are not verified", text)
        self.assertIn("which does not verify the bytes already stored", text)
        self.assertIn("Internal integrity of the store verified.", text)
        self.assertIn("A local root user can rewrite a store consistently", text)
        self.assertNotIn("ORPHANED", text)

    def test_a_store_of_an_older_engine_verifies(self):
        def without_runtime(real):
            def build(*args, **kwargs):
                kwargs["runtime"] = None
                return real(*args, **kwargs)
            return build
        with mock.patch.object(cli, "ENGINE_VERSION", "0.6.0"), \
                mock.patch.object(snapshot, "build", without_runtime(snapshot.build)):
            self.audit()
        text = self.verify(exitcodes.OK)
        self.assertIn("1 verified", text)
        self.assertIn("baseline in force: none", text)   # checked, and none was found

    # -- observations: 0 ------------------------------------------------------------------
    def test_one_directory_without_a_record_is_an_observation(self):
        sid = self.audit()
        shutil.copytree(os.path.join(self.store, "snapshots", sid),
                        os.path.join(self.store, "snapshots", sid + "-a"))
        text = self.verify(exitcodes.OK)
        self.assertIn("directory observed without a matching ledger record: 1", text)
        self.assertIn("snapshots bound by the ledger: 1 verified", text)
        self.assertNotIn("STORE_DISCONTINUITY", text)

    def test_two_directories_without_a_record_name_store_discontinuity(self):
        sid = self.audit()
        for last in "ab":
            shutil.copytree(os.path.join(self.store, "snapshots", sid),
                            os.path.join(self.store, "snapshots", sid + "-" + last))
        text = self.verify(exitcodes.OK)
        self.assertIn("STORE_DISCONTINUITY: 2 snapshot directories", text)
        self.assertIn("the next isedraf audit refuses", text)
        self.assertIn(sid + "-a", text)
        self.assertIn(sid + "-b", text)

    def test_a_run_paused_between_its_rename_and_its_ledger_append(self):
        """SNAP-014 order with a live writer: verify, run inside the writer's lock, must not
        report damage."""
        self.audit()
        seen = {}
        real = ledger.append

        def paused(root, core, record_hash):
            seen["result"] = self.run_cli(["verify"])
            return real(root, core, record_hash)
        with mock.patch.object(ledger, "append", paused):
            self.audit()
        code, out, err = seen["result"]
        self.assertEqual(code, exitcodes.OK, out + err)
        self.assertIn("directory observed without a matching ledger record: 1", flat(out))

    def test_an_approval_paused_after_its_ledger_record(self):
        sid = self.audit()
        seen = {}
        real = baseline_approve._write_current

        def paused(root, obj, digest):
            seen["result"] = self.run_cli(["verify"])
            return real(root, obj, digest)
        with mock.patch.object(baseline_approve, "_write_current", paused):
            self.approve(sid)
        code, out, err = seen["result"]
        self.assertEqual(code, exitcodes.OK, out + err)
        self.assertIn("approval not completed (baselines/current absent)", flat(out))

    # -- 66 -------------------------------------------------------------------------------
    def test_a_ledger_that_changes_while_it_is_read_gives_no_result(self):
        self.approve(self.audit())                 # a pass that would verify a baseline
        path = newest_segment(self.store)

        def writer():
            with open(path, "ab") as fh:          # any change at all between T0 and T1
                fh.write(b"{")
        real = storecheck.check
        with mock.patch.object(storecheck, "check",
                               lambda root, cls: real(root, cls, between=writer)):
            code, out, err = self.run_cli(["verify"])
        self.assertEqual(code, exitcodes.RUN_IN_PROGRESS, out + err)
        text = flat(out)
        self.assertIn("No definitive result: the store changed while it was read. Run isedraf "
                      "verify again.", text)
        self.assertIn("Store: %s" % self.store, text)
        # The discarded pass reports nothing it found: no counts, no baseline, no verdict.
        for absent in ("problems found", "snapshots bound by the ledger", "baseline in force",
                       "BL-000001", "ledger:", "evaluations", "observed:",
                       "Internal integrity of the store verified."):
            self.assertNotIn(absent, text)

    def test_split_write_simulation_an_incomplete_last_record(self):
        """SIMULATION: a record's bytes written in two parts; verify sees the first part."""
        self.audit()
        seen = {}
        real = ledger._write_all_checked

        def split(fd, data):
            half = len(data) // 2
            os.write(fd, data[:half])
            seen["result"] = self.run_cli(["verify"])
            os.write(fd, data[half:])
        with mock.patch.object(ledger, "_write_all_checked", split):
            self.audit()
        code, out, err = seen["result"]
        self.assertEqual(code, exitcodes.RUN_IN_PROGRESS, out + err)
        self.assertIn("ends in an incomplete record", flat(out))
        self.assertIn("an append in progress or an interrupted one", flat(out))
        self.assertNotIn("problems found", flat(out))
        self.verify(exitcodes.OK)                  # the append completed: verified

    def test_a_stable_torn_tail_is_undecided_and_is_never_recovered(self):
        self.audit()
        with open(newest_segment(self.store), "ab") as fh:
            fh.write(b'{"record_core":')
        text = self.verify(exitcodes.RUN_IN_PROGRESS)
        self.assertIn("if this stays, isedraf audit recovers it", text)
        self.assertEqual(len(ledger.segment_names(self.store)), 1)     # no recovery segment
        self.audit()                                                   # the audit recovers it
        self.assertIn("Internal integrity of the store verified.", self.verify(exitcodes.OK))

    # -- 64 -------------------------------------------------------------------------------
    def test_a_damaged_complete_record_is_a_problem(self):
        self.audit()
        self.audit()
        path = newest_segment(self.store)
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        at = data.index(b'"sequence":1') + len(b'"sequence":')
        data[at:at + 1] = b"7"
        os.chmod(path, 0o600)
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        text = self.verify(exitcodes.USAGE_OR_ENGINE)
        self.assertIn("problems found", text)
        self.assertIn(ledger.INTEGRITY_FAILURE, text)
        # the baseline check was skipped (the ledger does not verify): not verified, never none
        self.assertIn("baseline in force: not verified", text)
        self.assertNotIn("baseline in force: none", text)

    def test_damage_beside_a_torn_tail_is_still_a_problem(self):
        self.audit()
        self.audit()
        path = newest_segment(self.store)
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        at = data.index(b'"sequence":1') + len(b'"sequence":')
        data[at:at + 1] = b"7"
        with open(path, "wb") as fh:
            fh.write(bytes(data) + b'{"record_core":')
        self.assertIn("problems found", self.verify(exitcodes.USAGE_OR_ENGINE))

    def test_a_bound_snapshot_missing_is_named(self):
        sid = self.audit()
        self.audit()
        shutil.rmtree(os.path.join(self.store, "snapshots", sid))
        text = self.verify(exitcodes.USAGE_OR_ENGINE)
        self.assertIn("%s: named by the ledger, but its directory is missing" % sid, text)
        self.assertIn("snapshots bound by the ledger: 1 verified", text)

    def test_a_bound_snapshot_that_differs_is_named(self):
        sid = self.audit()
        path = os.path.join(self.store, "snapshots", sid, "sections", "accounts.json")
        os.chmod(path, 0o600)
        with open(path, "ab") as fh:
            fh.write(b" ")
        text = self.verify(exitcodes.USAGE_OR_ENGINE)
        self.assertIn(sid, text)
        self.assertIn("problems found", text)

    # -- 70 -------------------------------------------------------------------------------
    def test_sudo_is_refused(self):
        self.audit()
        with mock.patch.dict(os.environ, {"SUDO_USER": "someone"}):
            self.verify(exitcodes.PRIVILEGE_REFUSED)


if __name__ == "__main__":
    unittest.main(verbosity=0)
