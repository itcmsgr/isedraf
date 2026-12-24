# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The run log file: place, permissions, links, bounds, failures.
# Implements: D-141, D-137, STORE-025
#
# v0.9. Only temporary directories. Gate holds what the owner's constants say: parts A, B and D of
# D-141 are open, for the user route and the system store, and for no imported store.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""The run log: private, exclusive, bounded, never in an imported store."""
import json
import os
import pathlib
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import progress, runlog, stateroot                       # noqa: E402

UID = os.getuid()


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


class Gate(unittest.TestCase):

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)

    def test_every_store_but_an_imported_one_is_admitted(self):
        classes = (stateroot.DEV, stateroot.USER_PRODUCTION, stateroot.SYSTEM_PRODUCTION)
        self.assertEqual(runlog.ADMITTED_CLASSES, classes)
        self.assertEqual(tuple(name for name in stateroot.STATE_ROOT_CLASSES
                               if runlog.admitted(name)), classes)
        self.assertFalse(runlog.admitted(stateroot.IMPORTED))
        self.assertIs(runlog.DELETION_ADMITTED, True)
        self.assertEqual(runlog.KEEP, 20)

    def test_a_system_store_that_is_not_admitted_gets_no_log(self):
        with mock.patch.object(runlog, "ADMITTED_CLASSES",
                               (stateroot.DEV, stateroot.USER_PRODUCTION)), \
                mock.patch.object(stateroot, "PRODUCTION_ROOT", self.base), \
                mock.patch.object(runlog, "create") as create:
            self.assertIsNone(runlog.system_opener())
        create.assert_not_called()
        self.assertEqual(os.listdir(self.base), [])

    def test_the_system_log_asks_for_root_and_never_makes_the_store(self):
        absent = os.path.join(self.base, "absent")
        with mock.patch.object(runlog, "create", return_value="log") as create:
            with mock.patch.object(stateroot, "PRODUCTION_ROOT", absent):
                self.assertIsNone(runlog.system_opener())
            create.assert_not_called()
            with mock.patch.object(stateroot, "PRODUCTION_ROOT", self.base):
                self.assertEqual(runlog.system_opener(), "log")
            create.assert_called_once_with(self.base, 0, 0)
        self.assertEqual(os.listdir(self.base), [])

    def test_the_user_route_makes_a_log_only_in_a_store_that_exists(self):
        absent = os.path.join(self.base, "absent")
        with mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": absent}):
            os.environ.pop("SUDO_USER", None)
            self.assertIsNone(runlog.user_opener())
            self.assertFalse(os.path.lexists(absent))
            os.mkdir(absent, 0o700)
            log = runlog.user_opener()
        log.close()
        self.assertEqual(os.path.dirname(log.path), os.path.join(absent, "logs"))

    def test_a_closed_class_makes_nothing(self):
        with mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": self.base}), \
                mock.patch.object(runlog, "ADMITTED_CLASSES", ()):
            self.assertIsNone(runlog.user_opener())
        self.assertEqual(os.listdir(self.base), [])


class TheFile(unittest.TestCase):

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.root = os.path.join(self.base, "store")
        os.mkdir(self.root, 0o700)
        self.logs = os.path.join(self.root, "logs")

    def refused(self, token):
        with self.assertRaises(runlog.Refused) as raised:
            runlog.create(self.root, UID).close()
        self.assertEqual(raised.exception.token, token)

    def test_a_0600_file_in_a_0700_directory_whatever_the_umask(self):
        for umask in (0o000, 0o022, 0o777):
            shutil.rmtree(self.logs, ignore_errors=True)
            previous = os.umask(umask)
            try:
                log = runlog.create(self.root, UID)
            finally:
                os.umask(previous)
            self.assertTrue(log.write(b"x\n"))
            self.assertEqual((mode(self.logs), mode(log.path)), (0o700, 0o600))
            log.close()

    def test_a_linked_store_or_directory_is_refused(self):
        elsewhere = os.path.join(self.base, "elsewhere")
        os.mkdir(elsewhere, 0o700)
        os.symlink(elsewhere, self.logs)
        self._linked()
        self.assertEqual(os.listdir(elsewhere), [])
        real, self.root = self.root, os.path.join(self.base, "link")
        os.symlink(real, self.root)
        self._linked()

    def _linked(self):
        with self.assertRaises(runlog.Refused) as raised:
            runlog.create(self.root, UID)
        self.assertIn(raised.exception.token, ("ELOOP", "ENOTDIR"))

    def test_another_mode_or_owner_is_refused_and_not_repaired(self):
        os.mkdir(self.logs)
        for value in (0o755, 0o770, 0o777, 0o750):
            os.chmod(self.logs, value)
            self.refused("LOG_DIRECTORY_UNSAFE")
            self.assertEqual(mode(self.logs), value)
        os.chmod(self.logs, 0o700)
        for uid, gid in ((UID + 1, None), (UID, os.getgid() + 1)):
            with self.assertRaises(runlog.Refused):
                runlog.create(self.root, uid, gid)
        os.chmod(self.root, 0o755)
        self.refused("LOG_DIRECTORY_UNSAFE")
        self.assertEqual(os.listdir(self.logs), [])

    def test_a_file_or_a_pipe_in_the_place_of_the_directory_is_refused(self):
        for make in (lambda: open(self.logs, "w").close(), lambda: os.mkfifo(self.logs)):
            make()
            before = os.lstat(self.logs)
            self.refused("ENOTDIR")
            self.assertEqual(os.lstat(self.logs), before)
            os.unlink(self.logs)

    def test_an_acl_is_refused(self):
        with mock.patch.object(os, "listxattr", return_value=["system.posix_acl_access"]):
            self.refused("LOG_DIRECTORY_HAS_ACL")

    def test_an_existing_name_or_link_is_never_opened(self):
        victim = os.path.join(self.base, "victim")
        with open(victim, "w") as fh:
            fh.write("untouched")
        with mock.patch.object(runlog.ids, "now_utc", return_value="2026-12-22T10:00:00Z"), \
                mock.patch.object(runlog.secrets, "token_hex", return_value="0" * 16):
            first = runlog.create(self.root, UID)
            first.close()
            self.refused("EEXIST")
            os.unlink(first.path)
            os.symlink(victim, first.path)
            self.refused("EEXIST")
        with open(victim) as fh:
            self.assertEqual(fh.read(), "untouched")

    def test_each_line_is_in_the_file_at_once(self):
        log = runlog.create(self.root, UID)
        self.addCleanup(log.close)
        for number in range(1, 4):
            log.write(b"line\n")
            with open(log.path, "rb") as fh:
                self.assertEqual(fh.read(), b"line\n" * number)

    def followed(self, operation="audit"):
        self.notice = tempfile.TemporaryFile()
        self.addCleanup(self.notice.close)
        self.addCleanup(setattr, progress, "_run", None)
        progress.start(operation, progress.user_plan(operation), notice=self.notice.fileno(),
                       opener=lambda: runlog.create(self.root, UID))
        return progress._run.log

    def test_the_size_is_bounded_and_the_result_is_still_written(self):
        with mock.patch.object(runlog, "MAX_BYTES", 4096):
            path = self.followed().path
            progress.begin("inventory")
            for _ in range(200):
                progress.activity_started("ip")
                progress.activity_ended(True)
            progress.finish(67)
        self.assertLessEqual(os.path.getsize(path), 4096)
        with open(path) as fh:
            events = [json.loads(line)["event"] for line in fh]
        self.assertEqual(events.count("LOG_LIMIT_REACHED"), 1)
        self.assertEqual(events[-1], "RUN_ENDED")

    def test_a_failed_write_is_said_once_and_the_result_stands(self):
        self.followed()
        real = os.write
        target = progress._run.log.fd

        def full(fd, data):
            if fd == target:
                raise OSError(28, "no space")
            return real(fd, data)
        with mock.patch.object(os, "write", full):
            for step in progress.user_plan("audit"):
                progress.begin(step)
        progress.committed()
        self.assertEqual(progress._run.result(0), progress.COMPLETED)
        progress.finish(0)
        self.notice.seek(0)
        said = self.notice.read().decode("ascii")
        self.assertEqual(said.count("could not be written (ENOSPC)"), 1)

    def make(self, count):
        os.makedirs(self.logs, 0o700, exist_ok=True)
        names = ["RUNLOG-20261222T1000%02dZ-%016x.jsonl" % (i, i) for i in range(count)]
        for name in names:
            with open(os.path.join(self.logs, name), "w"):
                pass
        return names

    def test_every_log_is_kept_while_deletion_is_closed(self):
        names = self.make(runlog.KEEP + 5)
        with mock.patch.object(runlog, "DELETION_ADMITTED", False):
            runlog.create(self.root, UID).close()
        self.assertEqual(len(os.listdir(self.logs)), len(names) + 1)

    def test_twenty_logs_are_kept_and_the_twenty_first_removes_one(self):
        names = self.make(runlog.KEEP - 1)
        first = runlog.create(self.root, UID)
        first.close()
        self.assertEqual(len(os.listdir(self.logs)), runlog.KEEP)
        self.assertIn(names[0], os.listdir(self.logs))
        runlog.create(self.root, UID).close()
        left = os.listdir(self.logs)
        self.assertEqual(len(left), runlog.KEEP)
        self.assertNotIn(names[0], left)
        self.assertIn(names[1], left)

    def test_the_new_log_stays_after_the_clock_was_set_back(self):
        names = self.make(runlog.KEEP + 2)
        with mock.patch.object(runlog.ids, "now_utc", return_value="2020-01-01T00:00:00Z"):
            log = runlog.create(self.root, UID)
        log.close()
        self.assertEqual(sorted(os.listdir(self.logs)),
                         [os.path.basename(log.path)] + names[3:])

    def test_a_log_that_cannot_be_removed_does_not_keep_the_others(self):
        names = self.make(runlog.KEEP + 2)
        real = os.unlink

        def unlink(name, **options):
            if name == names[0]:
                raise OSError(1, "not permitted")
            return real(name, **options)
        with mock.patch.object(os, "unlink", unlink):
            runlog.create(self.root, UID).close()
        left = os.listdir(self.logs)
        self.assertIn(names[0], left)
        self.assertFalse(set(names[1:3]) & set(left))

    def test_only_the_oldest_of_our_own_logs_are_removed(self):
        names = self.make(runlog.KEEP + 5)
        strangers = ["notes.txt", "RUNLOG-old.jsonl", "RUNLOG-20200101T000000Z-" + "0" * 16
                     + ".jsonl.bak"]
        for name in strangers:
            with open(os.path.join(self.logs, name), "w"):
                pass
        linked = "RUNLOG-20200101T000000Z-" + "0" * 16 + ".jsonl"
        os.symlink("/etc/hostname", os.path.join(self.logs, linked))
        hard = "RUNLOG-20200101T000000Z-" + "1" * 16 + ".jsonl"
        os.link(os.path.join(self.logs, "notes.txt"), os.path.join(self.logs, hard))
        folder = "RUNLOG-20200101T000000Z-" + "2" * 16 + ".jsonl"
        os.mkdir(os.path.join(self.logs, folder))
        strangers += [linked, hard, folder]
        beside = os.path.join(self.root, names[0])      # a log's name, but not in logs/
        with open(beside, "w"):
            pass
        log = runlog.create(self.root, UID)
        log.close()
        self.assertTrue(os.path.exists(beside))
        left = set(os.listdir(self.logs))
        self.assertTrue(set(strangers) <= left)
        ours = sorted(left - set(strangers))
        self.assertEqual(ours, names[6:] + [os.path.basename(log.path)])

    def test_the_latest_log_is_found_and_nothing_is_made_by_looking(self):
        self.assertIsNone(runlog.latest(self.root, UID))
        self.assertFalse(os.path.lexists(self.logs))
        names = self.make(3)
        self.assertEqual(runlog.latest(self.root, UID), os.path.join(self.logs, names[-1]))


if __name__ == "__main__":
    unittest.main()
