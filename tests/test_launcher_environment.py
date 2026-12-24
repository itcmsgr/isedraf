# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The command answers in an empty and in a hostile environment, and runs only its own code.
# Implements: EXEC-016, D-12, STORE-026, SCOPE-077
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temp-only"
# meta:binaries="sh,python3"
# =============================================================================
"""test_launcher.py covers bytecode and the refusals under sudo. This file covers what a user's
environment can do to the ordinary route: nothing set, no usable home directory, variables that
steer the interpreter, and modules planted where Python would look first. The answer is always
the normal output or a refusal in words, never a traceback."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATH = "/usr/bin:/bin"
READING = (["--version"], ["--help"], [], ["help", "audit"], ["explain", "ISE-SSH-001"])
STORE = (["list"], ["report"], ["verify"], ["evaluate"], ["recording"], ["compare"],
         ["imported", "list"])
USAGE = (["no-such-command"], ["report", "--no-such-option"], ["explain", "ISE-NONE-999"])


@unittest.skipIf(os.geteuid() == 0, "root takes the other route (test_launcher_route.py)")
class Environment(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="isedraf-env-")
        self.addCleanup(self.remove)

    def remove(self):
        for folder, _names, _files in os.walk(self.base):
            os.chmod(folder, 0o700)
        shutil.rmtree(self.base)

    def run_it(self, argv, env, cwd="/"):
        done = subprocess.run(["/bin/sh", str(ROOT / "bin" / "isedraf")] + list(argv), env=env,
                              cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=120)
        text = (done.stdout + done.stderr).decode("utf-8", "replace")
        self.assertFalse(self.ran(), "planted code was run: %r" % (env,))
        self.assertNotIn("Traceback", text, (argv, env))
        self.assertTrue(text.strip(), (argv, env))
        return done.returncode, text

    def planted(self, *names):
        """A directory of modules that leave a mark when they run."""
        folder = tempfile.mkdtemp(dir=self.base)
        for name in names:
            with open(os.path.join(folder, name), "w") as fh:
                fh.write("open(%r, 'w').close()\n" % os.path.join(self.base, "RAN"))
        return folder

    def ran(self):
        return os.path.exists(os.path.join(self.base, "RAN"))

    def test_nothing_set_at_all(self):
        self.assertEqual(self.run_it(["--version"], {})[0], 0)
        for argv in READING:
            self.assertEqual(self.run_it(argv, {"PATH": PATH})[0], 0, argv)
        for argv in STORE + (["audit"],):
            code, text = self.run_it(argv, {"PATH": PATH})
            self.assertIn(code, (64, 67), argv)
            self.assertIn("STORE-026", text, argv)

    def test_a_home_that_is_missing_or_cannot_be_written(self):
        closed = os.path.join(self.base, "closed")
        os.mkdir(closed, 0o500)
        for home in ("/nonexistent", closed):
            env = {"PATH": PATH, "HOME": home}
            self.assertEqual(self.run_it(["--help"], env)[0], 0)
            for argv in STORE[:2]:
                self.assertIn(self.run_it(argv, env)[0], (0, 64, 67), argv)
            code, text = self.run_it(["audit"], env)
            self.assertEqual(code, 67, text)
            self.assertIn("Nothing was collected or written", text)
        self.assertEqual(os.listdir(closed), [])

    def test_a_home_that_is_no_absolute_path(self):
        for home in ("", "relative", "."):
            self.assertIn(self.run_it(["audit"], {"PATH": PATH, "HOME": home})[0], (64, 67))

    def test_a_usage_error_is_said_in_words(self):
        for argv in USAGE:
            self.assertEqual(self.run_it(argv, {"PATH": PATH, "HOME": "/nonexistent"})[0], 64, argv)

    def test_a_module_in_the_current_directory_never_runs(self):
        folder = self.planted("json.py", "argparse.py", "isedraf.py", "os.py", "sitecustomize.py")
        code, text = self.run_it(["--version"], {"PATH": PATH}, cwd=folder)
        self.assertEqual(code, 0, text)

    def interpreter(self, before):
        """A stand-in for the interpreter: does BEFORE, then hands over to the real one."""
        path = os.path.join(self.base, "interpreter")
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n%s\nexec '%s' \"$@\"\n" % (before, sys.executable))
        os.chmod(path, 0o755)
        return path

    def test_every_start_of_the_interpreter_leaves_the_current_directory_out(self):
        log = os.path.join(self.base, "starts")
        stand_in = self.interpreter("echo \"${PYTHONSAFEPATH:-unset}\" >> '%s'" % log)
        self.assertEqual(self.run_it(["--version"], {"PATH": PATH, "ISEDRAF_PYTHON": stand_in})[0],
                         0)
        with open(log) as fh:
            starts = fh.read().split()
        self.assertGreaterEqual(len(starts), 3)
        self.assertEqual(set(starts), {"1"}, "an interpreter was started without a safe path")

    def test_an_interpreter_that_knows_no_safe_path_runs_no_module_of_the_current_directory(self):
        # Not linecache.py: Python 3.13 and later import it before the last line can act, and only
        # the variable keeps it out there. The test above holds the variable.
        folder = self.planted("json.py", "argparse.py", "isedraf.py")
        stand_in = self.interpreter("unset PYTHONSAFEPATH")
        code, text = self.run_it(["--version"], {"PATH": PATH, "ISEDRAF_PYTHON": stand_in},
                                 cwd=folder)
        self.assertEqual(code, 0, text)

    def test_a_module_of_any_name_in_the_current_directory_never_runs(self):
        library = os.path.dirname(os.__file__)
        names = {name if name.endswith(".py") else name + ".py" for name in os.listdir(library)
                 if name.endswith(".py")
                 or os.path.isfile(os.path.join(library, name, "__init__.py"))}
        self.assertIn("linecache.py", names)
        folder = self.planted(*sorted(names))
        for argv in (["--version"], ["explain", "ISE-SSH-001"]):
            self.assertEqual(self.run_it(argv, {"PATH": PATH}, cwd=folder)[0], 0, argv)

    def test_a_program_in_the_current_directory_never_runs(self):
        folder = tempfile.mkdtemp(dir=self.base)
        names = ["python3.%d" % minor for minor in range(6, 16)]
        for name in names + ["python3", "sed", "env", "dirname", "basename", "readlink"]:
            path = os.path.join(folder, name)
            with open(path, "w") as fh:
                fh.write("#!/bin/sh\n: > '%s'\nexit 0\n" % os.path.join(self.base, "RAN"))
            os.chmod(path, 0o755)
        for search in (PATH + ":", PATH + ":.", ":" + PATH, "." + ":" + PATH, "/usr/bin::/bin",
                       "../" + os.path.basename(folder) + ":" + PATH, ".", ":", ""):
            code, text = self.run_it(["--version"], {"PATH": search}, cwd=folder)
            self.assertEqual(code, 0, (search, text))

    def test_the_variables_go_away_without_any_program_in_path(self):
        folder = self.planted("sitecustomize.py", "json.py")
        search = tempfile.mkdtemp(dir=self.base)
        os.symlink(sys.executable, os.path.join(search, "python3"))
        self.run_it(["--version"], {"PATH": search, "PYTHONPATH": ".", "LC_ALL": "el_GR.UTF-8"},
                    cwd=folder)

    def test_an_interpreter_named_by_a_relative_path_never_runs(self):
        folder = self.planted()
        os.mkdir(os.path.join(folder, "bin"))
        for name in ("mine", "bin/mine"):
            with open(os.path.join(folder, name), "w") as fh:
                fh.write("#!/bin/sh\n: > '%s'\nexit 0\n" % os.path.join(self.base, "RAN"))
            os.chmod(os.path.join(folder, name), 0o755)
        for value in ("./mine", "bin/mine", "../%s/mine" % os.path.basename(folder), "mine"):
            code, text = self.run_it(["--version"], {"PATH": PATH, "ISEDRAF_PYTHON": value},
                                     cwd=folder)
            self.assertEqual(code, 64, "%s: %s" % (value, text))

    def test_variables_that_steer_the_interpreter_change_nothing(self):
        folder = self.planted("json.py", "isedraf.py", "sitecustomize.py", "usercustomize.py",
                              "start.py")
        site = os.path.join(self.base, "user", "lib")
        want = self.run_it(["--help"], {"PATH": PATH})
        for hostile in ({"PYTHONPATH": folder}, {"PYTHONSTARTUP": os.path.join(folder, "start.py")},
                        {"PYTHONHOME": "/nonexistent"}, {"PYTHONINSPECT": "1"},
                        {"PYTHONIOENCODING": "no-such-codec"}, {"PYTHONUSERBASE": site},
                        {"PYTHONWARNINGS": "error"}, {"PYTHONVERBOSE": "1"},
                        {"PYTHONBREAKPOINT": "start.main"}, {"LD_LIBRARY_PATH": folder},
                        {"COLUMNS": "-1"},
                        {"LC_ALL": "no_SUCH.locale", "LANG": "xx", "TERM": "no-such-terminal",
                         "COLUMNS": "x", "LINES": "x", "TZ": "No/Such", "TMPDIR": "/nonexistent",
                         "XDG_STATE_HOME": "relative", "CDPATH": folder,
                         "ENV": os.path.join(folder, "start.py")}):
            env = dict({"PATH": PATH}, **hostile)
            self.assertEqual(self.run_it(["--help"], env), want, hostile)

    def test_an_audit_in_a_hostile_environment_is_a_normal_audit(self):
        folder = self.planted("json.py", "hashlib.py", "sitecustomize.py")
        home = os.path.join(self.base, "home")
        os.mkdir(home, 0o700)
        code, text = self.run_it(["identity"], {
            "PATH": PATH, "HOME": home, "PYTHONPATH": folder, "LD_LIBRARY_PATH": folder,
            "PYTHONHOME": folder}, cwd=folder)
        self.assertNotIn(code, (64, 70), text)

    def start(self, program, cwd="/", **env):
        done = subprocess.run(["/bin/sh", program, "--version"], env=dict({"PATH": PATH}, **env),
                              cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60)
        self.assertFalse(self.ran(), "planted code was run")
        return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")

    def test_the_launcher_finds_its_package_from_a_relative_start_and_through_links(self):
        os.mkdir(os.path.join(self.base, "bin"))
        code, text = self.start("bin/isedraf", cwd=str(ROOT), CDPATH=self.base)
        self.assertEqual(code, 0, text)
        first, second = (os.path.join(self.base, "bin", name) for name in ("first", "second"))
        os.symlink(os.path.relpath(str(ROOT / "bin" / "isedraf"),
                                   os.path.realpath(os.path.dirname(first))), first)
        os.symlink("first", second)
        for link in (first, second):
            code, text = self.start(link)
            self.assertEqual(code, 0, text)

    def test_a_path_with_a_colon_is_refused(self):
        folder = self.planted()
        os.makedirs(os.path.join(folder, "b", "lib", "isedraf"))
        with open(os.path.join(folder, "b", "lib", "isedraf", "__init__.py"), "w") as fh:
            fh.write("open(%r, 'w').close()\n" % os.path.join(self.base, "RAN"))
        home = os.path.join(self.base, "a:b")
        os.makedirs(os.path.join(home, "bin"))
        os.makedirs(os.path.join(home, "lib", "isedraf"))
        shutil.copy2(str(ROOT / "bin" / "isedraf"), os.path.join(home, "bin"))
        code, text = self.start(os.path.join(home, "bin", "isedraf"), cwd=folder)
        self.assertEqual(code, 64, text)
        self.assertIn("holds a colon", text)

    def test_a_variable_that_is_no_text_is_removed_too(self):
        folder = self.planted("json.py", "argparse.py", "linecache.py", "sitecustomize.py")
        bad = os.fsdecode(bytes([47, 255]))
        for locale in ("C", "C.UTF-8"):
            code, text = self.start(str(ROOT / "bin" / "isedraf"), LC_ALL=locale,
                                    PYTHONPATH=bad + ":" + folder, PYTHONHOME=bad)
            self.assertEqual(code, 0, text)

    def test_a_package_that_is_not_there_is_said(self):
        alone = os.path.join(self.base, "bin")
        os.mkdir(alone)
        shutil.copy2(str(ROOT / "bin" / "isedraf"), alone)
        done = subprocess.run(["/bin/sh", os.path.join(alone, "isedraf"), "--version"],
                              env={"PATH": PATH, "PYTHONPATH": str(ROOT / "lib")}, cwd="/",
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(done.returncode, 64)
        self.assertIn(b"the ISEDRAF package is not at", done.stderr)


if __name__ == "__main__":
    unittest.main()
