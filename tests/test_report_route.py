# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: `sudo isedraf report` (AUTH-032): the root side reads and frames, never writes;
#          the reduced renderer verifies before it renders and accepts only what was framed.
# Implements: AUTH-032, AUTH-022, AUTH-021, D-50, STORE-024
#
# Unprivileged: a real DEV audit of a small fixture host makes the store, and the store's
# owner constants are this test's uid. Root, setpriv and systemd are proven on the lab corpus.
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="python3"
# =============================================================================
"""AUTH-032: the read-only report route."""
import fcntl
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "lib")
sys.path.insert(0, LIB)

from isedraf import cli, ledger, report, stateroot                    # noqa: E402
from isedraf.export import sanitize                                   # noqa: E402
from isedraf.launcher import engine, outer, renderer, reportunit, store  # noqa: E402
from isedraf.report import frameworks                                 # noqa: E402
from isedraf.supervisor import frame                                  # noqa: E402
from isedraf.report import workbook                                   # noqa: E402
import test_report_frameworks as packs_                               # noqa: E402

HOST = {"etc/machine-id": "3f9a1c0b7d2e4a68b5c6d7e8f9a0b1c2\n",
        "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
        "etc/group": "root:x:0:\n",
        "proc/sys/kernel/hostname": "fixturehost\n"}
UID, GID = os.getuid(), os.getgid()


def private_catalog(testcase):
    """The root side reads the catalog only from a root-owned file that is not group- or
    world-writable. A checkout made under umask 002 is group-writable, so the tests hand the
    root side a 0644 copy of the same bytes rather than depend on the developer's umask."""
    from isedraf import catalog
    from isedraf.launcher import evalunit
    base = tempfile.mkdtemp()
    testcase.addCleanup(shutil.rmtree, base, True)
    copy = os.path.join(base, "native_controls.json")
    shutil.copyfile(catalog.REGISTRY, copy)
    os.chmod(copy, 0o644)
    real = evalunit.read_catalog
    patch = mock.patch.object(evalunit, "read_catalog", lambda path=None: real(copy))
    patch.start()
    testcase.addCleanup(patch.stop)


class NoLeakedPipe(object):
    """Mixin: a route whose child exits early must not leak the pipe it was fed through."""

    def assertNoResourceWarning(self, call):
        import gc
        import warnings
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            result = call()
            gc.collect()
        leaks = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(leaks, [], [str(w.message) for w in leaks])
        return result


def fingerprint(root):
    out = []
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(base, name)
            st = os.lstat(path)
            digest = ""
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, "rb") as fh:
                    digest = hashlib.sha256(fh.read()).hexdigest()
            out.append((os.path.relpath(path, root), st.st_mode, st.st_mtime_ns, digest))
    return out


class Fixture(NoLeakedPipe, unittest.TestCase):
    """One committed run of a fixture host, in a store the root side can read here."""

    def setUp(self):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        host = os.path.join(base, "host")
        for rel, text in HOST.items():
            path = os.path.join(host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        self.root = os.path.join(base, "root")
        with mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": self.root}):
            code = cli.cmd_audit(type("A", (), {"root": host})(), out=io.StringIO(),
                                 err=io.StringIO())
        self.assertIn(code, (0, 2))
        for patch in (mock.patch.object(store, "OWNER_UID", UID),
                      mock.patch.object(store, "OWNER_GID", GID)):
            patch.start()
            self.addCleanup(patch.stop)
        private_catalog(self)

    def snapshot_id(self):
        return ledger.read_records(self.root)[-1]["record_core"]["snapshot_id"]

    def items(self):
        return reportunit.acquire(self.root, UID)

    def render(self, data, fmt="markdown", since=None, sanitized=False):
        out, err = io.StringIO(), io.StringIO()
        return (renderer.render(fmt, data, out, err, since, sanitized), out.getvalue(),
                err.getvalue())

    def user_route(self, *argv):
        """What the user route prints for the same store."""
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": self.root}), \
                mock.patch.object(sys, "stdout", out):
            return cli.main(list(argv)), out.getvalue()


class ReportRoute(Fixture):

    # -- the root side reads exactly the ledger and the latest committed snapshot ------------

    def test_the_root_side_reads_the_ledger_and_the_d50_snapshot_only(self):
        names = sorted(i["name"].decode() for i in self.items())
        sid = self.snapshot_id()
        self.assertEqual(names[0], stateroot.LEDGER_SEGMENT)
        self.assertTrue(all(n.startswith("snapshots/%s/" % sid) for n in names[1:]))
        self.assertTrue(set(n.split("/", 2)[2] for n in names[1:]) <= set(store.BUNDLE_FILES))
        self.assertIn("snapshots/%s/manifest.json" % sid, names)

    def test_the_root_side_never_touches_the_store(self):
        before = fingerprint(self.root)
        self.items()
        with mock.patch.object(reportunit, "render_argv", return_value=["/bin/true"]):
            reportunit.run("markdown", self.root, io.StringIO(), engine_uid=UID)
        self.assertEqual(fingerprint(self.root), before)

    def test_an_undeclared_file_in_the_snapshot_is_refused(self):
        sid = self.snapshot_id()
        with open(os.path.join(self.root, "snapshots", sid, "notes.txt"), "w") as fh:
            fh.write("x")
        err = io.StringIO()
        self.assertEqual(reportunit.run("markdown", self.root, err, engine_uid=UID), 64)
        self.assertIn("REPORT_REFUSED", err.getvalue())

    def test_a_link_in_the_snapshot_is_never_followed(self):
        sid = self.snapshot_id()
        target = os.path.join(self.root, "snapshots", sid, "sections", "ssh.json")
        os.unlink(target)
        os.symlink("/etc/hostname", target)
        err = io.StringIO()
        self.assertEqual(reportunit.run("markdown", self.root, err, engine_uid=UID), 64)
        self.assertIn("REPORT_REFUSED", err.getvalue())

    def test_a_held_lock_is_66(self):
        fd = os.open(os.path.join(self.root, stateroot.LOCK_NAME), os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(reportunit.run("markdown", self.root, io.StringIO(), engine_uid=UID), 66)

    def test_a_non_conforming_or_missing_store_is_67_and_untouched(self):
        os.chmod(self.root, 0o755)
        self.assertEqual(reportunit.run("markdown", self.root, io.StringIO(), engine_uid=UID), 67)
        self.assertEqual(os.stat(self.root).st_mode & 0o777, 0o755)
        os.chmod(self.root, 0o700)
        self.assertEqual(reportunit.run("markdown", self.root + "-absent", io.StringIO(),
                                        engine_uid=UID), 67)
        self.assertFalse(os.path.lexists(self.root + "-absent"))

    def test_a_store_without_a_committed_run_says_so(self):
        os.unlink(os.path.join(self.root, stateroot.LEDGER_SEGMENT))
        err = io.StringIO()
        self.assertEqual(reportunit.run("markdown", self.root, err, engine_uid=UID), 64)
        self.assertIn("no committed Full Audit run", err.getvalue())

    def test_the_renderer_command_is_the_engine_reduction_and_a_fixed_entry(self):
        argv = reportunit.render_argv("json")
        self.assertEqual(argv[:9], ["/usr/bin/setpriv", "--reuid=isedraf", "--regid=isedraf",
                                    "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all",
                                    "--bounding-set=-all", "--no-new-privs", "/usr/bin/python3"])
        self.assertEqual(argv[-1], "json")
        with self.assertRaises(ValueError):
            reportunit.render_argv("/tmp/x")

    # -- the renderer verifies before it renders -------------------------------------------

    def test_a_verified_store_renders_with_its_verification_scope(self):
        code, out, err = self.render(frame.encode(self.items()))
        self.assertIn(code, (0, 2), err)
        self.assertIn("ISEDRAF System Assurance Report", out)
        self.assertIn("| Independent verification | VERIFIED", out)
        self.assertIn("| Verification scope | the ledger chain and the reported snapshot", out)
        self.assertIn("`/var/lib/isedraf`", out)
        code, out, _err = self.render(frame.encode(self.items()), "json")
        self.assertEqual(json.loads(out)["identity_evidence"]["verification"]["scope"],
                         renderer.SCOPE)
        code, out, _err = self.render(frame.encode(self.items()), "html")
        self.assertIn("Verification scope", out)

    def tampered(self, suffix, change):
        items = self.items()
        for it in items:
            if it["name"].decode().endswith(suffix):
                it["content"] = change(it["content"])
                it["lstat"]["size"] = len(it["content"])
        return frame.encode(items)

    def test_a_tampered_section_renders_nothing(self):
        data = self.tampered("sections/ssh.json", lambda b: b.replace(b'"', b"'", 1))
        code, out, err = self.render(data)
        self.assertEqual((code, out), (64, ""))
        self.assertIn("EVIDENCE_VERIFICATION_FAILED", err)

    def test_a_tampered_ledger_renders_nothing(self):
        def bump(raw):
            record = json.loads(raw.decode().strip())
            record["record_core"]["sequence"] = 2
            return (json.dumps(record) + "\n").encode()
        code, out, err = self.render(self.tampered("segment-000001.jsonl", bump))
        self.assertEqual((code, out), (64, ""))
        # STORE-016 (v0.5): the ledger is verified when the frame is laid out, so the refusal
        # names the ledger itself; nothing is rendered either way.
        self.assertIn("LEDGER_INTEGRITY_FAILURE", err)

    def test_a_name_outside_the_bundle_is_refused(self):
        sid = self.snapshot_id()
        for name in (b"etc/shadow", ("snapshots/%s/../../ledger/x" % sid).encode(),
                     ("snapshots/%s/notes.txt" % sid).encode()):
            # Swapped in for a declared file, so the item bound is not what refuses it.
            items = [i for i in self.items() if not i["name"].endswith(b"sections/pam.json")]
            items.append(frame.item(frame.ENTRY, name, frame.READ_OK,
                                    {"mode": 0o100600, "uid": 0, "gid": 0, "size": 1}, b"x"))
            code, out, err = self.render(frame.encode(items))
            self.assertEqual((code, out), (64, ""), name)
            self.assertIn("does not read", err)

    def test_a_frame_beyond_the_item_bound_is_refused(self):
        extra = [frame.item(frame.ENTRY, ("ledger/segment-%06d.jsonl" % (900000 + i)).encode(),
                            frame.READ_OK, {"mode": 0o100600, "uid": 0, "gid": 0, "size": 1},
                            b"x") for i in range(reportunit.REPORT_FRAME_ITEMS)]
        code, out, err = self.render(frame.encode(self.items() + extra))
        self.assertEqual((code, out), (64, ""))
        self.assertIn("-item bound", err)

    def test_a_frame_without_the_manifest_is_refused(self):
        items = [i for i in self.items() if not i["name"].endswith(b"manifest.json")]
        code, out, err = self.render(frame.encode(items))
        self.assertEqual((code, out), (64, ""))

    def test_a_malformed_frame_is_refused(self):
        code, out, err = self.render(b"not a frame")
        self.assertEqual((code, out), (64, ""))
        self.assertIn("frame is invalid", err)

    def test_the_renderer_leaves_no_temporary_files(self):
        before = set(os.listdir(tempfile.gettempdir()))
        self.render(frame.encode(self.items()))
        leftover = [n for n in set(os.listdir(tempfile.gettempdir())) - before
                    if n.startswith("isedraf-report-")]
        self.assertEqual(leftover, [])

    def test_the_whole_route_hands_the_frame_to_the_renderer_and_returns_its_code(self):
        entry = ("import sys; sys.path.insert(0, %r); from isedraf.launcher import renderer; "
                 "renderer.reduction_check = lambda: []; "
                 "sys.exit(renderer.main(sys.argv[1:]))" % os.path.abspath(LIB))
        out_path = os.path.join(tempfile.mkdtemp(), "out")
        self.addCleanup(shutil.rmtree, os.path.dirname(out_path), True)
        saved = os.dup(1)
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.dup2(fd, 1)
            with mock.patch.object(reportunit, "render_argv",
                                   lambda fmt, *_form: [sys.executable, "-IB", "-c", entry, fmt]):
                code = reportunit.run("markdown", self.root, io.StringIO(), engine_uid=UID)
        finally:
            os.dup2(saved, 1)
            os.close(saved)
            os.close(fd)
        self.assertIn(code, (0, 2))
        with open(out_path) as fh:
            self.assertIn("Verification scope", fh.read())

    def test_a_renderer_that_is_not_reduced_renders_nothing(self):
        # IQ-076: the real check, unpatched. The test user is not the isedraf account with
        # every capability set empty, so the renderer must refuse before reading the frame.
        entry = ("import sys; sys.path.insert(0, %r); from isedraf.launcher.renderer import main; "
                 "sys.exit(main(sys.argv[1:]))" % os.path.abspath(LIB))
        done = subprocess.run([sys.executable, "-IB", "-c", entry, "markdown"],
                              input=frame.encode(self.items()), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
        self.assertEqual(done.returncode, 64)
        self.assertEqual(done.stdout, b"")
        self.assertIn(b"ENGINE_NOT_REDUCED", done.stderr)

    def test_a_renderer_that_exits_early_leaves_no_open_pipe(self):
        # Regression (2026-11-05): the write meets a closed pipe; the launcher closes its
        # end and returns the child's code.
        # A 1 MiB frame: larger than any pipe buffer, so the child's early exit is met.
        with mock.patch.object(reportunit, "render_argv",
                               lambda *_form: [sys.executable, "-c", "import sys; sys.exit(64)"]), \
                mock.patch.object(reportunit.frame, "encode", lambda items: b"x" * (1 << 20)):
            code = self.assertNoResourceWarning(
                lambda: reportunit.run("markdown", self.root, io.StringIO(), engine_uid=UID))
        self.assertEqual(code, 64)

    # -- the CSV and framework forms (D-65) --------------------------------------------------

    def pack_directory(self):
        """An installed pack whose text is not ASCII, as a pack in another language is."""
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        pack = packs_.example()
        pack["items"][0]["host_scope"] = "Μόνο ο root έχει UID 0."
        with open(os.path.join(base, "EXAMPLE-FW.json"), "w", encoding="utf-8") as fh:
            json.dump(pack, fh)
        return base

    def through_the_relay(self, fmt, packs):
        """(code, stdout, stderr) as bytes: the renderer in its own process and environment,
        its output on the outer entry's pipes."""
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        path = os.path.join(base, "frame")
        items = self.items()
        items += reportunit.acquire_evaluation(self.root, items)
        with open(path, "wb") as fh:
            fh.write(frame.encode(items + sum(
                reportunit.acquire_earlier(self.root, items, UID), [])))
        entry = ("import io, sys; sys.path.insert(0, %r); from isedraf.launcher import renderer; "
                 "from isedraf.report import frameworks; frameworks.DIRECTORY = %r; "
                 "renderer.reduction_check = lambda: []; "
                 "sys.stdin = io.TextIOWrapper(open(%r, 'rb')); "
                 "sys.exit(renderer.main(sys.argv[1:]))" % (os.path.abspath(LIB), packs, path))
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            code = outer.relay([sys.executable, "-IB", "-c", entry, fmt],
                               dict(engine.ENVIRONMENT), out.fileno(), err.fileno())
            out.seek(0)
            err.seek(0)
            return code, out.read(), err.read()

    def test_the_csv_and_framework_forms_give_the_user_routes_bytes(self):
        self.assertEqual(self.user_route("evaluate")[0], 0)
        packs = self.pack_directory()
        with mock.patch.object(frameworks, "DIRECTORY", packs):
            plain = self.user_route("report", "--csv")
            framed = self.user_route("report", "--csv", "--framework", "all")
        self.assertIn("ISE-ACCOUNT-001", plain[1])
        self.assertIn("Μόνο ο root έχει UID 0.", framed[1])
        self.assertIn("X.3", framed[1])
        for fmt, (want, text) in (("csv", plain), ("csv-frameworks", framed)):
            code, out, err = self.through_the_relay(fmt, packs)
            self.assertEqual((code, err), (want, b""), fmt)
            self.assertEqual(out, text.encode("utf-8"), fmt)
            self.assertTrue(out.endswith(b"\r\n"), fmt)
        code, out, err = self.through_the_relay("html-frameworks", packs)
        self.assertEqual((code, err), (plain[0], b""))
        self.assertIn("Invented Example Framework", out.decode("utf-8"))
        self.assertIn("Everything physical.", out.decode("utf-8"))
        _code, out, _err = self.through_the_relay("html", packs)
        self.assertNotIn("Invented Example Framework", out.decode("utf-8"))

    def test_the_json_framework_form_is_a_source_for_the_workbook(self):
        """D-142: the JSON of that form carries the framework items, and the ordinary user makes
        the workbook of it; the plain JSON form keeps its content."""
        self.assertEqual(self.user_route("evaluate")[0], 0)
        packs = self.pack_directory()
        code, out, err = self.through_the_relay("json-frameworks", packs)
        self.assertIn(code, (0, 2))
        self.assertEqual(err, b"")
        framed = json.loads(out.decode("utf-8"))
        self.assertEqual([f["framework"] for f in framed["frameworks"]["packs"]],
                         ["EXAMPLE-FW"])
        saved = os.path.join(packs, "report.saved")
        with open(saved, "wb") as fh:
            fh.write(out)
        _model, book = workbook.convert(saved)
        self.assertIn("X.3", self.sheet_text(book))
        _code, out, _err = self.through_the_relay("json", packs)
        self.assertNotIn("X.3", out.decode("utf-8"))
        with open(saved, "wb") as fh:
            fh.write(out)
        self.assertNotIn("X.3", self.sheet_text(workbook.convert(saved)[1]))

    @staticmethod
    def sheet_text(book):
        import zipfile
        with zipfile.ZipFile(io.BytesIO(book)) as z:
            return "".join(z.read(n).decode("utf-8") for n in z.namelist() if "sheet" in n)

    def test_a_csv_without_an_evaluation_says_why_it_has_no_rows(self):
        code, out, err = self.render(frame.encode(self.items()), "csv")
        self.assertIn(code, (0, 2))
        self.assertEqual(out.count("\r\n"), 1)
        self.assertIn("Next: sudo isedraf evaluate", err)

    def test_a_framework_form_without_an_installed_pack_renders_nothing(self):
        before = fingerprint(self.root)
        with mock.patch.object(frameworks, "DIRECTORY", os.path.join(self.root, "absent")):
            for fmt in sorted(reportunit.FRAMEWORK_FORMATS):
                code, out, err = self.render(frame.encode(self.items()), fmt)
                self.assertEqual((code, out), (64, ""), fmt)
                self.assertIn("no framework pack is installed", err)
                self.assertIn(reportunit.NO_REPORT, err)
        self.assertEqual(fingerprint(self.root), before)

    def test_a_broken_pack_renders_nothing(self):
        packs = self.pack_directory()
        with open(os.path.join(packs, "BROKEN.json"), "w") as fh:
            fh.write("{}")
        with mock.patch.object(frameworks, "DIRECTORY", packs):
            code, out, err = self.render(frame.encode(self.items()), "csv-frameworks")
        self.assertEqual((code, out), (64, ""))
        self.assertIn("BROKEN.json", err)

    def test_a_framework_form_still_verifies_the_evidence(self):
        data = self.tampered("sections/ssh.json", lambda b: b.replace(b'"', b"'", 1))
        with mock.patch.object(frameworks, "DIRECTORY", self.pack_directory()):
            code, out, err = self.render(data, "csv-frameworks")
        self.assertEqual((code, out), (64, ""))
        self.assertIn("EVIDENCE_VERIFICATION_FAILED", err)


class EarlierRun(Fixture):
    """AUTH-032 as amended by D-140: the earlier run to compare with and those of the history,
    chosen by the root side from the ledger and the manifests, bounded, and verified by the reduced
    side before they are used."""

    def setUp(self):
        super(EarlierRun, self).setUp()
        self.host = os.path.join(os.path.dirname(self.root), "host")
        self.first = self.snapshot_id()

    def again(self, **files):
        """One more committed run; returns its snapshot id."""
        for rel, text in files.items():
            path = os.path.join(self.host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        with mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": self.root}):
            code = cli.cmd_audit(type("A", (), {"root": self.host})(), out=io.StringIO(),
                                 err=io.StringIO())
        self.assertIn(code, (0, 2))
        return self.snapshot_id()

    def earlier(self):
        """The items of the run that is compared with."""
        return (reportunit.acquire_earlier(self.root, self.items(), UID) or [[]])[0]

    def carried(self, items=None):
        """(snapshot ids, evaluation ids) of the run that is compared with, or of these items."""
        names = [i["name"].decode().split("/")
                 for i in (self.earlier() if items is None else items)]
        return (sorted(set(n[1] for n in names if n[0] == "snapshots")),
                sorted(set(n[1] for n in names if n[0] == "evaluations")))

    def whole(self, change=None, since=None):
        """The frame of the reported run and of every earlier one, some of their files broken."""
        items = self.items()
        items += reportunit.acquire_evaluation(self.root, items)
        earlier = sum(reportunit.acquire_earlier(self.root, items, UID, since), [])
        for it in earlier:
            if change is not None and change(it["name"].decode()):
                it["content"] = it["content"].replace(b'"', b"'", 1)
        return frame.encode(items + earlier)

    def rendered(self, change=None, since=None):
        code, out, err = self.render(self.whole(change, since), "json", since)
        self.assertIn(code, (0, 2), err)
        return json.loads(out)

    def four_weeks(self):
        """Four evaluated runs with two entries of UID 0 besides root, two, three and two."""
        entry = "%s:x:0:0::/root:/bin/sh\n"
        two = HOST["etc/passwd"] + entry % "ann" + entry % "ops"
        out = []
        for text in (two, two, two + entry % "zuzanna", two):
            out.append(self.again(**{"etc/passwd": text}))
            self.assertEqual(self.user_route("evaluate")[0], 0)
        return out

    # -- which run --------------------------------------------------------------------------

    def test_the_only_run_has_no_earlier_one(self):
        self.assertEqual(self.earlier(), [])
        self.assertEqual(self.rendered()["run_comparison"]["status"], "NO_EARLIER_RUN")

    def test_the_run_before_is_carried_with_its_newest_evaluation(self):
        self.assertEqual(self.user_route("evaluate")[0], 0)
        (evaluation,) = os.listdir(os.path.join(self.root, "evaluations"))
        second = self.again()
        self.assertEqual(self.carried(), ([self.first], [evaluation]))
        self.again()
        self.assertEqual(self.carried(), ([second], []))

    def test_the_newest_evaluation_is_of_the_newest_engine_then_made_with_a_baseline(self):
        core = {"created_at": "2026-12-22T10:00:00Z"}
        names = ["EVL-20261222T100000Z-%016x" % i for i in range(6)]
        stored = dict(zip(names, (("0.9.0", None), ("0.10.0", None), ("0.10.0", "BL-000001"),
                                  ("0.10.0", None), ("x", "BL-000001"), ("0.11.0", None))))
        os.makedirs(os.path.join(self.root, "evaluations", names[0]))
        for name in names[1:]:
            os.mkdir(os.path.join(self.root, "evaluations", name))

        def items(_root, name):
            version, baseline = stored[name]
            manifest = {"evaluation_id": name, "engine_version": version,
                        "baseline_revision": baseline, "snapshot": {"manifest_hash": "h"},
                        # The newest one is of another run and is never taken.
                        "snapshot_id": "other" if name == names[5] else "sid"}
            return [{"name": ("evaluations/%s/manifest.json" % name).encode(),
                     "content": json.dumps(manifest).encode()}]
        with mock.patch.object(reportunit, "evaluation_items", items):
            found = reportunit._newest_evaluation(self.root, "sid", core, "h")
            self.assertEqual(found, items(None, names[2]))
            self.assertEqual(reportunit._newest_evaluation(self.root, "sid", core, "x"), [])
            for bad in (None, 7, "2026-12-22", "2026-12-22T10:00:01Z"):
                self.assertEqual(reportunit._newest_evaluation(
                    self.root, "sid", {"created_at": bad}, "h"), [])

    def test_the_newest_earlier_run_comes_first_and_the_others_after_it(self):
        second = self.again()
        third = self.again()
        self.again()
        self.assertEqual(self.carried()[0], [third])
        found = reportunit.acquire_earlier(self.root, self.items(), UID)
        self.assertEqual([self.carried(items)[0] for items in found],
                         [[third], [second], [self.first]])
        with mock.patch.object(reportunit, "EARLIER_CARRIED", 2):
            self.assertEqual(len(reportunit.acquire_earlier(self.root, self.items(), UID)), 2)
        with mock.patch.object(reportunit, "HISTORY_BOUND", 10):
            self.assertEqual(len(reportunit.acquire_earlier(self.root, self.items(), UID)), 1)

    def test_the_history_shows_every_carried_run_and_what_became_of_a_finding(self):
        """D-140, D-143: the case of the review: 2, 2, 3, 2. The files of an earlier run are in the store,
        so the report never says that they are not."""
        weeks = self.four_weeks()
        m = self.rendered()
        self.assertEqual([r["snapshot_id"] for r in m["history"]["runs"]], [self.first] + weeks)
        self.assertEqual([r["problem"] for r in m["history"]["runs"]], [None] * 5)
        self.assertEqual([(r["findings"] or {}).get("ISE-ACCOUNT-001")
                          for r in m["history"]["runs"]], [None, 2, 2, 3, 2])
        self.assertTrue(all(r["collection_counts"] for r in m["history"]["runs"]))
        self.assertEqual(m["identity_evidence"]["verification"]["scope"],
                         renderer.SCOPE_WITH_HISTORY % 4)
        text = self.render(self.whole(), "markdown")[1]
        self.assertNotIn("FILES_NOT_PRESENT", text)
        self.assertNotIn("RUN_NOT_CARRIED", text)
        for since, state, counts, gone in ((None, "IMPROVED", (3, 2), ["zuzanna"]),
                                           (weeks[1], "UNCHANGED", (2, 2), []),
                                           (weeks[0], "UNCHANGED", (2, 2), [])):
            found = self.rendered(since=since)["run_comparison"]
            self.assertEqual(found["from"]["snapshot_id"], since or weeks[2])
            (row,) = [r for r in found["results"]["persistent"]
                      if r["criterion_id"] == "ISE-ACCOUNT-001"]
            e = row["evolution"]
            self.assertEqual((e["state"], (e["before"], e["after"]), e["removed"]),
                             (state, counts, gone))
            self.assertEqual((row["old_result"], row["new_result"]), ("FAIL", "FAIL"))

    def test_a_run_that_is_not_carried_is_not_called_absent(self):
        self.again(**{"etc/machine-id": "0123456789abcdef0123456789abcdef\n"})
        self.again(**{"etc/machine-id": HOST["etc/machine-id"]})
        self.assertEqual([r["problem"] for r in self.rendered()["history"]["runs"]],
                         [None, "RUN_NOT_CARRIED", None])

    def test_a_named_run_must_be_an_earlier_one_of_the_same_kind(self):
        """D-140 item 7: no run, no report; another run never takes its place."""
        other = self.again(**{"etc/machine-id": "0123456789abcdef0123456789abcdef\n"})
        second = self.again(**{"etc/machine-id": HOST["etc/machine-id"]})
        last = self.again()

        def asked(since):
            err = io.StringIO()
            with mock.patch.object(reportunit, "render_argv", return_value=["/bin/true"]):
                code = reportunit.run("json", self.root, err, engine_uid=UID, since=since)
            return code, err.getvalue()
        self.assertEqual(asked(self.first), (0, ""))
        for since in (other, last, "SDS-20260101T000000Z-0123456789abcdef"):
            code, err = asked(since)
            self.assertEqual(code, 64, since)
            self.assertIn("RUN_NOT_ELIGIBLE", err)
            self.assertIn("No report was rendered", err)
        with mock.patch.object(reportunit, "EARLIER_EXAMINED", 1):      # older than the history
            found = reportunit.acquire_earlier(self.root, self.items(), UID, self.first)
        self.assertEqual([self.carried(items)[0] for items in found], [[self.first], [second]])
        one = len(frame.encode(self.items()))
        with mock.patch.object(reportunit, "FRAME_LIMIT", one + 10):
            self.assertEqual(asked(self.first)[0], 64)
        code, out, err = self.render(self.whole(
            lambda name: self.first in name and name.endswith("ssh.json"), self.first), "json",
            self.first)
        self.assertEqual((code, out), (64, ""))
        self.assertIn("does not verify", err)
        os.unlink(self.manifest(self.first))
        self.assertEqual(asked(self.first)[0], 64)

    def test_a_sanitized_report_is_searched_before_a_byte_is_written(self):
        """D-140 item 8: with the names of the run it is compared with, or nothing at all."""
        weeks = self.four_weeks()
        for fmt in ("json", "html"):
            code, out, err = self.render(self.whole(), fmt, None, True)
            self.assertIn(code, (0, 2), err)
            for name in ("zuzanna", "ann", "ops"):
                self.assertNotRegex(out, r"\b%s\b" % name)
        # The text of the packs is not the host's: an item number of four parts is no address.
        source, packs = os.path.join(HERE, "..", "frameworks"), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, packs, True)
        for name in os.listdir(source):
            shutil.copyfile(os.path.join(source, name, "pack.json"),
                            os.path.join(packs, name + ".json"))
        with mock.patch.object(frameworks, "DIRECTORY", packs):
            code, out, err = self.render(self.whole(), "json-frameworks", None, True)
        self.assertIn(code, (0, 2), err)
        self.assertEqual(len(json.loads(out)["frameworks"]["packs"]), len(os.listdir(source)))
        self.assertIn('"5.2.10.', out)
        self.assertNotIn("ADDRESS-", out)
        code, out, _err = self.render(self.whole(since=weeks[1]), "json", weeks[1], True)
        m = json.loads(out)
        self.assertEqual((m["export"]["kind"], m["export"]["label"]),
                         ("SANITIZED", "REPORT PACKAGE - NOT EVIDENCE"))
        self.assertEqual(m["run_comparison"]["from"]["snapshot_id"], weeks[1])
        self.assertEqual([r["snapshot_id"] for r in m["history"]["runs"]], [self.first] + weeks)
        self.assertTrue(m["identity_evidence"]["verification"]["verified"])
        self.assertEqual(m["report_identity"]["content_digest"], report.content_digest(m))
        refused = sanitize.SanitizeRefused(sanitize.SCAN_HIT, "a USER value is still there")
        with mock.patch.object(sanitize, "sanitize", side_effect=refused):
            code, out, err = self.render(self.whole(), "html", None, True)
        self.assertEqual((code, out), (64, ""))
        self.assertIn("SANITIZED_REPORT_REFUSED", err)
        self.assertIn("No report was rendered", err)

    def test_a_sanitized_report_holds_no_name_in_another_script(self):
        """Text without an ASCII letter was taken for ISEDRAF's own and stayed."""
        names = ("γιώργος", "иван", "محمد", "张伟", "josé", "jose\N{COMBINING ACUTE ACCENT}")
        gone = "".join("%s:x:0:0:%s:/root:/bin/sh\n" % (n, n.upper()) for n in names[:2])
        self.again(**{"etc/passwd": HOST["etc/passwd"] + gone})
        self.assertEqual(self.user_route("evaluate")[0], 0)
        self.again(**{"etc/passwd": HOST["etc/passwd"] + "".join(
            "%s:x:0:0::/root:/bin/sh\n" % n for n in names[2:]),
            "etc/sudoers": "".join("%s ALL=(ALL) NOPASSWD: ALL\n" % n for n in names),
            "etc/group": "root:x:0:%s\n" % ",".join(names + ("Ольга",)),
            "proc/self/mountinfo": "30 1 8:1 / /mnt/客户 rw - ext4 /dev/sda1 rw\n"})
        self.assertEqual(self.user_route("evaluate")[0], 0)
        _code, plain, _err = self.render(self.whole(), "json")
        self.assertIn("Ольга", plain)               # a member that no account line names
        self.assertIn("γιώργος", plain)
        source, packs = os.path.join(HERE, "..", "frameworks"), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, packs, True)
        for name in os.listdir(source):
            shutil.copyfile(os.path.join(source, name, "pack.json"),
                            os.path.join(packs, name + ".json"))
        with mock.patch.object(frameworks, "DIRECTORY", packs):
            for fmt in ("json", "html", "json-frameworks", "html-frameworks"):
                code, out, err = self.render(self.whole(), fmt, None, True)
                self.assertIn(code, (0, 2), err)
                lowered = out.lower()
                for name in names + ("Ольга", "客户"):
                    for form in (name, json.dumps(name)[1:-1], name.encode("utf-8").hex()):
                        self.assertFalse(form.lower() in lowered, (fmt, form))

    def test_a_run_of_another_host_is_passed_over(self):
        self.again(**{"etc/machine-id": "0123456789abcdef0123456789abcdef\n"})
        self.again(**{"etc/machine-id": HOST["etc/machine-id"]})
        self.assertEqual(self.carried()[0], [self.first])

    def test_a_run_of_another_mode_or_store_class_is_passed_over(self):
        second = self.again()
        self.again()
        real = reportunit._manifest_core
        for field in ("run_mode", "state_root"):
            def other(data):
                core, found = real(data)
                if core["snapshot_id"] == second:
                    core = dict(core, **{field: "OTHER"})
                return core, found
            with mock.patch.object(reportunit, "_manifest_core", other):
                self.assertEqual(self.carried()[0], [self.first], field)

    def manifest(self, sid):
        return os.path.join(self.root, "snapshots", sid, "manifest.json")

    def test_a_manifest_the_ledger_does_not_bind_is_passed_over(self):
        second = self.again()
        self.again()
        with open(self.manifest(second), "rb") as fh:
            envelope = json.loads(fh.read().decode())
        envelope["manifest_core"]["created_at"] = "2026-01-01T00:00:00Z"
        for data in (json.dumps(envelope).encode(), b"{", b"[]", b'{"manifest_core":[]}', b""):
            with open(self.manifest(second), "wb") as fh:
                fh.write(data)
            self.assertEqual(self.carried()[0], [self.first], data[:20])

    def test_a_missing_or_linked_manifest_is_passed_over(self):
        second = self.again()
        self.again()
        away = os.path.join(self.root, "away")
        os.rename(self.manifest(second), away)
        self.assertEqual(self.carried()[0], [self.first])
        os.symlink(away, self.manifest(second))
        self.assertEqual(self.carried()[0], [self.first])

    def test_a_bounded_number_of_manifests_is_read(self):
        self.assertEqual(reportunit.EARLIER_EXAMINED, 20)
        self.again(**{"etc/machine-id": "0123456789abcdef0123456789abcdef\n"})
        self.again(**{"etc/machine-id": HOST["etc/machine-id"]})
        with mock.patch.object(reportunit, "EARLIER_EXAMINED", 1):
            self.assertEqual(self.earlier(), [])
        with mock.patch.object(reportunit, "EARLIER_EXAMINED", 2):
            self.assertEqual(self.carried()[0], [self.first])

    def test_a_chosen_run_that_cannot_be_read_is_not_replaced_by_an_older_one(self):
        second = self.again()
        self.again()
        path = os.path.join(self.root, "snapshots", second, "sections", "ssh.json")
        os.unlink(path)
        os.symlink("/etc/hostname", path)
        self.assertEqual(self.earlier(), [])
        self.assertIn("NOT_CARRIED", self.rendered()["run_comparison"]["reason"])

    def test_an_evaluation_that_does_not_conform_is_left_behind(self):
        self.assertEqual(self.user_route("evaluate")[0], 0)
        (evaluation,) = os.listdir(os.path.join(self.root, "evaluations"))
        self.again()
        self.assertEqual(self.carried(), ([self.first], [evaluation]))
        base = os.path.join(self.root, "evaluations", evaluation)
        os.chmod(base, 0o755)
        self.assertEqual(self.carried(), ([self.first], []))
        os.chmod(base, 0o700)
        with open(os.path.join(base, "manifest.json"), "w") as fh:
            fh.write("{}")
        self.assertEqual(self.carried(), ([self.first], []))

    def test_an_earlier_run_that_would_pass_the_bound_is_left_behind(self):
        self.again()
        one = len(frame.encode(self.items()))
        sent = []
        with mock.patch.object(reportunit, "FRAME_LIMIT", one + 10), \
                mock.patch.object(reportunit.frame, "encode",
                                  side_effect=lambda items, real=frame.encode:
                                  sent.append(len(items)) or real(items)), \
                mock.patch.object(reportunit, "render_argv", return_value=["/bin/true"]):
            code = reportunit.run("json", self.root, io.StringIO(), engine_uid=UID)
        self.assertEqual(code, 0)
        self.assertEqual(sent[-1], len(self.items()))
        self.assertGreater(sent[0], sent[-1])

    # -- the reduced side ---------------------------------------------------------------------

    def test_the_report_compares_with_it_and_says_what_was_verified(self):
        self.assertEqual(self.user_route("evaluate")[0], 0)
        self.again(**{"etc/passwd": HOST["etc/passwd"] + "bob:x:1001:1001::/home/bob:/bin/sh\n"})
        self.assertEqual(self.user_route("evaluate")[0], 0)
        m = self.rendered()
        found = m["run_comparison"]
        self.assertEqual((found["status"], found["from"]["snapshot_id"]),
                         ("COMPARED", self.first))
        self.assertIn("bob", json.dumps(found["host_changes"]))
        self.assertEqual(found["results"]["status"], "COMPARED")
        block = m["identity_evidence"]["verification"]
        self.assertTrue(block["verified"])
        self.assertEqual(block["scope"], renderer.SCOPE_WITH_EARLIER % self.first)

    def test_an_earlier_run_that_does_not_verify_is_named_and_not_compared(self):
        self.again()
        m = self.rendered(lambda name: name.endswith("sections/ssh.json"))
        found = m["run_comparison"]
        self.assertNotEqual(found["status"], "COMPARED")
        self.assertEqual(found["host_changes"], [])
        self.assertIn({"snapshot_id": self.first, "reason": "DOES_NOT_VERIFY"}, found["skipped"])
        block = m["identity_evidence"]["verification"]
        self.assertTrue(block["verified"], block)
        self.assertEqual(block["scope"], renderer.SCOPE_EARLIER_UNUSABLE
                         % (self.first, "DOES_NOT_VERIFY"))

    def test_the_reported_run_must_still_verify(self):
        self.again()
        items = self.items() + self.earlier()
        for it in items:
            if it["name"].decode() == "snapshots/%s/sections/ssh.json" % self.snapshot_id():
                it["content"] = it["content"].replace(b'"', b"'", 1)
        code, out, err = self.render(frame.encode(items))
        self.assertEqual((code, out), (64, ""))
        self.assertIn("EVIDENCE_VERIFICATION_FAILED", err)

    def test_a_second_run_the_ledger_does_not_name_is_refused(self):
        self.again()
        earlier, other = self.earlier(), "SDS-20260101T000000Z-0123456789abcdef"
        for it in earlier:
            it["name"] = it["name"].replace(self.first.encode(), other.encode())
        code, out, err = self.render(frame.encode(self.items() + earlier))
        self.assertEqual((code, out), (64, ""))
        self.assertIn("not an earlier committed run", err)

    def test_more_runs_than_the_route_carries_are_refused(self):
        self.again()
        self.again()
        more = reportunit.snapshot_items(self.root, self.first, UID)
        items = [i for i in self.items() + self.earlier() + more
                 if not i["name"].endswith(b"/sections/pam.json")]
        with mock.patch.object(reportunit, "EARLIER_CARRIED", 1):
            code, out, err = self.render(frame.encode(items))
        self.assertEqual((code, out), (64, ""))
        self.assertIn("AUTH-032 does not read", err)


if __name__ == "__main__":
    unittest.main()
