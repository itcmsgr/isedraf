# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The one strict JSON reader, and every evidence read path that now uses it.
# Implements: NORM-034, NORM-035, EVAL-003, BASE-008, STORE-024, SNAP-020
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="a private temporary directory"
# meta:binaries="python3"
# =============================================================================
"""v0.8 lane A: strict JSON reading. Each rejection class, each bound, each read path."""
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from isedraf import catalog, cli, exitcodes, ledger, listing, strictjson, verify  # noqa: E402
from isedraf.catalog import verification                                         # noqa: E402
from isedraf.evaluate import criteria, record, run                               # noqa: E402
from isedraf.launcher import evalunit                                            # noqa: E402
from isedraf.report import model as report_model, profile                        # noqa: E402
from isedraf.supervisor import frame                                             # noqa: E402

S = strictjson
SAMPLE = ROOT / "docs" / "reference" / "samples" / "evidence" / "state-root"
FILES = {
    "etc/machine-id": "3f9a1c0b7d2e4a68b5c6d7e8f9a0b1c2\n",
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n",
    "etc/group": "root:x:0:\nalice:x:1000:\n",
    "etc/shadow": "root:*:19000:0:99999:7:::\nalice:!:19000::::::\n",
    "etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\n",
    "etc/hostname": "fixturehost\n",
    "proc/sys/kernel/hostname": "fixturehost\n",
}


def read(path):
    with open(str(path), "rb") as fh:
        return fh.read()


def write(path, data):
    os.chmod(path, 0o600)
    with open(path, "wb") as fh:
        fh.write(data)


def duplicate_first(raw, key, value=b"null"):
    """`raw` (a JSON object) with `"key": value` added in front: the key now appears twice,
    and json.loads would keep the original, later value without a word."""
    assert raw.startswith(b"{")
    return b'{"' + key.encode("ascii") + b'":' + value + b"," + raw[1:]


class Rejections(unittest.TestCase):
    """Every rejection class has its own name (NORM-034, NORM-035)."""

    def refused(self, data, reason, **kw):
        with self.assertRaises(S.StrictJSONError) as ctx:
            S.loads(data, **kw)
        self.assertEqual(ctx.exception.reason, reason, str(ctx.exception))
        self.assertTrue(str(ctx.exception).startswith(reason + ": "))
        self.assertIsInstance(ctx.exception, ValueError)   # existing handlers catch it
        return ctx.exception

    def test_valid_canonical_input_parses_as_json_does(self):
        for raw in (b'{"a":1,"b":[true,false,null],"c":{"d":"\\u00e9x"}}\n', b"{}", b" {} \n",
                    b'{"z":1,"a":2}', b'{"s":"\\ud83d\\ude00"}', b'{"n":-9223372036854775808}',
                    b'{"n":9223372036854775807}', b'{"e":"\xc3\xa9"}'):
            self.assertEqual(S.loads(raw), json.loads(raw.decode("utf-8")), raw)
            self.assertEqual(list(S.loads(raw)), list(json.loads(raw.decode("utf-8"))))
        self.assertEqual(S.loads(b"[1,2]", expect=list), [1, 2])
        self.assertEqual(S.loads(b'"x"', expect=None), "x")
        self.assertEqual(S.loads(bytearray(b"{}")), {})

    def test_duplicate_key(self):
        e = self.refused(b'{"a":1,"a":2}', S.DUPLICATE_KEY)
        self.assertIn("'a'", str(e))
        self.refused(b'{"x":{"a":1,"b":2,"a":1}}', S.DUPLICATE_KEY)
        self.refused(b'[{"a":1,"a":1}]', S.DUPLICATE_KEY, expect=list)

    def test_non_finite_constants(self):
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            self.refused(b'{"a":' + token + b"}", S.NON_FINITE)
            self.refused(b'{"a":' + token + b"}", S.NON_FINITE, allow_floats=True)

    def test_floats_are_refused_unless_allowed_and_never_when_not_finite(self):
        for token in (b"1.5", b"0.0", b"-2e3", b"1E5", b"1e400"):
            self.refused(b'{"a":' + token + b"}", S.FLOAT)
        self.assertEqual(S.loads(b'{"a":1.5}', allow_floats=True), {"a": 1.5})
        self.refused(b'{"a":1e400}', S.NON_FINITE, allow_floats=True)
        self.refused(b'{"a":-1e400}', S.NON_FINITE, allow_floats=True)

    def test_integer_range(self):
        self.refused(b'{"a":9223372036854775808}', S.INTEGER_RANGE)
        self.refused(b'{"a":-9223372036854775809}', S.INTEGER_RANGE)
        self.refused(b'{"a":' + b"9" * 5000 + b"}", S.INTEGER_RANGE)
        self.assertEqual(S.loads(b'{"a":9223372036854775808}', int64=False)["a"], 2 ** 63)

    def test_encoding(self):
        self.refused(b'\xef\xbb\xbf{"a":1}', S.BOM)
        self.refused(b'{"a":"\xff"}', S.NOT_UTF8)
        self.refused(b'{"a":"\xc0\xaf"}', S.NOT_UTF8)              # overlong
        self.refused(b'{"a":"\xed\xa0\x80"}', S.NOT_UTF8)          # encoded surrogate
        self.refused('{"a":1}'.encode("utf-16"), S.NOT_UTF8)
        self.refused(b'{"a":"\\ud800"}', S.LONE_SURROGATE)
        self.refused(b'{"\\udc00":1}', S.LONE_SURROGATE)

    def test_syntax_and_trailing_data(self):
        for raw in (b"", b"   ", b"{", b'{"a":}', b"{'a':1}", b'{"a":1,}', b'{"a":"\x01"}'):
            self.refused(raw, S.SYNTAX)
        self.refused(b'{"a":1}{"b":2}', S.TRAILING_DATA)
        self.refused(b'{"a":1}\n\nx', S.TRAILING_DATA)
        self.refused(b'{"a":1}\x00', S.TRAILING_DATA)

    def test_top_level_type(self):
        self.refused(b"[]", S.TOP_LEVEL_TYPE)
        self.refused(b"null", S.TOP_LEVEL_TYPE)
        self.refused(b"{}", S.TOP_LEVEL_TYPE, expect=list)

    def test_bounds(self):
        self.refused(b'{"a":1}', S.TOO_LARGE, max_bytes=6)
        self.assertEqual(S.loads(b'{"a":1}', max_bytes=7), {"a": 1})
        deep = b'{"a":' * 5 + b"1" + b"}" * 5
        self.refused(deep, S.DEPTH, max_depth=4)
        self.assertEqual(S.loads(deep, max_depth=5)["a"]["a"]["a"]["a"]["a"], 1)
        self.refused(b"[" * 100000 + b"]" * 100000, S.DEPTH, expect=list)   # no traceback
        self.refused(b'{"a":"xxxx"}', S.STRING_LENGTH, max_string=3)
        self.refused(b'{"abcd":1}', S.STRING_LENGTH, max_string=3)
        self.refused(b'{"a":[1,2,3]}', S.MEMBERS, max_members=2)
        self.refused(b'{"a":1,"b":2,"c":3}', S.MEMBERS, max_members=2)
        self.assertEqual(S.loads(b'{"a":[1,2]}', max_members=2), {"a": [1, 2]})

    def test_the_default_bounds_are_named(self):
        self.assertEqual(S.MAX_BYTES, 64 * 1024 * 1024)
        self.assertEqual(S.MAX_DEPTH, 64)
        self.assertEqual(S.MAX_STRING, 8 * 1024 * 1024)
        self.assertEqual(S.MAX_MEMBERS, 1000000)

    def test_text_is_not_accepted(self):
        with self.assertRaises(TypeError):
            S.loads('{"a":1}')

    def test_every_reason_is_distinct(self):
        self.assertEqual(len(set(S.REASONS)), len(S.REASONS))


class Require(unittest.TestCase):
    """The light shape check later lanes reuse."""

    def test_shape(self):
        obj = {"a": 1, "b": "x", "c": None, "d": True}
        self.assertIs(S.require(obj, {"a": int, "b": str, "c": (str, type(None)),
                                      "d": bool}), obj)
        cases = (
            ({"a": int, "z": int}, {}, S.MISSING_KEY),
            ({"b": int}, {}, S.WRONG_TYPE),
            ({"d": int}, {}, S.WRONG_TYPE),              # a bool is not an int
            ({"a": int}, {"exact": True}, S.UNKNOWN_KEY),
        )
        for fields, kw, reason in cases:
            with self.assertRaises(S.StrictJSONError) as ctx:
                S.require(obj, fields, where="manifest", **kw)
            self.assertEqual(ctx.exception.reason, reason)
            self.assertIn("manifest", str(ctx.exception))
        with self.assertRaises(S.StrictJSONError) as ctx:
            S.require([], {})
        self.assertEqual(ctx.exception.reason, S.WRONG_TYPE)


class StoredArtifactsStillRead(unittest.TestCase):
    """Nothing a canonical writer produced, and nothing installed, is refused."""

    def same(self, raw):
        self.assertEqual(S.loads(raw, expect=None), json.loads(raw.decode("utf-8")))

    def test_the_installed_catalog_and_matrix(self):
        self.same(read(catalog.REGISTRY))
        self.same(read(verification.DATA))
        catalog.load()
        verification.load()

    def test_the_committed_sample_store_of_an_early_release(self):
        seen = 0
        for top, _dirs, names in os.walk(str(SAMPLE)):
            for name in names:
                raw = read(os.path.join(top, name))
                if name.endswith(".json"):
                    self.same(raw)
                    seen += 1
                elif name.endswith(".jsonl"):
                    for line in raw.splitlines():
                        self.same(line)
                        seen += 1
        self.assertGreaterEqual(seen, 4)
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base)
        store = os.path.join(base, "root")
        shutil.copytree(str(SAMPLE), store)
        self.assertTrue(ledger.read_records(store))
        # The same verdict, word for word, as with the permissive reader it replaced (this
        # early snapshot predates D-115, which the verifier reports either way).
        permissive = lambda raw, **_kw: json.loads(bytes(raw).decode("utf-8"))  # noqa: E731
        for sid in os.listdir(os.path.join(store, "snapshots")):
            path = os.path.join(store, "snapshots", sid)
            strict = verify.verify_snapshot(path)
            with mock.patch.object(strictjson, "loads", permissive):
                self.assertEqual(verify.verify_snapshot(path), strict)
            self.assertFalse(any("JSON_" in p for p in strict), strict)


class Store(unittest.TestCase):
    """One fixture audit in a DEV store; then one artifact is damaged at a time."""

    def setUp(self):
        self.host = tempfile.mkdtemp()
        self.state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.host)
        self.addCleanup(shutil.rmtree, self.state)
        self.store = os.path.join(self.state, "root")
        patcher = mock.patch.dict(os.environ, {"ISEDRAF_STATE_ROOT": self.store})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("SUDO_USER", None)
        for rel, text in FILES.items():
            path = os.path.join(self.host, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        code, _out, err = self.cli(["audit", "--root", self.host])
        self.assertIn(code, (exitcodes.OK, exitcodes.INCOMPLETE), err)
        (sid,) = os.listdir(os.path.join(self.store, "snapshots"))
        self.snapshot = os.path.join(self.store, "snapshots", sid)

    def cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            try:
                code = cli.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def evaluations(self):
        base = os.path.join(self.store, "evaluations")
        return sorted(os.listdir(base)) if os.path.isdir(base) else []

    def segment(self):
        return os.path.join(self.store, "ledger", "segment-000001.jsonl")


class EvaluationNeverPassesOnAmbiguousEvidence(Store):
    """EVAL-003: a section json.loads would have read silently is refused, never PASS."""

    def evaluate_with(self, mutate):
        real = run._verified_snapshot

        def tampered(*args, **kwargs):
            core, manifest_hash, data = real(*args, **kwargs)
            data = dict(data)
            data["sections/accounts.json"] = mutate(data["sections/accounts.json"])
            return core, manifest_hash, data
        with mock.patch.object(run, "_verified_snapshot", tampered):
            return self.cli(["evaluate"])

    def test_the_untouched_section_passes(self):
        code, out, err = self.evaluate_with(lambda raw: raw)
        self.assertEqual(code, exitcodes.OK, out + err)
        self.assertIn(criteria.ACCOUNT_001, out)
        self.assertEqual(len(self.evaluations()), 1)

    def assert_refused(self, mutate, reason):
        # The old reader accepted each of these and evaluated the section (exit 0).
        self.assertEqual(json.loads(mutate(b'{"a":1}').decode("utf-8"))["a"], 1)
        code, out, err = self.evaluate_with(mutate)
        self.assertEqual(code, exitcodes.USAGE_OR_ENGINE, out + err)
        self.assertIn(reason, err)
        self.assertNotIn("PASS", out + err)
        self.assertEqual(self.evaluations(), [])

    def test_a_duplicate_key_in_a_section(self):
        self.assert_refused(lambda raw: duplicate_first(raw, "method", b"{}"), S.DUPLICATE_KEY)

    def test_nan_in_a_section(self):
        self.assert_refused(lambda raw: duplicate_first(raw, "zz_probe", b"NaN"),
                            S.NON_FINITE)

    def test_a_float_in_a_section(self):
        self.assert_refused(lambda raw: duplicate_first(raw, "zz_probe", b"0.5"), S.FLOAT)


class VerifyAndLedger(Store):

    def test_a_duplicate_key_in_the_snapshot_manifest(self):
        path = os.path.join(self.snapshot, "manifest.json")
        original = read(path)
        write(path, b"not json\n")
        garbage_code = self.cli(["verify"])[0]
        self.assertNotEqual(garbage_code, exitcodes.OK)
        write(path, duplicate_first(original, "manifest_hash", b'"sha256:00"'))
        problems = verify.verify_snapshot(self.snapshot)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("unreadable manifest: " + S.DUPLICATE_KEY, problems[0])
        self.assertEqual(self.cli(["verify"])[0], garbage_code)      # same exit as before
        block = report_model.identity_evidence(self.store)
        self.assertFalse(block["available"])
        self.assertIn(S.DUPLICATE_KEY, block["reason"])

    def test_a_non_object_host_state_is_a_problem_not_a_traceback(self):
        path = os.path.join(self.snapshot, "state", "host_identity.json")
        self.assertTrue(os.path.exists(path))
        write(path, b"[]\n")            # json.loads accepted this, then .get raised
        problems = verify.verify_snapshot(self.snapshot)
        self.assertTrue(any(S.TOP_LEVEL_TYPE in p for p in problems), problems)
        write(path, b'{"host_id":NaN}\n')
        problems = verify.verify_snapshot(self.snapshot)
        self.assertTrue(any(S.NON_FINITE in p for p in problems), problems)

    def test_a_duplicate_key_in_a_ledger_record(self):
        lines = read(self.segment()).split(b"\n")
        write(self.segment(), b"\n".join([b"not json"] + lines[1:]))
        garbage_code = self.cli(["verify"])[0]
        self.assertNotEqual(garbage_code, exitcodes.OK)
        write(self.segment(), b"\n".join([duplicate_first(lines[0], "record_hash",
                                                           b'"sha256:00"')] + lines[1:]))
        with self.assertRaises(ledger.IntegrityFailure) as ctx:
            ledger.read_records(self.store)
        self.assertIn("is not a ledger record (%s)" % S.DUPLICATE_KEY, str(ctx.exception))
        self.assertEqual(self.cli(["verify"])[0], garbage_code)

    def test_a_float_in_a_ledger_record(self):
        lines = read(self.segment()).split(b"\n")
        write(self.segment(), b"\n".join([duplicate_first(lines[0], "zz", b"1.0")]
                                         + lines[1:]))
        with self.assertRaises(ledger.IntegrityFailure) as ctx:
            ledger.read_records(self.store)
        self.assertIn(S.FLOAT, str(ctx.exception))


class EvaluationArtifacts(Store):

    def setUp(self):
        Store.setUp(self)
        code, out, err = self.cli(["evaluate"])
        self.assertEqual(code, exitcodes.OK, out + err)
        (self.evl,) = self.evaluations()
        self.manifest = os.path.join(self.store, "evaluations", self.evl, "manifest.json")

    def test_a_duplicate_key_in_an_evaluation_manifest(self):
        write(self.manifest, duplicate_first(read(self.manifest), "evaluation_id", b'"x"'))
        _m, objects, problems = record.load(self.store, self.evl)
        self.assertEqual(objects, {})
        self.assertIn(S.DUPLICATE_KEY, problems[0])
        listed = listing._evaluation(self.store, self.evl)
        self.assertIn(S.DUPLICATE_KEY, listed["problem"])

    def test_the_system_route_refuses_an_ambiguous_answer(self):
        bad = duplicate_first(read(self.manifest), "evaluation_id", b'"x"')
        items = [frame.item(frame.ENTRY, name.encode("ascii"), frame.READ_OK,
                            {"mode": 0o100600, "uid": 0, "gid": 0, "size": len(content)},
                            content)
                 for name, content in [("manifest.json", bad)] + [
                     (n, b"{}\n") for n in record.ARTIFACTS]]
        with self.assertRaises(evalunit.Refused) as ctx:
            evalunit.check_answer(frame.encode(items), "SDS-x", "k", self.evl)
        self.assertIn("is not JSON", str(ctx.exception))


class InstalledAndOperatorFiles(unittest.TestCase):

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base)

    def file(self, data):
        path = os.path.join(self.base, "f.json")
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_the_catalog_refuses_a_duplicate_key_and_a_float(self):
        raw = read(catalog.REGISTRY).lstrip()
        for data, reason in ((duplicate_first(raw, "criteria", b"[]"), S.DUPLICATE_KEY),
                             (duplicate_first(raw, "zz", b"0.5"), S.FLOAT)):
            with self.assertRaises(catalog.CatalogError) as ctx:
                catalog.load(self.file(data))
            self.assertIn(reason, str(ctx.exception))

    def test_the_verification_matrix_refuses_a_duplicate_key(self):
        raw = read(verification.DATA).lstrip()
        with self.assertRaises(verification.Unreadable) as ctx:
            verification.load(self.file(duplicate_first(raw, "rows", b"[]")))
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_the_operator_profile(self):
        self.assertEqual(profile.load(self.file(b'{"notes":1.5,"role":"x"}')),
                         {"notes": 1.5, "role": "x"})          # unchanged: a number is text
        for data, reason in ((b'{"role":"a","role":"b"}', S.DUPLICATE_KEY),
                             (b'{"notes":NaN}', S.NON_FINITE),
                             (b'\xef\xbb\xbf{"role":"a"}', S.BOM)):
            with self.assertRaises(profile.ProfileError) as ctx:
                profile.load(self.file(data))
            self.assertIn(reason, str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=0)
