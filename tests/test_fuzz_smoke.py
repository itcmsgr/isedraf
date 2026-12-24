# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Damaged and random input never crashes, hangs or floods a parser, and never becomes PASS.
# Implements: NORM-034, EVAL-001, D-136, GOV-002
#
# Standard library only. One seed gives the same cases on every machine:
#   ISEDRAF_FUZZ_SEED      the seed (default: fixed, so make check repeats itself)
#   ISEDRAF_FUZZ_SECONDS   run for this long instead of the fixed number of rounds
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="temp-only"
# meta:binaries="python3"
# =============================================================================
"""Fuzz smoke test of every parser of host text and of imported or saved files.

A parser returns its normal result or its documented refusal. Anything else is a defect:
another exception, a case that takes too long, an output far larger than its input, a stored
section that cannot be serialized, or a criterion that improves because a source is damaged.
A finding prints the seed, the target, the round and the input: enough to repeat it."""
import base64
import copy
import json
import os
import random
import re
import shutil
import signal
import sys
import tempfile
import time
import traceback
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from isedraf import audit, canonical, catalog, identity, ledger, strictjson      # noqa: E402
from isedraf.accounts import sources as accounts                                 # noqa: E402
from isedraf.auditsys import journal, kernel, logwindow                          # noqa: E402
from isedraf.auditsys import sources as auditsys                                 # noqa: E402
from isedraf.authorizedkeys import sources as authorizedkeys                     # noqa: E402
from isedraf.evaluate import criteria                                            # noqa: E402
from isedraf.hostname import sources as hostname                                 # noqa: E402
from isedraf.importer import bundle, replay                                      # noqa: E402
from isedraf.inventory import collectors                                         # noqa: E402
from isedraf.launcher import outer                                               # noqa: E402
from isedraf.loginpolicy import model as login_model, sources as loginpolicy     # noqa: E402
from isedraf.mounts import sources as mounts                                     # noqa: E402
from isedraf.nss import sources as nss                                           # noqa: E402
from isedraf.offline import reduction                                            # noqa: E402
from isedraf.pam import sources as pam                                           # noqa: E402
from isedraf.report import frameworks, model as report_model, profile, workbook  # noqa: E402
from isedraf.shared import keyvalue                                              # noqa: E402
from isedraf.ssh import acquire as ssh_acquire, sources as ssh                   # noqa: E402
from isedraf.sudo import sources as sudo                                         # noqa: E402
from isedraf.supervisor import frame                                             # noqa: E402
from isedraf.timesync import sources as timesync                                 # noqa: E402
import offline_fixtures as fx                                                    # noqa: E402

FIXED_SEED = "20261223"
SEED = os.environ.get("ISEDRAF_FUZZ_SEED") or FIXED_SEED
SECONDS = float(os.environ.get("ISEDRAF_FUZZ_SECONDS") or 0)
ROUNDS = 40                     # per target with the fixed budget
LIMIT = SECONDS or 20.0         # seconds for all targets together
CASE_SECONDS = 5.0              # one input; a parser of a few kilobytes needs milliseconds
# Characters of result for one byte of input, and a constant for the fixed part of a result.
OUTPUT_FACTOR, OUTPUT_BASE = 600, 65536
ROOT = os.path.dirname(HERE)
REGISTRY = catalog.load()[0]
LINE_SEPARATOR, PARAGRAPH_SEPARATOR = b"\xe2\x80\xa8", b"\xe2\x80\xa9"
ARABIC_ONE, DEVANAGARI_ONE, SUPERSCRIPT_TWO = b"\xd9\xa1", b"\xe0\xa5\xa7", b"\xc2\xb2"


class Hang(BaseException):
    """Not an Exception: a parser that catches everything cannot swallow it."""


class Finding(Exception):
    """A result that breaks a rule although nothing was raised."""


def _alarm(_signum, _frame):
    raise Hang("no result after %.1f seconds" % CASE_SECONDS)


# --- inputs --------------------------------------------------------------------------------

HOSTILE = [b"\x00", b"\xff\xfe", b"\xc3", b"\xed\xa0\x80", b"\xef\xbb\xbf", b"\r", b"\x0b", b"\x0c",
           b"\x1b[2J", b"\x7f", LINE_SEPARATOR, PARAGRAPH_SEPARATOR, b"\xc2\x85", b"\xc2\xa0",
           b"\xe2\x80\xae", ARABIC_ONE * 3, DEVANAGARI_ONE, SUPERSCRIPT_TWO,
           b"\\", b"\\\n", b"\"", b"'", b"#", b"=", b":", b",", b"!", b"%", b"[", b"(", b"@"]
NUMBERS = [b"-1", b"0", b"00", b"+1", b"1e9", b"1.5", b"0x10", b"4294967295", b"4294967296",
           b"9223372036854775808", b"9" * 40, b"9" * 400, b"9" * 5000, SUPERSCRIPT_TWO, ARABIC_ONE]


def _digits(rng, data):
    """The span of one run of ASCII digits, or None."""
    at = [i for i, c in enumerate(data) if 48 <= c <= 57 and (i == 0 or not 48 <= data[i - 1] <= 57)]
    if not at:
        return None
    start = end = rng.choice(at)
    while end < len(data) and 48 <= data[end] <= 57:
        end += 1
    return start, end


def mutate(rng, data):
    """One to four changes to these bytes; now and then nothing but random bytes."""
    if rng.random() < 0.05:
        return bytes(bytearray(rng.randrange(256) for _ in range(rng.randrange(400))))
    for _ in range(rng.randint(1, 4)):
        at = rng.randrange(len(data) + 1)
        lines = data.split(b"\n")
        k = rng.randrange(len(lines))
        what = rng.randrange(12)
        if what == 0:
            data = data[:at]
        elif what in (1, 2, 3):
            data = data[:at] + rng.choice(HOSTILE) + data[at:]
        elif what in (4, 5):
            span = _digits(rng, data)
            if span:
                data = data[:span[0]] + rng.choice(NUMBERS) + data[span[1]:]
        elif what == 6:
            lines.insert(k, lines[rng.randrange(len(lines))])
            data = b"\n".join(lines)
        elif what == 7:
            lines[k] = lines[k][:rng.randrange(len(lines[k]) + 1)]
            data = b"\n".join(lines)
        elif what == 8:
            data = data[:at] + data[at + rng.randint(1, 20):]
        elif what == 9:
            words = lines[k].split(b" ")
            rng.shuffle(words)
            lines[k] = b" ".join(words)
            data = b"\n".join(lines)
        elif what == 10:
            data = data[:at] + rng.choice([b"A", b" ", b"\t", b",", b"(", b"\\", b"0", b"a=b "]) \
                * rng.choice([50, 3000, 20000]) + data[at:]
        else:
            for _bit in range(rng.randint(1, 8)):
                if data:
                    i = rng.randrange(len(data))
                    data = data[:i] + bytes(bytearray([data[i] ^ (1 << rng.randrange(8))])) \
                        + data[i + 1:]
    return data


def _places(value, path=()):
    yield path
    items = value.items() if isinstance(value, dict) else (
        enumerate(value) if isinstance(value, list) else ())
    for key, inner in list(items):
        for found in _places(inner, path + (key,)):
            yield found


def _nested(depth):
    value = []
    for _ in range(depth):
        value = [value]
    return value


WRONG = [None, True, False, -1, 0, 2 ** 63, 10 ** 30, 1.5, "", " ", "x", chr(0x2028), chr(0xd800),
         "\x00", "x" * 5000, [], {}, [None], [[]], {"x": None}, _nested(20), _nested(200)]


def wrong_types(rng, value):
    """A deep copy with one to three places of the JSON value replaced, removed or added."""
    value = copy.deepcopy(value)
    for _ in range(rng.randint(1, 3)):
        path = rng.choice(list(_places(value)))
        new = copy.deepcopy(rng.choice(WRONG))
        if not path:
            continue
        inner = value
        for key in path[:-1]:
            inner = inner[key]
        what = rng.randrange(4)
        if what == 0:
            del inner[path[-1]]
        elif what == 1 and isinstance(inner, dict):
            inner["unexpected"] = new
        else:
            inner[path[-1]] = new
    return value


def json_bytes(value):
    return json.dumps(value).encode("ascii")


# --- targets -------------------------------------------------------------------------------

def text(function):
    """Host files reach their parsers decoded this way (hostio.read_file_lossless)."""
    return lambda data: function(data.decode("utf-8", "surrogateescape"))


def read_bytes(name):
    with open(os.path.join(ROOT, *name.split("/")), "rb") as fh:
        return fh.read()


SAMPLE = "docs/reference/samples/SAMPLE_REPORT.json"
PACK = "frameworks/NIS2-EU/pack.json"
SEGMENT = "segment-000001.jsonl"
KEY = ("ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
                                         + b"k" * 32).decode("ascii"))
SEEDS = {
    "passwd": fx.FILES["etc/passwd"] + "+@admins::::::\n+\n",
    "group": fx.FILES["etc/group"] + "wheel:x:10:jdoe,root\n+:::\n",
    "shadow": fx.FILES["etc/shadow"],
    "sudoers": "Defaults env_reset, timestamp_timeout=5\nUser_Alias OPS = jdoe, %wheel\n"
               "Cmnd_Alias SVC = /usr/bin/systemctl restart x, \\\n  !/usr/bin/su\n"
               "OPS ALL=(ALL:ALL) NOPASSWD: SVC\nroot ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n",
    "sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPort 22\n"
                   "Match User a,b Address 192.0.2.0/24\n  PasswordAuthentication yes\n"
                   "Match all\nCiphers aes256-ctr,aes128-ctr\n",
    "sshd-T": "port 22\npermitrootlogin no\nmaxauthtries 6\nciphers aes256-ctr\nsubsystem sftp x\n",
    "pam": "#%PAM-1.0\nauth [success=1 default=ignore] pam_unix.so nullok\n"
           "auth requisite pam_deny.so\naccount include system-auth\n@include common-auth\n"
           "session optional pam_x.so \\\n  a=b\n",
    "login.defs": "PASS_MAX_DAYS 90\nUMASK 022\nENCRYPT_METHOD YESCRYPT\n",
    "pwquality": "minlen = 12\ndcredit = -1\nretry=3\n",
    "faillock": "deny = 5\nunlock_time = 900\nsilent\n",
    "limits": "* hard core 0\n@ops soft nofile 1024\nroot - nproc unlimited\n",
    "nsswitch": "passwd: files sss [NOTFOUND=return] systemd\ngroup: files\nsudoers: files\n",
    "hostname": "# note\nweb01.example.test\n",
    "fstab": "UUID=0a-1 / ext4 defaults,noatime 0 1\ntmpfs /tmp\\040x tmpfs nodev,nosuid 0 0\n",
    "mountinfo": "24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                 "25 24 0:21 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw,size=10k\n",
    "auditd.conf": "log_file = /var/log/audit/audit.log\nmax_log_file = 8\nspace_left = 75\n"
                   "space_left_action = SYSLOG\n",
    "audit.rules": "-D\n-b 8192\n-f 1\n-w /etc/passwd -p wa -k identity\n"
                   "-a always,exit -F arch=b64 -S adjtimex,settimeofday -F auid>=1000 -k time\n-e 2\n",
    "auditctl-s": "enabled 1\nfailure 1\npid 700\nrate_limit 0\nbacklog_limit 8192\nlost 0\n"
                  "backlog 0\nbacklog_wait_time 60000\nloginuid_immutable 0 unlocked\n",
    "auditctl-l": "-w /etc/passwd -p wa -k identity\n"
                  "-a always,exit -F arch=b64 -S adjtimex -F key=time\n",
    "service": "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n",
    "journald.conf": "[Journal]\nStorage=persistent\nSystemMaxUse=1G\n",
    "audit.log": "type=USER_LOGIN msg=audit(1700000000.123:9): pid=9 uid=0 msg='op=x "
                 "exe=\"/usr/sbin/sshd\" res=success'\n"
                 "node=a type=SYSCALL msg=audit(1700000001.000:10): arch=c000003e syscall=175 "
                 "success=yes exe=\"/x\"\x1dSYSCALL=init_module\n",
    "timedatectl": "NTP=yes\nNTPSynchronized=yes\nTimezone=UTC\n",
    "chronyc-tracking": "Reference ID    : C0000201 (192.0.2.1)\nStratum         : 3\n"
                        "System time     : 0.000001 seconds slow of NTP time\n"
                        "Last offset     : +0.000001460 seconds\nRoot delay      : 0.01 seconds\n"
                        "Root dispersion : 0.002 seconds\nUpdate interval : 64.2 seconds\n"
                        "Leap status     : Normal\n",
    "chronyc-sources": "MS Name/IP address  Stratum Poll Reach LastRx Last sample\n"
                       "=====================================================\n"
                       "^* 192.0.2.1   2  6  377  33  -12us[ -20us] +/- 15ms\n",
    "timesync-status": "Server: 192.0.2.1 (ntp.example.test)\nLeap: normal\nStratum: 2\n"
                       "Root distance: 785us (max: 5s)\nOffset: +971.531ms\nPacket count: 4\n",
    "chrony.conf": "pool ntp.example.test iburst\nserver 192.0.2.1\nsourcedir /etc/chrony/s.d\n",
    "timesyncd.conf": "[Time]\nNTP=ntp.example.test\nFallbackNTP=192.0.2.1 192.0.2.2\n",
    "authorized_keys": "from=\"192.0.2.0/24\",command=\"/bin/x \\\"a\\\"\" " + KEY + " a@example\n"
                       + KEY + "\n",
    "os-release": fx.FILES["etc/os-release"],
    "machine-id": fx.FILES["etc/machine-id"],
}


def _os_release(data):
    root = tempfile.mkdtemp(prefix="isedraf-fuzz-")
    try:
        os.mkdir(os.path.join(root, "etc"))
        with open(os.path.join(root, "etc", "os-release"), "wb") as fh:
            fh.write(data)
        return collectors._osrelease(root)
    finally:
        shutil.rmtree(root)


def _saved(function):
    """A parser that takes a path."""
    def run(data):
        fd, path = tempfile.mkstemp(prefix="isedraf-fuzz-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            return function(path)
        finally:
            os.unlink(path)
    return run


def _window(data):
    """The audit log as the supervisor hands it over: the whole file, and only its tail."""
    out = []
    for size in (len(data), len(data) + 1000):
        out.append(logwindow.read([{"name": b"audit.log", "head": None, "tail": {
            "acquisition_outcome": frame.READ_OK, "content": data,
            "lstat": {"mode": 0o100600, "uid": 0, "gid": 0, "size": size}}}], time.monotonic))
    return out


def _profile(name):
    return text(lambda t: keyvalue.parse(t, login_model.PROFILES[name], "/x"))


def _reduced(name):
    return lambda data: reduction.reduce(name, data)


# name: (function of bytes, documented refusals)
HOST_TEXT = {
    "passwd": (text(accounts.parse_passwd), ()),
    "group": (text(accounts.parse_group), ()),
    "shadow": (text(accounts.parse_shadow), ()),
    "sudoers": (text(lambda t: sudo.parse(t, "/x")), ()),
    "sshd_config": (text(lambda t: ssh.parse(t, "/x")), ()),
    "sshd-T": (ssh_acquire._parse_effective, ()),
    "pam": (text(lambda t: [pam.parse(t, "x", at_include=a) for a in (True, False, None)]), ()),
    "login.defs": (_profile(login_model.LOGIN_DEFS), ()),
    "pwquality": (_profile(login_model.PWQUALITY), ()),
    "faillock": (_profile(login_model.FAILLOCK), ()),
    "limits": (text(loginpolicy.parse_limits), ()),
    "nsswitch": (text(nss.parse_nsswitch), ()),
    "hostname": (text(lambda t: (hostname.parse_hostname_file(t),
                                 hostname.parse_kernel_hostname(t))), ()),
    "fstab": (text(mounts.parse_fstab), ()),
    "mountinfo": (text(mounts.parse_mountinfo), ()),
    "auditd.conf": (text(auditsys.parse_daemon_conf), ()),
    "audit.rules": (text(auditsys.parse_rules_text), ()),
    "auditctl-s": (text(kernel.parse_status), (ValueError,)),
    "auditctl-l": (text(kernel.parse_loaded), (ValueError,)),
    "service": (text(kernel.parse_service), (ValueError,)),
    "journald.conf": (text(journal.parse), ()),
    "audit.log": (_window, ()),
    "timedatectl": (text(timesync.parse_key_value), ()),
    "chronyc-tracking": (text(timesync.parse_chronyc_tracking), ()),
    "chronyc-sources": (text(timesync.parse_chronyc_sources), ()),
    "timesync-status": (text(timesync.parse_timesync_status), ()),
    "chrony.conf": (text(timesync.parse_chrony_conf), ()),
    "timesyncd.conf": (text(timesync.parse_timesyncd_conf), ()),
    "authorized_keys": (text(lambda t: authorizedkeys.parse(t, "/x")), ()),
    "os-release": (_os_release, ()),
    "machine-id": (identity.parse, ()),
}


def _ledger_seed():
    root = tempfile.mkdtemp(prefix="isedraf-fuzz-")
    try:
        os.mkdir(os.path.join(root, ledger.LEDGER_DIRECTORY))
        for n in range(3):
            core, _raw, digest = ledger.build_record(
                root, "SDS-2026010%dT000000Z-0000000000000000" % (n + 1), "sha256:" + "a" * 64,
                "EVT-%d" % n, "2026-01-0%dT00:00:00Z" % (n + 1), "DEV")
            ledger.append(root, core, digest)
        return ledger.read_segments(root)[SEGMENT]
    finally:
        shutil.rmtree(root)


class Corpus(object):
    """Every target: name -> (make(rng) -> input, run(input), documented refusals)."""

    def __init__(self):
        self.targets = {}
        for name, (run, refusals) in sorted(HOST_TEXT.items()):
            self.add(name, self.changed(SEEDS[name].encode("utf-8")), run, refusals)
        self.add("os-release-platform", self.changed(SEEDS["os-release"].encode("utf-8")),
                 text(outer.platform), ())
        every = "".join(SEEDS[k] for k in ("passwd", "sudoers", "sshd_config", "pam", "chrony.conf"))
        for name in sorted(reduction.FORMATS):
            self.add("reduce-%s" % name, self.changed(every.encode("utf-8")), _reduced(name), ())
        self.good_ledger = _ledger_seed()
        self.rows = ledger.parse({SEGMENT: self.good_ledger})[0]
        rows = [json.loads(x) for x in self.good_ledger.decode("ascii").splitlines()]
        self.add("ledger", self.changed(self.good_ledger), self.ledger, ())
        self.add("ledger-types", lambda rng: b"".join(
            json_bytes(x) + b"\n" for x in wrong_types(rng, rows)), self.ledger, ())
        # A row that carries its own right hash, with other field types.
        self.add("ledger-sealed", lambda rng: self.sealed(wrong_types(rng, rows[0]["record_core"])),
                 self.ledger_alone, ())
        sample = read_bytes(SAMPLE)
        report = json.loads(sample.decode("utf-8"))
        self.add("report", self.changed(sample), workbook.parse, (workbook.Refused,))
        self.add("report-types", lambda rng: self.signed(wrong_types(rng, report)),
                 _saved(lambda path: len(workbook.convert(path)[1])), (workbook.Refused,))
        pack = read_bytes(PACK)
        parsed = json.loads(pack.decode("utf-8"))
        ids = set(c["criterion_id"] for c in REGISTRY["criteria"])
        load_pack = _saved(lambda path: frameworks.load(path, ids))
        self.add("pack", self.changed(pack), load_pack, (frameworks.PackError,))
        self.add("pack-types", lambda rng: json_bytes(wrong_types(rng, parsed)), load_pack,
                 (frameworks.PackError,))
        fields = dict((k, "Example") for k in profile.FIELDS)
        self.add("profile", lambda rng: (json_bytes(wrong_types(rng, fields)) if rng.random() < 0.6
                                         else mutate(rng, json_bytes(fields))),
                 _saved(profile.load), (profile.ProfileError,))
        self.add("strict-json", self.changed(b'{"a": [1, -2, "x", null, true], "b": {"c": "d"}}'),
                 strictjson.loads, (strictjson.StrictJSONError,))
        self.good_bundle = None
        if os.geteuid() != 0:                    # the collection script refuses root
            host = fx.Host()
            try:
                self.good_bundle = fx.raw(host.run()[2])
            finally:
                host.close()
            self.add("bundle", self.changed(self.good_bundle), bundle.parse, (bundle.BundleRefused,))
            self.add("bundle-types", self.bundle_types, bundle.parse, (bundle.BundleRefused,))
            self.add("bundle-content", self.bundle_content, self.replayed, (bundle.BundleRefused,))

    def add(self, name, make, run, refusals):
        self.targets[name] = (make, run, refusals)

    @staticmethod
    def changed(seed):
        return lambda rng: mutate(rng, seed)

    @staticmethod
    def sealed(core):
        try:
            return canonical.canonical_bytes({"record_core": core,
                                              "record_hash": ledger._sealed(core)[2]})
        except (canonical.CanonicalError, UnicodeEncodeError):
            return json_bytes({"record_core": core, "record_hash": "sha256:" + "0" * 64}) + b"\n"

    @staticmethod
    def signed(report):
        """With the digest the changed report would need, so the code behind the digest is reached."""
        try:
            report["report_identity"]["content_digest"] = report_model.content_digest(report)
        except (KeyError, TypeError, ValueError, AttributeError):
            pass
        return json_bytes(report)

    def ledger(self, data):
        rows, torn, problems = found = ledger.parse({SEGMENT: data})
        if not problems and torn is None and rows != self.rows[:len(rows)]:
            raise Finding("a changed ledger verified with other records")
        return found

    @staticmethod
    def ledger_alone(data):
        return ledger.parse({SEGMENT: data})

    def bundle_types(self, rng):
        def change(found):
            name = rng.choice(sorted(n for n in found if n.endswith(".json")))
            found[name] = wrong_types(rng, found[name])
        return fx.edited(self.good_bundle, change)

    def bundle_content(self, rng):
        """Damaged content under its right size and digest, as a changed script would send it."""
        def change(found):
            name = rng.choice(sorted(n for n in found if not n.endswith(".json")))
            found[name] = mutate(rng, found[name])
            for one in found.values():
                if isinstance(one, dict):
                    for record in [one] + list(one.get("entries") or ()):
                        if record.get("data") == name:
                            record["bytes"] = len(found[name])
        return fx.edited(self.good_bundle, change)

    @staticmethod
    def replayed(data):
        """An accepted bundle goes through the collectors; none of them may break on it."""
        accepted = bundle.parse(data)
        workspace = tempfile.mkdtemp(prefix="isedraf-fuzz-")
        try:
            found = replay.collect(accepted, workspace)
        finally:
            shutil.rmtree(workspace)
        raised = collector_errors(found[0])
        if raised:
            raise Finding("imported evidence: %s" % ", ".join(raised))
        for section in found[0].values():
            canonical.canonical_bytes(section)
        return None


# --- defects that belong to another change ---------------------------------------------------
# (target, input). A case listed here is known to fail and is repaired elsewhere. While it still
# fails, a random input that fails the same way (same target, exception and function) is counted
# and printed, not reported. Once the parser is repaired the tolerance is gone by itself; move
# the case to REPAIRED then, where it is a regression test.
KNOWN = []
REPAIRED = [
    # a number of 400 digits is infinite as a float, and int() of that raises
    ("chronyc-tracking", b"Update interval : " + b"9" * 400 + b".2 seconds\n"),
    ("chronyc-tracking", b"Root delay : " + b"9" * 400 + b".01 seconds\n"),
    ("timesync-status", b"Root distance: " + b"9" * 400 + b"s (max: 5s)\n"),
    # isdigit() accepts a superscript two, and int() does not
    ("chronyc-tracking", b"Stratum : " + SUPERSCRIPT_TWO + b"\n"),
    ("timesync-status", b"Stratum: " + SUPERSCRIPT_TWO + b"\n"),
    ("pam", b"auth [success=" + SUPERSCRIPT_TWO + b" default=ignore] pam_unix.so\n"),
    # newer interpreters refuse to convert more than 4300 digits
    ("chronyc-sources", b"=" * 20 + b"\n^* 192.0.2.1   " + b"9" * 5000 + b"  6  377  33  -12us[ -20us] +/- 15ms\n"),
    # the time grew with the square of a run of blanks; a sudoers file may hold a megabyte
    ("sudoers", b"a" + b" " * 60000 + b"b\n"),
]
# Only looked at in a long run (ISEDRAF_FUZZ_SECONDS), because each costs the whole time limit.
KNOWN_SLOW = []
SECTION_OF = {"pam": "pam", "sudoers": "sudo", "chronyc-tracking": "time", "chronyc-sources": "time",
              "timesync-status": "time"}
NOT_STORABLE = set()            # sections that a damaged name made impossible to store


def collector_errors(sections):
    """The reasons of the collectors that raised, without the ones a known case explains."""
    known = set()
    for name, data in KNOWN:
        exc = attempt(HOST_TEXT[name][0], HOST_TEXT[name][1], data)
        if exc is not None:
            known.add("COLLECTOR_ERROR: %s raised %s" % (SECTION_OF[name], type(exc).__name__))
    found = set()
    for name, section in sections.items():
        reason = section["reason"] or ""
        if reason.startswith("SECTION_NOT_STORABLE"):
            NOT_STORABLE.add(name)
        found.update(re.findall(r"COLLECTOR_ERROR: \w+ raised \w+|COLLECTOR_ERROR", reason))
    return sorted(found - known)


def signature(exc):
    """The exception and the innermost function of the product it came from."""
    if isinstance(exc, Finding):
        return type(exc).__name__, re.sub("[0-9]+", "N", str(exc))
    frames = [f for f in traceback.extract_tb(exc.__traceback__)
              if os.sep + "isedraf" + os.sep in f[0]]
    where = "%s:%s" % (os.path.relpath(frames[-1][0], ROOT), frames[-1][2]) if frames else "?"
    return type(exc).__name__, where


def size_of(value):
    return len(repr(getattr(value, "__dict__", value)))


def attempt(run, refusals, data):
    """None, or the exception that is a finding."""
    signal.setitimer(signal.ITIMER_REAL, CASE_SECONDS)
    try:
        found = run(data)
        signal.setitimer(signal.ITIMER_REAL, 0)
        if size_of(found) > OUTPUT_BASE + OUTPUT_FACTOR * len(data):
            raise Finding("%d characters of result for %d bytes" % (size_of(found), len(data)))
    except refusals:
        return None
    except (Exception, Hang) as exc:
        return exc
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return None


def shrink(run, refusals, data, wanted, tries=300):
    """A shorter input that fails the same way: pieces are left out while it still does."""
    size = len(data) // 2
    while size and tries:
        at = 0
        while at < len(data) and tries:
            tries -= 1
            shorter = data[:at] + data[at + size:]
            exc = attempt(run, refusals, shorter)
            if exc is not None and signature(exc) == wanted:
                data = shorter
            else:
                at += size
        size //= 2
    return data


class Smoke(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.before = signal.signal(signal.SIGALRM, _alarm)
        cls.corpus = Corpus()

    @classmethod
    def tearDownClass(cls):
        signal.signal(signal.SIGALRM, cls.before)

    @staticmethod
    def rng(name, number):
        return random.Random("%s/%s/%d" % (SEED, name, number))

    def test_every_seed_is_accepted(self):
        """A seed that is itself refused would test only the refusal."""
        good = dict((name, SEEDS[name].encode("utf-8")) for name in HOST_TEXT)
        good.update({"ledger": self.corpus.good_ledger, "report": read_bytes(SAMPLE),
                     "pack": read_bytes(PACK)})
        if self.corpus.good_bundle:
            good.update({"bundle": self.corpus.good_bundle,
                         "bundle-content": self.corpus.good_bundle})
        for name, data in sorted(good.items()):
            exc = attempt(self.corpus.targets[name][1], (), data)
            self.assertIsNone(exc, "%s: %r" % (name, exc))
        self.assertEqual(len(self.corpus.rows), 3)

    def test_the_harness_sees_a_crash_a_hang_and_a_flood(self):
        def hang(_data):
            while True:
                try:
                    time.sleep(0.01)
                except Exception:
                    pass
        global CASE_SECONDS
        before, CASE_SECONDS = CASE_SECONDS, 0.2
        try:
            self.assertIsInstance(attempt(hang, (), b"x"), Hang)
        finally:
            CASE_SECONDS = before
        self.assertIsInstance(attempt(lambda d: d[1], (ValueError,), b""), IndexError)
        self.assertIsInstance(attempt(lambda d: "x" * 10 ** 6, (), b""), Finding)
        self.assertIsNone(attempt(int, (ValueError,), b"x"))

    def test_the_same_seed_gives_the_same_input(self):
        make = self.corpus.targets["sudoers"][0]
        self.assertEqual([make(self.rng("sudoers", n)) for n in range(20)],
                         [make(self.rng("sudoers", n)) for n in range(20)])

    def test_repaired_cases_stay_repaired(self):
        for name, data in REPAIRED:
            _make, run, refusals = self.corpus.targets[name]
            exc = attempt(run, refusals, data)
            self.assertIsNone(exc, "%s: %r" % (name, exc))

    def test_damaged_input(self):
        targets = self.corpus.targets
        tolerated = set()
        for name, data in KNOWN + (KNOWN_SLOW if SECONDS else []):
            exc = attempt(targets[name][1], targets[name][2], data)
            if exc is None:
                print("repaired: move this case of %s from KNOWN to REPAIRED: %r" % (name, data[:80]))
            else:
                tolerated.add((name,) + signature(exc))
        deadline = time.monotonic() + LIMIT
        found, known, cases, number = {}, 0, 0, 0
        while (SECONDS or number < ROUNDS) and time.monotonic() < deadline:
            for name in sorted(targets):
                make, run, refusals = targets[name]
                data = make(self.rng(name, number))
                cases += 1
                exc = attempt(run, refusals, data)
                if exc is None:
                    continue
                key = (name,) + signature(exc)
                if key in tolerated:
                    known += 1
                elif key not in found or len(data) < len(found[key][1]):
                    found[key] = (number, data, exc)
            number += 1
        print("fuzz: seed %s, %d targets, %d rounds, %d cases, %d known failures"
              % (SEED, len(targets), number, cases, known))
        self.assertGreaterEqual(number, 5, "too slow: hardly any input was tried")
        report = []
        for key, (n, data, exc) in sorted(found.items(), key=lambda pair: pair[0]):
            short = data if isinstance(exc, Hang) else shrink(
                targets[key[0]][1], targets[key[0]][2], data, key[1:])
            report.append("%s: %s in %s\n  repeat: ISEDRAF_FUZZ_SEED=%s, round %d\n  %s\n"
                          "  input (shortened to %d bytes): %r"
                          % (key[0], key[1], key[2], SEED, n, ascii(str(exc))[:200], len(short),
                             short[:800]))
        if report:
            self.fail("%d finding(s)\n\n%s" % (len(report), "\n\n".join(report)))


# --- damaged sources and the criteria ----------------------------------------------------------

DIGESTS = dict([("manifest.json", "m")] + [("sections/%s.json" % n, n) for n in audit.SECTIONS])
HOST = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\njdoe:x:1000:1000::/home/jdoe:/bin/bash\n",
    "etc/group": "root:x:0:\njdoe:x:1000:\n",
    "etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\n",
    "etc/hostname": "web01\n",
    "etc/login.defs": "UMASK 077\nPASS_MAX_DAYS 90\nENCRYPT_METHOD YESCRYPT\n",
    "etc/os-release": "ID=debian\nVERSION_ID=12\n",
    "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
    "etc/ssh/sshd_config.d/a.conf": "PasswordAuthentication no\n",
    "etc/sudoers": "root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
    "etc/sudoers.d/ops": "jdoe ALL=(ALL) NOPASSWD: ALL\n",
    "etc/fstab": "tmpfs /dev/shm tmpfs nodev,nosuid,noexec 0 0\n",
    "etc/pam.d/sshd": "auth substack password-auth\naccount required pam_unix.so\n",
    "etc/pam.d/passwd": "password include system-auth\n",
    "etc/pam.d/password-auth": "auth required pam_faillock.so preauth\nauth sufficient pam_unix.so\n",
    "etc/pam.d/system-auth": "password requisite pam_pwquality.so\npassword required pam_unix.so\n",
    "etc/security/limits.conf": "* hard core 0\n",
}
# The same host with a second UID 0 account, a repeated UID and name, and weak settings.
WEAK = dict(HOST, **{
    "etc/passwd": HOST["etc/passwd"] + "toor:x:0:0::/root:/bin/sh\njdoe:x:1000:1000::/:/bin/sh\n",
    "etc/group": HOST["etc/group"] + "jdoe:x:1000:\n",
    "etc/login.defs": "UMASK 022\nPASS_MAX_DAYS 99999\nENCRYPT_METHOD MD5\n",
    "etc/pam.d/password-auth": "auth sufficient pam_unix.so nullok\n",
    "etc/pam.d/system-auth": "password required pam_unix.so nullok\n"})
LIVE = ("time", "auditsys")     # these ask the running host; their parsers are targets above


class DamagedSources(unittest.TestCase):
    """A damaged source is never better than the same source undamaged, or absent."""

    @classmethod
    def tearDownClass(cls):
        if NOT_STORABLE:
            print("fuzz: not stored because of one damaged name: %s" % ", ".join(sorted(NOT_STORABLE)))

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="isedraf-fuzz-")
        self.addCleanup(shutil.rmtree, self.root)
        withheld = dict((name, (audit.NOT_TESTED, "NOT_COLLECTED: not part of this test"))
                        for name in LIVE)
        self.collect = lambda: audit.collect(self.root, withheld=withheld)[0]

    def host(self, files):
        for name, content in files.items():
            path = os.path.join(self.root, *name.split("/"))
            if content is None:
                if os.path.exists(path):
                    os.unlink(path)
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(content if isinstance(content, bytes) else content.encode("utf-8"))

    def outcomes(self, files):
        """{criterion: result} of a host of these files; every section must be storable."""
        self.host(files)
        sections = self.collect()
        self.assertEqual(collector_errors(sections), [])
        for _name, section in sorted(sections.items()):
            canonical.canonical_bytes(section)
        stored = json.loads(json.dumps(sections))
        out = {}
        for cid, (function, _pointers, needs) in sorted(criteria.EVALUATORS.items()):
            name = needs[0][len("sections/"):-len(".json")]
            if name not in LIVE:
                out[cid] = function(stored[name], catalog.criterion(REGISTRY, cid), DIGESTS)[0]
        return out

    @staticmethod
    def noise(rng):
        """Lines that no format here reads as a setting, and that join with no other line."""
        parts = [b"\xff", b"\xc3", b"\x01", b"?", b"~", b"^", b"9" * 40, LINE_SEPARATOR, ARABIC_ONE]
        return b"".join(b"?" + b"".join(rng.choice(parts) for _ in range(rng.randint(1, 60)))
                        + b"?\n" for _ in range(rng.randint(1, 4)))

    def test_noise_lines_never_hide_a_failure(self):
        base = self.outcomes(WEAK)
        failing = sorted(c for c, r in base.items() if r == "FAIL")
        self.assertGreaterEqual(len(failing), 3, base)       # or this test shows nothing
        for number in range(30):
            rng = random.Random("%s/noise/%d" % (SEED, number))
            name = rng.choice(["etc/passwd", "etc/group", "etc/login.defs", "etc/nsswitch.conf",
                               "etc/pam.d/password-auth", "etc/pam.d/system-auth"])
            lines = WEAK[name].encode("utf-8").splitlines(True)
            lines.insert(rng.randrange(len(lines) + 1), self.noise(rng))
            found = self.outcomes(dict(WEAK, **{name: b"".join(lines)}))
            better = [c for c in failing if found[c] == "PASS"]
            self.assertEqual(better, [], (SEED, number, name, b"".join(lines)))

    def test_a_source_of_noise_is_never_better_than_an_absent_one(self):
        good = self.outcomes(HOST)
        self.assertGreaterEqual(sum(r == "PASS" for r in good.values()), 3, good)
        rng = random.Random("%s/replaced" % SEED)
        checked = 0
        for name in sorted(HOST):
            absent = self.outcomes(dict(HOST, **{name: None}))
            needs = [c for c, r in good.items() if r == "PASS" and absent[c] != "PASS"]
            for _ in range(3):
                noise = self.noise(rng)
                found = self.outcomes(dict(HOST, **{name: noise}))
                self.assertEqual([c for c in needs if found[c] == "PASS"], [], (name, noise))
                checked += len(needs)
        self.assertGreater(checked, 0)

    def test_damaged_files_are_collected_and_can_be_stored(self):
        names = sorted(HOST)
        for number in range(40):
            rng = random.Random("%s/tree/%d" % (SEED, number))
            name = rng.choice(names)
            data = mutate(rng, HOST[name].encode("utf-8"))
            try:
                self.outcomes(dict(HOST, **{name: data}))
            except Exception as exc:
                raise AssertionError("%s, seed %s, tree %d: %s in %s: %s\n%r"
                                     % ((name, SEED, number) + signature(exc)
                                        + (ascii(str(exc))[:300], data[:800])))

    def test_one_undecodable_name_costs_one_section_and_not_the_run(self):
        """The run ended with "Nothing was committed": every other section was lost with it."""
        bad = {"ssh": ("etc/ssh/sshd_config", b"Banner /etc/\xffx\n"),
               "sudo": ("etc/sudoers", b"j\xff ALL=(ALL) ALL\n"),
               "mounts": ("etc/fstab", b"tmpfs /m tmpfs a\xff 0 0\n"),
               "loginpolicy": ("etc/login.defs", b"UMASK 077\nENCRYPT_METHOD \xff\n"),
               "pam": ("etc/pam.d/sshd", b"auth required pam_\xff.so\n")}
        self.host(HOST)
        whole = self.collect()
        for name, (path, data) in sorted(bad.items()):
            self.host(dict(HOST, **{path: data}))
            sections = self.collect()
            for other, section in sections.items():
                canonical.canonical_bytes(section)
                if other not in bad:
                    self.assertEqual(section["collection_status"],
                                     whole[other]["collection_status"], (name, other))
            if sections[name]["evidence"] is None:
                self.assertEqual(sections[name]["collection_status"], audit.ERROR)
                self.assertRegex(sections[name]["reason"], "^SECTION_NOT_STORABLE: " + name)

    def test_a_section_that_cannot_be_stored_is_an_error(self):
        for value in (chr(0xdcff), {chr(0xdcff): 1}, 1.5, 2 ** 70):
            with mock.patch.dict(audit.COLLECTORS, {
                    "mounts": lambda root, done, v=value: {"collection_status": "COLLECTED", "x": v}}):
                sections, run_status = audit.collect(self.root)
            self.assertEqual((sections["mounts"]["collection_status"], sections["mounts"]["evidence"],
                              run_status), (audit.ERROR, None, audit.ERROR))

    def test_include_chains_end(self):
        """A chain deeper than every bound, a file that includes itself, and a loop of two."""
        deep = {}
        for n in range(60):
            deep["etc/ssh/c%d" % n] = "Include /etc/ssh/c%d\n" % (n + 1)
            deep["etc/c%d" % n] = "@include /etc/c%d\n" % (n + 1)
            deep["etc/pam.d/c%d" % n] = "auth include c%d\n" % (n + 1)
        shapes = [
            dict(deep, **{"etc/ssh/sshd_config": "Include /etc/ssh/c0\n",
                          "etc/sudoers": "@include /etc/c0\n",
                          "etc/pam.d/sshd": "auth include c0\n"}),
            {"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config\n" * 20,
             "etc/sudoers": "@include /etc/sudoers\n" * 20,
             "etc/pam.d/sshd": "auth include sshd\n" * 20},
            {"etc/ssh/sshd_config": "Include /etc/ssh/x\n",
             "etc/ssh/x": "Include /etc/ssh/sshd_config\n",
             "etc/sudoers": "@include /etc/x\n", "etc/x": "@include /etc/sudoers\n",
             "etc/pam.d/sshd": "auth include x\n", "etc/pam.d/x": "auth include sshd\n"}]
        for files in shapes:
            begun = time.monotonic()
            self.host(dict(HOST, **files))
            sections = self.collect()
            self.assertLess(time.monotonic() - begun, 20)
            for name in ("ssh", "sudo", "pam"):
                self.assertNotIn("COLLECTOR_ERROR", sections[name]["reason"] or "")
                self.assertNotEqual(sections[name]["collection_status"], "COLLECTED", name)
                canonical.canonical_bytes(sections[name])


if __name__ == "__main__":
    unittest.main()
