# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The reduced renderer of `sudo isedraf report`: verify the frame, then render.
# Implements: AUTH-032, AUTH-020, D-50, STORE-024, D-128, D-140, D-142
#
# Runs as the isedraf identity with no capability and no-new-privileges (the engine
# reduction). Its whole input is one frame on stdin: the ledger, the files of one
# committed snapshot and, when there are any, of the earlier runs of its comparison and history
# (D-140), read
# by the root side (reportunit). It accepts exactly those names,
# lays the bytes out in its unit-private temporary directory (PrivateTmp, mode 0700,
# removed before it exits), and renders nothing unless the existing verification holds:
# the ledger chain, the snapshot's manifest and every file hash, and the last ledger
# record bound to that manifest. The earlier run is verified the same way; when it does not
# hold, it is not compared and the report says so. Then the existing report code renders it. It has
# no path into the store and sends nothing back but the report on stdout. For the framework forms
# (D-65) it also reads the framework packs of the installed package, and nothing else; without
# an installed pack it renders nothing.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged (isedraf identity, no capability)"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""AUTH-032 reduced renderer."""
import os
import re
import secrets
import shutil
import sys

from isedraf import catalog, fullaudit, ids, ledger, report, strictjson, summary, verify
from isedraf.compare import evidence
from isedraf.exitcodes import INCOMPLETE, OK, USAGE_OR_ENGINE
from isedraf.export import package
from isedraf.launcher import reportforms, reportunit, store
from isedraf.supervisor import frame

PRODUCTION_ROOT = "/var/lib/isedraf"
# The unit's PrivateTmp=yes makes this private to the run; the directory is created
# exclusively, 0700, under a random name.
TMP = "/tmp"
SCOPE = ("the ledger chain and the reported snapshot (its manifest, every file it lists and its "
         "ledger record); other snapshots in the store are not re-verified by this report")
# D-140: the same statement when the frame carries an earlier run.
SCOPE_WITH_EARLIER = (
    "the ledger chain, the reported snapshot and the earlier snapshot %s it is compared with (of "
    "each: its manifest, every file it lists and its ledger record); other snapshots in the store "
    "are not re-verified by this report")
# D-140: the same with the runs of the history.
SCOPE_WITH_HISTORY = (
    "the ledger chain, the reported snapshot and %d earlier snapshots, those it is compared with or "
    "that its history shows (of each: its manifest, every file it lists and its ledger record); "
    "other snapshots in the store are not re-verified by this report")
EARLIER_UNUSABLE = (
    "; the earlier snapshot %s was given for the comparison, could not be used (%s) and was "
    "not compared")
SCOPE_EARLIER_UNUSABLE = SCOPE + EARLIER_UNUSABLE
_SNAPSHOT_NAME = re.compile(r"\Asnapshots/(SDS-[^/]+)/(.+)\Z")
# D-126: the committed evaluation the root side located for the reported snapshot.
_EVALUATION_NAME = re.compile(r"\Aevaluations/(EVL-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16})/"
                              r"(manifest\.json|results\.json|findings\.json|changes\.json)\Z")


class FrameRefused(Exception):
    pass


def layout(items, base, most=2):
    """Write the accepted items under `base` as a store would hold them.

    Returns the id of the latest committed run, as the ledger says (D-128). At most `most`
    snapshots are accepted - two are the latest run and the approved baseline's snapshot - and the
    two baseline files; every snapshot written must have its manifest.
    """
    sids, seen = set(), set()
    for it in items:
        if it["kind"] != frame.ENTRY or it["acquisition_outcome"] != frame.READ_OK:
            raise FrameRefused("an item that is not a completed read")
        try:
            name = it["name"].decode("ascii", "strict")
        except UnicodeDecodeError:
            name = None
        if name is None or name in seen:
            raise FrameRefused("an item name that is not a single ASCII name")
        seen.add(name)
        if reportunit.LEDGER_ITEM_RE.match(name):
            rel = name                  # every segment (STORE-010); parsed by ledger.parse
        elif _EVALUATION_NAME.match(name) or name in reportunit.BASELINE_NAMES:
            rel = name                  # checked by its manifest digests or BASE-011
        else:
            match = _SNAPSHOT_NAME.match(name)
            if not match or match.group(2) not in store.BUNDLE_FILES or not ids.ID_RE.match(
                    match.group(1)) or (match.group(1) not in sids and len(sids) == most):
                raise FrameRefused("an item %r that AUTH-032 does not read" % name)
            sids.add(match.group(1))
            rel = name
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(it["content"])
    if not any(reportunit.LEDGER_ITEM_RE.match(n) for n in seen) or not sids or any(
            "snapshots/%s/manifest.json" % s not in seen for s in sids):
        raise FrameRefused("the frame lacks the ledger or a snapshot manifest")
    try:
        sid, _hash = reportunit.latest_snapshot(
            reportunit.verified_cores(ledger.read_segments(base)))
    except (reportunit.Refused, reportunit.NoCommittedRun, ledger.IntegrityFailure) as exc:
        raise FrameRefused(str(exc))
    if sid not in sids:
        raise FrameRefused("the frame does not carry the latest committed run")
    return sid


def bound_to_ledger(base, sid):
    """The last snapshot_committed record names this snapshot and its manifest hash (D-50).

    D-128: not the last record - a baseline_approved record may follow it."""
    cores = reportunit.verified_cores(ledger.read_segments(base))
    runs = [c for c in cores if c.get("event") == reportunit.SNAPSHOT_COMMITTED]
    core = runs[-1] if runs else {}
    with open(os.path.join(base, "snapshots", sid, "manifest.json"), "rb") as fh:
        envelope = strictjson.loads(fh.read(), expect=None)
    problems = []
    if core.get("snapshot_id") != sid:
        problems.append("the last snapshot record names another snapshot")
    if core.get("manifest_hash") != envelope.get("manifest_hash"):
        problems.append("the last snapshot record does not bind this manifest")
    return problems


def earlier_runs(base, sid):
    """[(snapshot id, why it cannot be used or None)] of the earlier runs the frame carries, newest
    first.

    Besides the reported snapshot the frame may hold only ones that the ledger names before it; and
    at most one evaluation of each. Anything else is not what the root side sends."""
    others = [n for n in sorted(os.listdir(os.path.join(base, "snapshots"))) if n != sid]
    evaluations = os.path.join(base, "evaluations")
    if len(os.listdir(evaluations) if os.path.isdir(evaluations) else ()) > 1 + len(others):
        raise FrameRefused("more evaluations than runs, which AUTH-032 does not read")
    ledgered = [r for r in reversed(evidence.records(base)[:-1]) if r["snapshot_id"] in others]
    if set(r["snapshot_id"] for r in ledgered) != set(others):
        raise FrameRefused("a snapshot that is not an earlier committed run, which AUTH-032 does "
                           "not read")
    out = []
    for record in ledgered:
        try:
            evidence.run(base, record)
            out.append((record["snapshot_id"], None))
        except evidence.Unusable as exc:
            out.append((record["snapshot_id"], exc.token))
    return out


def scope(earlier):
    """What was verified, in words: every run that was used, and every one that could not be."""
    usable = [name for name, problem in earlier if problem is None]
    text = (SCOPE if not usable else SCOPE_WITH_EARLIER % usable[0] if len(usable) == 1
            else SCOPE_WITH_HISTORY % len(usable))
    return text + "".join(EARLIER_UNUSABLE % row for row in earlier if row[1] is not None)


def render(fmt, data, out, err, since=None, sanitized=False):
    packs = ()
    if fmt in reportunit.FRAMEWORK_FORMATS:
        fmt = reportunit.FRAMEWORK_FORMATS[fmt]
        try:
            packs = report.frameworks.select(report.frameworks.ALL, catalog.load()[0])
        except (report.frameworks.PackError, catalog.CatalogError) as exc:
            err.write(summary.refusal(str(exc), reportunit.NO_REPORT, "sudo isedraf report"))
            return USAGE_OR_ENGINE
    try:
        items = frame.decode(data, reportunit.FRAME_LIMIT, reportunit.REPORT_FRAME_ITEMS)
    except frame.FrameError as exc:
        err.write("isedraf: REPORT_REFUSED: the evidence frame is invalid (%s); no report was "
                  "rendered.\n" % exc)
        return USAGE_OR_ENGINE
    base = os.path.join(TMP, "isedraf-report-" + secrets.token_hex(16))
    os.mkdir(base, 0o700)
    try:
        try:
            sid = layout(items, base, 1 + reportunit.EARLIER_CARRIED)
            earlier = earlier_runs(base, sid)
        except (FrameRefused, OSError, UnicodeError) as exc:
            err.write("isedraf: REPORT_REFUSED: %s; no report was rendered.\n" % exc)
            return USAGE_OR_ENGINE
        set_aside = tuple(name for name, problem in earlier if problem is not None)
        try:
            problems = list(verify.verify_store(base, set_aside)) + bound_to_ledger(base, sid)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems = ["the evidence could not be verified (%s)" % type(exc).__name__]
        if since is not None and since not in [n for n, problem in earlier if problem is None]:
            problems.append("%s, the run to compare with, does not verify" % since)
        if problems:
            err.write("isedraf: EVIDENCE_VERIFICATION_FAILED: %s; no report was rendered.\n"
                      % "; ".join(problems))
            return USAGE_OR_ENGINE
        committed = report.committed_run(base)
        if committed is None:
            err.write("isedraf: the latest committed Full Audit run has no audit sections; no "
                      "report was rendered.\n")
            return USAGE_OR_ENGINE
        model_obj = report.build(base, committed["sections"]["inventory"]["evidence"],
                                 audit_sections=committed["sections"],
                                 audit_digests=committed["digests"],
                                 coverage_manifest=committed.get("evidence_limits"),
                                 snapshot_id=sid, framework_packs=packs, set_aside=set_aside,
                                 compare_with=since, handed_over=True)
        model_obj["identity_evidence"]["evidence_root"] = PRODUCTION_ROOT
        model_obj["identity_evidence"]["verification"]["scope"] = scope(earlier)
        if sanitized:
            return _sanitized(base, sid, fmt, model_obj, committed["sections"], packs, out, err)
        # The two values above are part of the report, so its digest is made after them: a saved
        # JSON report is refused when they do not agree (OUT-024).
        model_obj["report_identity"]["content_digest"] = report.model.content_digest(model_obj)
        if fmt == "json":
            rendered = report.render.to_json(model_obj)
        elif fmt == "html":
            rendered = report.render.to_html(model_obj)
        elif fmt == "csv":
            rendered = report.render.to_csv(model_obj)
            if not packs and not model_obj["criteria"]["items"]:
                # As on the user route: a table without rows must not read as "nothing found".
                err.write("isedraf: this run has no evaluation to show, so the table has no "
                          "rows. Next: sudo isedraf evaluate\n")
        else:
            rendered = report.render.to_markdown(model_obj)
        out.write(rendered)
        return OK if model_obj["report"]["status"] == "COMPLETE" else INCOMPLETE
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _sanitized(base, sid, fmt, model_obj, sections, packs, out, err):
    """The sanitized copy (D-140 item 8). Every format is rendered and searched before the first
    byte of one is written; a value that is left, or a search that cannot be made, writes nothing."""
    with open(os.path.join(base, "snapshots", sid, "manifest.json"), "rb") as fh:
        core = strictjson.loads(fh.read(), expect=None)["manifest_core"]
    model_obj["export"] = package.described(package.SANITIZED, core, sections)
    try:
        _model, rendered = package.sanitized(base, model_obj, sections, model_obj["export"], packs)
    except package.ExportRefused as exc:
        err.write(summary.refusal("SANITIZED_REPORT_REFUSED: %s" % exc, reportunit.NO_REPORT))
        return USAGE_OR_ENGINE
    out.write(rendered[fmt])
    return OK if model_obj["report"]["status"] == "COMPLETE" else INCOMPLETE


def reduction_check():
    """IQ-076: the renderer proves it IS the reduced identity before it reads the frame,
    as the engine and the evaluator do; the unit declaration alone is not the proof."""
    return fullaudit.current_reduction_problems()


def main(argv):
    form = reportforms.read(argv)
    if form is None:
        sys.stderr.write("isedraf: the renderer takes one report format\n")
        return USAGE_OR_ENGINE
    problems = reduction_check()
    if problems:
        sys.stderr.write("isedraf: ENGINE_NOT_REDUCED: %s; no report was rendered.\n"
                         % "; ".join(problems))
        return USAGE_OR_ENGINE
    data = sys.stdin.buffer.read(reportunit.FRAME_LIMIT + 1)
    if len(data) > reportunit.FRAME_LIMIT:
        sys.stderr.write("isedraf: REPORT_REFUSED: the evidence exceeds its bound\n")
        return USAGE_OR_ENGINE
    return render(form[0], data, sys.stdout, sys.stderr, form[1], form[2])
