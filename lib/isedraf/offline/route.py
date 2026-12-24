# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The handlers of the offline commands: generate, import, list, evaluate, report, export.
# Implements: D-136, D-129, OUT-001, SCOPE-071
#
# Each handler reads or writes the invoking user's store only, and is refused under root or sudo.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Handlers of the offline route."""
import os
import sys

from .. import catalog, ledger, report, space, stateroot, summary
from ..evaluate import run as evaluate_run
from ..exitcodes import (EVIDENCE_BUNDLE_REJECTED, EXPORT_REFUSED, INCOMPLETE, INSUFFICIENT_SPACE,
                         OK, PRIVILEGE_REFUSED, RUN_IN_PROGRESS, STATE_ROOT_UNUSABLE,
                         USAGE_OR_ENGINE)
from ..export import package
from ..importer import bundle as bundles
from ..importer import store
from ..report import workbook
from . import script

NOTHING = "Nothing was written."
NEXT_LIST = "isedraf imported list"


def _guarded(name, work, err):
    """One wording and one code for each way an offline command can be refused."""
    try:
        return work()
    except stateroot.PrivilegeRefused:
        err.write(summary.refusal("isedraf %s is not run under root or sudo" % name, NOTHING,
                                  "the same command as your normal user"))
        return PRIVILEGE_REFUSED
    except bundles.BundleRefused as exc:
        err.write(summary.refusal("bundle refused: %s" % exc, NOTHING))
        return EVIDENCE_BUNDLE_REJECTED
    except package.ExportRefused as exc:
        err.write(summary.refusal("export refused: %s" % exc, NOTHING))
        return EXPORT_REFUSED
    except stateroot.RunInProgress as exc:
        err.write(summary.refusal(str(exc), NOTHING, "wait, then run the same command again"))
        return RUN_IN_PROGRESS
    except space.InsufficientSpace as exc:
        err.write(summary.refusal(str(exc), NOTHING))
        return INSUFFICIENT_SPACE
    except stateroot.StateRootError as exc:
        err.write(summary.refusal(str(exc), NOTHING))
        return STATE_ROOT_UNUSABLE
    except (store.ImportFailed, evaluate_run.EvaluationRefused,
            ledger.IntegrityFailure, catalog.CatalogError, report.frameworks.PackError,
            OSError, ValueError) as exc:
        if space.out_of_space(exc):
            err.write(summary.refusal("the filesystem filled: %s" % exc, "Nothing was committed."))
            return INSUFFICIENT_SPACE
        err.write(summary.refusal(str(exc), "Nothing was committed."))
        return USAGE_OR_ENGINE


def _user_store():
    """(root, class) of the invoking user's store, or a named refusal."""
    root, state_root_class = stateroot.resolve()
    if state_root_class == stateroot.USER_PRODUCTION:
        stateroot.check_user_root(root, os.geteuid())
        stateroot.check_user_root(store.imports_directory(root), os.geteuid())
    return root, state_root_class


def cmd_collector_generate(args, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr

    def work():
        stateroot.check_unprivileged()
        out.write(script.guide() if args.guide else script.script())
        return OK
    return _guarded("collector generate", work, err)


def cmd_import(args, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr

    def work():
        root, state_root_class = _user_store()
        where, snapshot_id, bundle, sections, status = store.import_bundle(
            args.file, root, state_root_class, getattr(args, "transferred_by", None))
        header = bundle.header
        out.write(summary.header("isedraf import", stateroot.IMPORTED, snapshot_id))
        out.write("\n".join(
            summary.wrap("  collected: ", "%s to %s, as the collected host stated"
                         % (header["started"], header["finished"]), 13)
            + summary.wrap("  method:    ", "%s, collector %s, %s"
                           % (header["collection_method"], header["collector_version"],
                              "as root" if header["collected_as_root"] else "without root"), 13)
            + ["  bundle:    " + bundle.digest]) + "\n\n")
        for name in sorted(sections):
            found = sections[name]
            out.write("  %-16s %s\n" % (name, found["collection_status"]))
        out.write("\n" + "\n".join(
            summary.wrap("", "What was not collected stays not tested. Compare the digest above "
                         "with the one the collection printed.", 0)
            + ["Store: %s" % where, "Next:  isedraf imported evaluate %s" % snapshot_id,
               "       isedraf imported report %s" % snapshot_id]) + "\n")
        return OK if status == "COLLECTED" else INCOMPLETE
    return _guarded("import", work, err)


def cmd_imported_list(args, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr

    def work():
        root, _class = _user_store()
        found = store.imported_runs(root)
        out.write(summary.header("isedraf imported list", stateroot.IMPORTED))
        if not found:
            out.write("No imported runs. Start with: isedraf import FILE\n")
        for run in found:
            origin = run["provenance"]
            out.write("%s  IMPORTED\n" % run["snapshot_id"])
            out.write("  host:      %s\n" % (run["host_id"] or "not identified"))
            out.write("  collected: %s (stated by the host), %s\n"
                      % (origin["collection_finished_claimed"], origin["collection_method"]))
            out.write("  imported:  %s\n" % origin["imported_at"])
        return OK
    return _guarded("imported list", work, err)


def cmd_imported_evaluate(args, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr

    def work():
        root, _class = _user_store()
        evl_id, results = store.evaluate(root, args.snapshot)
        out.write(summary.header("isedraf imported evaluate", stateroot.IMPORTED, args.snapshot))
        out.write("  evaluation: %s\n" % evl_id)
        for result in results:
            out.write("  %-17s : %s  %s\n" % (result["criterion_id"], result["result"],
                                             result["reason_code"]))
            out.write("\n".join(summary.wrap(" " * 22, result["reason"], 22)) + "\n")
        return OK
    return _guarded("imported evaluate", work, err)


def _model(root, snapshot_id, framework=None):
    registry = catalog.load()[0]
    packs = report.frameworks.select(framework, registry) if framework else ()
    committed = report.committed_run(root, snapshot_id)
    if committed is None or committed["snapshot_id"] != snapshot_id:
        raise store.ImportFailed("there is no report of %s" % snapshot_id)
    return report.build(root, committed["sections"]["inventory"]["evidence"],
                        audit_sections=committed["sections"], audit_digests=committed["digests"],
                        coverage_manifest=committed.get("evidence_limits"),
                        snapshot_id=snapshot_id, framework_packs=packs,
                        framework_listing=report.frameworks.catalogue(registry))


def cmd_imported_report(args, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr

    def work():
        root, _class = _user_store()
        forms = [f for f in ("json", "html", "csv", "xlsx") if getattr(args, f, False)]
        if len(forms) > 1:
            raise ValueError("choose one format: --%s" % " or --".join(forms))
        form = forms[0] if forms else "md"
        saved = getattr(args, "save", False)
        if form == "xlsx" and not saved and out.isatty():
            raise ValueError("a workbook is binary and is not written to a terminal; use --save")
        where = store.find(root, args.snapshot)
        model = _model(where, args.snapshot, getattr(args, "framework", None))
        rendered = {"json": report.render.to_json, "html": report.render.to_html,
                    "csv": report.render.to_csv, "xlsx": workbook.to_xlsx,
                    "md": report.render.to_markdown}[form](model)
        if saved:
            out.write("%s\n" % os.path.abspath(report.write(where, model, rendered, form)))
        elif form == "xlsx":
            workbook.send(out, rendered)
        else:
            out.write(rendered)
        return OK if model["report"]["status"] == "COMPLETE" else INCOMPLETE
    return _guarded("imported report", work, err)


def cmd_export(args, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr
    if bool(args.sanitized) == bool(args.restricted):
        err.write(summary.refusal("choose one: --sanitized or --restricted", NOTHING))
        return USAGE_OR_ENGINE

    def work():
        root, _class = _user_store()
        where = root
        if args.snapshot in [r["snapshot_id"] for r in store.imported_runs(root)]:
            where = store.find(root, args.snapshot)
        kind = package.SANITIZED if args.sanitized else package.RESTRICTED
        path, facts = package.export(where, args.snapshot, kind)
        lines = [path] + summary.wrap("", "%s (%s)" % (facts["label"], kind), 2)
        for text in facts["reasons"] + facts["statements"]:
            lines += summary.wrap("  ", text, 4)
        out.write("\n".join(lines) + "\n")
        return OK
    return _guarded("export", work, err)


HANDLERS = {
    ("collector", "generate"): cmd_collector_generate,
    ("import",): cmd_import,
    ("imported", "list"): cmd_imported_list,
    ("imported", "evaluate"): cmd_imported_evaluate,
    ("imported", "report"): cmd_imported_report,
    ("export",): cmd_export,
}
