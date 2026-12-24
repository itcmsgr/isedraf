# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The command forms of the offline route, joined into the command table by commands.py.
# Implements: D-136, D-129, OUT-001
#
# Pure data. commands.COMMANDS ends with RECORDS and cli.HANDLERS takes route.HANDLERS, so the
# parser, the help and the completion treat these commands as every other one.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Command records of the offline route."""


def _option(flag, help_text, metavar=None, complete="none"):
    return {"flag": flag, "help": help_text, "metavar": metavar, "complete": complete}


def _snapshot(help_text):
    return {"name": "snapshot", "help": help_text, "complete": "snapshot", "required": True,
            "metavar": "SDS-ID"}


_USER = "your normal user; refused under sudo or root"

RECORDS = (
    {
        "path": ("collector", "generate"), "group": "Collect evidence",
        "summary": "print the script or the guide that collects on another host",
        "effect": "READS_DEFINITIONS", "privilege": _USER,
        "writes": "nothing; redirect the output to a file",
        "options": (_option("--guide", "the manual guide with the same items, for a host where "
                                       "no script may be run"),),
        "arguments": (),
        "examples": ("isedraf collector generate", "isedraf collector generate --guide"),
        "exits": {"isedraf collector generate": (0, 64, 70)},
        "exit_notes": {0: "the script or the guide was printed"},
        "sudo_forms": (), "missing": None,
    },
    {
        "path": ("import",), "group": "Collect evidence",
        "summary": "import a bundle collected on another host",
        "effect": "IMPORTS", "privilege": _USER,
        "writes": "one committed IMPORTED run, in a store of its own for that host",
        "options": (_option("--transferred-by", "who brought the bundle here, as you state it",
                            "NAME"),),
        "arguments": ({"name": "file", "help": "the bundle (evidence.isedraf)", "complete": "file",
                       "required": True, "metavar": "FILE"},),
        "examples": ("isedraf import evidence.isedraf",),
        "exits": {"isedraf import": (0, 2, 64, 66, 67, 68, 69, 70)},
        "sudo_forms": (), "missing": "Name the bundle to import.",
    },
    {
        "path": ("imported", "list"), "group": "View results",
        "summary": "list the imported runs",
        "effect": "LISTS", "privilege": _USER, "writes": "nothing", "options": (),
        "arguments": (), "examples": ("isedraf imported list",),
        "exits": {"isedraf imported list": (0, 64, 67, 70)},
        "exit_notes": {0: "the imported runs were listed (none, too)"},
        "sudo_forms": (), "missing": None,
    },
    {
        "path": ("imported", "evaluate"), "group": "Evaluate and understand",
        "summary": "evaluate an imported run against the native criteria",
        "effect": "EVALUATES", "privilege": _USER,
        "writes": "one evaluation beside the imported run",
        "options": (), "arguments": (_snapshot("the imported run"),),
        "examples": ("isedraf imported evaluate SDS-ID",),
        "exits": {"isedraf imported evaluate": (0, 64, 66, 67, 70)},
        "exit_notes": {0: "the evaluation completed; a FAIL is a result, not an error"},
        "sudo_forms": (), "missing": "Name the imported run: isedraf imported list",
    },
    {
        "path": ("imported", "report"), "group": "View results",
        "summary": "show the report of an imported run",
        "effect": "RENDERS", "privilege": _USER,
        "writes": "nothing; with --save, one file under the imported run's own store",
        "options": (_option("--json", "the machine-readable report model"),
                    _option("--html", "a static HTML report"),
                    _option("--csv", "one table for a spreadsheet: the native criteria"),
                    _option("--xlsx", "an Excel workbook with nine sheets; use --save or > FILE"),
                    _option("--framework", "add the installed framework packs named here: "
                                           "identifiers separated by commas, or all", "ID"),
                    _option("--save", "write the report under the store and print its path")),
        "arguments": (_snapshot("the imported run"),),
        "examples": ("isedraf imported report SDS-ID --html --save",),
        "exits": {"isedraf imported report": (0, 2, 64, 67, 70)},
        "exit_notes": {0: "the report was shown; every area of the run was collected"},
        "sudo_forms": (), "missing": "Name the imported run: isedraf imported list",
    },
    {
        "path": ("export",), "group": "View results",
        "summary": "write a restricted or a sanitized package of one run",
        "effect": "EXPORTS", "privilege": _USER,
        "writes": "one package under the store of the run, exports/; nothing when refused",
        "options": (_option("--sanitized", "names, addresses and paths replaced by pseudonyms"),
                    _option("--restricted", "the full report, marked for restricted handling")),
        "arguments": (_snapshot("the run, of your store or an imported one"),),
        "examples": ("isedraf export SDS-ID --sanitized",),
        "exits": {"isedraf export": (0, 64, 66, 67, 68, 70, 71)},
        "exit_notes": {0: "the package was written"},
        "sudo_forms": (), "missing": "Name the run to export: isedraf list, or isedraf imported "
                                     "list",
    },
)
