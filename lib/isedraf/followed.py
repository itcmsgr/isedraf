# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Run one user command with its progress, its run log and its interruption.
# Implements: D-129, D-141, SCOPE-077
#
# cli.main calls run() for audit, evaluate and report. The command itself is unchanged: it writes
# its output to standard output and returns its exit code, and both are the same with and without
# progress.
#
# Progress is shown by default when the error stream is a terminal, never otherwise: a script, a
# pipe or a mail from cron gets what it got before. --progress shows it anywhere, --quiet nowhere;
# a refusal, an error and an interruption are always said.
#
# A signal ends the process by that signal, as it did before this module: the steps are closed, the
# operator is told what is known about the commit, and the signal is raised again with its default
# action, so the caller's status (129, 130, 143) does not change.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The user route's audit, evaluate and report, followed step by step."""
import os
import signal
import sys

from isedraf import progress, runlog

ERROR_STREAM = 2


def _screen(args):
    if getattr(args, "quiet", False):
        return None
    if getattr(args, "progress", False) or os.isatty(ERROR_STREAM):
        return ERROR_STREAM
    return None


def _flush_output():
    """The command's own output and messages first, then the last lines."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass                            # Python meets the same error at exit, as before


def run(operation, args):
    """args.func(args), followed. Returns its exit code, or ends by the signal received."""
    screen = _screen(args)
    # report --from-json converts one file and opens no store, so it leaves no log in one.
    logged = runlog.ADMITTED_CLASSES and getattr(args, "from_json", None) is None
    progress.start(operation, progress.user_plan(operation, getattr(args, "save", False)),
                   command="isedraf " + operation, screen=screen,
                   opener=runlog.user_opener if logged else None, notice=ERROR_STREAM)
    try:
        progress.catch_signals()
        code = args.func(args)
        progress.hold()
    except progress.Interrupted as stop:
        progress.finish(128 + stop.signum)
        progress.release_signals()
        return _end_by(stop.signum)
    except BaseException:
        progress.finish(None)
        progress.release_signals()
        raise
    if screen is not None:
        _flush_output()
    progress.finish(code)
    progress.release_signals()
    return code


def _end_by(signum):
    if signum == signal.SIGINT:
        _flush_output()
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)
    return 128 + signum                     # not reached: the default action ends the process
