# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The fixed forms of `sudo isedraf report`: what the operator may write and what it means.
# Implements: AUTH-032, AUTH-019, D-65, D-140, D-142
#
# One table for the outer entry, the unit and the renderer. A form is a format, optionally a run to
# compare with and optionally the word for a sanitized copy, always in this order. The only text of
# the operator that goes further is a run identifier, which has a fixed shape and is no path; the
# root side then looks it up in the ledger.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="launcher (root; pure, touches nothing)"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""AUTH-032: the admitted report forms."""
from isedraf import ids

# D-65: `--framework` takes only the literal `all`, so no framework name reaches the unit.
INVOCATIONS = {("report",): "markdown", ("report", "--json"): "json",
               ("report", "--csv"): "csv",
               ("report", "--csv", "--framework", "all"): "csv-frameworks",
               ("report", "--json", "--framework", "all"): "json-frameworks",
               ("report", "--html", "--framework", "all"): "html-frameworks",
               ("report", "--html"): "html"}
# The forms that add every installed framework pack, and the format each renders. The packs are
# named by the reduced renderer from the installed package, never by the root side.
FRAMEWORK_FORMATS = {"csv-frameworks": "csv", "html-frameworks": "html",
                     "json-frameworks": "json"}
FORMATS = ("markdown", "json", "html", "csv") + tuple(sorted(FRAMEWORK_FORMATS))
# D-140 items 7 and 8: what a named earlier run applies to, and what a sanitized copy is made in.
# The CSV is the table of one run's criteria: it holds no comparison.
SINCE_FORMATS = tuple(f for f in FORMATS if not f.startswith("csv"))
SANITIZED_FORMATS = ("html", "html-frameworks", "json", "json-frameworks")
SINCE, SANITIZED = "--since", "--sanitized"
SANITIZED_WORD = "sanitized"
RUN = "SDS-ID"                  # stands for a run identifier in the list of the forms


def run_name(text):
    """Whether a text is a run identifier: a fixed shape, which no path has."""
    return isinstance(text, str) and bool(ids.ID_RE.match(text)) and text.startswith("SDS-")


def words(fmt, since=None, sanitized=False):
    """The words that name one admitted form to the unit and to the renderer, or ValueError."""
    if (fmt not in FORMATS or (since is not None and (fmt not in SINCE_FORMATS or not run_name(since)))
            or (sanitized and fmt not in SANITIZED_FORMATS)):
        raise ValueError("not a report form: %r" % (fmt,))
    return [fmt] + ([since] if since is not None else []) + ([SANITIZED_WORD] if sanitized else [])


def read(given):
    """(format, run to compare with or None, sanitized) of those words, or None."""
    given = list(given)
    sanitized = given[-1:] == [SANITIZED_WORD]
    fmt, since = given[0] if given else None, given[1] if len(given) - sanitized == 2 else None
    try:
        return (fmt, since, sanitized) if words(fmt, since, sanitized) == given else None
    except ValueError:
        return None


def _forms():
    out = {}
    for argv, fmt in INVOCATIONS.items():
        for since in (False, True):
            for sanitized in (False, True):
                if since and fmt not in SINCE_FORMATS or sanitized and fmt not in SANITIZED_FORMATS:
                    continue
                out[argv + ((SINCE, RUN) if since else ()) + ((SANITIZED,) if sanitized else ())] = (
                    fmt, since, sanitized)
    return out


FORMS = _forms()


def admitted(argv):
    """(format, run or None, sanitized) of an operator's arguments, or None when they are no form."""
    argv, since = list(argv), None
    if SINCE in argv[:-1]:
        at = argv.index(SINCE) + 1
        since = argv[at]
        if not run_name(since):
            return None
        argv[at] = RUN
    form = FORMS.get(tuple(argv))
    if form is None or form[1] != (since is not None):
        return None
    return form[0], since, form[2]
