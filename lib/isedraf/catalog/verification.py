# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Read the installed record of where each native criterion has been verified.
# Implements: D-134, D-130, EVAL-002
#
# The file is generated from docs/development/verification/RESULTS.json by
# scripts/docs/criteria_verification.py and installed with the code, beside the criteria
# registry, so that an RPM installed without documentation still has it. It describes lab
# runs of ISEDRAF itself; it never takes part in collecting, evaluating, hashing or comparing a
# host's evidence. A file that cannot be read is reported as such, never as "not verified".
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""The installed verification matrix: load it, or say why it could not be read."""
import os

from .. import strictjson

SCHEMA_VERSION = 1
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verification.json")


class Unreadable(Exception):
    """The verification data is missing, unreadable or not of this schema."""


def load(path=DATA):
    """The matrix as a dict with `matrix_version` and `rows`, or Unreadable(reason)."""
    try:
        with open(path, "rb") as fh:
            doc = strictjson.loads(fh.read(), expect=None)
    except FileNotFoundError:
        raise Unreadable("not installed")
    except OSError as exc:
        raise Unreadable("cannot be read: %s" % (exc.strerror or type(exc).__name__))
    except ValueError:
        raise Unreadable("not valid JSON")
    if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION or \
            not isinstance(doc.get("rows"), list) or \
            not isinstance(doc.get("matrix_version"), str):
        raise Unreadable("not a verification matrix of schema %d" % SCHEMA_VERSION)
    return doc
