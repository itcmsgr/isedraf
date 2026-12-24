# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The optional assessment profile — who prepared a report, and for whom.
# Implements: NORM-034
#
# Presentation metadata, never evidence. It is read from a file rather than passed on the
# command line because these are personal data and arguments land in shell history and in
# every process listing on the host.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================

"""Load an optional profile. Absence is normal and is not an error."""
import hashlib
import os
import stat

from .. import strictjson
from . import logo

FIELDS = ("prepared_by", "role", "organization", "email", "customer", "engagement",
          "reference", "report_title", "notes")
# The organization's logo: a PNG file, named relative to the profile file.
LOGO = "logo"

LIMIT = 1024 * 1024         # a profile is a few lines of text

# What the report says about what a typed name is worth. Stated once, here, so it cannot
# drift between renderers.
IDENTITY_DISCLAIMER = (
    "Assessment details identify the person or organization declared in the report "
    "metadata. They are declarative and are NOT cryptographically authenticated; this "
    "report is not signed.")


class ProfileError(Exception):
    """The profile exists but cannot be used. Silently ignoring it would be worse."""


def _read(path):
    """The bytes of the profile: one regular file, read up to the limit."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except OSError as exc:
        raise ProfileError("assessment profile %s cannot be opened: %s" % (path, exc.strerror))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ProfileError("assessment profile %s is not a regular file" % path)
        parts, size = [], 0
        while size <= LIMIT:
            data = os.read(fd, 65536)
            if not data:
                return b"".join(parts)
            parts.append(data)
            size += len(data)
    except OSError as exc:
        raise ProfileError("assessment profile %s cannot be read: %s" % (path, exc.strerror))
    finally:
        os.close(fd)
    raise ProfileError("assessment profile %s is larger than %d bytes" % (path, LIMIT))


def load(path):
    """Returns a dict of the present fields, or None when there is no profile."""
    if not path:
        return None
    if not os.path.exists(path):
        raise ProfileError("assessment profile %s does not exist" % path)
    data = _read(path)
    try:
        # An operator-written file, not canonical evidence: a finite number is
        # accepted as before (it is rendered as text); a duplicate key, NaN or
        # Infinity is refused, because the report could not say which value it used.
        raw = strictjson.loads(data, expect=None, allow_floats=True, int64=False)
    except ValueError as exc:
        raise ProfileError("assessment profile %s is not valid JSON: %s" % (path, exc))
    if not isinstance(raw, dict):
        raise ProfileError("assessment profile %s is not an object" % path)
    unknown = sorted(set(raw) - set(FIELDS) - {LOGO})
    if unknown:
        raise ProfileError("assessment profile %s has unknown field(s): %s"
                           % (path, ", ".join(unknown)))
    # Absent and empty are the same thing for presentation metadata: an empty string in a
    # report renders as a blank label, which reads as a defect rather than as absence.
    present = {k: v for k, v in raw.items()
               if v is not None and str(v).strip() != ""}
    if LOGO in present:
        present[LOGO] = _logo(path, present[LOGO])
    return present or None


def _logo(profile_path, name):
    """The checked image as it enters the model: its base64 text and its digest."""
    if not isinstance(name, str) or "\0" in name:
        raise ProfileError("assessment profile %s: logo is not a file name" % profile_path)
    path = os.path.join(os.path.dirname(os.path.abspath(profile_path)), name)
    try:
        png = logo.read(path)
    except logo.LogoError as exc:
        raise ProfileError("assessment profile %s: logo %s %s" % (profile_path, path, exc))
    return {"png_base64": logo.encode(png),
            "sha256": "sha256:" + hashlib.sha256(png).hexdigest()}
