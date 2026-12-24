# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Pure reading of the journal settings that decide whether the system journal is kept
#          across a restart.
# Implements: D-135, D-76, REC-001
#
# EXTERNAL INFORMATION (JOURNAL_TABLE is its version): the first journald.conf found in the
# search order is the main file; drop-ins of all directories are applied in the order of their
# names, a name in an earlier directory replacing the same name in a later one; the last value
# of a key wins and an empty value resets it. Storage=auto keeps the journal on disk exactly
# when /var/log/journal exists. The journal itself is never read.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Journal storage settings: precedence and what they establish."""
from .. import textbytes
JOURNAL_TABLE = "1"

DIRECTORIES = ("etc/systemd", "run/systemd", "usr/local/lib/systemd", "usr/lib/systemd")
MAIN = "journald.conf"
DROP_INS = "journald.conf.d"
PERSISTENT_DIRECTORY = "var/log/journal"
RUNTIME_DIRECTORY = "run/log/journal"

KEYS = ("Storage", "SystemMaxUse", "SystemKeepFree", "SystemMaxFileSize", "MaxRetentionSec",
        "ForwardToSyslog", "Audit")
STORAGE = ("auto", "persistent", "volatile", "none")

PERSISTENT, VOLATILE = "PERSISTENT", "VOLATILE"
NOT_STORED, NOT_ESTABLISHED = "NOT_STORED", "NOT_ESTABLISHED"


def drop_in_order(names_by_directory):
    """[(directory, name)] in the order they apply, from {directory: names or None}."""
    chosen = {}
    for directory in DIRECTORIES:
        for name in names_by_directory.get(directory) or ():
            if name.endswith(".conf") and not name.startswith("."):
                chosen.setdefault(name, directory)
    return [(chosen[name], name) for name in sorted(chosen)]


def parse(text):
    """([(key, value)] of the known keys in [Journal], how many lines are not understood)."""
    out, section, malformed = [], None, 0
    for line in textbytes.systemd_lines(text or ""):
        stripped = line.strip(textbytes.SYSTEMD_BLANKS)
        if not stripped or stripped[0] in "#;":
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1]
            continue
        key, mark, value = stripped.partition("=")
        if not mark or section is None:
            malformed += 1
        elif section == "Journal" and key.strip(textbytes.SYSTEMD_BLANKS) in KEYS:
            out.append((key.strip(textbytes.SYSTEMD_BLANKS),
                        value.strip(textbytes.SYSTEMD_BLANKS)))
    return out, malformed


def effective(declared):
    """{key: value} after the last value of each key; an empty value is the built-in default."""
    out = {}
    for key, value in declared:
        if value:
            out[key] = value
        else:
            out.pop(key, None)
    return out


def persistence(settings, readable, persistent_directory):
    """(word, basis). `persistent_directory` is True, False or None (not known)."""
    if not readable:
        return NOT_ESTABLISHED, "a journal configuration file could not be read"
    given = settings.get("Storage")
    storage = (given or "auto").lower()
    said = "Storage=%s" % storage if given else "Storage is not set, so auto applies"
    if storage not in STORAGE:
        return NOT_ESTABLISHED, "Storage has a value this version does not know"
    if storage == "none":
        return NOT_STORED, said + ": the journal keeps nothing"
    if storage == "volatile":
        return VOLATILE, said + ": the journal is lost at a restart"
    if persistent_directory is None:
        return NOT_ESTABLISHED, said + "; whether /var/log/journal exists is not known"
    if persistent_directory:
        return PERSISTENT, said + ", and /var/log/journal exists"
    if storage == "persistent":
        return NOT_ESTABLISHED, said + ", but /var/log/journal did not exist at collection"
    return VOLATILE, said + ", and /var/log/journal does not exist: lost at a restart"
