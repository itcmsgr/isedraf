# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Export one committed run: a restricted full copy, or a sanitized report.
# Implements: D-136, OUT-020, OUT-022, BASE-003
#
# sanitize.py turns a report model into one with consistent pseudonyms and scans what was rendered
# from it; package.py decides what a run may be exported as, renders in memory, and only then
# writes. A refused export writes nothing.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Restricted and sanitized export (D-136)."""
