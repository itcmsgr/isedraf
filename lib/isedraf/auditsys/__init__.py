# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The Linux audit subsystem section: its declared configuration as collected state.
# Implements: REC-001, REC-002, REC-003, SCOPE-022, SCOPE-045, D-34, D-76
#
# v0.8, first step (owner GO 2026-12-20, OD-V08-AU-2: capability-free collection first): the
# DECLARED level only - the audit daemon configuration and the rule files, read as files.
# Nothing is executed, nothing is loaded, no log is read, and no audit-control authority is
# held. The ACTIVE, OBSERVED and HEALTH levels are recorded as NOT_TESTED with a reason.
#
# meta:type="collector"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Linux audit subsystem: sources (pure parsers), answers (derived), acquire (host I/O)."""
