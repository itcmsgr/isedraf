# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Comparison of two committed runs, and the history of a store (v0.9).
# Implements: CMP-030, CMP-031, SNAP-013
#
# delta: entities and STATE fields of two states (pure). findings: criterion results of two
# evaluations (pure). evidence: verified readers of the store. runs: the previous comparable run,
# the comparison of two runs, the history. command: the terminal form (entry point layer).
#
# No baseline is needed, read or changed here, and nothing is written.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""v0.9: comparison of two committed runs."""
