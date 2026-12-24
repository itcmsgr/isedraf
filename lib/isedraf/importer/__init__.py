# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Import one offline evidence bundle: validate, replay, commit.
# Implements: D-136, D-137
#
# bundle.py reads the file and refuses anything it does not recognise, before any content is
# used; replay.py answers the native collectors from the validated bundle; store.py commits the
# result as one IMPORTED run and loads it again for evaluation, comparison and export.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Import of offline evidence (D-136)."""
