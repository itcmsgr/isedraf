# shellcheck shell=bash
# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Bash completion for isedraf. GENERATED FILE - DO NOT EDIT MANUALLY.
#          Source: lib/isedraf/commands.py and lib/isedraf/catalog/native_controls.json
#          Regenerate: python3 scripts/docs/bash_completion.py generate
# Implements: D-129
#
# Static: completes commands, each command's own options, the installed criterion IDs and,
# after `help`, command names. It runs no isedraf, reads no evidence store and never offers
# a snapshot ID. Only path options (--root, --profile, --source, --from-json) complete file or
# directory names. It uses bash builtins only, so it also works when sourced without the
# bash-completion package.
#
# meta:type="completion"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="bash"
# =============================================================================

_isedraf_criteria='ISE-ACCOUNT-001 ISE-ACCOUNT-002 ISE-ACCOUNT-003 ISE-ACCOUNT-004 ISE-SSH-001 ISE-ACCOUNT-005 ISE-AUTH-001 ISE-SSH-002 ISE-PRIV-001 ISE-PRIV-002 ISE-SSH-003 ISE-SSH-004 ISE-SSH-005 ISE-STORAGE-001 ISE-STORAGE-002 ISE-ACCOUNT-006 ISE-LOG-001 ISE-LOG-002 ISE-LOG-003 ISE-LOG-004 ISE-LOG-005 ISE-SSH-006 ISE-SSH-007 ISE-SSH-008 ISE-SSH-009 ISE-SSH-010 ISE-SSH-011 ISE-SSH-012 ISE-AUTH-002 ISE-AUTH-003 ISE-AUTH-004 ISE-PRIV-003 ISE-PRIV-004 ISE-STORAGE-003 ISE-STORAGE-004 ISE-STORAGE-005 ISE-STORAGE-006 ISE-ACCOUNT-007 ISE-ACCOUNT-008 ISE-TIME-001 ISE-LOG-006 ISE-LOG-007 ISE-LOG-008 ISE-LOG-009 ISE-LOG-010 ISE-LOG-011 ISE-LOG-012 ISE-LOG-013 ISE-LOG-014 ISE-LOG-015 ISE-PRIV-005 ISE-SW-001 ISE-NET-001 ISE-NET-002'

_isedraf_words() {
    local w
    while IFS= read -r w; do COMPREPLY+=("$w"); done \
        < <(compgen -W "$1" -- "${COMP_WORDS[COMP_CWORD]:-}")
}

_isedraf_paths() {
    local w
    compopt -o filenames 2>/dev/null
    while IFS= read -r w; do COMPREPLY+=("$w"); done \
        < <(compgen "$1" -- "${COMP_WORDS[COMP_CWORD]:-}")
}

_isedraf() {
    local cur prev w form="" i=1 nargs=0
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]:-}"
    prev=""
    [ "$COMP_CWORD" -gt 0 ] && prev="${COMP_WORDS[COMP_CWORD-1]:-}"
    # The command form is read from the words before the cursor; an option that
    # takes a value consumes the next word.
    while [ "$i" -lt "$COMP_CWORD" ]; do
        w="${COMP_WORDS[i]:-}"
        case "$form" in
            "")
                case "$w" in -*) ;; *) form="$w" ;; esac ;;
            baseline)
                case "$w" in -*) ;; *) form="baseline $w" ;; esac ;;
            collector)
                case "$w" in -*) ;; *) form="collector $w" ;; esac ;;
            imported)
                case "$w" in -*) ;; *) form="imported $w" ;; esac ;;
            *)
                case "$form:$w" in
                    "audit:--root"|"evaluate:--snapshot"|"explain:--framework"|"compare:--from"|"compare:--to"|"report:--from-json"|"report:--framework"|"report:--profile"|"identity:--source"|"inventory:--root"|"import:--transferred-by"|"imported report:--framework") i=$((i + 1)) ;;
                    *:-*) ;;
                    *) nargs=$((nargs + 1)) ;;
                esac ;;
        esac
        i=$((i + 1))
    done
    case "$form:$prev" in
        "audit:--root") _isedraf_paths -d; return 0 ;;
        "evaluate:--snapshot") :; return 0 ;;
        "explain:--framework") :; return 0 ;;
        "compare:--from") :; return 0 ;;
        "compare:--to") :; return 0 ;;
        "report:--from-json") _isedraf_paths -f; return 0 ;;
        "report:--framework") :; return 0 ;;
        "report:--profile") _isedraf_paths -f; return 0 ;;
        "identity:--source") _isedraf_paths -f; return 0 ;;
        "inventory:--root") _isedraf_paths -d; return 0 ;;
        "import:--transferred-by") :; return 0 ;;
        "imported report:--framework") :; return 0 ;;
    esac
    case "$form" in
        "")
            case "$cur" in
                -*) _isedraf_words "--help --version" ;;
                *) _isedraf_words "help audit evaluate explain baseline list recording compare verify report identity inventory collector import imported export" ;;
            esac ;;
        baseline)
            _isedraf_words "approve --help" ;;
        collector)
            _isedraf_words "generate --help" ;;
        imported)
            _isedraf_words "list evaluate report --help" ;;
        "help")
            case "$cur" in
                -*) _isedraf_words "--help --all" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then _isedraf_words "help audit evaluate explain baseline list recording compare verify report identity inventory collector import imported export"; fi ;;
            esac ;;
        "audit")
            case "$cur" in
                -*) _isedraf_words "--help --root --quiet --progress" ;;
                *) _isedraf_words "--help --root --quiet --progress" ;;
            esac ;;
        "evaluate")
            case "$cur" in
                -*) _isedraf_words "--help --snapshot --quiet --progress" ;;
                *) _isedraf_words "--help --snapshot --quiet --progress" ;;
            esac ;;
        "explain")
            case "$cur" in
                -*) _isedraf_words "--help --framework --frameworks" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then _isedraf_words "$_isedraf_criteria"; fi ;;
            esac ;;
        "baseline approve")
            case "$cur" in
                -*) _isedraf_words "--help" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then :; fi ;;
            esac ;;
        "list")
            case "$cur" in
                -*) _isedraf_words "--help --all --history" ;;
                *) _isedraf_words "--help --all --history" ;;
            esac ;;
        "recording")
            case "$cur" in
                -*) _isedraf_words "--help" ;;
                *) _isedraf_words "--help" ;;
            esac ;;
        "compare")
            case "$cur" in
                -*) _isedraf_words "--help --from --to" ;;
                *) _isedraf_words "--help --from --to" ;;
            esac ;;
        "verify")
            case "$cur" in
                -*) _isedraf_words "--help" ;;
                *) _isedraf_words "--help" ;;
            esac ;;
        "report")
            case "$cur" in
                -*) _isedraf_words "--help --json --html --csv --xlsx --from-json --framework --profile --save --quiet --progress" ;;
                *) _isedraf_words "--help --json --html --csv --xlsx --from-json --framework --profile --save --quiet --progress" ;;
            esac ;;
        "identity")
            case "$cur" in
                -*) _isedraf_words "--help --source" ;;
                *) _isedraf_words "--help --source" ;;
            esac ;;
        "inventory")
            case "$cur" in
                -*) _isedraf_words "--help --json --root" ;;
                *) _isedraf_words "--help --json --root" ;;
            esac ;;
        "collector generate")
            case "$cur" in
                -*) _isedraf_words "--help --guide" ;;
                *) _isedraf_words "--help --guide" ;;
            esac ;;
        "import")
            case "$cur" in
                -*) _isedraf_words "--help --transferred-by" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then _isedraf_paths -f; fi ;;
            esac ;;
        "imported list")
            case "$cur" in
                -*) _isedraf_words "--help" ;;
                *) _isedraf_words "--help" ;;
            esac ;;
        "imported evaluate")
            case "$cur" in
                -*) _isedraf_words "--help" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then :; fi ;;
            esac ;;
        "imported report")
            case "$cur" in
                -*) _isedraf_words "--help --json --html --csv --xlsx --framework --save" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then :; fi ;;
            esac ;;
        "export")
            case "$cur" in
                -*) _isedraf_words "--help --sanitized --restricted" ;;
                *)
                    if [ "$nargs" -eq 0 ]; then :; fi ;;
            esac ;;
    esac
    return 0
}

complete -F _isedraf isedraf
