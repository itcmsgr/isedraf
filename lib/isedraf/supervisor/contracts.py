# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The fixed operation contracts the supervisor can perform, as constants.
# Implements: D-123, D-135, AUTH-004, AUTH-008, AUTH-014, AUTH-028
#
# Every value here is a constant of the package. Nothing is read from configuration, the
# environment or the caller. scripts/ci/check_privileged_operations.py requires each
# contract to equal its entry in scripts/ci/privileged_operations.json field for field,
# status included, so the code and the registry cannot drift apart.
#
# A contract is ENABLED only when its status is IMPLEMENTED. The supervisor refuses every
# other identifier, including one that has a contract and a performer here but is still
# PLANNED in the registry.
#
# PROBE_CONTRACTS (D-135, AUTH-028) are held to the registry in the same way and are never
# performed by the supervisor: it has no entry for them in CONTRACTS and no authority for them.
# The launcher's audit-control probe unit runs them, and only those that are IMPLEMENTED.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Fixed operation contracts: constants, mirrored by the registry gate."""

IMPLEMENTED = "IMPLEMENTED"
PLANNED = "PLANNED"             # registered, not admitted: refused, and never requested

# Every target is joined under HOST_ROOT. It is "/" and no runtime path changes it; the
# tests replace the module constant to read fixtures.
HOST_ROOT = "/"
# A fixed executable must be a regular file owned by this uid and writable by no one else.
EXECUTABLE_OWNER_UID = 0

# AUTH-014 CLEAN_FIXED: the EXEC-011 environment and nothing else.
EXEC_ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
EXEC_CWD = "/"

PERFORM_READ_REGULAR_FILE = "read_regular_file"
PERFORM_READ_FIXED_TREE = "read_fixed_tree"
PERFORM_READ_FIXED_DIRECTORY = "read_fixed_directory"
PERFORM_FIXED_EXECUTABLE = "fixed_executable"
PERFORM_READ_LOG_WINDOW = "read_log_window"

# The registry fields a code contract must equal (check_privileged_operations.py).
MIRRORED = ("status", "targets", "fixed_executable", "fixed_argv", "output_bound_bytes",
            "timeout_seconds", "env_policy", "cwd_policy", "stdin_policy",
            "exit_status_policy")

CONTRACTS = {
    "read_shadow_v1": {
        "performer": PERFORM_READ_REGULAR_FILE,
        "status": IMPLEMENTED,
        "targets": ["/etc/shadow"],
        "fixed_executable": None,
        "fixed_argv": [],
        "output_bound_bytes": 1048576,
        "timeout_seconds": 10,
        "env_policy": "NOT_APPLICABLE",
        "cwd_policy": "NOT_APPLICABLE",
        "stdin_policy": "NOT_APPLICABLE",
        "exit_status_policy": "NOT_APPLICABLE",
    },
    # AUTH-029: the fixed surface, as constants of the package. The registry's targets say
    # the same in words; root_file and directory are the only paths the performer joins.
    "read_sudoers_graph_v1": {
        "performer": PERFORM_READ_FIXED_TREE,
        "status": IMPLEMENTED,
        "targets": ["/etc/sudoers", "the listing of /etc/sudoers.d",
                    "each non-symlink regular directory entry directly enumerated in "
                    "/etc/sudoers.d"],
        "root_file": "/etc/sudoers",
        "directory": "/etc/sudoers.d",
        "member_bound_bytes": 1048576,
        "max_entries": 1024,
        "fixed_executable": None,
        "fixed_argv": [],
        "output_bound_bytes": 4194304,
        "timeout_seconds": 10,
        "env_policy": "NOT_APPLICABLE",
        "cwd_policy": "NOT_APPLICABLE",
        "stdin_policy": "NOT_APPLICABLE",
        "exit_status_policy": "NOT_APPLICABLE",
    },
    # AUTH-030: the same fixed-tree acquisition over /etc/ssh. Declared configuration only:
    # no executable, never sshd.
    "read_sshd_declared_config_v1": {
        "performer": PERFORM_READ_FIXED_TREE,
        "status": IMPLEMENTED,
        "targets": ["/etc/ssh/sshd_config", "the listing of /etc/ssh/sshd_config.d",
                    "each non-symlink regular directory entry directly enumerated in "
                    "/etc/ssh/sshd_config.d"],
        "root_file": "/etc/ssh/sshd_config",
        "directory": "/etc/ssh/sshd_config.d",
        "member_bound_bytes": 1048576,
        "max_entries": 1024,
        "fixed_executable": None,
        "fixed_argv": [],
        "output_bound_bytes": 4194304,
        "timeout_seconds": 10,
        "env_policy": "NOT_APPLICABLE",
        "cwd_policy": "NOT_APPLICABLE",
        "stdin_policy": "NOT_APPLICABLE",
        "exit_status_policy": "NOT_APPLICABLE",
    },
    # AUTH-031: the fixed executable and its constant argv, nothing else - no -C, -f or -o,
    # and no input. The global effective configuration only; stdout returned unparsed.
    "resolve_sshd_effective_config_v1": {
        "performer": PERFORM_FIXED_EXECUTABLE,
        "status": IMPLEMENTED,
        "targets": ["the stdout of the fixed executable below: the global effective "
                    "configuration, no -C connection context"],
        "fixed_executable": "/usr/sbin/sshd",
        "fixed_argv": ["-T"],
        "output_bound_bytes": 1048576,
        "timeout_seconds": 30,
        "env_policy": "CLEAN_FIXED",
        "cwd_policy": "ROOT_DIR",
        "stdin_policy": "DEVNULL",
        "exit_status_policy": "ZERO_ONLY_SUCCEEDS",
    },
    # D-135 item 2: the declared audit configuration, exactly this tree. Every name below is
    # opened relative to base_directory, which is itself opened without following a link.
    # names_directory is listed and none of its entries is examined or read.
    "read_audit_declared_config_v1": {
        "performer": PERFORM_READ_FIXED_DIRECTORY,
        "status": IMPLEMENTED,
        "targets": ["/etc/audit/auditd.conf", "/etc/audit/audit.rules",
                    "the listing of /etc/audit/rules.d",
                    "each non-symlink regular directory entry directly enumerated in "
                    "/etc/audit/rules.d",
                    "the names in /etc/audit/plugins.d"],
        "base_directory": "/etc/audit",
        "root_files": ["auditd.conf", "audit.rules"],
        "directory": "rules.d",
        "names_directory": "plugins.d",
        "member_bound_bytes": 1048576,
        "max_entries": 1024,
        "fixed_executable": None,
        "fixed_argv": [],
        "output_bound_bytes": 4194304,
        "timeout_seconds": 10,
        "env_policy": "NOT_APPLICABLE",
        "cwd_policy": "NOT_APPLICABLE",
        "stdin_policy": "NOT_APPLICABLE",
        "exit_status_policy": "NOT_APPLICABLE",
    },
    # D-135 item 2: a bounded window of the local audit log. The directory and the base name are
    # constants; a log location in the daemon's configuration is never used. tail_bound_bytes is
    # for all files together, spent from the newest file backwards; head_bound_bytes is per file.
    "read_audit_log_window_v1": {
        "performer": PERFORM_READ_LOG_WINDOW,
        "status": IMPLEMENTED,
        "targets": ["the listing of /var/log/audit",
                    "bounded head and tail windows of /var/log/audit/audit.log and of each "
                    "non-symlink regular /var/log/audit/audit.log.<n>, at most 64 files"],
        "directory": "/var/log/audit",
        "base_name": "audit.log",
        "max_files": 64,
        "max_entries": 1024,
        "tail_bound_bytes": 8388608,
        "head_bound_bytes": 65536,
        "attempts": 3,
        "fixed_executable": None,
        "fixed_argv": [],
        "output_bound_bytes": 14680064,
        "timeout_seconds": 30,
        "env_policy": "NOT_APPLICABLE",
        "cwd_policy": "NOT_APPLICABLE",
        "stdin_policy": "NOT_APPLICABLE",
        "exit_status_policy": "NOT_APPLICABLE",
    },
}

AUDITCTL = "/usr/sbin/auditctl"
PROBE_CONTRACTS = {
    "read_audit_kernel_status_v1": {
        "status": IMPLEMENTED,
        "targets": ["the stdout of the fixed executable below: the kernel's audit status"],
        "fixed_executable": AUDITCTL,
        "fixed_argv": ["-s"],
        "output_bound_bytes": 65536,
        "timeout_seconds": 10,
        "env_policy": "CLEAN_FIXED",
        "cwd_policy": "ROOT_DIR",
        "stdin_policy": "DEVNULL",
        "exit_status_policy": "ZERO_ONLY_SUCCEEDS",
    },
    "read_audit_kernel_rules_v1": {
        "status": IMPLEMENTED,
        "targets": ["the stdout of the fixed executable below: the audit rules the kernel holds"],
        "fixed_executable": AUDITCTL,
        "fixed_argv": ["-l"],
        "output_bound_bytes": 1048576,
        "timeout_seconds": 10,
        "env_policy": "CLEAN_FIXED",
        "cwd_policy": "ROOT_DIR",
        "stdin_policy": "DEVNULL",
        "exit_status_policy": "ZERO_ONLY_SUCCEEDS",
    },
}


def enabled(operation_id):
    """The contract for an identifier the supervisor may perform, else None."""
    contract = CONTRACTS.get(operation_id)
    if contract is None or contract["status"] != IMPLEMENTED:
        return None
    return contract


def probe_enabled():
    """The probe's admitted identifiers, sorted: the ones the outer entry may start."""
    return tuple(sorted(oid for oid, contract in PROBE_CONTRACTS.items()
                        if contract["status"] == IMPLEMENTED))
