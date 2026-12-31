# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The one list of what an offline collection reads and asks.
# Implements: D-136, D-137, D-115
#
# Every path and every argv below is the constant the native collector itself uses, imported from
# its module: there is no second list. An item adds what a host without ISEDRAF needs to know: its
# bounds, who can usually read it, and the reduction made on that host before anything is
# written, so that a bundle never holds what a direct snapshot may not keep.
#
# What a shell cannot reduce safely, or what is only true on the live host, is not an item; it is
# in LEFT_OUT with its reason, and the guide prints that list.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""The offline item register: definitions, bounds, reductions."""
import hashlib

from .. import canonical, coverage, hostio, identity
from ..accounts import acquire as accounts
from ..auditsys import acquire as auditsys, journal
from ..hostname import model as hostname
from ..inventory import collectors as inventory
from ..loginpolicy import acquire as loginpolicy
from ..mounts import acquire as mounts
from ..nss import model as nss
from ..pam import acquire as pam
from ..ssh import acquire as ssh
from ..sudo import acquire as sudo
from ..timesync import acquire as timesync

REGISTER_VERSION = 1

# --- what one item is ----------------------------------------------------------------------
FILE = "FILE"                       # the content of one file, reduced
DIRECTORY = "DIRECTORY"             # the names in one directory, and the content of some
PRESENCE = "PRESENCE"               # whether a path exists, and its metadata; never content
LINK = "LINK"                       # the text of one symbolic link, reduced
COMMAND = "COMMAND"                 # the output of one fixed command
TOOL = "TOOL"                       # whether a program is installed; it is not run
KINDS = (FILE, DIRECTORY, PRESENCE, LINK, COMMAND, TOOL)

# --- who can usually read it ---------------------------------------------------------------
ANY_USER = "ANY_USER"
ROOT_USUALLY = "ROOT_USUALLY"

# --- reductions made on the collected host (script.py implements each one) -------------------
NONE = "none"                       # kept as it is: the native section keeps or digests it
HOST_ID = "host_id"                 # the machine identity becomes its derived identifier
# The next seven are the configuration formats (reduction.py): a line that is only a comment is
# emptied, line numbers are kept, and the value of an option that carries a credential is
# replaced by a fixed marker. They differ in the comment characters and in whether a line joins
# the next one, as the native parser of each format reads it.
COMMENTS = "comments"               # '#'
INI = "ini"                         # '#' and ';'
CHRONY = "chrony"                   # '#', '!', ';' and '%'
PAM = "pam"                         # '#', lines join
SUDOERS = "sudoers"                 # '#', lines join; #include forms and #UID entries stay
FSTAB = "fstab"                     # '#', and the options of a mount
MOUNT_TABLE = "mount_table"         # the options of a mount; the kernel writes no comment
PASSWD, GROUP, SHADOW = "passwd", "group", "shadow"    # the password field becomes its state
OS_RELEASE = "os_release"           # only the four fields the inventory records
OWN_HOST = "own_host"               # only the lines of /etc/hosts that name this host
NAMESERVERS = "nameservers"         # only the nameserver lines
CPUINFO = "cpuinfo"                 # only the recorded keys; serial numbers dropped
LINK_LAYER = "link_layer"           # hardware addresses emptied
REDUCTIONS = (NONE, HOST_ID, COMMENTS, INI, CHRONY, PAM, SUDOERS, FSTAB, MOUNT_TABLE, PASSWD,
              GROUP, SHADOW, OS_RELEASE, OWN_HOST, NAMESERVERS, CPUINFO, LINK_LAYER)

LIMIT = hostio.OUTPUT_LIMIT
SMALL = 65536
MAX_ENTRIES = 1024
TIMEOUT = hostio.DEFAULT_TIMEOUT
TOTAL_LIMIT = 24 * 1024 * 1024      # every kept byte of one collection together

# Drop-in places a distribution's own chrony configuration names. The native collector reads
# whatever the configuration names; a place not listed here is then unresolved, never empty.
CHRONY_DROPINS = ("etc/chrony/conf.d", "etc/chrony/sources.d", "run/chrony-dhcp")
# The one file outside sshd_config.d that a distribution's own sshd configuration includes.
SSHD_KNOWN_INCLUDES = ("etc/crypto-policies/back-ends/opensshserver.config",)

# Where a symbolic link may lead and still be read. Any other link is recorded, not followed.
FOLLOW_ANY = ("",)
FOLLOW_AUTH = ("etc/authselect/", "etc/pam.d/")
FOLLOW_CRYPTO = ("usr/share/crypto-policies/", "etc/crypto-policies/")
# A systemd file that is a link to /dev/null is switched off ("masked"): that is its whole
# content, so the link is recorded as MASKED and nothing is read. No other link is followed.
MASK = ("dev/null",)


def _item(item_id, sections, kind, operation, access=ANY_USER, reduction=NONE, path=None,
          argv=None, max_bytes=LIMIT, follow=(), include=(), exclude=(), max_entries=None,
          answer=None):
    return {"item_id": item_id, "sections": list(sections), "kind": kind,
            "operation": operation, "required_access": access, "reduction": reduction,
            "path": path, "argv": None if argv is None else list(argv),
            "max_bytes": max_bytes, "timeout_seconds": TIMEOUT, "follow": list(follow),
            "include": list(include), "exclude": list(exclude), "max_entries": max_entries,
            "answer": None if answer is None else list(answer)}


def _file(item_id, sections, path, reduction=NONE, **kw):
    return _item(item_id, sections, FILE, kw.pop("operation", coverage.OP_FILE_READ),
                 path=path, reduction=reduction, **kw)


def _directory(item_id, sections, path, reduction=COMMENTS, include=("*.conf",), **kw):
    return _item(item_id, sections, DIRECTORY, coverage.OP_DIRECTORY_LIST, path=path,
                 reduction=reduction, include=include, max_entries=MAX_ENTRIES, **kw)


def _presence(item_id, sections, path):
    return _item(item_id, sections, PRESENCE, coverage.OP_FILE_METADATA, path=path, max_bytes=0)


def _command(item_id, sections, argv, reduction=NONE, operation=coverage.OP_COMMAND,
             answer=None):
    """`answer` is (exit status, text): a status other than 0 that is the program's normal
    answer when it prints exactly this."""
    return _item(item_id, sections, COMMAND, operation, argv=argv, reduction=reduction,
                 answer=answer)


def _tool(item_id, sections, name):
    return _item(item_id, sections, TOOL, coverage.OP_FILE_METADATA, argv=(name,), max_bytes=0)


_LOGIN = dict((family, (main, fragments)) for family, main, fragments in loginpolicy.LAYOUT)
_LOGIN_MODEL = loginpolicy.model
_KERNEL = coverage.OP_KERNEL_INTERFACE

ITEMS = (
    # The first two items come first: every later item carries the derived host identifier, and
    # the hosts reduction needs the host's name.
    _file("OFF-IDENTITY-001", ("host_identity",), identity.SOURCE_PATH.lstrip("/"), HOST_ID,
          max_bytes=identity.READ_BOUND),
    _file("OFF-INVENTORY-001", ("inventory", "hostname"), inventory.HOSTNAME,
          operation=_KERNEL, max_bytes=SMALL),
    _file("OFF-INVENTORY-002", ("inventory",), inventory.HOSTS, OWN_HOST),
    _file("OFF-INVENTORY-003", ("inventory", "pam"), inventory.OS_RELEASE[0], OS_RELEASE,
          max_bytes=SMALL, follow=FOLLOW_ANY),
    _file("OFF-INVENTORY-004", ("inventory", "pam"), inventory.OS_RELEASE[1], OS_RELEASE,
          max_bytes=SMALL, follow=FOLLOW_ANY),
    _file("OFF-INVENTORY-005", ("inventory",), inventory.INIT_COMM, operation=_KERNEL,
          max_bytes=SMALL),
    _command("OFF-INVENTORY-006", ("inventory",), ("uname", "-r")),
    _command("OFF-INVENTORY-007", ("inventory",), ("uname", "-m")),
    # On a machine that is not virtual it prints "none" and exits 1 (systemd-detect-virt(1)).
    _command("OFF-INVENTORY-008", ("inventory",), inventory.VIRTUALIZATION_QUERY,
             answer=(1, "none")),
    _file("OFF-INVENTORY-009", ("inventory",), inventory.HYPERVISOR_TYPE, operation=_KERNEL,
          max_bytes=SMALL),
    _file("OFF-INVENTORY-010", ("inventory",),
          "%s/%s" % (inventory.DMI_DIRECTORY, inventory.DMI_FIELDS[0]), operation=_KERNEL,
          max_bytes=SMALL, follow=FOLLOW_ANY),
    _file("OFF-INVENTORY-011", ("inventory",),
          "%s/%s" % (inventory.DMI_DIRECTORY, inventory.DMI_FIELDS[1]), operation=_KERNEL,
          max_bytes=SMALL, follow=FOLLOW_ANY),
    _file("OFF-INVENTORY-012", ("inventory",), inventory.CPUINFO, CPUINFO, operation=_KERNEL),
    _file("OFF-INVENTORY-013", ("inventory",), inventory.MEMINFO, operation=_KERNEL),
    _file("OFF-INVENTORY-014", ("inventory",), inventory.MOUNTS, MOUNT_TABLE,
          operation=_KERNEL),
    _command("OFF-INVENTORY-015", ("inventory",), inventory.ADDRESS_QUERY, LINK_LAYER),
    _command("OFF-INVENTORY-016", ("inventory",), inventory.ROUTE_QUERY),
    _command("OFF-INVENTORY-017", ("inventory",), inventory.ROUTE6_QUERY),
    _file("OFF-INVENTORY-018", ("inventory",), inventory.RESOLV_CONF, NAMESERVERS,
          follow=FOLLOW_ANY),
    _file("OFF-INVENTORY-019", ("inventory",), inventory.RESOLV_UPSTREAM, NAMESERVERS),
    _item("OFF-INVENTORY-020", ("inventory",), LINK, coverage.OP_FILE_METADATA,
          path=inventory.LOCALTIME, max_bytes=256),
    _file("OFF-INVENTORY-021", ("inventory",), inventory.TIMEZONE, max_bytes=SMALL),
    _file("OFF-INVENTORY-022", ("inventory", "time"), inventory.UPTIME, operation=_KERNEL,
          max_bytes=SMALL),
    _file("OFF-NSS-001", ("nss", "accounts"), nss.SOURCE, COMMENTS, follow=FOLLOW_AUTH),
    _file("OFF-HOSTNAME-001", ("hostname",), hostname.DECLARED_SOURCE, COMMENTS,
          max_bytes=SMALL),
    _file("OFF-ACCOUNTS-001", ("accounts",), accounts.PASSWD, PASSWD),
    _file("OFF-ACCOUNTS-002", ("accounts",), accounts.GROUP, GROUP),
    _file("OFF-ACCOUNTS-003", ("accounts",), accounts.SHADOW, SHADOW, access=ROOT_USUALLY),
    _file("OFF-SUDO-001", ("sudo",), sudo.SUDOERS, SUDOERS, access=ROOT_USUALLY),
    _directory("OFF-SUDO-002", ("sudo",), sudo.SURFACE_DIRECTORY.lstrip("/"), SUDOERS,
               include=("*",), exclude=("*.*", "*~"), access=ROOT_USUALLY),
    _file("OFF-SSH-001", ("ssh",), ssh.SSHD_CONFIG, COMMENTS, access=ROOT_USUALLY),
    _directory("OFF-SSH-002", ("ssh",), ssh.SURFACE_DIRECTORY.lstrip("/"),
               access=ROOT_USUALLY),
    _file("OFF-SSH-003", ("ssh",), SSHD_KNOWN_INCLUDES[0], COMMENTS, follow=FOLLOW_CRYPTO),
    _directory("OFF-PAM-001", ("pam",), pam.PAM_D, PAM, include=("*",), follow=FOLLOW_AUTH),
    _file("OFF-LOGINPOLICY-001", ("loginpolicy",), _LOGIN[_LOGIN_MODEL.LOGIN_DEFS][0], COMMENTS),
    _file("OFF-LOGINPOLICY-002", ("loginpolicy",), _LOGIN[_LOGIN_MODEL.PWQUALITY][0], COMMENTS),
    _directory("OFF-LOGINPOLICY-003", ("loginpolicy",), _LOGIN[_LOGIN_MODEL.PWQUALITY][1]),
    _file("OFF-LOGINPOLICY-004", ("loginpolicy",), _LOGIN[_LOGIN_MODEL.FAILLOCK][0], COMMENTS),
    _file("OFF-LOGINPOLICY-005", ("loginpolicy",), _LOGIN[_LOGIN_MODEL.LIMITS][0], COMMENTS),
    _directory("OFF-LOGINPOLICY-006", ("loginpolicy",), _LOGIN[_LOGIN_MODEL.LIMITS][1]),
    _file("OFF-MOUNTS-001", ("mounts",), mounts.FSTAB.lstrip("/"), FSTAB),
    _file("OFF-MOUNTS-002", ("mounts",), mounts.MOUNTINFO.lstrip("/"), MOUNT_TABLE,
          operation=_KERNEL),
    _file("OFF-TIME-001", ("time",), timesync.CHRONY_CONFIGS[0], CHRONY, max_bytes=SMALL),
    _file("OFF-TIME-002", ("time",), timesync.CHRONY_CONFIGS[1], CHRONY, max_bytes=SMALL),
    _directory("OFF-TIME-003", ("time",), CHRONY_DROPINS[0], CHRONY, max_bytes=SMALL),
    _directory("OFF-TIME-004", ("time",), CHRONY_DROPINS[1], CHRONY, include=("*.sources",),
               max_bytes=SMALL),
    _directory("OFF-TIME-005", ("time",), CHRONY_DROPINS[2], CHRONY, include=("*.sources",),
               max_bytes=SMALL),
    _file("OFF-TIME-006", ("time",), timesync.TIMESYNCD_CONFIG, INI, max_bytes=SMALL),
    _directory("OFF-TIME-007", ("time",), timesync.TIMESYNCD_DROPINS[0], INI, max_bytes=SMALL),
    _directory("OFF-TIME-008", ("time",), timesync.TIMESYNCD_DROPINS[1], INI, max_bytes=SMALL),
    _directory("OFF-TIME-009", ("time",), timesync.TIMESYNCD_DROPINS[2], INI, max_bytes=SMALL),
    _presence("OFF-TIME-010", ("time",), timesync.CHRONY_RUNTIME),
    _presence("OFF-TIME-011", ("time", "inventory"), timesync.TIMESYNCD_RUNTIME),
    _presence("OFF-TIME-012", ("time",), timesync.FLAG_FILE),
    _command("OFF-TIME-013", ("time", "inventory"), timesync.TRACKING_QUERY),
    _command("OFF-TIME-014", ("time",), timesync.SOURCES_QUERY),
    _command("OFF-TIME-015", ("time", "inventory"), timesync.SHOW_QUERY),
    _command("OFF-TIME-016", ("time",), timesync.STATUS_QUERY),
    _tool("OFF-TIME-017", ("time", "inventory"), timesync.OTHER_TOOLS[0]),
    _tool("OFF-TIME-018", ("time",), timesync.OTHER_TOOLS[1]),
    _directory("OFF-AUDITSYS-001", ("auditsys",), auditsys.AUDIT_DIR, NONE, include=(),
               access=ROOT_USUALLY),
    _file("OFF-AUDITSYS-002", ("auditsys",), auditsys.DAEMON_CONF, access=ROOT_USUALLY),
    _file("OFF-AUDITSYS-003", ("auditsys",), auditsys.COMPOSITE, access=ROOT_USUALLY),
    _directory("OFF-AUDITSYS-004", ("auditsys",), auditsys.RULES_DIR, NONE,
               include=("*.rules",), access=ROOT_USUALLY),
    _directory("OFF-AUDITSYS-005", ("auditsys",), auditsys.PLUGINS_DIR, NONE, include=(),
               access=ROOT_USUALLY),
) + tuple(
    _presence("OFF-AUDITSYS-%03d" % number, ("auditsys",), path)
    for number, path in enumerate(auditsys.EXECUTABLES, start=6)
) + (
    _command("OFF-AUDITSYS-012", ("auditsys",), auditsys.SERVICE_QUERY,
             operation=coverage.OP_SERVICE_QUERY),
) + tuple(
    item
    for number, directory in enumerate(journal.DIRECTORIES)
    for item in (
        _file("OFF-AUDITSYS-%03d" % (13 + 2 * number), ("auditsys",),
              "%s/%s" % (directory, journal.MAIN), INI, follow=MASK),
        _directory("OFF-AUDITSYS-%03d" % (14 + 2 * number), ("auditsys",),
                   "%s/%s" % (directory, journal.DROP_INS), INI, follow=MASK))
) + (
    _presence("OFF-AUDITSYS-%03d" % (13 + 2 * len(journal.DIRECTORIES)), ("auditsys",),
              journal.PERSISTENT_DIRECTORY),
)

BY_ID = dict((item["item_id"], item) for item in ITEMS)

# (what, why, what the imported run says about it)
LEFT_OUT = (
    ("authorized_keys files of the accounts",
     "which files to read depends on the sshd configuration and on every account's home; that "
     "cannot be decided safely in a shell script", "authorizedkeys: NOT_TESTED"),
    ("the effective sshd configuration (sshd -T)",
     "it runs the SSH daemon's program as root", "ssh: the declared configuration only"),
    ("the audit rules and status in the kernel (auditctl)",
     "it needs the audit-control capability", "auditsys: active level NOT_TESTED"),
    ("audit and system log content", "a log holds other people's data",
     "auditsys: observed level NOT_TESTED"),
    ("the installed packages and their sources (dpkg-query, rpm, the apt and dnf files), and the "
     "DNSSEC setting of the local resolver (resolvectl)",
     "a source address can hold a password, which the shell script cannot remove safely; the rest "
     "follows with it", "inventory: PARTIAL, software NOT_TESTED"),
    ("free space of the mounted filesystems, and the disks under /sys/block",
     "they change from minute to minute and no criterion uses them", "inventory: PARTIAL"),
    ("private keys, and any password hash",
     "only the state of a password field leaves the host: empty, locked, disabled, or which "
     "method", "never collected"),
)

AUTHORIZED_KEYS_REASON = (
    "NOT_COLLECTABLE_OFFLINE: authorized_keys files are not part of an offline collection; "
    "which files apply was not observed, and nothing is concluded about them.")


def register():
    """The whole register as a JSON-ready object."""
    return {"register_version": REGISTER_VERSION, "total_limit": TOTAL_LIMIT,
            "items": [dict(item) for item in ITEMS]}


def register_digest():
    """Plain SHA-256 of the register's canonical bytes; not a framed hash."""
    return "sha256:" + hashlib.sha256(canonical.canonical_bytes(register())).hexdigest()
