# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The run log: one private file per run, written line by line, never evidence.
# Implements: D-141, D-137, STORE-001, STORE-025, SCOPE-062
#
# <store>/logs/RUNLOG-<UTC time>-<16 hex>.jsonl, one JSON object a line. The lines are built by
# progress.record from a closed vocabulary; this module only places bytes. Each line is one write
# to the file, so what was said before a kill is there after it.
#
# D-141 opens it in parts. A (logs/), B (the newest KEEP are kept) and D (the log of a root run in the
# system store, written by the outer entry alone) are open; Full Audits on the four platforms of
# AUTH-019 showed D on 2026-12-23. In a class that is not admitted no directory and no file is made.
# An IMPORTED store never has one: no run is followed there.
#
# D-137: the store and logs/ are opened with O_DIRECTORY and O_NOFOLLOW and checked on that
# descriptor (owner, mode exactly 0700, no ACL); a directory that fails is refused, never repaired;
# the file is made exclusively in the checked directory and only what this run made gets a mode.
#
# The log is outside the snapshot, the ledger and every hash. A failure to make or write it is
# reported once by progress and changes neither the run's result nor its exit code.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged; also the root route's outer entry"
# meta:mutates="state-root only (logs/, in the admitted classes)"
# meta:binaries=""
# =============================================================================
"""The run log file (not evidence)."""
import errno
import os
import re
import secrets
import stat

from isedraf import ids, stateroot

# Owner gates (D-141). Each entry is a stateroot class; SYSTEM_PRODUCTION is part D.
ADMITTED_CLASSES = (stateroot.DEV, stateroot.USER_PRODUCTION, stateroot.SYSTEM_PRODUCTION)
DELETION_ADMITTED = True

DIRECTORY = "logs"
NAME = re.compile(r"\ARUNLOG-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}\.jsonl\Z")
MAX_BYTES = 256 * 1024          # one log; a 15 minute Full Audit writes far less
RESERVE = 1024                  # kept for the last lines
KEEP = 20                       # logs kept in one store, the new one included
_OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    """The place is not what it must be. Nothing was changed. `token` is a fixed name."""

    def __init__(self, token):
        super(Refused, self).__init__(token)
        self.token = token


def _errno_token(exc):
    return errno.errorcode.get(exc.errno, "OSERROR")


def admitted(state_root_class):
    return state_root_class in ADMITTED_CLASSES


def _checked(fd, uid, gid=None):
    """fd when it is `uid`'s own 0700 directory (of group `gid`, where one is required) without
    an ACL; else closed and Refused."""
    try:
        st = os.fstat(fd)
        if gid is not None and st.st_gid != gid:
            raise Refused("LOG_DIRECTORY_UNSAFE")
        if st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
            raise Refused("LOG_DIRECTORY_UNSAFE")
        try:
            names = os.listxattr(fd)
        except OSError as exc:
            if exc.errno not in (errno.ENOTSUP, errno.ENOSYS):
                raise Refused(_errno_token(exc))
            names = []                      # no extended attributes, so no ACL
        if any(name.startswith("system.posix_acl_") for name in names):
            raise Refused("LOG_DIRECTORY_HAS_ACL")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_directory(root, uid, make, gid=None):
    try:
        parent = _checked(os.open(root, _OPEN_DIRECTORY), uid, gid)
        try:
            made = False
            if make:
                try:
                    os.mkdir(DIRECTORY, 0o700, dir_fd=parent)
                    made = True
                except FileExistsError:
                    pass
            fd = os.open(DIRECTORY, _OPEN_DIRECTORY, dir_fd=parent)
            if made:
                os.fchmod(fd, 0o700)        # made by this run; the umask cannot matter
            return _checked(fd, uid, gid)
        finally:
            os.close(parent)
    except OSError as exc:
        raise Refused(_errno_token(exc))


class RunLog(object):
    """One open log. write() says False once, with `failure`, when the file cannot take a line."""

    def __init__(self, fd, path):
        self.fd, self.path = fd, path
        self.size, self.limited, self.failure = 0, False, None

    def fits(self, line):
        return self.size + len(line) <= MAX_BYTES - RESERVE

    def write(self, line):
        if self.fd is None or self.size + len(line) > MAX_BYTES:
            return True                     # closed, or at the bound: nothing is written
        try:
            written = os.write(self.fd, line)
        except OSError as exc:
            self.failure = _errno_token(exc)
            return False
        self.size += written
        if written != len(line):
            self.failure = "SHORT_WRITE"
            return False
        return True

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            try:
                os.close(fd)
            except OSError:
                pass


def create(root, uid, gid=None):
    """A new log in `root`/logs, or Refused. The caller has asked admitted() first."""
    previous = os.umask(0o077)
    try:
        directory = _open_directory(root, uid, make=True, gid=gid)
    finally:
        os.umask(previous)
    try:
        name = "RUNLOG-%s-%s.jsonl" % (ids.now_utc().replace("-", "").replace(":", ""),
                                       secrets.token_hex(8))
        try:
            fd = os.open(name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
            os.fchmod(fd, 0o600)
        except OSError as exc:
            raise Refused(_errno_token(exc))
        if DELETION_ADMITTED:
            _prune(directory, uid, name)
        return RunLog(fd, os.path.join(root, DIRECTORY, name))
    finally:
        os.close(directory)


def _own_logs(directory, uid):
    """The names of the logs in an opened logs/, oldest first: files this module's name fits,
    regular, with one link and owned by `uid`. Anything else is not ours. Within one second
    the order is that of the last write."""
    found = []
    for name in os.listdir(directory):
        if not NAME.match(name):
            continue
        try:
            st = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_uid == uid and st.st_nlink == 1:
            found.append((name[:len("RUNLOG-YYYYMMDDTHHMMSSZ")], st.st_mtime_ns, name))
    return [name for _second, _written, name in sorted(found)]


def _prune(directory, uid, new):
    """Remove the oldest logs beyond KEEP. Only names _own_logs gives; never anything else, and
    never `new`, the log just made: after a clock that was set back its name is the oldest."""
    try:
        older = [name for name in _own_logs(directory, uid) if name != new]
    except OSError:
        return
    for name in older[:-(KEEP - 1)]:
        try:
            os.unlink(name, dir_fd=directory)
        except OSError:
            pass                            # it stays, and the others are still removed


def latest(root, uid):
    """The path of the newest log, or None. Makes nothing."""
    try:
        directory = _open_directory(root, uid, make=False)
    except Refused:
        return None
    try:
        names = _own_logs(directory, uid)
    except OSError:
        names = []
    finally:
        os.close(directory)
    return os.path.join(root, DIRECTORY, names[-1]) if names else None


def user_opener():
    """progress.Run's opener on the user route: the invoking user's own store, once it exists."""
    try:
        root, state_root_class = stateroot.resolve()
    except (stateroot.PrivilegeRefused, stateroot.StateRootError):
        return None                         # the command itself refuses and says why
    if not admitted(state_root_class) or not os.path.lexists(root):
        return None
    return create(root, os.geteuid())


def system_opener():
    """The same for the root route's outer entry and the system store."""
    if not admitted(stateroot.SYSTEM_PRODUCTION) or not os.path.lexists(stateroot.PRODUCTION_ROOT):
        return None                         # never creates the store; the unit refuses with 67
    return create(stateroot.PRODUCTION_ROOT, 0, 0)
