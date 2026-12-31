# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The host inventory collectors — platform, machine, compute, storage,
#          network, DNS and time.
# Implements: SCOPE-022, SCOPE-045, REC-005, IDENT-041, AUTH-005, PRIV-021
#
# Capability-driven throughout. There is no `if rhel / elif debian` here and there is not
# meant to be: W1-C measured ten distributions and found the interpreter, not the
# distribution, to be the only boundary. A tool is either present or it is not, and that
# question has the same answer everywhere.
#
# meta:type="collector"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="ip,timedatectl,chronyc,findmnt,resolvectl (all optional, detected)"
# =============================================================================

"""Each collector returns a model.subdomain(); none of them raises."""
import errno
import json
import os
import re

from . import model
from .. import coverage, textbytes
from ..shared import filemeta, text as prose
from ..hostio import (IO_ERROR, NOT_FOUND, PERMISSION_DENIED, TRUNCATED, Outcome,
                      os_path, read_file, read_lines, recorded, resolved, run, uname as host_uname, which)

PROC = "/proc"
SYS = "/sys"

# What this lane reads and asks, each named once. The offline collector's definition list
# (offline/definitions.py, D-136) is built from these names, so the two cannot differ.
HOSTNAME = "proc/sys/kernel/hostname"
HOSTS = "etc/hosts"
OS_RELEASE = ("etc/os-release", "usr/lib/os-release")
INIT_COMM = "proc/1/comm"
DMI_DIRECTORY = "sys/class/dmi/id"
DMI_FIELDS = ("sys_vendor", "product_name")
HYPERVISOR_TYPE = "sys/hypervisor/type"
CPUINFO = "proc/cpuinfo"
MEMINFO = "proc/meminfo"
BLOCK_DEVICES = "sys/block"
MOUNTS = "proc/self/mounts"
RESOLV_CONF = "etc/resolv.conf"
RESOLV_UPSTREAM = "run/systemd/resolve/resolv.conf"
NAME_FILES = ("etc/resolv.conf", "etc/hosts", "etc/nsswitch.conf")
RESOLVED_STUBS = ("127.0.0.53", "127.0.0.54")
RESOLVER_QUERY = ("resolvectl",)
RESOLVED_SETTINGS = ("dnssec", "dnsovertls", "llmnr", "mdns")
SYSTEMD_RESOLVED, LOCAL_RESOLVER, REMOTE_RESOLVER = "SYSTEMD_RESOLVED", "LOCAL", "REMOTE"
LOCALTIME = "etc/localtime"
TIMEZONE = "etc/timezone"
UPTIME = "proc/uptime"
TIMESYNC_DIRECTORY = "run/systemd/timesync"
VIRTUALIZATION_QUERY = ("systemd-detect-virt",)
ADDRESS_QUERY = ("ip", "-json", "addr", "show")
ROUTE_QUERY = ("ip", "-json", "route", "show", "default")
ROUTE6_QUERY = ("ip", "-json", "-6", "route", "show", "default")
CLOCK_QUERY = ("timedatectl", "show")
TRACKING_QUERY = ("chronyc", "-n", "tracking")



class _Reads(object):
    """Every file read of one subdomain, and whether any of them failed to be complete.

    Hardening re-check N4 and N7: once hostio stopped returning silently truncated values,
    each caller read "not ok" as "nothing there" - a truncated os-release fell back to
    another file, a truncated stub resolver dropped the upstream servers, a truncated
    cpuinfo left virtualization unknown - all under COLLECTED. A read that was TRUNCATED
    or failed with an I/O error (a directory, a FIFO) is not evidence of absence, so the
    subdomain becomes PARTIAL and names the sources. A permission refusal (a mode-000 file,
    a MAC denial) is not absence either: an unreadable /etc/hosts was read as "no FQDN"
    under COLLECTED (re-check R4-3), so it counts the same way. Absence (NOT_FOUND) keeps
    its own meaning.
    """

    def __init__(self, root):
        self.root = root
        self.incomplete = []
        self.denied = False

    def _note(self, outcome, path):
        if not outcome.ok and outcome.detail in (TRUNCATED, IO_ERROR, PERMISSION_DENIED,
                                                 coverage.NOT_SUPPORTED):
            rel = "/" + os.path.relpath(path, self.root) if self.root not in ("", "/") else path
            self.incomplete.append("%s (%s)" % (rel, outcome.detail))
            self.denied = self.denied or outcome.detail == PERMISSION_DENIED
        return outcome

    def unmeasured(self, target, exc):
        """IQ-046 (3): a measurement that failed is noted, never skipped silently."""
        denied = exc.errno in (errno.EACCES, errno.EPERM)
        self.incomplete.append("statvfs %s (%s)" % (
            target, PERMISSION_DENIED if denied else IO_ERROR))
        self.denied = self.denied or denied

    def not_proven(self, target):
        """IQ-055: a mount whose sandbox path is not shown to be the host filesystem is not
        measured, and that is recorded rather than passed over."""
        self.incomplete.append("statvfs %s (FILESYSTEM_IDENTITY_NOT_PROVEN)" % target)

    def not_offline(self, what):
        """D-136: a measurement the offline collection does not make. Recorded, never taken
        from the machine that imports the evidence."""
        self.incomplete.append("%s (NOT_COLLECTED_OFFLINE)" % what)

    def file(self, path):
        return self._note(read_file(path), path)

    def lines(self, path):
        return self._note(read_lines(path), path)

    def subdomain(self, status, data, **kw):
        if self.incomplete:
            note = ("SOURCE_INCOMPLETE: %s could not be read as complete evidence"
                    % ", ".join(self.incomplete))
            reason = kw.get("reason")
            kw["reason"] = prose.join([reason, note])
            if status == model.COLLECTED:
                status = model.PARTIAL
        if self.denied and kw.get("access_outcome") is None:
            # IQ-046 (3): a refusal this subdomain observed is attributed to privilege, not
            # guessed as an I/O error by the coverage builder.
            kw["access_outcome"] = coverage.PERMISSION_DENIED
        return model.subdomain(status, data, **kw)

def _live(root):
    """True when we are inspecting the running system rather than a fixture root.

    A fixture root describes a FILESYSTEM. Running host commands against it mixes two
    different machines into one result: the CI runner reported its own timezone over a
    fixture's, and the test only passed locally because the two happened to match.
    Imported evidence (D-136) holds the recorded answers of these commands, so they are asked
    of the record; nothing runs here.
    """
    return root in ("/", "") or recorded() is not None


def _osrelease(root="/", reads=None):
    for candidate in OS_RELEASE:
        path = os.path.join(root, candidate)
        outcome = reads.file(path) if reads is not None else read_file(path)
        if not outcome.ok and outcome.detail != NOT_FOUND:
            # /etc/os-release exists and could not be read: reporting the fallback file
            # as the active one would describe a different file (re-check N4).
            return None, None
        if outcome.ok:
            values = {}
            for line in textbytes.lines(outcome.value):
                if "=" not in line or line.startswith("#"):
                    continue
                key, _, value = line.partition("=")
                values[key.strip().lower()] = value.strip().strip('"').strip("'")
            return values, outcome.source
    return None, None


# --- host naming -------------------------------------------------------------------------
def collect_host(root="/"):
    """Hostname from the kernel; FQDN only if it can be established LOCALLY.

    No resolver is consulted. A network lookup would make the inventory depend on DNS
    being up, and would let a DNS answer decide what this host is called.
    """
    reads = _Reads(root)
    outcome = reads.file(os.path.join(root, HOSTNAME))
    if not outcome.ok:
        return reads.subdomain(model.ERROR, {}, method="/proc/sys/kernel/hostname",
                               access_outcome=_acquisition(outcome,
                                                           coverage.OP_FILE_READ)[0],
                               operation=coverage.OP_FILE_READ,
                               reason=outcome.reason)
    hostname = outcome.value.strip()
    fqdn, source, status, reason = None, None, model.COLLECTED, None
    if "." in hostname:
        fqdn, source = hostname, "kernel hostname"
    else:
        hosts = reads.lines(os.path.join(root, HOSTS))
        if not hosts.ok and hosts.detail == TRUNCATED:
            # Truncated input is never complete evidence: "no FQDN found" would be a
            # claim about a file that was not read (hardening red team F7).
            status = model.PARTIAL
            reason = ("SOURCE_TRUNCATED: /etc/hosts is larger than the read bound; the "
                      "FQDN was not determined")
            source = "SOURCE_TRUNCATED"
        if hosts.ok:
            for line in hosts.value:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                names = line.split()[1:]
                if hostname in names:
                    for name in names:
                        if "." in name and name.split(".")[0] == hostname:
                            fqdn, source = name, "/etc/hosts"
                            break
                if fqdn:
                    break
    if fqdn is None and source is None:
        # Stated, never fabricated: <hostname>.<some domain> would be an invention.
        #
        # And NOT a partial collection. Most standalone, lab and edge Linux hosts have no
        # locally resolvable FQDN; that is their normal state, not a failure to observe
        # one. Marking it PARTIAL would put almost every such host into an incomplete
        # report while CPU, memory, storage, network, DNS, time and identity were all
        # collected in full - which is how a status stops meaning anything.
        #
        # The absence is still reported, explicitly, in fqdn_source. Presence encodes
        # presence (NORM-040); it is not hidden, it is simply not a defect.
        source = "NOT_AVAILABLE_LOCALLY"
    return reads.subdomain(status, {"hostname": hostname, "fqdn": fqdn,
                                    "fqdn_source": source},
                           method="/proc/sys/kernel/hostname + /etc/hosts", reason=reason)


# --- platform ----------------------------------------------------------------------------
def collect_platform(root="/"):
    reads = _Reads(root)
    values, source = _osrelease(root, reads)
    uname = host_uname()
    init = reads.file(os.path.join(root, INIT_COMM))
    data = {
        "id": (values or {}).get("id"),
        "version_id": (values or {}).get("version_id"),
        "pretty_name": (values or {}).get("pretty_name"),
        "family": (values or {}).get("id_like"),
        "kernel_release": uname.release,
        "architecture": uname.machine,
        "init_system": init.value.strip() if init.ok else None,
    }
    status = model.COLLECTED if values else model.PARTIAL
    return reads.subdomain(status, data, method="%s + uname(2) + /proc/1/comm"
                           % (source or "os-release absent"),
                           reason=None if values
                           else "SOURCE_ABSENT: neither /etc/os-release nor "
                                "/usr/lib/os-release is readable")


# --- machine / virtualization -------------------------------------------------------------
def collect_machine(root="/"):
    """Deliberately excludes the DMI system UUID and every hardware serial."""
    reads = _Reads(root)
    def dmi(name):
        outcome = reads.file(os.path.join(root, DMI_DIRECTORY, name))
        return outcome.value.strip() if outcome.ok and outcome.value.strip() else None

    hypervisor = None
    detect = run(list(VIRTUALIZATION_QUERY)) if _live(root) else Outcome(ok=False)
    if detect.ok:
        hypervisor = detect.value.strip()
    else:
        hv = reads.file(os.path.join(root, HYPERVISOR_TYPE))
        if hv.ok:
            hypervisor = hv.value.strip()
    if hypervisor in ("none", ""):
        hypervisor = None

    virtualized = None
    if hypervisor:
        virtualized = True
    else:
        cpuinfo = reads.file(os.path.join(root, CPUINFO))
        if cpuinfo.ok:
            virtualized = bool(re.search(r"^flags\s*:.*\bhypervisor\b", cpuinfo.value,
                                         re.M))
    vendor, product = [dmi(field) for field in DMI_FIELDS]
    data = {"virtualized": virtualized, "hypervisor": hypervisor,
            "vendor": vendor, "product": product}

    # Status is decided PER SOURCE, not by counting non-null values across the whole
    # subdomain. The previous rule was `len(known) >= 2` over all four fields, and
    # `virtualized` and `hypervisor` counted toward it - so on any virtualized host
    # without SMBIOS (a cloud image, a container, a minimal VM) DMI could be entirely
    # absent and the subdomain still reported COLLECTED, with vendor and product null
    # and no reason, because a reason is only attached to PARTIAL.
    #
    # That is an incomplete collection reported as complete, which is the one thing an
    # evidence engine cannot be wrong about. The Raspberry Pi case was handled correctly
    # by accident: no DMI AND no hypervisor happened to fall below the threshold.
    # BOTH identity fields, not either. One present and one absent is still an
    # incomplete collection, and reporting COLLECTED with a null field is the same
    # defect one size smaller.
    missing = [n for n, v in (("vendor", vendor), ("product", product)) if v is None]
    if not missing:
        status, reason = model.COLLECTED, None
    else:
        status = model.PARTIAL
        reason = ("SOURCE_ABSENT: /sys/class/dmi/id exposes no %s on this platform, so "
                  "machine identity is incomplete. Common on ARM single-board computers "
                  "and on virtualized or containerized hosts without SMBIOS. "
                  "Virtualization detection is reported separately and does not "
                  "establish machine identity." % " or ".join(missing))
    return reads.subdomain(
        status, data,
        method="systemd-detect-virt | /sys/hypervisor + /sys/class/dmi/id",
        reason=reason)


# --- compute and memory --------------------------------------------------------------------
def collect_compute(root="/"):
    reads = _Reads(root)
    outcome = reads.file(os.path.join(root, CPUINFO))
    if not outcome.ok:
        return reads.subdomain(model.ERROR, {}, method="/proc/cpuinfo",
                               access_outcome=_acquisition(outcome,
                                                           coverage.OP_FILE_READ)[0],
                               operation=coverage.OP_FILE_READ,
                               reason=outcome.reason)
    vendor = modelname = None
    logical = 0
    sockets, cores = set(), None
    for block in outcome.value.split("\n\n"):
        if not block.strip():
            continue
        logical += 1
        for line in textbytes.lines(block):
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            if key == "vendor_id" and vendor is None:
                vendor = value
            elif key == "model name" and modelname is None:
                modelname = value
            elif key == "physical id":
                sockets.add(value)
            elif key == "cpu cores" and cores is None:
                cores = textbytes.number(value)
    data = {"cpu_vendor": vendor, "cpu_model": modelname,
            "sockets": len(sockets) or None, "cores_per_socket": cores,
            "logical_cpus": logical or None}
    return reads.subdomain(model.COLLECTED, data, method="/proc/cpuinfo",
                           access_outcome=coverage.READ_OK,
                           operation=coverage.OP_FILE_READ)


def collect_memory(root="/"):
    reads = _Reads(root)
    outcome = reads.file(os.path.join(root, MEMINFO))
    if not outcome.ok:
        return reads.subdomain(model.ERROR, {}, method="/proc/meminfo",
                               access_outcome=_acquisition(outcome,
                                                           coverage.OP_FILE_READ)[0],
                               operation=coverage.OP_FILE_READ,
                               reason=outcome.reason)
    fields = {}
    for line in textbytes.lines(outcome.value):
        key, _, value = line.partition(":")
        size = textbytes.number((textbytes.words(value) or [""])[0])
        if size is not None:
            fields[key.strip()] = size * 1024                 # kB in /proc/meminfo
    return reads.subdomain(
        model.COLLECTED,
        {"total_bytes": fields.get("MemTotal"),
         "swap_total_bytes": fields.get("SwapTotal")},
        method="/proc/meminfo")


# --- storage -------------------------------------------------------------------------------
def collect_storage(root="/", sandboxed=False):
    """Topology and mount configuration are separated from utilisation, which is volatile.

    IQ-053, IQ-055: in Full Audit (`sandboxed`), /proc/self/mounts is the sandbox's mount
    table. The filesystems and their read-only state come from PID 1's table instead; when it
    cannot be read they are not observed, never taken from the sandbox. Space is measured only
    where the path inside the sandbox is shown to be the host's filesystem (same device as
    PID 1's mountinfo records), never because the path names match.
    """
    reads = _Reads(root)
    devices = []
    block = os.path.join(root, BLOCK_DEVICES)
    if recorded() is not None:
        reads.not_offline("/" + BLOCK_DEVICES)
        reads.not_offline("statvfs")
    if os.path.isdir(block):
        for name in sorted(os.listdir(block)):
            if name.startswith(("loop", "ram", "zram", "dm-")):
                continue
            size = reads.file(os.path.join(block, name, "size"))
            rotational = reads.file(os.path.join(block, name, "queue/rotational"))
            devmodel = reads.file(os.path.join(block, name, "device/model"))
            removable = reads.file(os.path.join(block, name, "removable"))
            scsi_type = reads.file(os.path.join(block, name, "device/type"))
            devvendor = reads.file(os.path.join(block, name, "device/vendor"))

            # D-114. Each dimension is recorded as itself. Nothing here infers a
            # physical medium, a transport, or that this block device corresponds to
            # one physical disk - an HP RAID logical volume presents as a single
            # device over four of them.
            #
            # kernel_subsystem comes from the kernel's own device/subsystem link, not
            # from a name prefix. FIXTURE-CONFINEMENT-001: the link is read LEXICALLY.
            # os.path.realpath() would resolve it against the REAL filesystem and read
            # the host's /sys/bus while believing it was reading a fixture root - the
            # same escape that once let timedatectl run against the live host.
            subsystem = None
            link = os.path.join(block, name, "device", "subsystem")
            try:
                if os.path.islink(link):
                    subsystem = os.path.basename(os.readlink(link).rstrip("/")) or None
            except OSError:
                subsystem = None

            rot = None
            if rotational.ok:
                v = rotational.value.strip()
                rot = True if v == "1" else (False if v == "0" else None)

            removable_flag = None
            if removable.ok:
                v = removable.value.strip()
                removable_flag = True if v == "1" else (False if v == "0" else None)

            # Meaningful only within the SCSI family. A global `device/type == 5` test
            # would be an assumption buried in a branch; scoping it is part of the
            # field's definition.
            peripheral = None
            if subsystem == "scsi" and scsi_type.ok:
                try:
                    peripheral = int(scsi_type.value.strip())
                except ValueError:
                    peripheral = None

            # Stable keys with null, never a shape that varies by subsystem: the same
            # idiom SNAP-023 already fixes for manifest_core.host_id. A missing key is
            # ambiguous - old schema, conditional serialization, or a defect - where
            # null says the field belongs here and no value was established.
            devices.append({
                "name": name,
                # /sys/block/*/size is in 512-byte sectors regardless of logical size.
                "size_bytes": int(size.value.strip()) * 512 if size.ok else None,
                "kernel_subsystem": subsystem,
                "queue_rotational": rot,
                "kernel_removable": removable_flag,
                "scsi_peripheral_type": peripheral,
                "vendor": devvendor.value.strip() if devvendor.ok else None,
                "model": devmodel.value.strip() if devmodel.ok else None,
            })

    devices_of = None
    if sandboxed:
        mounts = reads.lines(os.path.join(root, "proc/1/mounts"))
        info = reads.lines(os.path.join(root, "proc/1/mountinfo"))
        if not (mounts.ok and info.ok):
            return reads.subdomain(model.PARTIAL, {"devices": devices, "filesystems": None,
                                                   "utilisation": None},
                                   method="/sys/block (host mount table not read)",
                                   reason=HOST_TABLE_REASON)
        devices_of = _host_devices(mounts.value, info.value)
    else:
        mounts = reads.lines(os.path.join(root, MOUNTS))
    filesystems, utilisation = [], []
    if mounts.ok:
        for index, line in enumerate(mounts.value):
            parts = textbytes.words(line, blanks=" ")
            if len(parts) < 4:
                continue
            source, target, fstype, options = parts[0], parts[1], parts[2], parts[3]
            if fstype in ("proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
                          "securityfs", "pstore", "bpf", "tracefs", "debugfs",
                          "configfs", "fusectl", "mqueue", "hugetlbfs", "autofs",
                          "binfmt_misc", "efivarfs", "ramfs", "nsfs", "squashfs"):
                continue
            option_list = options.split(",")
            filesystems.append({
                "source": source, "mount_point": target, "fstype": fstype,
                "options": sorted(option_list),
                "read_only": "ro" in option_list,
            })
            if recorded() is not None:
                continue                # noted once above; this machine is never measured
            try:
                if devices_of is None:
                    st = os.statvfs(os_path(target))
                else:
                    device = devices_of[index] if devices_of else None
                    st = (_same_filesystem_statvfs(target, device)
                          if device is not None else None)
                    if st is None:
                        reads.not_proven(target)
                        continue
            except OSError as exc:
                reads.unmeasured(target, exc)
                continue
            total = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            if total:
                utilisation.append({
                    "mount_point": target, "total_bytes": total,
                    "available_bytes": free,
                    # Per mille as an integer: NORM-035 forbids floats, and a percentage
                    # is a derived convenience anyway - the two byte counts above are the
                    # measurement. Renderers divide by ten; evidence keeps integers.
                    "used_permille": int(round((total - free) * 1000.0 / total)),
                })
    table = "/proc/1/mounts" if sandboxed else "/proc/self/mounts"
    status = model.COLLECTED if (devices or filesystems) else model.PARTIAL
    reason = None if status == model.COLLECTED else ("SOURCE_ABSENT: neither /sys/block "
                                                     "nor %s yielded any entry" % table)
    method = ("/sys/block + /proc/1/mounts + /proc/1/mountinfo + statvfs(2) where the device "
              "matches" if sandboxed else "/sys/block + /proc/self/mounts + statvfs(2)")
    return reads.subdomain(status, {"devices": devices, "filesystems": filesystems,
                                    "utilisation": utilisation},
                           method=method, reason=reason)


def _host_devices(mounts, mountinfo):
    """The device of each line of PID 1's mounts table, from its mountinfo, by position.

    Both files list one namespace's mounts in the same order. They are read one after the
    other, so a mount can change in between: unless the line counts and every mount point
    agree, no device is trusted and nothing is measured. Returns a list aligned with
    `mounts`, or [] when the two disagree."""
    points, devices = [], []
    for line in mountinfo:
        parts = textbytes.words(line, blanks=" ")
        if len(parts) < 5 or ":" not in parts[2]:
            return []
        major, _, minor = parts[2].partition(":")
        try:
            devices.append(os.makedev(int(major), int(minor)))
        except ValueError:
            return []
        points.append(parts[4])
    if [(textbytes.words(line, blanks=" ") + [None, None])[1] for line in mounts] != points:
        return []
    return devices


def _same_filesystem_statvfs(target, device):
    """Space figures of `target`, only when the path inside the sandbox IS that device.

    The path is opened without following a final symlink (O_PATH), and the device of what was
    opened is compared with the host's before its figures are read from the same descriptor:
    a sandbox mount at the same path, or a symlink there, gives a different device and no
    figures. Returns None when the identity does not match."""
    fd = os.open(os_path(target), os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if os.fstat(fd).st_dev != device:
            return None
        return os.fstatvfs(fd)
    finally:
        os.close(fd)


# --- network --------------------------------------------------------------------------------
def _classify_ipv6(address, scope, flags):
    """RFC 4941 temporary addresses are the reason this function exists."""
    if "temporary" in flags:
        return model.IPV6_TEMPORARY_PRIVACY
    if scope == "link":
        return model.IPV6_LINK_LOCAL
    if scope == "host" or address == "::1":
        return model.IPV6_LOOPBACK
    if scope == "global":
        return model.IPV6_GLOBAL_STABLE
    return model.IPV6_OTHER


def collect_network(root="/"):
    if not _live(root):
        return model.subdomain(model.NOT_TESTED, {}, method="ip(8)",
                               access_outcome=coverage.NOT_SUPPORTED,
                               operation=coverage.OP_COMMAND,
                               reason="NOT_TESTED: netlink is not readable from a "
                                      "fixture root")
    if which("ip") is None:
        return model.subdomain(model.NOT_TESTED, {}, method="ip(8)",
                               reason="NOT_TESTED")
    addr = run(list(ADDRESS_QUERY))
    route = run(list(ROUTE_QUERY))
    route6 = run(list(ROUTE6_QUERY))
    if not addr.ok:
        return model.subdomain(model.ERROR, {}, method="ip -json addr",
                               access_outcome=coverage.IO_ERROR,
                               operation=coverage.OP_COMMAND,
                               reason=addr.reason)
    try:
        links = json.loads(addr.value)
    except ValueError:
        return model.subdomain(model.ERROR, {}, method="ip -json addr", reason="ERROR")

    interfaces, ipv4, ipv6_stable, ipv6_volatile = [], [], [], []
    for link in links:
        name = link.get("ifname")
        interfaces.append({"name": name, "state": link.get("operstate"),
                           "mtu": link.get("mtu"),
                           "loopback": "LOOPBACK" in (link.get("flags") or [])})
        for info in link.get("addr_info", []):
            family, address = info.get("family"), info.get("local")
            scope = info.get("scope", "")
            flags = [f for f in ("temporary", "permanent", "dynamic", "mngtmpaddr",
                                 "deprecated") if info.get(f)]
            if family == "inet":
                ipv4.append({"interface": name, "address": address,
                             "prefix_length": info.get("prefixlen"), "scope": scope,
                             "loopback": scope == "host" or address == "127.0.0.1"})
            elif family == "inet6":
                entry = {"interface": name, "address": address,
                         "prefix_length": info.get("prefixlen"), "scope": scope,
                         "classification": _classify_ipv6(address, scope, flags)}
                # A privacy address rotates on its own. Keeping it out of the stable set
                # is what stops normal IPv6 behaviour from reading as configuration drift.
                if entry["classification"] == model.IPV6_TEMPORARY_PRIVACY:
                    ipv6_volatile.append(entry)
                else:
                    ipv6_stable.append(entry)

    defaults = []
    for outcome, family in ((route, "inet"), (route6, "inet6")):
        if not outcome.ok:
            continue
        try:
            for entry in json.loads(outcome.value):
                defaults.append({"family": family, "gateway": entry.get("gateway"),
                                 "interface": entry.get("dev")})
        except ValueError:
            continue
    return model.subdomain(model.COLLECTED,
                           {"interfaces": interfaces, "ipv4": ipv4,
                            "ipv6_stable": ipv6_stable, "ipv6_volatile": ipv6_volatile,
                            "default_routes": defaults},
                           method="ip -json addr/route")


# --- DNS -------------------------------------------------------------------------------------
def dns_resolver(servers):
    """Who answers this host's questions, from the addresses in resolv.conf alone."""
    if not servers:
        return None
    if all(s in RESOLVED_STUBS for s in servers):
        return SYSTEMD_RESOLVED
    return LOCAL_RESOLVER if all(s.startswith("127.") or s == "::1" for s in servers) \
        else REMOTE_RESOLVER


def parse_resolved(text):
    """[(scope, value)] of one `resolvectl` question: "Global: no", "Link 2 (ens2): no"."""
    out = []
    for line in textbytes.lines(text):
        scope, colon, value = line.partition(":")
        if colon and value.strip() and (scope == "Global" or scope.startswith("Link ")):
            out.append((scope.strip(), value.strip()))
    return out


def _dns_settings(root):
    """What the running resolver applies. It is asked only when resolv.conf shows that it is in
    use: the question is answered over a bus that could otherwise start the service."""
    out = []
    for setting in RESOLVED_SETTINGS:
        answer = run(RESOLVER_QUERY + (setting,)) if _live(root) else None
        found = parse_resolved(answer.value) if answer is not None and answer.ok else []
        out += [{"setting": setting, "scope": s, "value": v} for s, v in found]
    return out


def _dns_files(root):
    """Owner and mode of the files that decide a name, and of what each one leads to."""
    out = []
    for name in NAME_FILES:
        path = os.path.join(root, name)
        seen = filemeta.observe(path).records[0]
        target = resolved(path) if seen["is_symlink"] else path
        end = filemeta.observe(target).records[0] if target != path else seen
        shown = target if root in ("", "/") else "/" + os.path.relpath(target, root)
        out.append({"path": "/" + name, "leads_to": shown if target != path else None,
                    "exists": end["exists"], "uid": end["uid"], "gid": end["gid"],
                    "mode_octal": end["mode_octal"]})
    return out


def collect_dns(root="/"):
    """resolv.conf alone is not effective DNS state when a local stub is in front of it."""
    reads = _Reads(root)
    servers, method, note = [], None, None
    stub = os.path.join(root, RESOLV_UPSTREAM)
    primary = os.path.join(root, RESOLV_CONF)
    outcome = reads.file(primary)
    if outcome.ok:
        method = "/etc/resolv.conf"
        for line in textbytes.lines(outcome.value):
            parts = textbytes.words(line.split("#", 1)[0])
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    offline = recorded() is not None                # not taken from the machine that imports it
    resolver = dns_resolver(servers)
    settings = _dns_settings(root) if resolver == SYSTEMD_RESOLVED and not offline else []
    # The owner of a file under another root says who made the copy, not who can change the host.
    files = _dns_files(root) if _live(root) and not offline else None
    if servers and all(s.startswith("127.0.0.5") for s in servers):
        # A local stub resolver. The configured upstreams live elsewhere, and reporting
        # 127.0.0.53 as "the DNS servers" would be true and useless.
        note = "LOCAL_STUB_RESOLVER"
        upstream = reads.file(stub)
        if upstream.ok:
            found = [textbytes.words(line) for line in textbytes.lines(upstream.value)]
            upstream_servers = [w[1] for w in found if w[:1] == ["nameserver"] and len(w) >= 2]
            if upstream_servers:
                servers = upstream_servers
                method = "/run/systemd/resolve/resolv.conf (upstream behind the stub)"
    data = {"servers": servers, "method": method, "note": note, "resolver": resolver,
            "settings": settings, "files": files}
    if not outcome.ok:
        return reads.subdomain(model.NOT_TESTED, dict(data, servers=[]),
                               method=primary, reason=outcome.reason)
    return reads.subdomain(model.COLLECTED if servers else model.PARTIAL, data,
                           method=method, dimension=model.RESOLVED,
                           reason=None if servers
                           else "SOURCE_ABSENT: no nameserver entry was found")


# --- Full Audit sandbox (IQ-053, IQ-054; v0.2 P6) ------------------------------------------
HOST_TABLE_REASON = ("HOST_MOUNT_TABLE_UNREADABLE: /proc/1/mounts or /proc/1/mountinfo could "
                     "not be read (for example /proc mounted with hidepid), so filesystems and "
                     "their utilisation were not observed. Full Audit runs in a private mount "
                     "namespace, and the sandbox's own mount table is never used in its place.")
SELINUX_ENFORCE = "/sys/fs/selinux/enforce"
# Helper labels MEASURED on the lab corpus (P6, 2026-10-08) to enter their own SELinux domain,
# a transition no-new-privileges forbids (AVC nnp_transition). A label is listed only when the
# corpus showed the denial: /usr/sbin/ip carries ifconfig_exec_t and ran without one.
NNP_TRANSITION_LABELS = ("chronyc_exec_t",)
# chronyc asks chronyd through the daemon's local socket or a loopback UDP port. The Full Audit
# unit admits no IP socket (launcher/outer.py: RestrictAddressFamilies, IPAddressDeny) and its
# reduced account may not use the local socket. The sandbox stays as it is: the reason says so.
CHRONYC_SANDBOX_REASON = ("the Full Audit engine is given no IP sockets and its reduced account "
                          "cannot use the time daemon's local socket, so chronyc cannot reach the "
                          "daemon from there; this does not show that the time service is stopped")


def selinux_enforcing():
    """True only when the kernel says SELinux is enforcing."""
    outcome = read_file(SELINUX_ENFORCE)
    return outcome.ok and outcome.value.strip() == "1"


def selinux_label(path):
    """The SELinux label of a file, or None when there is none or it cannot be read."""
    try:
        return os.getxattr(path, "security.selinux").rstrip(b"\0").decode("ascii", "replace")
    except (OSError, AttributeError):
        return None


def _label_type(label):
    parts = (label or "").split(":")
    return parts[2] if len(parts) >= 4 else None


# --- time --------------------------------------------------------------------------------------
def collect_time(root="/", sandboxed=False):
    """NTP enabled and clock synchronized are different facts. Both are reported.

    `synchronized` is what REC-005 needs: when it is false, every event-time observation
    elsewhere must carry CLOCK_UNSYNCHRONIZED.
    """
    reads = _Reads(root)
    timezone = None
    link = os.path.join(root, LOCALTIME)
    try:
        target = os.readlink(link)
        if "zoneinfo/" in target:
            timezone = target.split("zoneinfo/", 1)[1]
    except OSError:
        tz = reads.file(os.path.join(root, TIMEZONE))
        if tz.ok:
            timezone = tz.value.strip() or None

    uptime, seconds = reads.file(os.path.join(root, UPTIME)), None
    if uptime.ok:
        try:
            seconds = int(float(uptime.value.split()[0]))
        except (ValueError, IndexError):
            pass

    data = {"timezone": timezone, "provider": None, "ntp_enabled": None,
            "synchronized": None, "source": None, "stratum": None,
            "offset_nanoseconds": None, "uptime_seconds": seconds}
    method, status = "/etc/localtime + /proc/uptime", model.PARTIAL
    partial_reason = ("NOT_TESTED: timedatectl is unavailable, so NTP configuration and "
                      "clock synchronization state could not be resolved")

    # F3 (v0.2 P6, owner ruling 2026-10-08): `timedatectl show` may transiently activate the
    # system time/date service through normal service-manager behaviour; the service returns
    # to idle and no persistent configuration is changed. This one effect is declared; it
    # makes no other service start acceptable.
    timedatectl = run(list(CLOCK_QUERY)) if _live(root) else Outcome(ok=False)
    if timedatectl.ok:
        properties = {}
        for line in textbytes.lines(timedatectl.value):
            key, _, value = line.partition("=")
            properties[key.strip()] = value.strip()
        if properties.get("Timezone"):
            data["timezone"] = properties["Timezone"]
        if "NTP" in properties:
            data["ntp_enabled"] = properties["NTP"] == "yes"
        if "NTPSynchronized" in properties:
            data["synchronized"] = properties["NTPSynchronized"] == "yes"
        method, status = "timedatectl show", model.COLLECTED

    for candidate, name in (("chronyc", "chrony"), ("ntpq", "ntpd")):
        if _live(root) and which(candidate):
            data["provider"] = name
            break
    if data["provider"] is None:
        if os.path.exists(os.path.join(root, TIMESYNC_DIRECTORY)):
            data["provider"] = "systemd-timesyncd"

    helper_reason = None
    chronyc = which("chronyc") if data["provider"] == "chrony" and _live(root) else None
    if chronyc and sandboxed and selinux_enforcing() and \
            _label_type(selinux_label(chronyc)) in NNP_TRANSITION_LABELS:
        # IQ-054 fix 2: known from runtime state before anything runs, never inferred from a
        # failure. Executing it would only produce a denial and an AVC record on the host.
        helper_reason = ("MAC_DOMAIN_TRANSITION_UNAVAILABLE: SELinux is enforcing and %s is "
                         "labelled to enter its own domain, which the Full Audit engine's "
                         "no-new-privileges forbids; chronyc was not executed, so the time "
                         "source, stratum and offset were not observed." % chronyc)
    elif chronyc:
        tracking = run(list(TRACKING_QUERY))
        if not tracking.ok:
            # IQ-054 fix 1, both modes: an optional helper that is present and fails is a
            # recorded limitation, never a silently COLLECTED subdomain.
            helper_reason = ("HELPER_FAILED: chronyc tracking did not complete, so the time "
                             "source, stratum and offset were not observed; %s."
                             % (CHRONYC_SANDBOX_REASON if sandboxed else
                                "possible causes include the time daemon not running or a "
                                "mandatory access control denial"))
        if tracking.ok:
            for line in textbytes.lines(tracking.value):
                key, _, value = line.partition(":")
                key, value = key.strip(), value.strip()
                if key == "Reference ID":
                    data["source"] = value.split()[0] if value else None
                elif key == "Stratum":
                    data["stratum"] = textbytes.number(value)
                elif key == "System time":
                    m = re.match(r"([0-9.]+)\s+seconds\s+(slow|fast)\b", value)
                    if m:
                        # Integer nanoseconds: NORM-035 forbids floats in canonical
                        # form, and a measurement that cannot be serialized
                        # deterministically has no business in evidence.
                        # T-1 (v0.7.x): signed local - reference; "slow" is negative.
                        magnitude = int(round(float(m.group(1)) * 1e9))
                        data["offset_nanoseconds"] = (-magnitude if m.group(2) == "slow"
                                                      else magnitude)
            method += " + chronyc tracking"
    reason = None if status == model.COLLECTED else partial_reason
    if helper_reason:
        status = model.PARTIAL
        reason = helper_reason if reason is None else "%s %s" % (reason, helper_reason)
    return reads.subdomain(status, data, method=method, dimension=model.RESOLVED,
                           reason=reason)


def _acquisition(outcome, operation):
    """Map a hostio Outcome onto the R1.5-P acquisition axes.

    The rule that matters is the one the owner named: A NONZERO EXIT IS NOT A PRIVILEGE
    PROBLEM. hostio.run cannot tell a refusal from any other failure - it returns ERROR
    for a nonzero exit, a timeout and an OSError alike - and parsing stderr for the word
    "permission" would be a privilege detector built on other people's error messages.
    So a command failure is IO_ERROR with ACCESS_NONE, and a missing tool is NOT_SUPPORTED
    with ACCESS_NONE. Neither claims additional authority would help, because neither is
    evidence that it would.

    File reads are different: read_file knows EACCES from ENOENT, and that answer is
    carried through unchanged.
    """
    if outcome is None:
        return None, operation
    if getattr(outcome, "ok", False):
        return coverage.READ_OK, operation
    detail = getattr(outcome, "detail", None)
    if detail in (coverage.NOT_FOUND, coverage.PERMISSION_DENIED, coverage.IO_ERROR):
        return detail, operation
    # hostio.run: no detail. NOT_TESTED means the binary was absent from the fixed search
    # path; anything else means present-and-failed.
    if getattr(outcome, "reason", None) == "NOT_TESTED":
        return coverage.NOT_SUPPORTED, operation
    return coverage.IO_ERROR, operation
