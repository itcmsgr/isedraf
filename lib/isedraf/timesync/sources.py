# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Parse what the time mechanism and the kernel reported, and decide the three answers.
# Implements: REC-001, REC-002, REC-005, SCOPE-022
#
# PURE: text in, data out. No host I/O (check_architecture PURE).
#
# Design: docs/development/V0_7X_TIME_SYNCHRONIZATION_DESIGN.md (owner decisions 2026-12-01).
# The offset convention is fixed here, once: offset_ns is signed LOCAL - REFERENCE, an integer
# in nanoseconds. chrony states the direction in words ("slow"/"fast of NTP time"); systemd-
# timesyncd prints the NTP offset theta of RFC 5905 (server - local), so its local - reference
# is the negation. A line that does not parse is recorded as malformed, never guessed.
#
# meta:type="parser"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Pure parsers and the answer rule of the time synchronization section."""
import re

from .. import textbytes

REPORTED_SYNCHRONIZED = "REPORTED_SYNCHRONIZED"
REPORTED_NOT_SYNCHRONIZED = "REPORTED_NOT_SYNCHRONIZED"
NOT_ESTABLISHED = "NOT_ESTABLISHED"

CHRONY = "chrony"
TIMESYNCD = "systemd-timesyncd"
OTHER = "other"
NONE = "none"

_UNITS_NS = {"ns": 1, "us": 1000, "µs": 1000, "ms": 1000000, "s": 1000000000,
             "min": 60000000000}
_DURATION = re.compile(r"^([+-]?)([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|min)?$")


def _scaled(number, factor):
    """number times factor as an integer that evidence can hold (NORM-034), or None."""
    value = float(number) * factor
    return int(round(value)) if abs(value) < 2 ** 63 else None


def duration_ns(text):
    """'+971.531ms', '785us', '0', '1.037693s' -> signed integer nanoseconds, or None."""
    if text is None:
        return None
    token = (textbytes.words(text) or [""])[0]
    match = _DURATION.match(token)
    if not match:
        return None
    sign, number, unit = match.groups()
    if unit is None and float(number) != 0:
        return None                          # a bare non-zero number has no unit to trust
    value = _scaled(number, _UNITS_NS[unit or "ns"])
    return -value if value and sign == "-" else value


def _seconds_ns(text):
    """'0.049546786 seconds' or '+0.000001460 seconds' -> signed nanoseconds, or None."""
    match = re.match(r"^([+-]?[0-9]+(?:\.[0-9]+)?)\s+seconds?\b",
                     (text or "").strip(textbytes.SPACES))
    return _scaled(match.group(1), 1e9) if match else None


def parse_key_value(text):
    """`timedatectl show`: KEY=VALUE lines -> {key: value}; malformed lines listed."""
    values, malformed = {}, []
    for line in textbytes.lines(text or ""):
        if not line.strip(textbytes.SPACES):
            continue
        key, sep, value = line.partition("=")
        if not sep or not key.strip(textbytes.SPACES):
            malformed.append(line)
            continue
        values[key.strip(textbytes.SPACES)] = value.strip(textbytes.SPACES)
    return values, malformed


def _yes_no(value):
    return {"yes": True, "no": False}.get(value)


def kernel_view(props):
    """The kernel's synchronized flag and NTP-enabled setting, as timedatectl reports them."""
    return {"ntp_enabled": _yes_no(props.get("NTP")),
            "synchronized": _yes_no(props.get("NTPSynchronized"))}


def parse_chronyc_tracking(text):
    """`chronyc -n tracking` -> a dict of the fields the section records."""
    out = {"reference_id": None, "reference_name": None, "stratum": None, "leap_status": None,
           "offset_ns": None, "last_offset_ns": None, "root_delay_ns": None,
           "root_dispersion_ns": None, "update_interval_ms": None, "malformed": []}
    for line in textbytes.lines(text or ""):
        if not line.strip(textbytes.SPACES):
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip(textbytes.SPACES), value.strip(textbytes.SPACES)
        if not sep:
            out["malformed"].append(line)
            continue
        if key == "Reference ID":
            m = re.match(r"^([0-9A-Fa-f]{8})(?:\s+\((.*)\))?$", value)
            if m:
                out["reference_id"] = m.group(1).upper()
                out["reference_name"] = m.group(2) or None
            else:
                out["malformed"].append(line)
        elif key == "Stratum":
            out["stratum"] = textbytes.number(value)
            if out["stratum"] is None:
                out["malformed"].append(line)
        elif key == "Leap status":
            out["leap_status"] = value or None
        elif key == "System time":
            # local - reference: "slow of NTP time" is negative, "fast" positive.
            m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s+seconds\s+(slow|fast)\s+of\s+NTP\s+time$",
                         value)
            magnitude = _scaled(m.group(1), 1e9) if m else None
            if magnitude is not None:
                out["offset_ns"] = -magnitude if m.group(2) == "slow" else magnitude
            else:
                out["malformed"].append(line)
        elif key == "Last offset":
            # chrony: a positive last offset means the local clock was ahead: local - reference.
            out["last_offset_ns"] = _seconds_ns(value)
            if out["last_offset_ns"] is None:
                out["malformed"].append(line)
        elif key == "Root delay":
            out["root_delay_ns"] = _seconds_ns(value)
        elif key == "Root dispersion":
            out["root_dispersion_ns"] = _seconds_ns(value)
        elif key == "Update interval":
            m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s+seconds?$", value)
            out["update_interval_ms"] = _scaled(m.group(1), 1000) if m else None
    return out


_SOURCE_LINE = re.compile(r"^([\^=#])([*+\-?xz~])\s+(\S+)\s+([0-9]{1,9})\s+(-?[0-9]+)\s+([0-7]+)"
                          r"\s+(\S+)")


def parse_chronyc_sources(text):
    """`chronyc -n sources` -> ([{mode, state, name, stratum, reach}], malformed)."""
    rows, malformed, body = [], [], False
    for line in textbytes.lines(text or ""):
        if line.startswith("====="):
            body = True
            continue
        if not body or not line.strip(textbytes.SPACES):
            continue
        m = _SOURCE_LINE.match(line)
        if not m:
            malformed.append(line)
            continue
        rows.append({"mode": m.group(1), "state": m.group(2), "name": m.group(3),
                     "stratum": int(m.group(4)), "reach": m.group(6)})
    return rows, malformed


def parse_timesync_status(text):
    """`timedatectl timesync-status` -> the fields the section records.

    offset_ns is local - reference: timesyncd prints the RFC 5905 offset theta (server - local),
    so the value is negated. The raw printed value is kept as reported_offset_ns.
    """
    out = {"server_address": None, "server_name": None, "stratum": None, "leap": None,
           "root_distance_ns": None, "reported_offset_ns": None, "offset_ns": None,
           "packet_count": None, "malformed": []}
    for line in textbytes.lines(text or ""):
        if not line.strip(textbytes.SPACES):
            continue
        key, sep, value = line.partition(":")
        key, value = key.strip(textbytes.SPACES), value.strip(textbytes.SPACES)
        if not sep:
            out["malformed"].append(line)
            continue
        if key == "Server":
            m = re.match(r"^(\S+)(?:\s+\((.*)\))?$", value)
            if m:
                out["server_address"] = None if m.group(1) == "n/a" else m.group(1)
                out["server_name"] = m.group(2) or None
        elif key == "Stratum":
            out["stratum"] = textbytes.number(value)
        elif key == "Leap":
            out["leap"] = value or None
        elif key == "Root distance":
            out["root_distance_ns"] = duration_ns(value)
        elif key == "Offset":
            out["reported_offset_ns"] = duration_ns(value)
            if out["reported_offset_ns"] is None:
                out["malformed"].append(line)
            else:
                out["offset_ns"] = -out["reported_offset_ns"]
        elif key == "Packet count":
            out["packet_count"] = textbytes.number(value)
    return out


# --- declared configuration (owner decision C: named files and directives only) ----------------
CHRONY_SOURCE_DIRECTIVES = ("pool", "server", "peer")
CHRONY_FILE_DIRECTIVES = ("sourcedir", "confdir", "include")


def parse_chrony_conf(text):
    """-> [(lineno, directive, argument)] for the supported directives; others are ignored."""
    out = []
    for number, line in enumerate(textbytes.lines(text or ""), 1):
        stripped = line.strip(textbytes.SPACES)
        if not stripped or stripped.startswith(("#", "!", ";", "%")):   # chrony comment lines
            continue
        parts = textbytes.words(stripped, 1)
        directive = parts[0].lower()
        if directive in CHRONY_SOURCE_DIRECTIVES + CHRONY_FILE_DIRECTIVES:
            out.append((number, directive, parts[1] if len(parts) > 1 else ""))
    return out


def chrony_rtcsync(text):
    """The line number of the `rtcsync` directive, or None."""
    for number, line in enumerate(textbytes.lines(text or ""), 1):
        stripped = line.strip(textbytes.SPACES)
        if stripped and not stripped.startswith(("#", "!", ";", "%")) and \
                textbytes.words(stripped, 1)[0].lower() == "rtcsync":
            return number
    return None


# chronyd options that take no value; -x (do not control the clock) can stand among them.
_NO_CLOCK_CONTROL = re.compile(r"^-[46dmnpRrsU]*x")


def controls_the_clock(command_line):
    """False when chronyd was started with -x; None when the command line was not read."""
    if not command_line:
        return None
    return not any(_NO_CLOCK_CONTROL.match(word) for word in command_line.split("\0")[1:])


def flag_is_chronys(flag):
    """Whether the kernel's flag is chronyd's own statement. On Linux chronyd marks the clock not
    synchronized when it starts, and clears the mark only with `rtcsync` and while it follows a
    source. It leaves the mark as it is when it stops, so the service must be running."""
    flag = flag or {}
    return bool(flag.get("service_running") and flag.get("controls_clock")
                and flag.get("rtcsync_at"))


def parse_timesyncd_conf(text):
    """-> [(lineno, key, value)] for NTP= and FallbackNTP= inside [Time]."""
    out, section, blanks = [], None, textbytes.SYSTEMD_BLANKS
    for number, line in enumerate(textbytes.systemd_lines(text or ""), 1):
        stripped = line.strip(blanks)
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1]
            continue
        key, sep, value = stripped.partition("=")
        if section == "Time" and sep and key.strip(blanks) in ("NTP", "FallbackNTP"):
            out.append((number, key.strip(blanks), value.strip(blanks)))
    return out


# --- the answer ----------------------------------------------------------------------------------
def mechanism_synchronized(mechanism, chrony=None, sources=None, timesyncd=None, flag_file=None):
    """What the mechanism itself said: True, False, or None when it said nothing usable."""
    if mechanism == CHRONY and chrony is not None:
        leap = chrony.get("leap_status")
        if leap == "Not synchronised":
            return False
        selected = [s for s in (sources or []) if s.get("state") == "*"]
        if leap in ("Normal", "Insert second", "Delete second") and \
                chrony.get("reference_id") not in (None, "00000000") and \
                (sources is None or selected):
            return True
        return None
    if mechanism == TIMESYNCD and timesyncd is not None:
        if timesyncd.get("server_address") and (timesyncd.get("packet_count") or 0) > 0 and \
                flag_file is not False:
            return True
        if timesyncd.get("server_address") is None or timesyncd.get("packet_count") == 0:
            return False
        return None
    return None


def answer(kernel_synchronized, mechanism_says, mechanism_name, chrony_flag=None):
    """(answer, explanation). Design section 3.3, including conflicting signals. `chrony_flag` is
    what was read about chronyd and the kernel's flag; None for any other time service."""
    if chrony_flag is not None and mechanism_says is None:
        if kernel_synchronized is True and flag_is_chronys(chrony_flag):
            return REPORTED_SYNCHRONIZED, (
                "the kernel reported the clock synchronized; chronyd is running with rtcsync, so "
                "this flag is what chronyd itself reports. The source and the offset were not read")
        if kernel_synchronized is False and chrony_flag.get("service_running") and \
                not chrony_flag.get("rtcsync_at"):
            return NOT_ESTABLISHED, (
                "chronyd is running and no rtcsync line was read, and without it chronyd leaves "
                "the kernel's flag at not synchronized even when the clock follows a source")
    if kernel_synchronized is True and mechanism_says is True:
        return REPORTED_SYNCHRONIZED, ("%s reported a selected source and the kernel reported the "
                                       "clock synchronized at collection" % mechanism_name)
    if (kernel_synchronized, mechanism_says) in ((True, False), (False, True)):
        return NOT_ESTABLISHED, ("conflicting signals: the kernel reported %s and %s reported %s; "
                                 "both were read one after the other and may straddle a change"
                                 % ("synchronized" if kernel_synchronized else "not synchronized",
                                    mechanism_name,
                                    "synchronized" if mechanism_says else "not synchronized"))
    if mechanism_says is False or kernel_synchronized is False:
        who = []
        if kernel_synchronized is False:
            who.append("the kernel")
        if mechanism_says is False:
            who.append(mechanism_name)
        return REPORTED_NOT_SYNCHRONIZED, "%s reported no synchronization at collection" % (
            " and ".join(who))
    if kernel_synchronized is True:
        return NOT_ESTABLISHED, ("only the kernel flag was read; it does not name a source or an "
                                 "offset")
    return NOT_ESTABLISHED, "no indication of synchronization could be read"
