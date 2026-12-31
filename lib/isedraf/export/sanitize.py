# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Pseudonyms for the personal values of a report model, and the scan that proves it.
# Implements: D-136, OUT-020, OUT-022, OUT-012
#
# The result is an ordinary report model: every renderer prints it unchanged. Statuses, results,
# counts, times and identifiers of runs are not touched.
#
# Which values are personal comes from two places: the model's own tags (report/personal.py), and
# the names the run's sections hold (accounts, groups, homes, host names), so a name is also found
# where a sentence quotes it. Names of other hosts come from the sources of mounted file systems
# and from their shape (nas01.example.test). A field that is tagged is treated as personal unless
# it consists of words ISEDRAF or the operating system itself uses: an unknown word there is
# replaced, not kept. The model is gone through twice, so that a name first met near the end is
# also replaced where it stands near the beginning.
#
# The scan then reads the rendered bytes, not the model. Any original value left anywhere, also
# inside a longer word, any address-shaped value and any name with the shape of a host name that
# is not ISEDRAF's own, refuses the export. An original that is also
# an ordinary word of ISEDRAF's own text (an account named "report") cannot be searched for in that
# text; it is replaced in every tagged field, and those fields are checked for it instead.
#
# The mapping lives in this object only. It is never written, returned or logged.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Sanitizing a report model."""
import binascii
import json
import os
import re

from .. import catalog, report
from ..report import personal
from ..report.render import _esc
from ..shared.text import ESCAPED, visible

SCAN_HIT = "IDENTIFIER_SCAN_HIT"
SCAN_UNAVAILABLE = "IDENTIFIER_SCAN_UNAVAILABLE"

PREFIX = {
    personal.HOSTNAME: "HOST", personal.FQDN: "HOST", personal.HOST_CORRELATOR: "HOSTID",
    personal.USER_NAME: "USER", personal.HOME_PATH: "PATH", personal.EMAIL: "MAIL",
    personal.PERSON_NAME: "PERSON", personal.ORGANIZATION: "ORG",
    personal.NETWORK_ADDRESS: "ADDRESS", personal.FREE_TEXT: "TEXT",
}
GROUP, DOMAIN, FILE = "GROUP", "DOMAIN", "FILE"
# The directories whose files an administrator names: the file name can hold a customer or a product.
_DROP_IN = re.compile(r"(?:\A|/)etc/(?:audit/rules|sudoers|ssh/sshd_config|ssh/ssh_config|pam|security/limits"
                      r"|chrony/conf|chrony/sources|systemd/[a-z]+\.conf|login\.defs)\.?d/([^/\s:]+)")
_ENDING = re.compile(r"\.(?:rules|conf|sources|defs|bak|old|disabled)\Z")
# The names OpenSSH and libssh give their own algorithms look like mail addresses and are none.
_ALGORITHM = re.compile(r"\A(?:aes|chacha20-|curve25519-|ecdsa-|hmac-|kex-|mlkem|rsa-|sk-|sntrup|ssh-|umac-|zlib)"
                        r"[a-z0-9-]*@(?:openssh\.com|libssh\.org)\Z")

# Accounts and groups a distribution creates: they name software, never a person.
STANDARD_NAMES = frozenset("""
root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody
nogroup adm tty disk dialout fax voice cdrom floppy tape sudo audio dip operator src shadow utmp
video sasl plugdev staff users input sgx kvm render crontab messagebus syslog uuidd tcpdump sshd
ssh landscape pollinate polkitd chrony _chrony _apt rtkit avahi colord dnsmasq dbus tss usbmux
wheel mem kmem lock ftp cockpit-ws cockpit-wsinstance sssd rpc rpcuser nscd ntp postfix postdrop
apache nginx mysql postgres redis named bind unbound halt shutdown lxd docker netdev printadmin
systemd-network systemd-resolve systemd-timesync systemd-journal systemd-coredump systemd-oom
ssl-cert ssh_keys utempter isedraf setroubleshoot clevis pesign fwupd-refresh tcpdump geoclue flatpak gdm pipewire libvirt
""".split())
# Names the distributions give their own package sources.
STANDARD_SOURCES = frozenset("""
baseos appstream extras crb powertools highavailability resilientstorage nfv rt sap saphana devel
plus updates fedora epel epel-next base centosplus security""".split())
_PLATFORM_WORDS = frozenset("""
debian ubuntu rocky almalinux rhel centos fedora oracle suse linux gnu localhost localdomain home
usr var opt srv boot efi media mnt tmp dev shm run etc proc sys lib lib64 local share cache spool
log x86_64 aarch64 generic kvm qemu vmware virtualbox lo mapper tmpfs snap
""".split())
# Every character outside ASCII that a name can be made of: the letters, digits and marks of every
# script, symbols, and what stands for a byte that is no UTF-8. Left out is what ISEDRAF's own prose
# is punctuated with: signs of Latin-1, dashes, quotes and other general punctuation, the trade mark
# signs, arrows and mathematical signs, and blanks.
_OTHER = "".join("%s-%s" % (chr(a), chr(b)) for a, b in (
    (0xaa, 0xaa), (0xb2, 0xb3), (0xb5, 0xb5), (0xb9, 0xba), (0xbc, 0xbe), (0xc0, 0xd6),
    (0xd8, 0xf6), (0xf8, 0x1fff), (0x200c, 0x200d), (0x2070, 0x211f), (0x2123, 0x218f),
    (0x2400, 0x2fff), (0x3001, 0x10ffff)))
_FOREIGN = re.compile("[%s]" % _OTHER)
_W = "A-Za-z0-9_" + _OTHER          # inside brackets: what a word of any script is made of
_WORD = re.compile("[%s]+" % _W)
_NUMBER = re.compile(r"\A[0-9][0-9.,:TZ+-]*\Z")
_ENUM = re.compile(r"\A[A-Z][A-Z0-9_]*\Z")
_RUN_IDENTIFIER = re.compile(r"\A(?:sha256|[0-9a-f]{32,64}|(?:SDS|RUN|EVT|INV|RPT|EVL|BL|EXP)"
                             r"|[0-9]{8}T[0-9]{6}Z|[0-9a-f]{16})\Z")
_TOKEN = re.compile(r"(?:%s)-[0-9]{4}" % "|".join(sorted(set(PREFIX.values())
                                                        | {GROUP, DOMAIN, FILE},
                                                        key=len, reverse=True)))
_PATH = re.compile(r"(?<![W.~-])~?/?(?:[W.@%+~-]+/)+[W.@%+~-]*|(?<![W.~/-])/[W.@%+~-]+"
                   .replace("W", _W))
_MAIL = re.compile(r"[A-Za-z0-9._%+N-]+@[A-Za-z0-9N-]+(?:\.[A-Za-z0-9N-]+)+".replace("N", _OTHER))
_IPV4 = re.compile(r"(?<![\w.-])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![\w-]|\.[0-9])")
_IPV6 = re.compile(r"(?<![\w:.-])[0-9A-Fa-f:]{2,39}(?:%[\w.-]+)?(?![\w:])")
_MAC = re.compile(r"(?<![\w:-])[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?![\w:-])")
_INTERFACE = re.compile(r"\A(?:eth|ens|enp|eno|wlan|wlp|docker|veth|virbr|br|bond|vlan|tun|tap|wg)"
                        r"[0-9][0-9a-z]*\Z")
_DISK = re.compile(r"\A(?:[hsvx]v?d[a-z]{1,2}[0-9]{0,3}|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|md[0-9]+"
                   r"|dm-[0-9]+|mmcblk[0-9]+(?:p[0-9]+)?|sr[0-9]+|loop[0-9]+)\Z")
# A host name with a domain: letters, digits and hyphens, the last label a word.
_DOTTED = re.compile((r"(?<![W.-])(?:[A-Za-z0-9N](?:[A-Za-z0-9N-]{0,62}[A-Za-z0-9N])?\.)+"
                      r"(?:[A-Za-zN]{2,63}|xn--[A-Za-z0-9-]{1,59})(?![W-]|\.[W])")
                     .replace("W", _W).replace("N", _OTHER))
# The last label of a file or unit name, or of /usr/share/empty.sshd; a country has the second group too, so that one counts
# only in a name of two labels.
_FILE_ENDINGS = frozenset("""service socket target mount automount timer slice scope path swap conf
rules d json jsonl log sock key pub pem crt cfg ini txt xml html csv xlsx db cache list sources
isedraf sshd""".split())
_SHORT_ENDINGS = frozenset("so md py sh gz bz xz".split())
# Where a file system comes from: host:/path (also several hosts, and a user before the host),
# //host/share and scheme://host/path.
_REMOTE = re.compile((r"(?<![W./@:-])(?:(?P<user>[W.-]+)@)?(?P<hosts>[W][W.-]*"
                      r"(?:,[W][W.-]*)*):(?=/(?!/))"
                      r"|(?:(?<![W:/])|(?<=[A-Za-z0-9]:))//(?:(?P<login>[^/@\s]+)@)?"
                      r"(?P<server>[W][W.-]*)").replace("W", _W))
_FIELD_NAME = re.compile(r"^[a-z][a-z0-9_]*(?=:|$)", re.MULTILINE)
_NAME_WORD = re.compile("[W](?:[W.-]*[W])?".replace("W", _W))
_JSON_ESCAPE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|.)")
# A byte that is no UTF-8, as a reader wrote it (\xce), and a word that holds one.
_BYTE = re.compile(r"\\x[89a-fA-F][0-9a-fA-F]")
_BYTE_WORD = re.compile(r"(?:[W.-]|\\x[0-9a-fA-F]{2})*\\x[89a-fA-F][0-9a-fA-F]"
                        r"(?:[W.-]|\\x[0-9a-fA-F]{2})*".replace("W", _W))
# A pseudonym of a host or a domain with more labels beside it.
_PARTLY = re.compile(r"(?<![W.-])(?:[W-]+\.)*(?:HOST|DOMAIN)-[0-9]{4}(?:\.[W-]+)*(?![W-])".replace("W", _W))
_CODED = re.compile(r"\\u([0-9a-fA-F]{4})|&#[xX]([0-9a-fA-F]{1,6});|&#([0-9]{1,7});")
_SSH_NAME_LISTS = {"allowusers": "USER", "denyusers": "USER", "allowgroups": "GROUP",
                   "denygroups": "GROUP"}
# Observation keys whose values are a criterion's own words, never text of the host.
_CLOSED_KEYS = ("kind", "shadow_field", "hash_scheme", "differing_fields", "key",
                "name_encoding")
_HEX_KEYS = ("name_bytes_hex",)


class SanitizeRefused(Exception):
    """The sanitized output is not released; the reason never quotes a value."""

    def __init__(self, reason, detail):
        Exception.__init__(self, "%s: %s" % (reason, detail))
        self.reason, self.detail = reason, detail


# --- ISEDRAF's own words ----------------------------------------------------------------------

def _own_text():
    """Every line ISEDRAF's own installed files hold, comments excepted: the text a report can
    contain without quoting the host."""
    top = os.path.dirname(os.path.abspath(catalog.__file__))
    top = os.path.dirname(top) if os.path.basename(top) == "catalog" else top
    for folder, folders, names in os.walk(top):
        folders[:] = [f for f in folders if f != "__pycache__"]
        for name in sorted(names):
            if name.endswith((".py", ".json", ".css", ".md", ".txt")):
                with open(os.path.join(folder, name), "rb") as fh:
                    for line in fh.read().decode("utf-8", "replace").splitlines():
                        if not line.lstrip().startswith("#"):
                            yield line


def _reference_renderings(packs=()):
    """The report of no evidence at all, in every format: whatever it holds is not the host's. The
    text of a framework pack is not the host's either."""
    empty = report.build("/nonexistent", {"subdomains": {}},
                         generated_at="2026-01-01T00:00:00Z", framework_packs=packs)
    return renderings(empty)


def vocabulary(packs=()):
    """(own words in lower case, the reference renderings). Unavailable is a refusal."""
    try:
        words = set(w.lower() for line in _own_text() for w in _WORD.findall(line))
        reference = _reference_renderings(packs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SanitizeRefused(SCAN_UNAVAILABLE, "ISEDRAF's own text could not be read (%s), so "
                              "host values cannot be told apart from it" % type(exc).__name__)
    if len(words) < 1000:
        raise SanitizeRefused(SCAN_UNAVAILABLE, "ISEDRAF's own text is incomplete")
    for text in reference.values():
        words.update(w.lower() for w in _WORD.findall(text))
    words.update(w.lower() for w in _WORD.findall(_decoded("json", reference["json"])))
    for name in STANDARD_NAMES | _PLATFORM_WORDS:
        words.update(w.lower() for w in _WORD.findall(name))
    return frozenset(words), reference


def renderings(model):
    return {"html": report.render.to_html(model), "json": report.render.to_json(model),
            "csv": report.render.to_csv(model), "md": report.render.to_markdown(model)}


# --- addresses --------------------------------------------------------------------------------

def _is_ipv4(text):
    return all(len(p) == 1 or p[0] != "0" for p in text.split(".")) and \
        all(int(p) < 256 for p in text.split("."))


def _is_ipv6(text):
    groups = text.partition("%")[0].split(":")
    if len(groups) < 3 or len(groups) > 9 or text.count("::") > 1 or ":::" in text:
        return False
    if any(len(g) > 4 for g in groups):
        return False
    return "::" in text or (len(groups) == 8 and all(groups))


def _public_address(text):
    return text.startswith("127.") or text in ("0.0.0.0", "::", "::1")


def _addresses(text):
    """[(start, end)] of every address in the text that belongs to a host or a network."""
    found = [m.span() for m in _IPV4.finditer(text)
             if _is_ipv4(m.group()) and not _public_address(m.group())]
    found += [m.span() for m in _IPV6.finditer(text)
              if _is_ipv6(m.group()) and not _public_address(m.group())]
    found += [m.span() for m in _MAC.finditer(text)]
    return sorted(set(found))


# --- the sanitizer ----------------------------------------------------------------------------

class Sanitizer(object):
    def __init__(self, words):
        self.words = words
        self._tokens, self._count = {}, {}
        self._aside = {}            # originals replaced where they stand and searched nowhere
        self._bounded = None
        self.names = frozenset()    # dotted names of ISEDRAF's own text
        self.keys = frozenset()     # the field names of the model: a path of them is no host

    # -- originals

    def token(self, prefix, original):
        """The pseudonym of a value: the same value always gets the same one."""
        key = original.lower() if prefix in ("HOST", DOMAIN, "MAIL", "ADDRESS") else original
        if key not in self._tokens:
            self._count[prefix] = self._count.get(prefix, 0) + 1
            self._tokens[key] = "%s-%04d" % (prefix, self._count[prefix])
            self._bounded = None
        return self._tokens[key]

    def aside(self, prefix, original):
        """The pseudonym of a value that cannot be searched for: an ordinary word that is a
        host name only where it stands, or a word too short to be told from a part of one."""
        if original in self._tokens or original.lower() in self._tokens:
            return self._known(re.match(".*", original, re.DOTALL))
        if (prefix, original) not in self._aside:
            self._count[prefix] = self._count.get(prefix, 0) + 1
            self._aside[(prefix, original)] = "%s-%04d" % (prefix, self._count[prefix])
        return self._aside[(prefix, original)]

    def own(self, text):
        """Whether every word of a text is one ISEDRAF or the system uses itself."""
        return all(w.lower() in self.words or _NUMBER.match(w) for w in _WORD.findall(text))

    def stranger(self, text):
        """Whether a text has a word with a letter outside ASCII that ISEDRAF does not use itself.
        Its own text is English, so such a word is the host's in any field, learned or not."""
        return _FOREIGN.search(text) is not None and any(
            _FOREIGN.search(w) and not self.own(w) for w in _WORD.findall(text))

    def learn(self, sections):
        """The names the run's sections hold, before any text is read."""
        evidence = dict((name, (s or {}).get("evidence") or {})
                        for name, s in (sections or {}).items())
        host = evidence.get("hostname") or {}
        data = (((evidence.get("inventory") or {}).get("subdomains") or {}).get("host")
                or {}).get("data") or {}
        for value in [(host.get(k) or {}).get("value") for k in ("declared", "active")] + [
                data.get("hostname"), data.get("fqdn")]:
            self.host(value)
        accounts = evidence.get("accounts") or {}
        for row in accounts.get("local_accounts") or ():
            name = _recorded(row)
            if not name or name in STANDARD_NAMES:
                continue
            self.token("USER", name)
            home = row.get("home")
            if home and home not in ("/", "/nonexistent") and not self.own(home):
                self.token("PATH", home)
            for part in (row.get("gecos") or "").split(","):
                part = part.strip()
                if _long(part, 2) and not self.own(part):
                    self.token("PERSON", part)
                    for word in part.split():
                        if _long(word, 3) and not self.own(word):
                            self.token("PERSON", word)
        for row in accounts.get("local_groups") or ():
            name = _recorded(row)
            if name and name not in STANDARD_NAMES:
                self.token("GROUP", name)
            for member in row.get("explicit_members") or ():
                self._name("USER", _recorded({"name_bytes_hex": member[4:]})
                           if member.startswith("hex:") else member)
        for record in (evidence.get("sudo") or {}).get("records") or ():
            for entry in record.get("principals") or ():
                self._name({"USER": "USER", "NETGROUP": "GROUP", "GROUP": "GROUP",
                            "NONUNIX_GROUP": "GROUP"}.get(entry.get("kind")), entry.get("value"))
        for record in (evidence.get("ssh") or {}).get("records") or ():
            prefix = _SSH_NAME_LISTS.get(record.get("keyword"))
            for entry in ("%s" % record.get("value")).split() if prefix else ():
                user, _at, host = entry.strip("!").partition("@")
                self._name(prefix, user)
                if _DOTTED.match(host):
                    self.host(host)
        software = (((evidence.get("inventory") or {}).get("subdomains") or {}).get("software")
                    or {}).get("data") or {}
        for source in software.get("sources") or ():
            for place in source.get("addresses") or ():
                if place.get("host"):
                    self.host(place["host"])
            if source.get("kind") == "rpm" and source.get("name") not in STANDARD_SOURCES:
                self._name(FILE, source.get("name"))
        # pci.ids and 2.15.2-6.el9.alma have the shape of a host name. The scan cannot tell them
        # from one and must not try, so that part is replaced and the package keeps its row.
        for package in software.get("packages") or ():
            for value in (package.get("name"), package.get("version")):
                for start, end in self.dotted(value) if isinstance(value, str) else ():
                    self.token("TEXT", value[start:end])
        self._drop_ins(evidence)
        self._remote_hosts(evidence.get("mounts"))
        self._remote_hosts(((evidence.get("inventory") or {}).get("subdomains") or {})
                           .get("storage"))

    def _drop_ins(self, node):
        """The name of every file in a drop-in directory, wherever a section keeps its path; without
        its ending, so that what kind of file it is stays readable."""
        if isinstance(node, dict):
            node = list(node) + list(node.values())
        if isinstance(node, (list, tuple)):
            for value in node:
                self._drop_ins(value)
        elif isinstance(node, str):
            for name in _DROP_IN.findall(node):
                name = _ENDING.sub("", name)
                if _long(name, 3) and name not in STANDARD_NAMES and not self.own(name):
                    self.token(FILE, name)

    def _name(self, prefix, name):
        if prefix and isinstance(name, str) and _long(name, 2) and name not in STANDARD_NAMES \
                and not self.own(name) and not re.search(r"[*?\s]", name):
            self.token(prefix, name)

    def _remote_hosts(self, node):
        """Every host a file system source names, wherever the section keeps it."""
        if isinstance(node, dict):
            node = list(node.values())
        if isinstance(node, (list, tuple)):
            for value in node:
                self._remote_hosts(value)
        elif isinstance(node, str):
            self._remote(node)

    def _remote(self, text):
        """The text with the hosts and accounts of its file system sources replaced."""
        def name(prefix, value):
            if _TOKEN.search(value) or _NUMBER.match(value):
                return value
            if self.own(value):
                return self.aside(prefix, value)
            if prefix == "HOST":
                self.host(value)
                return self._tokens.get(value.lower(), value)
            return self.token(prefix, value)

        def replace(match):
            user, login = match.group("user"), match.group("login")
            if match.group("server"):
                return "//%s%s" % (name("USER", login) + "@" if login else "",
                                   name("HOST", match.group("server")))
            return "%s%s:" % (name("USER", user) + "@" if user else "",
                              ",".join(name("HOST", h) for h in match.group("hosts").split(",")))
        return _REMOTE.sub(replace, text)

    def dotted(self, text):
        """[(start, end)] of every name with the shape of a host name that is not ISEDRAF's own,
        a file or unit name, or a path of the model."""
        found = []
        for match in _DOTTED.finditer(text):
            name = match.group().lower()
            labels = name.split(".")
            if not (name in self.names or labels[0] == "fuse" or labels[-1] in _FILE_ENDINGS
                    or (len(labels) == 2 and labels[-1] in _SHORT_ENDINGS)
                    or (labels[0] == "isedraf" and all(self.own(p) for p in labels))
                    or _TOKEN.search(match.group())
                    or all(p in self.keys or p.isdigit() for p in labels)):
                found.append(match.span())
        return found

    def host(self, value):
        if not isinstance(value, str) or not value or value.lower() in _PLATFORM_WORDS:
            return
        self.token("HOST", value)
        label, _dot, domain = value.partition(".")
        if domain:
            self.token("HOST", label)
            self.token(DOMAIN, domain)

    # -- text

    def _patterns(self):
        """(unambiguous, ambiguous) expressions over the originals, longest first."""
        if self._bounded is None:
            plain, common = [], []
            for original in sorted(self._tokens, key=lambda o: (-len(o), o)):
                (common if self.ambiguous(original) else plain).append(re.escape(original))
            self._bounded = (
                re.compile("(?<![%s])(?:%s)(?![%s])" % (_W, "|".join(plain), _W),
                           re.IGNORECASE) if plain else None,
                re.compile(r"(?<![\w-])(?:%s)(?![\w-])" % "|".join(common)) if common else None)
        return self._bounded

    def ambiguous(self, original):
        """An original that also is a word of ISEDRAF's own text, or only a number."""
        return self.own(original)

    def _known(self, match):
        text = match.group()
        for candidate in (text, text.lower()):
            if candidate in self._tokens:
                return self._tokens[candidate]
        folded = text.casefold()
        for original, token in self._tokens.items():
            if original.casefold() == folded:
                return token
        return next(t for o, t in self._tokens.items()      # what only IGNORECASE holds equal
                    if re.match(re.escape(o) + r"\Z", text, re.IGNORECASE))

    def untagged(self, text):
        """A field no tag names: only values that cannot be ISEDRAF's own words."""
        text = self._related(self._shapes(self._bytes(text)))
        plain, _common = self._patterns()
        text = plain.sub(self._known, text) if plain else text
        return self._strangers(text)

    def _bytes(self, text):
        return _BYTE_WORD.sub(lambda m: self.aside("TEXT", m.group()), text) \
            if _BYTE.search(text) else text

    def _related(self, text):
        """The text with every host name replaced whole that holds a known host or a known domain:
        the known part alone would leave the rest of the name."""
        plain, _common = self._patterns()
        for start, end in reversed(self.dotted(text)):
            if plain and plain.match(text, start, end) and plain.match(text, start, end).end() == end:
                continue                        # known whole
            labels = text[start:end].lower().split(".")
            ends = [".".join(labels[i:]) for i in range(1, len(labels))]
            if self._tokens.get(labels[0], "").startswith("HOST-") or any(
                    self._tokens.get(e, "").startswith((DOMAIN + "-", "HOST-")) for e in ends):
                text = text[:start] + self.token("HOST", text[start:end]) + text[end:]
        return text

    def _strangers(self, text):
        """The text with every word replaced that stranger() finds."""
        return self._each(text, lambda word: not self.stranger(word)) \
            if self.stranger(text) else text

    def _each(self, text, kept):
        """The text with every word replaced that is no pseudonym and is not `kept`."""
        def word(match):
            value = match.group()
            return value if kept(value) else self.aside("TEXT", value)
        out, at = [], 0
        for token in _TOKEN.finditer(text):
            out += [_NAME_WORD.sub(word, text[at:token.start()]), token.group()]
            at = token.end()
        return "".join(out) + _NAME_WORD.sub(word, text[at:])

    def _shapes(self, text):
        text = _MAIL.sub(lambda m: m.group() if _ALGORITHM.match(m.group())
                         else self.token("MAIL", m.group()), text)
        for start, end in reversed(_addresses(text)):
            text = text[:start] + self.token("ADDRESS", text[start:end]) + text[end:]
        return text

    def _hosts(self, text):
        for start, end in reversed(self.dotted(text)):
            self.host(text[start:end])
            text = text[:start] + self.token("HOST", text[start:end]) + text[end:]
        return text

    def _path(self, match):
        path = match.group()
        parts = [p for p in path.split("/") if p]
        if all(self.own(p) or _DISK.match(p) or _TOKEN.search(p) for p in parts):
            return path
        return self.token("PATH", path)

    def text(self, text):
        """A tagged text: shapes, every known value, then paths with a part nobody knows."""
        text = self._remote(self._related(self._shapes(self._bytes(text))))
        for pattern in self._patterns():
            if pattern is not None:
                text = pattern.sub(self._known, text)
        return _PATH.sub(self._path, self._hosts(text))

    def free(self, text):
        """A tagged sentence: text(), then every word that neither ISEDRAF nor the operating
        system uses. A name no section lists (a directory account, a host of an earlier run) is
        such a word."""
        def kept(value):
            return (self.own(value) or _ENUM.match(value) or _INTERFACE.match(value)
                    or _DISK.match(value) or _RUN_IDENTIFIER.match(value)
                    or all(self.own(p) or _RUN_IDENTIFIER.match(p)
                           for p in re.split("[.-]", value) if p))
        return self._each(self.text(text), kept)

    def closed(self, cls, value):
        """A tagged value that is one thing, not a sentence: replaced unless it is known."""
        if value in self._tokens:
            return self._tokens[value]
        if _addresses(value):
            return self._strangers(self.text(value))
        if (_ENUM.match(value) or _NUMBER.match(value) or _INTERFACE.match(value)
                or value in STANDARD_NAMES or _public_address(value.partition("/")[0])):
            return value
        out = self.text(value)
        if self.own(_TOKEN.sub("", out)):
            return out
        return self.token(PREFIX[cls], value)

    # -- the model

    def leaf(self, path, value):
        if path[0] == "frameworks":
            # A pack's text is not the host's, and an item number of four parts is no address. A
            # value known to be the host's is replaced here too, and the scan reads this block.
            plain, _common = self._patterns()
            return plain.sub(self._known, value) if plain else value
        cls = next((c for p, c in personal.FIELDS if personal.matches(p, path)), None)
        if cls is None:
            return self.untagged(value)
        key = path[-1] if isinstance(path[-1], str) else (path[-2] if len(path) > 1 else None)
        pattern = next(p for p, _c in personal.FIELDS if personal.matches(p, path))
        if path[0] == "assessment":
            return self.token(PREFIX[cls], value)
        if pattern.endswith("**") or cls == personal.HOME_PATH:
            if key in _CLOSED_KEYS or key == "limitations":
                return value
            if key in _HEX_KEYS:
                return self._hex(value)
            if cls in (personal.USER_NAME, personal.NETWORK_ADDRESS):
                return self.closed(cls, value)
            return self.free(value)
        if cls == personal.FREE_TEXT:
            return self.free(value)
        if cls in (personal.HOSTNAME, personal.FQDN):
            self.host(value)
            return self.untagged(value) if value not in self._tokens else self._tokens[value]
        if cls == personal.HOST_CORRELATOR:
            return self.token("HOSTID", value)
        return self.closed(cls, value)

    def _hex(self, value):
        try:
            raw = binascii.unhexlify(value)
        except (binascii.Error, ValueError):
            return self.token("USER", value)
        try:
            name = raw.decode("utf-8")
            shown = self.closed(personal.USER_NAME, name)
        except UnicodeDecodeError:          # shown by its bytes elsewhere: the same pseudonym
            name, shown = None, self.token("USER", value)
        return value if shown == name else binascii.hexlify(shown.encode("utf-8")).decode("ascii")

    def model(self, node, path=()):
        """The same model with every personal value replaced; keys that quote one too."""
        if isinstance(node, dict):
            out = {}
            # A changed field names itself in "field"; its bytes stand under "old" and "new".
            coded = ("%s" % node.get("field")).split(".")[-1] in _HEX_KEYS
            for key in node:
                if coded and key in ("old", "new") and isinstance(node[key], str):
                    out[key] = self._hex(node[key])
                    continue
                if path == ("assessment",) and key == "logo":
                    out[key] = None                 # a picture cannot be searched for a name
                    continue
                shown = self.untagged(key) if isinstance(key, str) else key
                out[shown] = self.model(node[key], path + (key,))
            return out
        if isinstance(node, (list, tuple)):
            return [self.model(v, path + (i,)) for i, v in enumerate(node)]
        return self.leaf(path, node) if isinstance(node, str) and node else node

    # -- the proof

    def classes(self):
        """{prefix: how many distinct values were replaced}: counts, never values."""
        return dict(sorted(self._count.items()))

    def check_fields(self, model):
        """An original that is also an own word: no tagged field may still hold it alone."""
        common = self._patterns()[1]
        if common is None:
            return

        def walk(node, path):
            if isinstance(node, dict):
                for key in node:
                    if key not in _CLOSED_KEYS and key != "limitations":
                        walk(node[key], path + (key,))
            elif isinstance(node, list):
                for i, value in enumerate(node):
                    walk(value, path + (i,))
            elif isinstance(node, str) and any(personal.matches(p, path)
                                               for p, _c in personal.FIELDS):
                if common.search(_TOKEN.sub("", node)):
                    raise SanitizeRefused(SCAN_HIT, "the field %s still holds a value that was "
                                          "to be replaced" % ".".join(
                                              "*" if isinstance(p, int) else p for p in path))
        walk(model, ())

    def scan(self, name, text, reference=""):
        """Refuse unless no original is left in these rendered bytes, in any spelling.

        `reference` is the same format rendered from no evidence: what it holds is not the
        host's. The refusal names the class and the place, never the value."""
        lowered = _lower(text)
        for original in self._tokens:
            if self.ambiguous(original):
                continue
            prefix = self._tokens[original].split("-")[0]
            for form in _spellings(original):
                at = lowered.find(form)
                while at >= 0:
                    if not self._own_word(text, at, at + len(form)):
                        raise SanitizeRefused(SCAN_HIT, "a %s value is still in the %s output, at "
                                              "character %d" % (prefix, name, at))
                    at = lowered.find(form, at + 1)
        known = set(reference[a:b] for a, b in _addresses(reference))
        for start, end in _addresses(text):
            if text[start:end] not in known:
                raise SanitizeRefused(SCAN_HIT, "an address is still in the %s output, at "
                                      "character %d" % (name, start))
        # In JSON a line break is two characters, the second of which would join the next word.
        plain = _JSON_ESCAPE.sub(lambda m: " " * len(m.group()), text) if name == "json" else text
        for start, _end in self.dotted(plain):
            raise SanitizeRefused(SCAN_HIT, "a name with the shape of a host name is still in the "
                                  "%s output, at character %d" % (name, start))
        for match in _PARTLY.finditer(plain):
            if not all(_TOKEN.search(p) or self.own(p) for p in match.group().split(".")):
                raise SanitizeRefused(SCAN_HIT, "a part of a host name is still in the %s output, "
                                      "at character %d" % (name, match.start()))
        if len(_BYTE.findall(text)) > len(_BYTE.findall(reference)):
            raise SanitizeRefused(SCAN_HIT, "a byte of a name that is no UTF-8 is still in the %s "
                                  "output" % name)
        if self.stranger(_decoded(name, text)):
            raise SanitizeRefused(SCAN_HIT, "a word with a letter outside ASCII that is not "
                                  "ISEDRAF's own is still in the %s output" % name)
        known = set(_MAIL.findall(reference))
        for match in _MAIL.finditer(text):
            if match.group() not in known and not _ALGORITHM.match(match.group()):
                raise SanitizeRefused(SCAN_HIT, "a MAIL value is still in the %s output, at "
                                      "character %d" % (name, match.start()))

    def _own_word(self, text, start, end):
        """Whether what was found only is a part of a longer word that is not the host's."""
        first, last = start, end
        while first > 0 and _WORD.match(text[first - 1]):
            first -= 1
        while last < len(text) and _WORD.match(text[last]):
            last += 1
        word = text[first:last]
        if (first, last) == (start, end):
            return False
        return (word.lower() in self.words or _RUN_IDENTIFIER.match(word) is not None
                or _NUMBER.match(word) is not None
                or _TOKEN.match(text[first:last + 5]) is not None)


def _long(text, least):
    """Whether a name is long enough to be searched for. A name of one letter is usual in some
    scripts and is no part of ISEDRAF's own words."""
    return len(text) >= least or _FOREIGN.search(text) is not None


def _recorded(row):
    """The name of an account or a group as it is searched for. One that is no UTF-8 is recorded,
    and shown, by its bytes only; one or two bytes would be found in any identifier."""
    coded = row.get("name_bytes_hex") or ""
    return row.get("name") or (coded if len(coded) > 4 else None)


def _lower(text):
    """The text in lower case with every character at its place: one capital becomes two
    characters, and the Greek sigma has a second form at the end of a word."""
    return text.replace(chr(0x130), "i").lower().replace(chr(0x3c2), chr(0x3c3))


def _decoded(name, text):
    """The text with every character a format, or a program it quotes, wrote as a number."""
    if name == "json":
        text = _JSON_ESCAPE.sub(lambda m: chr(int(m.group()[2:], 16)) if len(m.group()) == 6
                                else "\\" if m.group() == "\\\\" else " ", text)

    def character(match):
        number = int(match.group(1) or match.group(2) or match.group(3),
                     10 if match.group(3) else 16)
        return chr(number) if number <= 0x10ffff else match.group()
    return _CODED.sub(character, text)


def _spellings(original):
    """The value as each format can write it, in lower case."""
    forms = {original, _esc(original), json.dumps(original)[1:-1],
             json.dumps(original, ensure_ascii=False)[1:-1], original.replace("|", "\\|"),
             binascii.hexlify(original.encode("utf-8", "surrogatepass")).decode("ascii"),
             visible(original), ESCAPED.sub(lambda c: "\\u%04x" % ord(c.group()), original)}
    return sorted(set(_lower(f) for f in forms if f))


def _own_names(reference):
    """The dotted names in ISEDRAF's own files and in the reports of no evidence."""
    return frozenset(name.lower() for text in list(_own_text()) + list(reference.values())
                     for name in _DOTTED.findall(text))


def _keys(node):
    """The field names of a model, in lower case, the ones its tags spell out included."""
    if isinstance(node, dict):
        # criterion:ISE-SSH-001 is one key; the reference to it ends its name at the colon.
        found = set(_FIELD_NAME.findall("\n".join("%s" % k for k in node)))
        for value in node.values():
            found |= _keys(value)
    else:
        found = set()
        for value in node if isinstance(node, list) else ():
            found |= _keys(value)
    return frozenset(k.lower() for k in found)


def sanitize(model, sections, earlier=None, packs=()):
    """(sanitized model, {format: text}, replaced counts), or SanitizeRefused.

    `earlier`: the sections of the run it is compared with, whose names a change can quote;
    `packs`: the framework packs the model was built with."""
    words, reference = vocabulary(packs)
    worker = Sanitizer(words)
    plain = json.loads(json.dumps(model))
    worker.names, worker.keys = _own_names(reference), _keys(plain)
    worker.learn(sections)
    worker.learn(earlier)
    worker.model(plain)                 # learns what only the texts name
    clean = worker.model(plain)
    clean["personal_data"] = plain.get("personal_data")
    clean["report_identity"] = {"content_digest": report.content_digest(clean)}
    worker.check_fields(clean)
    rendered = renderings(clean)
    for name in sorted(rendered):
        worker.scan(name, rendered[name], reference[name])
    return clean, rendered, worker.classes()
