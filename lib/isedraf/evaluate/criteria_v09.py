# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: More native criteria over facts a run already commits (v0.9).
# Implements: D-111, D-125, EVAL-001, EVAL-004
#
# Nothing here reads the host: every function takes one committed section and answers from it.
# The contract is the one of evaluate/criteria.py; evaluate/__init__.py joins the two tables, and
# criteria.py stays the module to import. Insufficient evidence gives NOT_EVALUATED; a value that is a matter of
# policy gives MANUAL_REVIEW; a value the section model does not define is MalformedEvidence.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Native criteria introduced in 0.9.0: SSH, AUTH, PRIV, STORAGE, ACCOUNT, TIME and LOG."""
import re

from ..status import COLLECTED
from . import criteria as base

NE = base.NE
MalformedEvidence = base.MalformedEvidence


def _ids(family, first, last):
    return ["ISE-%s-%03d" % (family, n) for n in range(first, last + 1)]


# --- ISE-SSH-006 to ISE-SSH-012: the global settings sshd -T reports ---------------------

SSH_006, SSH_007, SSH_008, SSH_009, SSH_010, SSH_011, SSH_012 = _ids("SSH", 6, 12)
SSH_POINTERS = base.SSH_002_POINTERS
# sshd -T prints SILENT for the level that sshd_config calls QUIET.
QUIET_LEVELS = ("SILENT", "QUIET", "FATAL", "ERROR")
LOGIN_LEVELS = ("INFO", "VERBOSE")
DEBUG_LEVELS = ("DEBUG", "DEBUG1", "DEBUG2", "DEBUG3")
# Names compared exactly as sshd -T prints them. A name in none of the three lists is not
# judged: the criterion is not evaluated instead of passing something it does not know.
CIPHERS = {
    "weak": ("arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc"),
    "review": ("aes128-cbc", "aes192-cbc", "aes256-cbc"),
    "known": ("aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com",
              "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com")}
MACS = {
    "weak": ("hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com",
             "hmac-md5-96-etm@openssh.com"),
    "review": ("hmac-sha1-96", "hmac-sha1-96-etm@openssh.com", "hmac-ripemd160",
               "hmac-ripemd160@openssh.com", "hmac-ripemd160-etm@openssh.com"),
    "known": ("hmac-sha1", "hmac-sha1-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512",
              "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
              "umac-64@openssh.com", "umac-64-etm@openssh.com", "umac-128@openssh.com",
              "umac-128-etm@openssh.com")}
KEX = {
    "weak": ("diffie-hellman-group1-sha1",),
    "review": ("diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"),
    "known": ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
              "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256",
              "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
              "diffie-hellman-group-exchange-sha256", "sntrup761x25519-sha512",
              "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256",
              "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384")}


def _ssh_value(section, digests, keyword):
    """(value, None, evidence) or (None, the NOT_EVALUATED result, evidence)."""
    values, gap, evidence = base._sshd_settings(section, digests, (keyword,))
    if gap:
        return None, (NE, gap[0], gap[1] + ". " + base.SSH_SCOPE_NOTE, [], evidence), evidence
    return values[keyword], None, evidence


def _ssh(result, code, words, keyword, value, evidence):
    return (result, code, words + " " + base.SSH_SCOPE_NOTE, [{keyword: value}], evidence)


def _unknown_value(name, keyword, value, evidence):
    return _ssh(NE, "SETTING_VALUE_UNKNOWN", "sshd -T reports a %s value this criterion does not "
                "know." % name, keyword, value, evidence)


def ise_ssh_006(section, record, digests):
    key = "permituserenvironment"
    value, gap, evidence = _ssh_value(section, digests, key)
    if gap:
        return gap
    if value == "no":
        return _ssh("PASS", "USER_ENVIRONMENT_NO", "sshd -T reports PermitUserEnvironment no: "
                    "variables a user sets in SSH files are ignored.", key, value, evidence)
    if value == "yes":
        return _ssh("FAIL", "USER_ENVIRONMENT_YES", "sshd -T reports PermitUserEnvironment yes: a "
                    "user can set any variable for the session, LD_PRELOAD included.",
                    key, value, evidence)
    if isinstance(value, str) and value:
        return _ssh("MANUAL_REVIEW", "USER_ENVIRONMENT_PATTERN", "sshd -T reports "
                    "PermitUserEnvironment with a list of names; whether a user may set those "
                    "variables needs a person.", key, value, evidence)
    return _unknown_value("PermitUserEnvironment", key, value, evidence)


def ise_ssh_007(section, record, digests):
    key = "logingracetime"
    value, gap, evidence = _ssh_value(section, digests, key)
    if gap:
        return gap
    if not isinstance(value, str) or not re.match(r"^[0-9]+$", value):
        return _unknown_value("LoginGraceTime", key, value, evidence)
    if int(value) == 0:
        return _ssh("FAIL", "NO_LOGIN_TIME_LIMIT", "sshd -T reports LoginGraceTime 0: a connection "
                    "that never logs in is kept open without a time limit.", key, value, evidence)
    return _ssh("PASS", "LOGIN_TIME_LIMITED", "sshd -T reports LoginGraceTime %s: a connection that "
                "does not log in within that many seconds is closed." % value, key, value, evidence)


def ise_ssh_008(section, record, digests):
    key = "loglevel"
    value, gap, evidence = _ssh_value(section, digests, key)
    if gap:
        return gap
    if value in QUIET_LEVELS:
        return _ssh("FAIL", "LOGINS_NOT_LOGGED", "sshd -T reports LogLevel %s: the SSH daemon does "
                    "not write its messages about accepted logins." % value, key, value, evidence)
    if value in LOGIN_LEVELS:
        return _ssh("PASS", "LOGINS_LOGGED", "sshd -T reports LogLevel %s: the SSH daemon writes its "
                    "messages about logins. Whether they are stored is not evaluated." % value,
                    key, value, evidence)
    if value in DEBUG_LEVELS:
        return _ssh("MANUAL_REVIEW", "DEBUG_LOGGING", "sshd -T reports LogLevel %s, a level for "
                    "finding faults that can put private details of users in the log; whether it is "
                    "still needed needs a person." % value, key, value, evidence)
    return _unknown_value("LogLevel", key, value, evidence)


def ise_ssh_009(section, record, digests):
    key = "passwordauthentication"
    value, gap, evidence = _ssh_value(section, digests, key)
    if gap:
        return gap
    if value == "no":
        return _ssh("PASS", "PASSWORD_METHOD_NO", "sshd -T reports PasswordAuthentication no: the "
                    "password method is off. Keyboard-interactive login, which can also ask for a "
                    "password, is a separate setting and is not evaluated.", key, value, evidence)
    if value == "yes":
        return _ssh("MANUAL_REVIEW", "PASSWORD_METHOD_YES", "sshd -T reports PasswordAuthentication "
                    "yes: accounts can be reached by guessing a password; whether this host needs "
                    "password login is a decision for a person.", key, value, evidence)
    return _unknown_value("PasswordAuthentication", key, value, evidence)


def _algorithms(section, digests, keyword, what, table, code, words):
    """One algorithm list. A weak name decides; then an unknown one; then one for review."""
    value, gap, evidence = _ssh_value(section, digests, keyword)
    if gap:
        return gap
    names = value.split(",") if isinstance(value, str) and value else []
    if not names or not all(names):
        return _unknown_value(what, keyword, value, evidence)
    weak = [n for n in names if n in table["weak"]]
    review = [n for n in names if n in table["review"]]
    unknown = [n for n in names if n not in table["weak"] + table["review"] + table["known"]]

    def result(state, suffix, text):
        found = {"offered": names, "weak": weak, "for_review": review, "not_known": unknown}
        return (state, code + suffix, text + " " + base.SSH_SCOPE_NOTE, [found], evidence)

    if weak:
        return result("FAIL", "_WEAK", "the SSH daemon offers %s: %s." % (words[0], ", ".join(weak)))
    if unknown:
        return result(NE, "_NOT_KNOWN", "the SSH daemon offers %d %s name(s) this criterion does not "
                      "know, so the list is not judged." % (len(unknown), what))
    if review:
        return result("MANUAL_REVIEW", "_OLD", "the SSH daemon offers %s: %s; whether an old client "
                      "still needs them needs a person." % (words[1], ", ".join(review)))
    return result("PASS", "_NOT_WEAK", "every %s the SSH daemon offers is one this criterion knows, "
                  "and none is on its weak or old list." % words[2])


def ise_ssh_010(section, record, digests):
    return _algorithms(section, digests, "ciphers", "Ciphers", CIPHERS, "CIPHERS",
                       ("RC4 or 64-bit block ciphers", "ciphers in CBC mode", "cipher"))


def ise_ssh_011(section, record, digests):
    return _algorithms(section, digests, "macs", "MACs", MACS, "MACS",
                       ("message authentication based on MD5",
                        "shortened or RIPEMD message authentication",
                        "message authentication algorithm"))


def ise_ssh_012(section, record, digests):
    return _algorithms(section, digests, "kexalgorithms", "KexAlgorithms", KEX, "KEX",
                       ("a key exchange over a 1024-bit group", "key exchange that relies on SHA-1",
                        "key exchange"))


# --- ISE-AUTH-002 / -003: modules in the declared PAM stack ------------------------------

AUTH_002, AUTH_003, AUTH_004 = _ids("AUTH", 2, 4)
ARTIFACT_PAM = "sections/pam.json"
P_PAM_STATUS = "/collection_status"
PAM_FIELDS = ("kind", "service", "type", "module", "target_service", "source_line")
PAM_POINTERS = (("manifest.json", "/manifest_core/auxiliary_artifacts/sections~1pam.json"),
                (ARTIFACT_PAM, P_PAM_STATUS)) + tuple(
    (ARTIFACT_PAM, base.P_RECORDS + "/<i>/" + f) for f in PAM_FIELDS)
LOCKOUT_MODULES = ("pam_faillock.so", "pam_tally2.so", "pam_tally.so")
QUALITY_MODULES = ("pam_pwquality.so", "pam_passwdqc.so", "pam_cracklib.so")
PAM_NOTE = ("The declared PAM files only: whether the module runs, and with which limits, is not "
            "evaluated.")


def _envelope(section, name, artifact, digests):
    """(status, evidence) of one section, its shape refused and never guessed."""
    if not isinstance(section, dict) or section.get("section") != name or \
            section.get("schema_version") != base.SECTION_SCHEMA_VERSION:
        raise MalformedEvidence("%s is not a %s section of schema %d"
                                % (artifact, name, base.SECTION_SCHEMA_VERSION))
    status = section.get("collection_status")
    if status not in base.STATUSES:
        raise MalformedEvidence("the %s section status %r is not a SCOPE-022 status" % (name, status))
    if section.get("evidence") is None and status == COLLECTED:
        raise MalformedEvidence("the %s section is COLLECTED and holds no evidence" % name)
    return status, [base._pointer("manifest.json", "/manifest_core/auxiliary_artifacts/sections~1"
                                  + name + ".json", digests)]


def _pam_stack(records, service, rule_type):
    """(rules, edges) of one type, as [(index, record)], following every include from `service`."""
    rules, edges, seen, waiting = [], [], set(), [service]
    while waiting:
        current = waiting.pop(0)
        if current in seen:
            continue
        seen.add(current)
        for i, r in enumerate(records):
            if r.get("service") != current:
                continue
            if r.get("kind") == "RULE" and r.get("type") == rule_type:
                rules.append((i, r))
            elif r.get("kind") == "EDGE" and r.get("type") in (rule_type, "any"):
                edges.append((i, r))
                waiting.append(r.get("target_service"))
    return rules, edges


def _pam_module(section, digests, service, rule_type, modules, code, words):
    status, evidence = _envelope(section, "pam", ARTIFACT_PAM, digests)
    evidence.append(base._pointer(ARTIFACT_PAM, P_PAM_STATUS, digests))
    if status != COLLECTED:
        return (NE, "SECTION_" + status, "the declared PAM configuration is %s, so a module could be "
                "missing from what was read. " % status + PAM_NOTE, [], evidence)
    records = base.resolve(section, base.P_RECORDS)
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise MalformedEvidence("the pam records are not a list of objects")
    if any(r.get("kind") not in ("RULE", "EDGE") for r in records):
        raise MalformedEvidence("the pam section is COLLECTED and holds a line that is not a rule")
    if not any(r.get("service") == service for r in records):
        return (NE, "PAM_SERVICE_NOT_DECLARED", "no PAM file for the service %s was found, so there "
                "is no stack to read. " % service + PAM_NOTE, [], evidence)
    rules, edges = _pam_stack(records, service, rule_type)
    if any(not isinstance(r.get("module"), str) for _i, r in rules):
        raise MalformedEvidence("a pam rule names no module")
    hits = [(i, r) for i, r in rules if r["module"].rsplit("/", 1)[-1] in modules]
    for i, r in (hits or rules) + edges:
        evidence += [base._pointer(ARTIFACT_PAM, "%s/%d/%s" % (base.P_RECORDS, i, f), digests)
                     for f in PAM_FIELDS if f in r]
    seen = [{"service": r["service"], "module": r["module"], "source_line": r.get("source_line")}
            for _i, r in hits]
    if hits:
        return ("PASS", code + "_DECLARED", "the %s stack of the PAM service %s names %s. "
                % (rule_type, service, ", ".join(sorted(set(r["module"] for _i, r in hits))))
                + PAM_NOTE, seen, evidence)
    return ("MANUAL_REVIEW", code + "_NOT_DECLARED", "the %s stack of the PAM service %s names no "
            "module this criterion knows for %s; another module or tool may do it, which needs a "
            "person. " % (rule_type, service, words) + PAM_NOTE, [], evidence)


def ise_auth_002(section, record, digests):
    return _pam_module(section, digests, "sshd", "auth", LOCKOUT_MODULES, "LOCKOUT_MODULE",
                       "locking an account after failed logins")


def ise_auth_003(section, record, digests):
    return _pam_module(section, digests, "passwd", "password", QUALITY_MODULES, "QUALITY_MODULE",
                       "checking the strength of a new password")


# --- ISE-AUTH-004: the declared default file mode mask -----------------------------------

UMASK_KEY = "UMASK"
AUTH_004_POINTERS = base.AUTH_001_POINTERS
UMASK_NOTE = ("The declared /etc/login.defs setting only; shell start files, PAM and services can "
              "set another mask.")


def ise_auth_004(section, record, digests):
    status, evidence = _envelope(section, "loginpolicy", base.ARTIFACT_LOGIN, digests)

    def answer(result, code, words, seen=()):
        return (result, code, words + " " + UMASK_NOTE, list(seen), evidence)

    if section.get("evidence") is None:
        return answer(NE, "SECTION_" + status, "the loginpolicy section is %s and holds no evidence."
                      % status)
    sources = base.resolve(section, base.P_LSOURCES)
    records = base.resolve(section, base.P_LRECORDS)
    if not isinstance(sources, list) or not isinstance(records, list) or not all(
            isinstance(x, dict) for x in sources + records):
        raise MalformedEvidence("the loginpolicy sources or records are not lists of objects")
    declared = [(i, s) for i, s in enumerate(sources) if s.get("family") == base.LOGIN_DEFS_FAMILY]
    if not declared or any(s.get("status") not in base.STATUSES for _i, s in declared):
        raise MalformedEvidence("the loginpolicy provenance has no usable LOGIN_DEFS source")
    for i, _s in declared:
        evidence += [base._pointer(base.ARTIFACT_LOGIN, "%s/%d/%s" % (base.P_LSOURCES, i, f), digests)
                     for f in ("family", "status")]
    ours = [(i, r) for i, r in enumerate(records) if r.get("family") == base.LOGIN_DEFS_FAMILY]
    found = [(i, r) for i, r in ours if r.get("key") == UMASK_KEY]
    for i, _r in found:
        evidence += [base._pointer(base.ARTIFACT_LOGIN, "%s/%d/%s" % (base.P_LRECORDS, i, f), digests)
                     for f in ("family", "key", "value", "retention", "malformed")]
    seen = [{"key": UMASK_KEY, "value": r.get("value")} for _i, r in found]
    unseen = [s["status"] for _i, s in declared if s["status"] != COLLECTED]
    if unseen:
        return answer(NE, "SOURCE_" + unseen[0], "/etc/login.defs is %s." % unseen[0], seen)
    if any(r.get("malformed") is not False for _i, r in ours):
        raise MalformedEvidence("the LOGIN_DEFS source is COLLECTED and holds a malformed record")
    if len(found) != 1:
        return answer(NE, "UMASK_NOT_DECLARED_ONCE", "/etc/login.defs declares UMASK %d times, not "
                      "once." % len(found), seen)
    value = found[0][1].get("value")
    if found[0][1].get("retention") != "RETAIN_VALUE" or not isinstance(value, str) or \
            not re.match(r"^0[0-7]{0,4}$", value):
        # Without a leading zero, one reader takes the number as decimal and another as octal.
        return answer(NE, "UMASK_NOT_READABLE", "the declared UMASK is not an octal number that "
                      "starts with 0.", seen)
    mask = int(value, 8)
    if not mask & 0o002:
        return answer("FAIL", "UMASK_WORLD_WRITABLE", "/etc/login.defs declares UMASK %s: new files "
                      "can be created writable by every user." % value, seen)
    if not mask & 0o020:
        return answer("MANUAL_REVIEW", "UMASK_GROUP_WRITABLE", "/etc/login.defs declares UMASK %s: "
                      "new files can be created writable by their group; this is right only where "
                      "each user has a private group, which needs a person." % value, seen)
    return answer("PASS", "UMASK_NOT_WRITABLE", "/etc/login.defs declares UMASK %s: new files are "
                  "not created writable by the group or by other users." % value, seen)


# --- ISE-PRIV-003 / -004: the declared sudo policy ---------------------------------------

PRIV_003, PRIV_004 = _ids("PRIV", 3, 4)
PRIV_003_POINTERS = base._SUDO_COMMON + tuple(
    (base.ARTIFACT_SUDO, base.P_RECORDS + "/<i>/" + f)
    for f in ("principals", "commands", "alias_type", "members"))
PRIV_004_POINTERS = base.PRIV_002_POINTERS


def _excludes(items, field):
    """(whether ALL is granted, the values excluded by name) of one command or member list."""
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        raise MalformedEvidence("a sudo record lacks its list of commands or members")
    return (any(x.get(field) == "ALL" and not x.get("negated") for x in items),
            [str(x.get(field)) for x in items if x.get("negated") and x.get(field) != "ALL"])


def _only_excludes(entries):
    """Whether a list of commands names something and grants nothing: every entry is negated."""
    return bool(entries) and all(e.get("negated") for e in entries)


def ise_priv_003(section, record, digests):
    records, gap, evidence = base._sudo_policy(section, digests)
    if gap:
        return (NE, gap[0], gap[1] + ". " + base.SUDO_SCOPE_NOTE, [], evidence)
    aliases = base._alias_names(records)
    decisive, unresolved = [], []
    for i, r in enumerate(records):
        where = {"source_path": r.get("source_path"), "source_line": r.get("source_line")}
        if r.get("kind") == "ALIAS" and r.get("alias_type") == "CMND":
            grants, excluded = _excludes(r.get("members"), "value")
            only = bool(excluded) and _only_excludes(r["members"])
            if excluded and (grants or only):
                unresolved.append(dict(where, kind="ALIAS_OF_EXCLUSIONS_ONLY" if only
                                       else "ALIAS_WITH_EXCLUSION", alias=r.get("name"),
                                       excluded=excluded))
                evidence += base._cite(i, ("alias_type", "members"), digests)
        if r.get("kind") != "SPEC":
            continue
        principals = r.get("principals")
        grants, excluded = _excludes(r.get("commands"), "command")
        only = _only_excludes(r["commands"])
        excluded = excluded or (["ALL"] if only else [])
        if not isinstance(principals, list):
            raise MalformedEvidence("a SPEC record lacks its principals")
        if not excluded or all(p.get("kind") == "USER" and p.get("value") == "root"
                               and not p.get("negated") for p in principals):
            continue
        by_alias = any(base._is_alias(c.get("command"), aliases) and not c.get("negated")
                       for c in r["commands"])
        if not grants and not by_alias and not only:
            continue
        where.update(principals=[("!" if p.get("negated") else "") + str(p.get("value"))
                                 for p in principals], excluded=excluded)
        if grants:
            decisive.append(dict(where, kind="ALL_WITH_EXCLUSION"))
        else:
            unresolved.append(dict(where, kind="EXCLUSIONS_ONLY" if only
                                   else "ALIAS_BESIDE_EXCLUSION"))
        evidence += base._cite(i, ("principals", "commands"), digests)
    if decisive:
        return ("FAIL", "ALL_WITH_EXCLUSION", "%d sudo rule(s) grant every command except some named "
                "ones. The exception does not hold: the user can run a copy of the command under "
                "another name. " % len(decisive) + base.SUDO_SCOPE_NOTE,
                decisive + unresolved, evidence)
    if unresolved:
        return ("MANUAL_REVIEW", "EXCLUSION_NOT_RESOLVED", "%d sudo declaration(s) exclude named "
                "commands beside a command alias, inside one, or without granting any; whether "
                "every other command is granted needs a person. " % len(unresolved) + base.SUDO_SCOPE_NOTE,
                unresolved, evidence)
    return ("PASS", "NO_ALL_WITH_EXCLUSION", "no sudo rule grants every command except named ones. "
            + base.SUDO_SCOPE_NOTE, [], evidence)


def ise_priv_004(section, record, digests):
    records, gap, evidence = base._sudo_policy(section, digests)
    if gap:
        return (NE, gap[0], gap[1] + ". " + base.SUDO_SCOPE_NOTE, [], evidence)
    found = []
    for i, r in enumerate(records):
        if r.get("kind") != "DEFAULTS":
            continue
        if not isinstance(r.get("options"), list):
            raise MalformedEvidence("a DEFAULTS record lacks its options")
        for o in r["options"]:
            if o.get("name") == "use_pty":
                found.append((r.get("source_path"), r.get("source_line"), i, r.get("scope_type"),
                              bool(o.get("negated")), len(found)))
    for i in sorted(set(f[2] for f in found)):
        evidence += base._cite(i, ("scope_type", "scope", "options"), digests)
    seen = [{"source_path": f[0], "source_line": f[1], "scope_type": f[3], "negated": f[4]}
            for f in found]

    def answer(result, code, words):
        return (result, code, words + " " + base.SUDO_SCOPE_NOTE, seen, evidence)

    if not found:
        return answer("MANUAL_REVIEW", "USE_PTY_NOT_SET", "the sudo policy does not set use_pty; the "
                      "built-in value depends on the version of sudo, which needs a person.")
    values = set(f[4] for f in found)
    if any(f[3] != "GLOBAL" for f in found) or (len(values) > 1 and len(set(f[0] for f in found)) > 1):
        return answer("MANUAL_REVIEW", "USE_PTY_NOT_DECIDED", "use_pty is set for part of the policy "
                      "only, or differently in several files; which value applies needs a person.")
    # Two settings can stand on one line: the later one applies, so the place in it counts too.
    last = max(found, key=lambda f: (f[1] if isinstance(f[1], int) else -1, f[5]))
    if last[4]:
        return answer("FAIL", "USE_PTY_OFF", "the sudo policy ends with !use_pty: a command run "
                      "through sudo shares the terminal of the user who started it.")
    return answer("PASS", "USE_PTY_ON", "the sudo policy sets use_pty: a command run through sudo "
                  "gets a terminal of its own.")


# --- ISE-STORAGE-003 to -006: the shared temporary directories ---------------------------

STORAGE_003, STORAGE_004, STORAGE_005, STORAGE_006 = _ids("STORAGE", 3, 6)
STORAGE_POINTERS = base.STORAGE_001_POINTERS
TMP_NOTE = ("The active mount in the host's mount table (PID 1's mount namespace); other mount "
            "namespaces are not observed.")
EFFECTS = {
    "nosuid": ("NOSUID", "set-user-ID and set-group-ID bits on files there are ignored",
               "a set-user-ID file placed in this shared directory would run with its owner's "
               "privileges"),
    "nodev": ("NODEV", "device files there are not usable as devices",
              "a device file placed in this shared directory would give access to the device")}


def _mount_option(section, digests, mount_point, option):
    status, evidence = _envelope(section, "mounts", base.ARTIFACT_MOUNTS, digests)
    code, holds, broken = EFFECTS[option]

    def answer(result, reason, words, seen=()):
        return (result, reason, words + " " + TMP_NOTE, list(seen), evidence)

    if section.get("evidence") is None:
        return answer(NE, "SECTION_" + status, "the mounts section is %s and holds no evidence."
                      % status)
    for p in (base.P_ACTIVE_STATUS, base.P_ACTIVE_COMPLETE):
        evidence.append(base._pointer(base.ARTIFACT_MOUNTS, p, digests))
    records = base.resolve(section, base.P_ACTIVE)
    if base.resolve(section, base.P_ACTIVE_STATUS) != COLLECTED or \
            base.resolve(section, base.P_ACTIVE_COMPLETE) is not True:
        return answer(NE, "ACTIVE_MOUNTS_NOT_COLLECTED", "the active mount table was not read "
                      "completely.")
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise MalformedEvidence("the active mount records are not a list of objects")
    if not records or any(r.get("source_path") != base.HOST_MOUNT_TABLE for r in records):
        return answer(NE, "HOST_NAMESPACE_NOT_ESTABLISHED", "the active mounts were not read from the "
                      "host's mount table, so they may be one process's view.")
    if any(r.get("parse_status") != "OK" for r in records):
        return answer(NE, "MOUNT_LINE_NOT_PARSED", "a line of the host's mount table could not be "
                      "read, so a mount at %s could be missed." % mount_point)
    hits = [(i, r) for i, r in enumerate(records) if r.get("mount_point") == mount_point]
    for i, _r in hits:
        evidence += [base._pointer(base.ARTIFACT_MOUNTS, "%s/%d/%s" % (base.P_ACTIVE, i, f), digests)
                     for f in ("mount_point", "source_path", "parse_status", "fstype",
                               "mount_options")]
    seen = [{"mount_point": mount_point, "fstype": r.get("fstype"),
             "mount_options": r.get("mount_options")} for _i, r in hits]
    if not hits:
        return answer("NOT_APPLICABLE", "NOT_A_SEPARATE_MOUNT", "%s is not a mount of its own on this "
                      "host, so it has no mount options of its own." % mount_point)
    if len(hits) > 1:
        return answer(NE, "MOUNTED_MORE_THAN_ONCE", "the host's mount table has %d mounts at %s; which "
                      "one is in effect is not decided here." % (len(hits), mount_point), seen)
    options = hits[0][1].get("mount_options")
    if not isinstance(options, list):
        raise MalformedEvidence("a parsed mount has no list of options")
    if option in options:
        return answer("PASS", "MOUNTED_" + code, "%s is mounted %s: %s." % (mount_point, option, holds),
                      seen)
    return answer("FAIL", "MOUNTED_WITHOUT_" + code, "%s is mounted without %s: %s."
                  % (mount_point, option, broken), seen)


def _mount_rule(mount_point, option):
    def rule(section, record, digests):
        return _mount_option(section, digests, mount_point, option)
    return rule


# --- ISE-ACCOUNT-007 / -008: references between the local account files ------------------

ACCOUNT_007, ACCOUNT_008 = _ids("ACCOUNT", 7, 8)
P_MEMBERS = base.P_GROUPS + "/<i>/explicit_members"
_BOTH_FILES = (base.ACCOUNT_001_POINTERS[0],) + tuple(
    (base.ARTIFACT_ACCOUNTS, p) for p in (base.P_STATUS, base.P_GROUP_STATUS, base.P_INCLUDED))
ACCOUNT_007_POINTERS = _BOTH_FILES + tuple(
    (base.ARTIFACT_ACCOUNTS, p) for p in (base.P_PRIMARY_GID, base.P_NAME, base.P_LINE))
ACCOUNT_008_POINTERS = _BOTH_FILES + tuple(
    (base.ARTIFACT_ACCOUNTS, p) for p in (P_MEMBERS, base.P_GNAME, base.P_GLINE))
FILES_NOTE = ("Only /etc/passwd and /etc/group are read; names another identity service supplies are "
              "not observed.")


def _both_files(section, digests):
    """(accounts, groups, None, evidence) or (None, None, the NOT_EVALUATED result, evidence)."""
    status, has, evidence = base._accounts_envelope(section, digests)
    if not has:
        return None, None, (NE, "SECTION_" + status, "the accounts section is %s and holds no "
                            "evidence. " % status + FILES_NOTE, [], evidence), evidence
    included = base._included(section)
    states = (("etc/passwd", base._source_status(section, base.P_STATUS)),
              ("etc/group", base._source_status(section, base.P_GROUP_STATUS)))
    evidence += [base._pointer(base.ARTIFACT_ACCOUNTS, p, digests)
                 for p in (base.P_STATUS, base.P_GROUP_STATUS, base.P_INCLUDED)]
    for name, state in states:
        if state != COLLECTED:
            return None, None, (NE, "SOURCE_" + state, "%s is %s, so a name could be missing from what "
                                "was read. " % (name, state) + FILES_NOTE, [], evidence), evidence
        if name in included:
            return None, None, (NE, "SOURCE_NOT_TESTED", "%s includes a NIS map, which is NOT_TESTED. "
                                % name + FILES_NOTE, [], evidence), evidence
    accounts, groups = base._accounts(section), base._groups(section)
    if any(a[1] is None or a[2] is None for a in accounts) or \
            any(g[1] is None or g[2] is None for g in groups):
        raise MalformedEvidence("a COLLECTED account file holds a record without an exact number or "
                                "name")
    return accounts, groups, None, evidence


def ise_account_007(section, record, digests):
    accounts, groups, gap, evidence = _both_files(section, digests)
    if gap:
        return gap
    gids, seen = set(g[1] for g in groups), []
    for (i, _uid, name, line, shown) in accounts:
        gid = base.resolve(section, base.P_PRIMARY_GID.replace("<i>", str(i)))
        if not base._int(gid):
            raise MalformedEvidence("account %d has no numeric primary GID" % i)
        if gid not in gids:
            seen.append({"name": base._named(name, shown), "passwd_line": line, "primary_gid": gid})
            evidence += [base._pointer(base.ARTIFACT_ACCOUNTS, p.replace("<i>", str(i)), digests)
                         for p in (base.P_PRIMARY_GID, base.P_NAME, base.P_LINE)]
    if seen:
        return ("MANUAL_REVIEW", "PRIMARY_GID_WITHOUT_GROUP", "%d local account(s) have a primary "
                "group number that no local group has; if no other service names it, the next group "
                "given that number gets access to their files. " % len(seen) + FILES_NOTE,
                seen, evidence)
    return ("PASS", "PRIMARY_GIDS_NAMED", "the primary group number of every local account belongs to "
            "a local group. " + FILES_NOTE, [], evidence)


def ise_account_008(section, record, digests):
    accounts, groups, gap, evidence = _both_files(section, digests)
    if gap:
        return gap
    names = set(base._named(a[2], a[4]) for a in accounts) | set("hex:" + a[2] for a in accounts)
    seen = []
    for (i, _gid, name, line, shown) in groups:
        members = base.resolve(section, P_MEMBERS.replace("<i>", str(i)))
        if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
            raise MalformedEvidence("group %d has no list of member names" % i)
        missing = [m for m in members if m not in names]
        if missing:
            seen.append({"group": base._named(name, shown), "group_line": line, "members": missing})
            evidence += [base._pointer(base.ARTIFACT_ACCOUNTS, p.replace("<i>", str(i)), digests)
                         for p in (P_MEMBERS, base.P_GNAME, base.P_GLINE)]
    if seen:
        return ("MANUAL_REVIEW", "MEMBER_WITHOUT_ACCOUNT", "%d local group(s) list a member that is "
                "not a local account; if no other service supplies the name, a new account given it "
                "gets the group's access at once. " % len(seen) + FILES_NOTE, seen, evidence)
    return ("PASS", "MEMBERS_HAVE_ACCOUNTS", "every member listed in a local group is a local account. "
            + FILES_NOTE, [], evidence)


# --- ISE-TIME-001: the clock reported synchronized ---------------------------------------

TIME_001, = _ids("TIME", 1, 1)
ARTIFACT_TIME = "sections/time.json"
P_ANSWER = "/evidence/answer"
P_MECHANISM = "/evidence/mechanism/name"
TIME_001_POINTERS = (("manifest.json", "/manifest_core/auxiliary_artifacts/sections~1time.json"),
                     (ARTIFACT_TIME, P_ANSWER), (ARTIFACT_TIME, P_MECHANISM))
TIME_NOTE = "What the host reported at the time of the run; the time itself is not compared."


def ise_time_001(section, record, digests):
    if section is None:
        return (NE, "SECTION_NOT_IN_RUN", "this run was made by a version that did not collect time "
                "synchronization; a new audit is needed. " + TIME_NOTE, [], [])
    status, evidence = _envelope(section, "time", ARTIFACT_TIME, digests)
    if section.get("evidence") is None:
        return (NE, "SECTION_" + status, "the time section is %s and holds no evidence. " % status
                + TIME_NOTE, [], evidence)
    answer, mechanism = base.resolve(section, P_ANSWER), base.resolve(section, P_MECHANISM)
    evidence += [base._pointer(ARTIFACT_TIME, p, digests) for p in (P_ANSWER, P_MECHANISM)]
    seen = [{"answer": answer, "mechanism": mechanism}]
    if answer == "REPORTED_SYNCHRONIZED":
        return ("PASS", "CLOCK_SYNCHRONIZED", "the kernel and the time service (%s) both reported the "
                "clock synchronized. " % mechanism + TIME_NOTE, seen, evidence)
    if answer == "REPORTED_NOT_SYNCHRONIZED":
        return ("FAIL", "CLOCK_NOT_SYNCHRONIZED", "the host reported that its clock is not "
                "synchronized. A host that has just started can report this for a short time. "
                + TIME_NOTE, seen, evidence)
    if answer == "NOT_ESTABLISHED":
        return (NE, "SYNCHRONIZATION_NOT_ESTABLISHED", "the signals read do not decide whether the "
                "clock is synchronized. " + TIME_NOTE, seen, evidence)
    raise MalformedEvidence("%s holds %r, which the time model does not define" % (P_ANSWER, answer))


# --- ISE-LOG-006: what the audit daemon does when the disk is full -----------------------

LOG_006, = _ids("LOG", 6, 6)
DAEMON_FILE = "/etc/audit/auditd.conf"
FULL_KEY = "disk_full_action"
P_AFILES = "/evidence/files"
P_ADAEMON = "/evidence/daemon_settings"
P_AMALFORMED = "/evidence/daemon_malformed"
LOG_006_POINTERS = base._audit_pointers(
    P_AFILES + "/<i>/path", P_AFILES + "/<i>/status", P_AMALFORMED,
    P_ADAEMON + "/<i>/key", P_ADAEMON + "/<i>/value")
KEEPS_OR_STOPS = ("ROTATE", "SINGLE", "HALT")
FOR_A_PERSON = ("SYSLOG", "SUSPEND", "EXEC")
FULL_NOTE = "The declared setting only; whether the running daemon uses it is not evaluated."


def ise_log_006(section, record, digests):
    gap, evidence = base._audit_section(section, digests)

    def answer(result, code, words, seen=()):
        return (result, code, words + " " + FULL_NOTE, list(seen), evidence)

    if gap and gap[0] != "LEVEL_NOT_RECORDED":           # the declared level is what is read here
        return answer(NE, gap[0], gap[1] + ".")
    files, settings = base.resolve(section, P_AFILES), base.resolve(section, P_ADAEMON)
    broken = base.resolve(section, P_AMALFORMED)
    if not all(isinstance(x, list) for x in (files, settings, broken)) or not all(
            isinstance(x, dict) for x in files + settings):
        raise MalformedEvidence("the audit files or settings are not lists of objects")
    ours = [(i, f) for i, f in enumerate(files) if f.get("path") == DAEMON_FILE]
    if len(ours) > 1:
        raise MalformedEvidence("%s is listed more than once" % DAEMON_FILE)
    if not ours:
        return answer(NE, "DAEMON_CONFIGURATION_NOT_READ", "%s was not read." % DAEMON_FILE)
    (at, entry), = ours
    evidence += [base._pointer(base.ARTIFACT_AUDITSYS, "%s/%d/%s" % (P_AFILES, at, f), digests)
                 for f in ("path", "status")]
    evidence.append(base._pointer(base.ARTIFACT_AUDITSYS, P_AMALFORMED, digests))
    if entry.get("status") != COLLECTED:
        return answer(NE, "DAEMON_CONFIGURATION_" + str(entry.get("status")), "%s is %s."
                      % (DAEMON_FILE, entry.get("status")))
    if broken:
        return answer(NE, "DAEMON_CONFIGURATION_MALFORMED", "a line of %s could not be read."
                      % DAEMON_FILE)
    found = [(i, s) for i, s in enumerate(settings) if s.get("key") == FULL_KEY]
    for i, _s in found:
        evidence += [base._pointer(base.ARTIFACT_AUDITSYS, "%s/%d/%s" % (P_ADAEMON, i, f), digests)
                     for f in ("key", "value")]
    seen = [{FULL_KEY: s.get("value")} for _i, s in found]
    if len(found) != 1:
        return answer(NE, "ACTION_NOT_DECLARED_ONCE", "%s declares disk_full_action %d times, not once."
                      % (DAEMON_FILE, len(found)), seen)
    words = str(found[0][1].get("value") or "").split()
    action = words[0].upper() if words else ""
    if action == "IGNORE":
        return answer("FAIL", "DISK_FULL_IGNORED", "disk_full_action is ignore: when the log disk is "
                      "full, records are lost and the daemon does nothing about it.", seen)
    if action in KEEPS_OR_STOPS:
        return answer("PASS", "DISK_FULL_HANDLED", "disk_full_action is %s: when the log disk is full, "
                      "the daemon frees space or stops normal use of the host." % action.lower(), seen)
    if action in FOR_A_PERSON:
        return answer("MANUAL_REVIEW", "DISK_FULL_STOPS_RECORDING", "disk_full_action is %s: when the "
                      "log disk is full, records are no longer kept unless someone or some program "
                      "acts; whether that is accepted needs a person." % action.lower(), seen)
    return answer(NE, "ACTION_NOT_KNOWN", "disk_full_action has a value this criterion does not know.",
                  seen)


_SSH, _PAM, _SUDO = (base.ARTIFACT_SSH,), (ARTIFACT_PAM,), (base.ARTIFACT_SUDO,)
_MOUNTS, _ACCOUNTS = (base.ARTIFACT_MOUNTS,), (base.ARTIFACT_ACCOUNTS,)
EVALUATORS = {
    SSH_006: (ise_ssh_006, SSH_POINTERS, _SSH),
    SSH_007: (ise_ssh_007, SSH_POINTERS, _SSH),
    SSH_008: (ise_ssh_008, SSH_POINTERS, _SSH),
    SSH_009: (ise_ssh_009, SSH_POINTERS, _SSH),
    SSH_010: (ise_ssh_010, SSH_POINTERS, _SSH),
    SSH_011: (ise_ssh_011, SSH_POINTERS, _SSH),
    SSH_012: (ise_ssh_012, SSH_POINTERS, _SSH),
    AUTH_002: (ise_auth_002, PAM_POINTERS, _PAM),
    AUTH_003: (ise_auth_003, PAM_POINTERS, _PAM),
    AUTH_004: (ise_auth_004, AUTH_004_POINTERS, (base.ARTIFACT_LOGIN,)),
    PRIV_003: (ise_priv_003, PRIV_003_POINTERS, _SUDO),
    PRIV_004: (ise_priv_004, PRIV_004_POINTERS, _SUDO),
    STORAGE_003: (_mount_rule("/tmp", "nosuid"), STORAGE_POINTERS, _MOUNTS),
    STORAGE_004: (_mount_rule("/tmp", "nodev"), STORAGE_POINTERS, _MOUNTS),
    STORAGE_005: (_mount_rule("/var/tmp", "nosuid"), STORAGE_POINTERS, _MOUNTS),
    STORAGE_006: (_mount_rule("/var/tmp", "nodev"), STORAGE_POINTERS, _MOUNTS),
    ACCOUNT_007: (ise_account_007, ACCOUNT_007_POINTERS, _ACCOUNTS),
    ACCOUNT_008: (ise_account_008, ACCOUNT_008_POINTERS, _ACCOUNTS),
    TIME_001: (ise_time_001, TIME_001_POINTERS, (ARTIFACT_TIME,)),
    LOG_006: (ise_log_006, LOG_006_POINTERS, (base.ARTIFACT_AUDITSYS,)),
}
SCOPE_DIMENSION = dict([(c, "resolved") for c in EVALUATORS if c.startswith("ISE-SSH-")]
                       + [(c, "active") for c in EVALUATORS if c.startswith("ISE-STORAGE-")]
                       + [(TIME_001, "active")])
