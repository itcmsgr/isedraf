# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: What the collection script drops from a configuration file: comment lines and credentials.
# Implements: D-136, D-137
#
# The script reduces a file on the examined host, in Bash (script.py). This module is the same
# reduction in Python. The import applies it to what the bundle holds and refuses a bundle that it
# would still change, so content that had to be removed is never taken in and never cleaned here.
# tests/test_offline_collector.py runs both over the same lines and compares the bytes.
#
# A credential is recognised by the name of its option (password=, bindpw=, --token VALUE), or by
# its place in a login (//name:VALUE@host). Its value is replaced by one fixed marker whatever it
# is; the option stays, so nothing reads as absent. A bare word that is a password and carries no
# such name cannot be recognised.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Comment lines and credentials of a configuration file."""
import re

from . import definitions

MARKER = "WITHHELD-BY-ISEDRAF"

# The last word of an option name whose value is a credential; a digit may follow (password2=).
NAMES = ("pass", "passwd", "password", "passphrase", "pwd", "pw", "psk", "secret", "token",
         "credential", "credentials", "apikey", "api_key", "api-key")

# reduction -> (comment characters, whether a backslash joins the next line, style). Each is what
# the native parser of that format does.
FORMATS = {
    definitions.COMMENTS: ("#", False, "plain"),
    definitions.INI: ("#;", False, "plain"),
    definitions.CHRONY: ("#!;%", False, "plain"),
    definitions.PAM: ("#", True, "pam"),
    definitions.SUDOERS: ("#", True, "sudoers"),
    definitions.FSTAB: ("#", False, "options"),
    definitions.MOUNT_TABLE: ("", False, "options"),
}
STYLES = ("plain", "pam", "sudoers", "options")

_SPACE = " \t\n\x0b\x0c\r"
_KEPT = re.compile(r"#(?:include(?:dir)?[ \t]|[0-9])")


def either_case(text):
    """text as an expression that ignores case, for a shell and for Python alike."""
    return "".join("[%s%s]" % (c.upper(), c) if c.isalpha() else c for c in text)


# The names as one expression; script.py puts the same text into the shell functions.
NAME = "[A-Za-z0-9_.-]*(%s)[0-9]?" % "|".join(either_case(n) for n in NAMES)
USER_NAME = "%s(%s)?" % (either_case("user"), either_case("name"))
_LOGIN_NAME = "//[^/%s:@]*:" % _SPACE
_EXPRESSIONS = {
    "plain": r"(?<![A-Za-z0-9_.-])%s([ \t]*\\?=[ \t]*|[ \t]+)|%s" % (NAME, _LOGIN_NAME),
    "sudoers": r"(?<![A-Za-z0-9_.-])%s(\\?=|[ \t]+)|%s" % (NAME, _LOGIN_NAME),
    "options": r"(?<![A-Za-z0-9_.-])%s=|%s|%s=[^%s,:%%]{0,200}[:%%]" % (
        NAME, _LOGIN_NAME, USER_NAME, _SPACE),
}
_EXPRESSIONS["pam"] = _EXPRESSIONS["plain"]
_SECRET = dict((style, re.compile(text)) for style, text in _EXPRESSIONS.items())
_WORD_TEXT = {"plain": r"[^%s]*" % _SPACE, "pam": r"[^%s]*" % _SPACE,
              "sudoers": r"(\\.|[^%s,:\\])*" % _SPACE,
              "options": r"(\\.|,,|[^%s,\\])*" % _SPACE}
_IN_QUOTES = re.compile(r"(\\.|[^%s\"\\])*" % _SPACE)      # the value of a quoted Defaults option
_WORD = dict((style, re.compile(text)) for style, text in _WORD_TEXT.items())
_QUOTED = dict((style, re.compile(r"(\"(\\.|[^\"\\])*\"|'[^']*')" + text))
               for style, text in _WORD_TEXT.items())
_CLOSE = {'"': re.compile(r'(\\.|[^"\\])*"'), "]": re.compile(r"(\\.|[^]\\])*\]")}
_INSIDE = re.compile(r"(\\.|[^]\\])*")
_LOGIN = re.compile(r"[^/%s]*@" % _SPACE)


class _Lines(object):
    """The state one file's lines share: an open comment, value or command."""

    def __init__(self, reduction):
        self.marks, self.join, self.style = FORMATS[reduction]
        self.open = self.carry = ""
        self.defaults = self.command = self.quoted = False

    def line(self, text):
        joined = self.join and text.endswith("\\")
        bare = text.lstrip(_SPACE)
        comment = self.open == "comment" or (
            not self.open and bare[:1] != "" and bare[0] in self.marks
            and not (self.style == "sudoers" and _KEPT.match(bare)))
        if not self.open:
            self.carry, self.command, self.quoted = "", False, False
            self.defaults = bare.startswith("Defaults")
        self.open = "" if not joined else "comment" if comment else "setting"
        if comment:
            return "# \\" if joined else "#"
        return self._withhold(text[:-1], "\\") if joined else self._withhold(text, "")

    def _seen(self, piece):
        """Follow the bracket of a PAM argument, and the quotes and the command part of a sudoers
        line."""
        if piece.count('"') % 2:
            self.quoted = not self.quoted
        opened, closed = piece.rfind("["), piece.rfind("]")
        if opened != closed:
            self.bracket = opened > closed
        cut = piece.rfind(":")
        self.command = "/" in piece[cut + 1:] or (cut < 0 and self.command)

    def _word(self, text, at):
        """Where the unquoted value that starts at "at" ends."""
        inside = self.style == "sudoers" and self.defaults and self.quoted
        return (_IN_QUOTES if inside else _WORD[self.style]).match(text, at).end()

    def _withhold(self, text, end):
        out, at, self.bracket = [], 0, False
        if self.carry:
            at = self._carried(text, end, out)
        while True:
            found = _SECRET[self.style].search(text, at)
            if found is None:
                break
            before, name = text[at:found.start()], found.group(0)
            out += [before, name]
            at = found.end()
            self._seen(before)
            if name.startswith("//"):
                login = _LOGIN.match(text, at)
                if login and login.end() - 1 > at:
                    out.append(MARKER)
                    at = login.end() - 1
            elif "=" not in name:
                if name.startswith("--"):
                    if at == len(text) and end:
                        self.carry = "next"
                    elif not text.startswith("-", at):
                        at = self._value(text, at, end, out)
            elif not (self.style == "sudoers" and not name.endswith("\\=")
                      and not self.defaults and not self.command) and not (
                          "credential" in name.lower() and text[at:at + 1] in ("/", "~")):
                at = self._value(text, at, end, out)
            self._seen(name)
        self._seen(text[at:])
        return "".join(out) + text[at:] + end

    def _value(self, text, at, end, out):
        """Put the marker in the place of the value that starts at "at"; the place after it."""
        quote, close = "", ""
        if self.style == "pam" and self.bracket:
            stop = _INSIDE.match(text, at).end()
            if stop == len(text) and end:
                self.carry = "]"
        else:
            quoted = None if self.quoted else _QUOTED[self.style].match(text, at)
            if quoted:
                stop, quote = quoted.end(), text[at]
                close = quote
            elif text.startswith('"', at) and end and not self.quoted:
                stop, quote, self.carry = len(text), '"', '"'
            else:
                stop = self._word(text, at)
                if stop == len(text) and end and self.style == "sudoers":
                    self.carry = "word"
        if stop > at:
            out.append(quote + MARKER + close)
        return stop

    def _carried(self, text, end, out):
        """The rest of a value that the line before began."""
        carry, self.carry = self.carry, ""
        if carry in _CLOSE:
            found = _CLOSE[carry].match(text)
            out.append(MARKER + (carry if found else ""))
            if found:
                return found.end()
            self.carry = carry if end else ""
            return len(text)
        at = len(text) - len(text.lstrip(_SPACE))
        out.append(text[:at])
        if at == len(text):
            self.carry = carry if end else ""
        elif carry == "word":
            stop = self._word(text, at)
            if stop > at:
                out.append(MARKER)
            if stop == len(text) and end:
                self.carry = "word"
            return stop
        elif not text.startswith("-", at):
            return self._value(text, at, end, out)
        return at


def reduce(reduction, content):
    """The reduced form of these bytes; the same number of lines. reduction is in FORMATS."""
    # One character for one byte: a shell in the C locale sees bytes, and nothing is lost.
    lines, state = content.decode("latin-1").split("\n"), _Lines(reduction)
    last = lines.pop()
    out = [state.line(line) for line in lines]
    return "\n".join(out + [state.line(last) if last else ""]).encode("latin-1")
