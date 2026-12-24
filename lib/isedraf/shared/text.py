# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The one way prose is joined and ended: a reason is ended once, never twice.
# Implements: SCOPE-022, OUT-013
#
# A reason is written by its collector as a sentence, often with its own full stop, and is
# later placed inside other prose: after "is PARTIAL: ", before "; " when several reasons
# are joined, inside parentheses, at the end of a report paragraph. Each place used to add
# its own punctuation, so a reason that already ended a sentence printed "observed.." or
# "none.; LEVEL_NOT_COLLECTED" (v0.8 merge, D2 and D6). Every place that composes prose
# from a reason uses these three functions instead, so the rule lives in one place.
#
# recorded() is for a reason that a stored run holds and that is shown again: the evidence keeps
# its text, and what an earlier version wrote wrongly is not repeated to a reader.
#
# The same holds for characters that a terminal, a Markdown viewer or a spreadsheet would act on
# instead of showing (OUT-013, T-22): visible() is the one place that names them. Text without
# such a character comes out unchanged.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Clause, sentence and join: prose composition with each stop written once; visible text."""
import re

_TERMINAL = (".", "!", "?")

# What XML forbids, what an XML reader changes (CR), and the control and direction characters
# OUT-013 names. TAB and LF are layout and stay: a caller that must keep one line folds them.
ESCAPED = re.compile("[%s]" % "".join("%s-%s" % (chr(a), chr(b)) for a, b in (
    (0x00, 0x08), (0x0b, 0x1f), (0x7f, 0x9f), (0x200e, 0x200f), (0x202a, 0x202e),
    (0x2066, 0x2069), (0xd800, 0xdfff), (0xfffe, 0xffff))))


def visible(text):
    """`text` with every such character written as its hexadecimal escape, never dropped: a
    dropped one could make two names look the same."""
    return ESCAPED.sub(lambda c: ("\\x%02x" if ord(c.group()) < 256 else "\\u%04x")
                        % ord(c.group()), "%s" % (text,))


# Until v0.9.0 the audit subsystem's reason ended with this also when no level was short: it named
# a list of levels that was empty. A stored run keeps that text.
DECLARED_SHORT = ("LEVEL_NOT_COLLECTED: the declared configuration is at level %s; every other "
                  "level was collected.")
_NO_LEVEL_NAMED = re.compile(
    r"LEVEL_NOT_COLLECTED: not every level of the audit subsystem was fully collected: ; the "
    r"declared configuration is at level ([A-Z_]+)\.?\Z")


def recorded(reason):
    """A stored reason as it is shown; None when it gives none. Only a statement that names no
    level is changed: dropped when every level was collected, else said for the one that is short."""
    found = _NO_LEVEL_NAMED.search(reason) if isinstance(reason, str) else None
    if not found:
        return reason
    level = found.group(1)
    return join([clause(reason[:found.start()]),
                 None if level == "COLLECTED" else DECLARED_SHORT % level])


def clause(text):
    """`text` ready to stand inside a sentence: no surrounding blanks, no closing full stops.
    An ellipsis is kept; None and "" stay as they are."""
    if not text:
        return text
    text = text.strip()
    if text.endswith("..."):
        return text
    while text.endswith(".") or text.endswith(";") or text.endswith(","):
        text = text[:-1].rstrip()
    return text


def sentence(text):
    """`text` ending with exactly one terminal stop. None and "" stay as they are."""
    if not text:
        return text
    text = clause(text)
    return text if text.endswith(_TERMINAL) else text + "."


def join(parts, separator="; "):
    """The non-empty `parts` joined by `separator`, each but the last as a clause, so no stop
    stands before a separator; the last part keeps its own ending. None when there is none.
    Parts with no closing stop and no surrounding blanks come out as a plain join gives them."""
    texts = [p.strip() for p in parts if p and p.strip()]
    if not texts:
        return None
    return separator.join([clause(t) for t in texts[:-1]] + texts[-1:])


def sentences(parts):
    """The non-empty `parts` as sentences, each ended once, separated by a blank; None when
    there is none."""
    texts = [sentence(p) for p in parts if p and p.strip()]
    return " ".join(texts) if texts else None


def join_sentence(parts, separator="; "):
    """The non-empty `parts` joined as clauses and ended once ("first; second.")."""
    joined = join(parts, separator)
    return sentence(joined) if joined else None
