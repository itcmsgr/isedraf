<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.8: Linux audit subsystem, step 1 — the declared configuration

Status: IMPLEMENTED on the lane branch, pending the D-115 extension (see section 7). Owner GO
2026-12-20: capability-free collection first (OD-V08-AU-2). This note records what step 1 does
and does not do. Requirement and decision IDs only; no other source is authority here.

## 1. Scope

One audit section, `auditsys` (OD-V08-AU-10), in `lib/isedraf/auditsys/`:

| Module | Role |
|---|---|
| `sources.py` | pure parsers: daemon `key = value` settings, rule lines, load order, derived views |
| `model.py` | levels, source statuses, answer vocabulary, field classes (SCOPE-045) |
| `answers.py` | the DECLARED answers, DERIVED only (D-79) |
| `acquire.py` | file reads at fixed paths under the collection root; nothing executed |

The section keeps four levels apart (DECLARED, ACTIVE, OBSERVED, HEALTH). Step 1 collects
DECLARED only. The other three are recorded `NOT_TESTED` with reason `LEVEL_NOT_COLLECTED`, each
with its own coverage record (`NOT_SUPPORTED`, no access requirement), so their absence is never
read as "nothing there" (REC-003). The section's status is the worst of its four levels, so it is
`NOT_TESTED` in this step even when every declared file was read.

Never done in this step: the audit control tool in any mode, the rule compiler in any mode, any
service manager call, any log read, any audit-control authority. No capability is added (D-26,
D-123, AUTH-028 unchanged).

## 2. Sources

| Path (under the collection root) | Read as |
|---|---|
| `/etc/audit` | directory listing (presence and access only) |
| `/etc/audit/auditd.conf` | daemon settings |
| `/etc/audit/audit.rules` | the compiled rule file (set `composite`) |
| `/etc/audit/rules.d/*.rules` | the rules directory (set `rules.d`), in load order |
| `/etc/audit/plugins.d` | names of `*.conf` only, inventory context |
| `/usr/sbin/auditd`, `/usr/sbin/auditctl`, `/usr/sbin/augenrules` and the `/sbin` forms | presence only (`lexists`), never executed |

Per source: `COLLECTED`, `NOT_PRESENT`, `PERMISSION_DENIED`, `POSSIBLE_MAC_DENIAL` (a refusal where
the mode bits allow this identity, with SELinux enforcing or AppArmor enabled; PRIV-021 hint),
`NOT_REGULAR` (a link is recorded and not followed; a directory or special file is not read),
`TRUNCATED` (1 MiB per file, 4 MiB together, 1024 names per directory), `NOT_PREDICTED` (section 3)
and `ERROR`.

The DECLARED level: absent `/etc/audit` is `NOT_TESTED` `AUDIT_CONFIGURATION_ABSENT`; otherwise
an absent file is a fact, every failure counts, and the level is `COLLECTED`, `PARTIAL`,
`NOT_TESTED` (nothing could be read) or `ERROR` (SCOPE-022). On most hosts `/etc/audit` is readable
by root only, so an unprivileged run records `PERMISSION_DENIED`. The Full Audit engine reads as its
own reduced identity and no fixed operation for these files is registered, so it records the same.

## 3. Rule normalization (owner correction C-4)

Kept as meaning: rule order (a `position` across the whole set in load order), whether a rule is appended (`-a`) or prepended (`-A`),
`never` actions and the `exclude` list, the order of `-F` fields, the grouping of `-S` syscalls, the
spelling of keys (`-k` is not rewritten as `-F key=`), and every control line.

Made one form, because the loader reads them as the same rule: runs of blanks; a short option with
an attached argument; `--option=value`; the order of the action/list pair (written action first).

A line that cannot be read with certainty is kept verbatim: `MALFORMED` (unknown option, missing
argument, a value outside the documented range) or `UNNORMALIZED` (a quote, a carriage return, an
undecodable byte, written as `\xNN`). It is never dropped and never counted as equal; any such
line makes the answers that depend on it `ANSWER_UNKNOWN`.

Control lines (`-D`, `-b`, `-f`, `-e`, `-r`, `--backlog_wait_time`, `--loginuid-immutable`, `-c`,
`-i`) are rule records of kind `CONTROL`, and `declared_settings` holds the last declared value of
each, per set. They are DECLARED, never ACTIVE.

Load order and the compiled-file comparison are ISEDRAF's own reconstruction of the rule compiler
(EXTERNAL INFORMATION, read from the compiler script on Rocky Linux 9.7 on 2026-12-20; other
distributions to verify): names ending in `.rules`, hidden names excluded, ordered as GNU `ls -v`
orders versions, concatenated with comment and empty lines dropped; the last bare `-D`, the last
`-b` and the last `-f` first, the last `-e` last, every other line in place.
`composite_consistency` is `SAME`, `DIFFERS`, `NOT_ESTABLISHED`, `NOT_APPLICABLE` (a side was
read and declares no rules) or `NOT_TESTED` (the configuration was not examined, so nothing was
compared) (DERIVED).
`load_order.differs_from_byte_order` flags a directory whose version order is not its byte order.
The compiler lists names unquoted, so a name with a blank or a pattern character is not predicted:
it is recorded `NOT_PREDICTED`, not read, and the rules directory's answers become
`ANSWER_NOT_TESTED`. That compiler also drops one trailing carriage return; this step does not
assume it elsewhere, so such a line stays `UNNORMALIZED`.

## 4. Answers (AU-4, AU-9, correction C-1)

A third vocabulary, prefixed in JSON: `ANSWER_YES`, `ANSWER_NO`, `ANSWER_PARTIAL`, `ANSWER_UNKNOWN`,
`ANSWER_NOT_TESTED`; each answer is labelled `DECLARED` and carries its basis and reason. Six
configuration questions: declared immutable (`-e 2`), declared failure mode, declared backlog
limit, declared login identity immutable, declared rules that suppress records, and declared local
log writing. No recording question is answered. A needed source not read gives
`ANSWER_NOT_TESTED`; two declared sets that disagree, a repeated key, an absent key (the daemon's
built-in default is never assumed) or an unparsed line give `ANSWER_UNKNOWN`.

## 5. Field classes and method (SCOPE-045, D-45, correction C-7)

`model.CLASSIFICATION` gives every field of the three entity lists (`files`, `daemon_settings`,
`rules`) one class, and `model.OUTSIDE` every other key; nothing outside the lists is STATE. Rule
`raw` text, line numbers, file digests and sizes are not STATE, so whitespace, comments and line
moves are not changes; order, content and declared values are. `model.PROJECTION` is in the shape
`baseline/projection.py` reads. The method tables (`rule_normalization_table`, `conf_key_table`,
`load_order_rule`) are versioned in `sources.py` and recorded in `method_tables`; a change bumps the
section's parser version in `audit.PARSER_VERSIONS`.

The section is not in the profile `v0.4-default-1`, which is unchanged, so neither the new section
nor any change inside it produces a delta row, and a baseline approved before the section existed
compares UNCHANGED. From v0.9 a new baseline tracks its declared part (`auditsys.declared`) when the
approved run holds it (`v0.9-default-1`, D-140).

## 6. Exit code (OD-V08-AU-11)

`status.COVERAGE_ONLY_SECTIONS` names `auditsys`. Its own status and reason stay in the section, the
Evidence Limits Manifest, the report's area list and the CLI summary (under "Coverage limits"), but
it does not decide run completeness, the report's completeness or the exit code. A collector that
raised (no evidence object) still counts: that is an engine failure, not a coverage limit.

## 7. What needs the owner

- The D-115 closed set gains `sections/auditsys.json`, required per audit run from `0.8.0-dev`
  (`snapshot.AUDITSYS_SECTION_REQUIRED_FROM`; `verify.py` enforces it), on the terms the time
  section has. The frozen texts naming the auxiliary set need the amendment before merge, as for
  the time section.
- Whether the exit-code exemption should also hold for Full Audit once the declared files are read
  there through a fixed operation (OD-V08-AU-11 was ruled for the Standard Audit).
- The reason token for the three levels not collected (`LEVEL_NOT_COLLECTED` here, where the
  planning text proposed `REQUIRES_FULL_AUDIT`, which would send an operator to a route that does
  not collect them either).
- File digests are OBSERVATION here, where the planning text listed them as STATE.

## 8. The kernel level and the daemon's service (parser version 2)

`auditsys/kernel.py` reads three texts and runs nothing: the output of the two audit-control queries
of D-135 (status, loaded rules) and of one query to the service manager. No route acquires the first
two in this version, so ACTIVE stays `NOT_TESTED`. The service query is unprivileged and runs on the
live host in both modes; with it, HEALTH is `PARTIAL`.

An unknown layout, a repeated or missing name and an empty listing are `ERROR`, never a zero and never
"no rules". Counters are OBSERVATION and are never compared.

The kernel lists rules in its own form. Measured with `auditctl` 3.1.2 on 2026-12-22: grouped by
filter list, prepended rules first, `-k` as a field, an unset login identity as `-1`, no closing slash
on a watched directory. `loaded_comparison` therefore compares one canonical form per filter list and
in order: `SAME`, `DIFFERS`, `NO_RULES`, `NOT_TESTED`, or `NOT_ESTABLISHED` where a rule that did not
match could be another spelling of the same rule. The compiled rule file is compared; the rules
directory stands in when there is none. Other tool versions remain to be measured.

## 9. The D-135 operations

`read_audit_declared_config_v1` and `read_audit_log_window_v1` are `IMPLEMENTED` and validated on
Debian 12, Ubuntu 24.04, Rocky 9 and AlmaLinux 9 (AUTH-025): a Full Audit requests them.
`read_audit_kernel_status_v1` and `read_audit_kernel_rules_v1` are admitted too, each through its own
probe unit.

- **Exit code (D-135 item 10).** When the operation read the configuration, the DECLARED level counts
  in the run's completeness: not `COLLECTED` gives exit 2. The other levels stay coverage limits. A
  host without `/etc/audit` is not incomplete, and a Standard Audit keeps its exit codes.

- **Declared configuration.** The supervisor opens `/etc/audit` without following a link and reads
  only the tree of D-135 item 2 relative to it. The engine applies the same rules to the answer as to
  files it reads itself. For `plugins.d` only the names are returned.
- **Audit-control probe.** `launcher/probe.py` starts one transient unit per admitted query, before
  the main unit. The unit runs `setpriv` and then `auditctl -s` or `auditctl -l`, and no ISEDRAF
  code. The supervisor has no contract for these queries.
- **Hand-over.** The outer entry writes the raw output to one new root-only file in `/run`, opened and
  checked by descriptor (D-137). The main unit reads it the same way and answers the engine's two
  requests from it. The outer entry removes the file when the main unit has ended.
- **One reading.** The kernel is asked before the audit and not again (D-135 item 11). The report and
  `explain` say so, and say that a change during the run is not detected.
- **Failures.** A missing tool, a refused capability or no answer from the kernel is `NOT_TESTED`. A
  timeout, too much output, a failed tool or a failed hand-over is `ERROR`. A kernel query does not
  change the exit code of the audit.
