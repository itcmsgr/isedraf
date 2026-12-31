# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: The numbered steps of a run: what is shown on the error stream and logged.
# Implements: D-129, SCOPE-077, AUTH-020
#
# One run has at most one Run object, held here. Every function below does nothing when no run
# was started, so a caller that is used without progress (the tests, isedraf identity) behaves
# exactly as it did before.
#
# The vocabulary is closed. A step, an event, a status, a tool or an operation is one of the names
# listed here or in the operation registry; numbers are bounded integers; the only time is the
# clock's. record() refuses anything else, so a collected value - an account, a path, a host name -
# has no way into a line. Nothing here is evidence: no value enters a snapshot, the ledger or a
# hash, and no failure here changes a run's result or exit code.
#
# Text goes to a descriptor, never to standard output. It has no colour, no cursor movement, no
# percentage and no estimate: only what was measured. Elapsed time comes from times(2), which a
# clock step does not move.
#
# The root route: the outer entry runs the audit in a systemd unit and sees only its two pipes.
# The unit may name its steps with marker lines on its error pipe; the outer entry accepts a marker
# only when it is exactly one of the closed forms and moves forward in the plan. AUTH-020 admits
# them (D-141 part C); Full Audits on the four platforms showed them on 2026-12-23.
#
# meta:type="library"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged; also the root route's outer entry"
# meta:mutates="none"
# meta:binaries=""
# =============================================================================
"""Progress of one run: closed vocabulary, numbered steps, signals."""
import json
import os
import re
import signal

from isedraf import hostio, ids
from isedraf.status import COLLECTED, ERROR, NOT_TESTED, PARTIAL
from isedraf.supervisor import contracts

# Owner gate (D-141 part C, AUTH-020). While this is False the unit writes no marker and the outer
# entry looks for none.
UNIT_MARKERS_ADMITTED = True

SILENCE_SECONDS = 10.0          # a step silent this long gets a line with measured facts
TICK_SECONDS = 1.0

# --- the closed vocabulary ----------------------------------------------------------------
OPERATIONS = ("audit", "evaluate", "report")

# The audit sections, in audit.SECTIONS' order (a test holds them equal; this module is below it).
SECTION_STEPS = ("inventory", "nss", "hostname", "accounts", "sudo", "ssh", "pam",
                 "loginpolicy", "mounts", "authorizedkeys", "time", "auditsys")
TITLES = {
    "host": "check this host",
    "probe": "query the kernel audit state",
    "unit": "run the unit",
    "start": "start the Full Audit unit",
    "store": "check the evidence store",
    "ledger": "lock and check the ledger",
    "identity": "read the host identity",
    "inventory": "collect the host inventory",
    "nss": "collect name service sources",
    "hostname": "collect the host name",
    "accounts": "collect accounts and groups",
    "sudo": "collect the sudo policy",
    "ssh": "collect SSH server settings",
    "pam": "collect PAM configuration",
    "loginpolicy": "collect the login policy",
    "mounts": "collect mounts",
    "authorizedkeys": "collect SSH authorized keys",
    "time": "collect time synchronization",
    "auditsys": "collect the audit subsystem",
    "commit": "commit",
    "verify": "verify the store",
    "evaluate": "verify and evaluate the run",
    "read": "read the committed run",
    "build": "build the report",
    "render": "write the report",
    "save": "save the report",
}

RUNNING, DONE, FAILED, INTERRUPTED = "RUNNING", "DONE", "FAILED", "INTERRUPTED"
COMPLETED, COMPLETED_INCOMPLETE = "COMPLETED", "COMPLETED_INCOMPLETE"
STEP_STATUSES = (DONE, FAILED, INTERRUPTED, COLLECTED, PARTIAL, NOT_TESTED, ERROR)
RESULTS = {COMPLETED: "completed", COMPLETED_INCOMPLETE: "completed with incomplete areas",
           INTERRUPTED: "interrupted", FAILED: "failed"}
STATUSES = (RUNNING,) + STEP_STATUSES + (COMPLETED, COMPLETED_INCOMPLETE)
_WORDS = {RUNNING: "running", DONE: "done", FAILED: "failed", INTERRUPTED: "interrupted"}

RUN_STARTED, RUN_ENDED = "RUN_STARTED", "RUN_ENDED"
STEP_STARTED, STEP_ENDED = "STEP_STARTED", "STEP_ENDED"
ACTIVITY_STARTED, ACTIVITY_ENDED = "ACTIVITY_STARTED", "ACTIVITY_ENDED"
STILL_RUNNING, RUN_COMMITTED = "STILL_RUNNING", "RUN_COMMITTED"
SIGNAL_RECEIVED, LOG_LIMIT_REACHED = "SIGNAL_RECEIVED", "LOG_LIMIT_REACHED"
EVENTS = (RUN_STARTED, RUN_ENDED, STEP_STARTED, STEP_ENDED, ACTIVITY_STARTED, ACTIVITY_ENDED,
          STILL_RUNNING, RUN_COMMITTED, SIGNAL_RECEIVED, LOG_LIMIT_REACHED)

FINAL_EVENTS = (SIGNAL_RECEIVED, RUN_ENDED)      # written even when the log is at its bound

# The programs collectors run through hostio.run (a test compares the list with the collectors);
# another name is logged as OTHER_TOOL, never as it is.
TOOLS = ("chronyc", "dpkg-query", "ip", "resolvectl", "rpm", "systemd-detect-virt", "timedatectl")
OTHER_TOOL = "other-tool"
ACTIVITIES = frozenset(TOOLS + (OTHER_TOOL,) + tuple(contracts.CONTRACTS)
                       + tuple(contracts.PROBE_CONTRACTS))
SIGNALS = {signal.SIGINT: "SIGINT", signal.SIGTERM: "SIGTERM", signal.SIGHUP: "SIGHUP"}
NUMBER_LIMIT = 10 ** 9


class OutsideVocabulary(ValueError):
    """A value that no line may carry. It is not repeated in the message."""


class Interrupted(BaseException):
    """The operator stopped the run. Not an Exception: a collector's own handling of errors
    must not turn a stop into an ERROR section."""

    def __init__(self, signum):
        super(Interrupted, self).__init__(signum)
        self.signum = signum


def _one_of(value, allowed):
    if value is not None and (isinstance(value, bool) or not isinstance(value, (str, int))
                              or value not in allowed):
        raise OutsideVocabulary("a name outside the closed vocabulary")
    return value


def _number(value, limit=NUMBER_LIMIT):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
        raise OutsideVocabulary("a number outside its bound")
    return value


def record(utc, elapsed_ms, operation, event, step=None, position=None, total=None,
           status=None, duration_ms=None, activity=None, exit_code=None, signum=None):
    """One log line as bytes, or OutsideVocabulary. The only builder of a log line."""
    if not isinstance(utc, str) or not ids.TS_RE.match(utc) or utc.endswith("\n"):
        raise OutsideVocabulary("not a UTC time")
    if operation is None or event is None:
        raise OutsideVocabulary("a line without its operation or event")
    body = [("utc", utc), ("elapsed_ms", _number(elapsed_ms)),
            ("operation", _one_of(operation, OPERATIONS)), ("event", _one_of(event, EVENTS)),
            ("step", _one_of(step, TITLES)), ("position", _number(position)),
            ("total", _number(total)), ("status", _one_of(status, STATUSES)),
            ("duration_ms", _number(duration_ms)), ("activity", _one_of(activity, ACTIVITIES)),
            ("exit_code", _number(exit_code, 255)),
            ("signal", None if signum is None else SIGNALS[_one_of(signum, SIGNALS)])]
    return ("{" + ",".join("%s:%s" % (json.dumps(k), json.dumps(v)) for k, v in body)
            + "}\n").encode("ascii")


# --- the plans ----------------------------------------------------------------------------

def user_plan(operation, save=False):
    if operation == "audit":
        return ("store", "ledger", "identity") + SECTION_STEPS + ("commit", "verify")
    if operation == "evaluate":
        return ("store", "evaluate", "commit")
    return ("read", "build", "render") + (("save",) if save else ())


def unit_step(operation):
    """The outer entry's own step while the unit runs."""
    return "start" if operation == "audit" and UNIT_MARKERS_ADMITTED else "unit"


def root_plan(operation, probe=False):
    plan = ("host",) + (("probe",) if probe and operation == "audit" else ())
    plan += (unit_step(operation),)
    if operation == "audit" and UNIT_MARKERS_ADMITTED:
        plan += ("store", "ledger") + SECTION_STEPS + ("identity", "commit", "verify")
    return plan


# --- one run ------------------------------------------------------------------------------

def clock():
    """Seconds from a fixed point in the past; not moved by a change of the wall clock."""
    return os.times()[4]


def _ms(seconds):
    return min(NUMBER_LIMIT, max(0, int(round(seconds * 1000))))


def _write(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


class Run(object):
    """The steps of one run and where they are told: a screen, a log, a marker pipe.

    `opener` returns the run log, None while its store does not exist yet, or raises when it
    cannot be made; it is asked again at each step until one of the last two happens."""

    def __init__(self, operation, plan, command="", screen=None, opener=None, marker=None,
                 relayed=False, notice=2):
        self.operation, self.plan, self.command = operation, tuple(plan), command
        self.screen, self.opener, self.marker = screen, opener, marker
        self.relayed, self.notice = relayed, notice
        self.log = None
        self.started = self.last = self.step_started = clock()
        self.step = self.last_step = None
        self.activity, self.activity_started = None, None
        self.committed = None if relayed else False
        self.received, self.held, self.raises, self.busy = None, False, False, False

    # telling
    def say(self, *lines):
        self.last = clock()
        if self.screen is None:
            return
        try:
            _write(self.screen, ("\n".join(lines) + "\n").encode("ascii", "replace"))
        except OSError:
            self.screen = None              # a closed terminal never ends or changes a run

    def tell(self, *lines):
        """A notice the operator gets even without progress."""
        try:
            _write(self.notice, ("\n".join(lines) + "\n").encode("ascii", "replace"))
        except OSError:
            pass

    def emit(self, event, step=None, **fields):
        self._open_log()
        now = clock()
        step = step or self.step
        try:
            line = record(ids.now_utc(), _ms(now - self.started), self.operation, event,
                          step=step, position=self.position(step), total=len(self.plan),
                          **fields)
        except OutsideVocabulary:
            return                          # never written, never shown
        self._write_log(line, event)
        if self.marker is not None and event in MARKER_EVENTS:
            try:
                _write(self.marker, marker(event, step, fields.get("status"),
                                           fields.get("activity")))
            except (OSError, OutsideVocabulary):
                self.marker = None

    def _write_log(self, line, event):
        log = self.log
        if log is None or (log.limited and event not in FINAL_EVENTS):
            return
        if event not in FINAL_EVENTS and not log.fits(line):
            log.limited = True              # said once; the last lines have their own room
            line = record(ids.now_utc(), _ms(clock() - self.started), self.operation,
                          LOG_LIMIT_REACHED)
        if not log.write(line):
            self._log_failed(log.failure)
            log.close()

    def _open_log(self):
        if self.log is not None or self.opener is None:
            return
        try:
            self.log = self.opener()
        except Exception as exc:            # whatever it is, the run goes on without a log
            self._log_failed(getattr(exc, "token", None))
            return
        if self.log is not None:
            self.opener = None

    def _log_failed(self, token):
        self.opener = self.log = None
        self.tell("isedraf: the run log could not be written%s."
                  % (" (%s)" % token if token else ""),
                  "  This changes neither the run's result nor its exit code.")

    def position(self, step):
        return self.plan.index(step) + 1 if step in self.plan else None

    def where(self, step):
        return "%d/%d: %s" % (self.position(step) or 0, len(self.plan), TITLES[step])

    def line(self, step, status, tail=""):
        width = len(str(len(self.plan)))
        return "[%*d/%d] %-11s %s%s" % (width, self.position(step) or 0, len(self.plan),
                                        _WORDS.get(status, status), TITLES[step], tail)

    # steps
    def begin(self, step):
        if self.received is not None and self.raises and not self.held:
            raise Interrupted(self.received)
        if step not in self.plan:
            return
        self.end(DONE)
        self.step = self.last_step = step
        self.step_started = clock()
        self.emit(STEP_STARTED, status=RUNNING)
        self.say(self.line(step, RUNNING))

    def end(self, status=DONE):
        if self.step is None or status not in STEP_STATUSES:
            return
        now = clock()
        self.activity = None
        took = now - self.step_started
        self.emit(STEP_ENDED, status=status, duration_ms=_ms(took))
        self.say(self.line(self.step, status, ", %.1f s (total %.1f s)"
                           % (took, now - self.started)))
        self.step = None

    def work_started(self, name):
        self.activity = name if name in ACTIVITIES else OTHER_TOOL
        self.activity_started = clock()
        self.emit(ACTIVITY_STARTED, activity=self.activity)

    def work_ended(self, ok, exit_code=None):
        if self.activity is None:
            return
        name, self.activity = self.activity, None
        if isinstance(exit_code, bool) or not isinstance(exit_code, int) \
                or not 0 <= exit_code <= 255:
            exit_code = None
        self.emit(ACTIVITY_ENDED, activity=name, status=DONE if ok else FAILED,
                  duration_ms=_ms(clock() - self.activity_started), exit_code=exit_code)

    def tick(self):
        """Called about once a second. Speaks only after SILENCE_SECONDS without a line."""
        now = clock()
        if self.busy or self.step is None or now - self.last < SILENCE_SECONDS:
            return
        self.busy = True
        try:
            took, activity = now - self.step_started, self.activity
            facts = "        total %.1f s" % (now - self.started)
            if activity is not None:
                facts += "; now: %s, %.1f s" % (activity, now - self.activity_started)
            self.emit(STILL_RUNNING, status=RUNNING, duration_ms=_ms(took), activity=activity)
            self.say(self.line(self.step, RUNNING, ", %.1f s so far" % took), facts)
        finally:
            self.busy = False

    # the end
    def result(self, code):
        if self.received is not None and (self.relayed or code == 128 + self.received):
            return INTERRUPTED
        if code == 0:
            return COMPLETED
        # Exit 2 is also the code of a run that committed nothing (SNAP-018): an audit is called
        # completed only when its commit was seen.
        if code == 2 and (self.operation != "audit" or self.committed):
            return COMPLETED_INCOMPLETE
        return FAILED

    def finish(self, code):
        self.held = True
        result = self.result(code)
        stopped_in, after = self.step, self.last_step
        self.end(result if result in (FAILED, INTERRUPTED) else DONE)
        if result == INTERRUPTED:
            self.emit(SIGNAL_RECEIVED, step=stopped_in or after, signum=self.received)
            lines = ["Interrupted by %s%s." % (SIGNALS.get(self.received, "a signal"), (
                " in step " + self.where(stopped_in) if stopped_in else
                " after step " + self.where(after) if after else ""))]
            if not self.relayed:            # there the relay has said what is known
                lines.append("What was committed before the signal is kept." if self.committed
                             else "Nothing was committed.")
                self.tell(*lines)
            else:
                self.say(*lines)
        total = clock() - self.started
        self.emit(RUN_ENDED, status=result, duration_ms=_ms(total), exit_code=code)
        if self.log is not None:
            self.say("Run log: " + self.log.path)       # one line, so that it can be copied
            self.log.close()
            self.log = None
        self.say("Result: %s%s; total %.1f s" % (
            RESULTS[result], "" if code is None else "; exit %d" % code, total))


# --- the current run ----------------------------------------------------------------------
_run = None
_previous = {}


def start(operation, plan, **options):
    global _run
    if operation not in OPERATIONS:
        return
    _run = Run(operation, plan, **options)
    hostio.observer = _observe_tool
    _run.emit(RUN_STARTED, status=RUNNING)
    _run.say("%s: %d steps" % (_run.command, len(_run.plan)))


def start_unit(fd=2):
    """Inside the Full Audit unit: name the steps on the error pipe, when that is admitted."""
    if UNIT_MARKERS_ADMITTED:
        start("audit", root_plan("audit"), marker=fd, relayed=True)


def begin(step):
    if _run is not None:
        _run.begin(step)


def end(status=DONE):
    if _run is not None:
        _run.end(status)


def tick():
    if _run is not None:
        _run.tick()


def activity_started(name):
    if _run is not None:
        _run.work_started(name)


def activity_ended(ok, exit_code=None):
    if _run is not None:
        _run.work_ended(ok, exit_code)


def _observe_tool(name, ok):
    """hostio's observer: `ok` is None before the program runs, then whether it succeeded."""
    if ok is None:
        activity_started(name)
    else:
        activity_ended(ok)


def committed():
    """The run, the evaluation or the saved report is in the store."""
    if _run is not None and not _run.committed:
        _run.committed = True
        _run.emit(RUN_COMMITTED)


def interrupted(signum, was_committed=None):
    """The outer entry: the relay ended after this signal; what it knows about the commit."""
    if _run is not None:
        _run.received = signum
        if was_committed is not None:
            _run.committed = was_committed


def finish(code):
    global _run
    if _run is not None:
        try:
            _run.finish(code)
        finally:
            _run = hostio.observer = None


# --- signals and the timer (the user route) --------------------------------------------------

def _on_signal(signum, _frame):
    run = _run
    if run is None or run.received is not None:
        return                              # the first signal decides; the run is ending
    run.received = signum
    if not run.held:
        raise Interrupted(signum)


def catch_signals():
    """SIGINT, SIGTERM and SIGHUP raise Interrupted in the main thread. A signal the caller
    ignores (nohup) stays ignored. The timer runs only when something would show its line."""
    if _run is None:
        return
    for signum in SIGNALS:
        if signal.getsignal(signum) != signal.SIG_IGN:
            _previous[signum] = signal.signal(signum, _on_signal)
    _run.raises = True
    if _run.screen is not None or _run.log is not None or _run.opener is not None:
        _previous[signal.SIGALRM] = signal.signal(signal.SIGALRM, lambda _s, _f: tick())
        signal.setitimer(signal.ITIMER_REAL, TICK_SECONDS, TICK_SECONDS)


def release_signals():
    if signal.SIGALRM in _previous:
        signal.setitimer(signal.ITIMER_REAL, 0)
    for signum, handler in list(_previous.items()):
        signal.signal(signum, handler if handler is not None else signal.SIG_DFL)
    _previous.clear()


def hold():
    """From here the outcome is decided: a signal is noted and no longer raises."""
    if _run is not None:
        _run.held = True


class uninterrupted(object):
    """A commit: a signal that arrives inside is acted on after it, never in the middle."""

    def __enter__(self):
        self.run = _run
        if self.run is not None:
            self.before, self.run.held = self.run.held, True
        return self

    def __exit__(self, kind, _value, _trace):
        run = self.run
        if run is not None:
            run.held = self.before
            if kind is None and run.received is not None and run.raises and not run.held:
                raise Interrupted(run.received)
        return False


# --- step markers of the unit ----------------------------------------------------------------
MARKER_EVENTS = (STEP_STARTED, STEP_ENDED, ACTIVITY_STARTED, ACTIVITY_ENDED)
MARKER_PREFIX = b"@isedraf-progress 1 "
MARKER_LIMIT = 160
_MARKER = re.compile(br"\A@isedraf-progress 1 ([A-Z_]{1,32}) ([a-z]{1,32}) ([A-Z_]{1,32}|-) "
                     br"([a-z0-9_-]{1,64})\n\Z")


def marker(event, step, status=None, activity=None):
    """One marker line, from the closed vocabulary only."""
    line = ("%s%s %s %s %s\n" % (MARKER_PREFIX.decode("ascii"), event, step, status or "-",
                                activity or "-")).encode("ascii", "replace")
    if parse_marker(line) is None:
        raise OutsideVocabulary("not a marker")
    return line


def parse_marker(line):
    """(event, step, status, activity) of an exact marker line, else None."""
    match = _MARKER.match(line) if len(line) <= MARKER_LIMIT else None
    if match is None:
        return None
    event, step, status, activity = (g.decode("ascii") for g in match.groups())
    status, activity = (None if v == "-" else v for v in (status, activity))
    if event not in MARKER_EVENTS or step not in TITLES:
        return None
    if status not in {STEP_STARTED: (RUNNING,), STEP_ENDED: STEP_STATUSES,
                      ACTIVITY_STARTED: (None,), ACTIVITY_ENDED: (DONE, FAILED)}[event]:
        return None
    if (activity in ACTIVITIES) != (event in (ACTIVITY_STARTED, ACTIVITY_ENDED)):
        return None
    return event, step, status, activity


def accept(run, line):
    """Apply one line of the unit to the run. False when it is not a marker that fits now."""
    found = parse_marker(line)
    if found is None:
        return False
    event, step, status, activity = found
    if event == STEP_STARTED:
        if (run.position(step) or 0) <= (run.position(run.last_step) or 0):
            return False                    # unknown to this plan, repeated or backwards
        run.begin(step)
        return True
    if step != run.step:
        return False
    if event == STEP_ENDED:
        run.end(status)
    elif event == ACTIVITY_STARTED:
        run.work_started(activity)
    elif activity != run.activity:
        return False
    else:
        run.work_ended(status == DONE)
    return True


class MarkerFilter(object):
    """The unit's error stream without its accepted markers; every other byte as it came."""

    def __init__(self, run):
        self.run, self.pending, self.line_start = run, b"", True

    def __call__(self, data):
        """Bytes to pass on for `data`; b"" means the stream ended."""
        out, buf, self.pending = [], self.pending + data, b""
        while buf:
            if self.line_start and not data:
                out.append(buf)
                break
            if self.line_start and (MARKER_PREFIX.startswith(buf[:len(MARKER_PREFIX)])):
                line, newline, rest = buf.partition(b"\n")
                if not newline and len(buf) <= MARKER_LIMIT:
                    self.pending = buf      # may still become a marker
                    break
                if newline and accept(self.run, line + newline):
                    buf = rest
                    continue
            line, newline, buf = buf.partition(b"\n")
            out.append(line + newline)
            self.line_start = bool(newline)
        return b"".join(out)


_COMMITTED = re.compile(br"^Committed: SDS-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$", re.M)


class CommitWatch(object):
    """Notes the launcher's own line for a committed snapshot; changes no byte."""

    def __init__(self, run):
        self.run, self.tail = run, b""

    def __call__(self, data):
        seen = self.tail + data
        if self.run.committed is None and _COMMITTED.search(seen):
            committed()
        self.tail = seen[-128:]
        return data


def filters(out_source, err_source):
    """What the outer entry's relay applies to the unit's two pipes."""
    if _run is None:
        return {}
    found = {out_source: CommitWatch(_run)}
    if UNIT_MARKERS_ADMITTED and _run.operation == "audit":
        found[err_source] = MarkerFilter(_run)
    return found
