"""
A contextvar that tags which concurrent agent/phase a print() call belongs
to, without touching any existing print() call site. asyncio.gather()
gives each spawned Task its own copy of the current context, so a
.set() inside one coroutine never leaks into a sibling or the parent —
that's what makes it safe to attribute output correctly even when
several agents are writing to the same (tee'd) stdout at once.

Used by agent.py (sets the current source before each phase/assignment)
and server/routers/graph.py (reads it when tee-ing stdout into the SSE
queue).
"""
import contextvars

log_source: contextvars.ContextVar[str] = contextvars.ContextVar("log_source", default="system")

# A print() prefixed with this is a structured "a new plan was produced"
# event, not a log line — server/routers/graph.py's _MultiTeeStdout
# checks for it so the frontend can create panels before the first log
# line for them arrives, instead of only discovering sources lazily.
PLAN_MARKER = "\x00PLAN\x00"

# Same idea for "an agent wants to actually exploit something and is
# paused waiting for operator approval" — Agents/coded_tools.py's
# _request_approval prints one of these; server/routers/graph.py's
# _MultiTeeStdout turns it into an SSE "approval_request" event instead
# of a log line.
APPROVAL_MARKER = "\x00APPROVAL\x00"
