"""
Wraps the dynamic multi-agent core in agent.py — no pentest logic lives
here. This router bootstraps the Kali lab, runs the agent, and returns
its message transcript + report path as JSON (POST /run) or streams the
agent's own print() output live over SSE (GET /run/stream) exactly as the
old fixed pipeline's router did.
"""

import asyncio
import datetime
import json
import os
import sys
from typing import TextIO

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.responses import StreamingResponse

import approval
import killswitch
from agent import run_agent, run_parallel_agents, serialize_messages
from Agents.orchestrator import OrchestratorAgent
from config import settings
from log_stream import APPROVAL_MARKER, PLAN_MARKER, log_source
from server.deps import require_auth
from server.models import RunGraphRequest, RunGraphResponse

router = APIRouter(prefix="/api/graph", tags=["graph"])

# Serializes agent runs: the /run/stream endpoint temporarily redirects the
# process-wide sys.stdout so it can forward every existing print() call
# (the ones already in agent.py/Agents/*.py — nothing new is printed) to the
# browser; only one redirect can be active at a time.
_run_lock = asyncio.Lock()


class _TeeStdout:
    """Forwards every write() both to the real stdout (so the server's own
    terminal still shows it exactly as before) and into an asyncio.Queue so
    an SSE endpoint can stream the same text to the browser.

    sqli_exploit (reachable from the single-agent path too, not just the
    parallel one) pauses for operator approval the same way
    exploit_finding does — so this tee also has to recognize
    APPROVAL_MARKER, not just forward plain log lines, or a single-agent
    run's approval request would show up as a garbled raw line instead
    of a real prompt."""

    def __init__(self, queue: "asyncio.Queue[str]", original: TextIO):
        self._queue = queue
        self._original = original

    def write(self, text: str) -> int:
        if text:
            self._original.write(text)
            if text.startswith(APPROVAL_MARKER):
                body = json.loads(text[len(APPROVAL_MARKER):])
                self._queue.put_nowait("\x00EVENT\x00" + json.dumps({"type": "approval_request", **body}))
            else:
                self._queue.put_nowait(text)
        return len(text)

    def flush(self) -> None:
        self._original.flush()


async def _run_once(target: str, username: str) -> dict:
    orchestrator = OrchestratorAgent()
    await orchestrator.ensure_lab_ready({})
    from Agents.deploy import schedule_idle_stop, start_target
    await start_target(target)
    try:
        result = await run_agent(target, username)
        return {
            "target": result["target"],
            "messages": serialize_messages(result["messages"]),
            "report_path": result["report_path"],
            "done": True,
            "error": result.get("error"),
        }
    finally:
        # Arms the idle timer only once the run is actually over (success
        # or failure) — never while still in use.
        schedule_idle_stop(target)


def _serialize_parallel_result(result: dict) -> dict:
    """run_parallel_agents()'s rounds/results carry raw LangChain message
    objects (same as run_agent() does) — not JSON-serializable as-is."""
    out = {**result}
    out["rounds"] = [
        {**r, "results": [
            {**res, "messages": serialize_messages(res.get("messages") or [])}
            for res in r["results"]
        ]}
        for r in result.get("rounds", [])
    ]
    return out


@router.post("/run", response_model=RunGraphResponse)
async def run_graph(payload: RunGraphRequest, username: str = Depends(require_auth)):
    """
    Exactly main.py's flow: ensure the lab is up, then run_agent(target).
    Blocking: a full autonomous run (recon + several tool calls, each
    possibly its own LLM round-trip) can take minutes, same as running
    `python main.py` does today.
    """
    if _run_lock.locked():
        raise HTTPException(status_code=409, detail="A pipeline run is already in progress")
    async with _run_lock:
        try:
            result = await _run_once(payload.target, username)
        except Exception as exc:
            # Surface the real agent/LLM/Docker error, don't swallow it.
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    return RunGraphResponse(**result)


@router.get("/run/stream")
async def run_graph_stream(target: str, username: str = Depends(require_auth)):
    """
    Same run as POST /run above, but as a Server-Sent Events stream so the
    frontend can show the agent's reasoning/tool-call output live, line by
    line, as it happens — not just the final JSON. Every line comes from
    print() calls that already exist in agent.py / Agents/*.py; nothing
    new is printed, this only forwards it.

    Event payloads (`data:` is one JSON object per line):
        {"type": "log", "text": "..."}       - one stdout write
        {"type": "result", "payload": {...}} - final result, on success
        {"type": "error", "payload": "..."}  - exception message, on failure
    """
    if _run_lock.locked():
        raise HTTPException(status_code=409, detail="A pipeline run is already in progress")

    # NUL can never appear in real print() output, so it's an unambiguous
    # marker for "this queue item is a structured event, not a raw log line"
    # — a log line is never mistaken for one just because its text happens
    # to start with "{" (e.g. a print() of a dict).
    _EVENT_MARKER = "\x00EVENT\x00"
    _DONE_MARKER = "\x00DONE\x00"

    queue: "asyncio.Queue[str]" = asyncio.Queue()
    original_stdout = sys.stdout

    # Acquired here (not via `async with`) and released inside run_pipeline()'s
    # own finally below — deliberately decoupled from the SSE generator's
    # lifecycle. If the browser tab closes or the user stops watching, the
    # generator below stops being consumed, but run_pipeline() keeps running
    # to completion and still correctly restores sys.stdout and releases the
    # lock either way — exactly like a real terminal: closing the window you
    # watched it in doesn't kill the underlying process.
    await _run_lock.acquire()
    sys.stdout = _TeeStdout(queue, original_stdout)

    async def run_pipeline():
        try:
            try:
                result = await _run_once(target, username)
                await queue.put(_EVENT_MARKER + json.dumps({"type": "result", "payload": result}))
            except Exception as exc:
                await queue.put(_EVENT_MARKER + json.dumps({"type": "error", "payload": str(exc)}))
        finally:
            sys.stdout = original_stdout
            await queue.put(_DONE_MARKER)
            _run_lock.release()

    asyncio.create_task(run_pipeline())

    async def event_stream():
        while True:
            item = await queue.get()
            if item == _DONE_MARKER:
                # Explicit end-of-stream event so the browser's EventSource
                # closes itself instead of treating the connection close as
                # an error and auto-reconnecting (which would restart the
                # whole pipeline run).
                yield f"data: {json.dumps({'type': 'done'})}\n\n"
                break
            if item.startswith(_EVENT_MARKER):
                yield f"data: {item[len(_EVENT_MARKER):]}\n\n"
            else:
                yield f"data: {json.dumps({'type': 'log', 'text': item})}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class _MultiTeeStdout:
    """Same idea as _TeeStdout, but for N agents writing to the shared,
    process-wide stdout concurrently: write() reads log_source (a
    contextvar — see log_stream.py) to tag which agent/phase this
    particular write came from. Each asyncio.gather()-spawned Task gets
    its own copy of the context, so a .set() inside one coroutine never
    leaks into a sibling or the parent — that's what makes attribution
    correct even though there's still only one global sys.stdout."""

    def __init__(self, queue: "asyncio.Queue", original: TextIO):
        self._queue = queue
        self._original = original

    def write(self, text: str) -> int:
        if text:
            self._original.write(text)
            if text.startswith(PLAN_MARKER):
                self._queue.put_nowait(("__plan__", text[len(PLAN_MARKER):]))
            elif text.startswith(APPROVAL_MARKER):
                self._queue.put_nowait(("__approval__", text[len(APPROVAL_MARKER):]))
            else:
                self._queue.put_nowait((log_source.get(), text))
        return len(text)

    def flush(self) -> None:
        self._original.flush()


@router.post("/approve")
async def approve_exploit(req_id: str, approved: bool, modified_params: dict | None = Body(default=None)):
    """The other half of exploit_finding/sqli_exploit's pause-and-wait —
    the frontend posts the operator's decision here, which resolves the
    matching asyncio.Future the paused tool call is blocked on.

    FR06-08: `modified_params` (optional JSON body, e.g.
    {"code": "..."} or {"extra_flags": [...]}) lets the operator approve
    with an edited parameter instead of only ever running the agent's
    original, unedited one — req_id/approved stay query params so this
    stays backward compatible with a plain approve/deny call that sends
    no body at all."""
    ok = approval.resolve(req_id, approved, modified_params)
    if not ok:
        raise HTTPException(status_code=404, detail="No pending approval with that id (already resolved or expired)")
    return {"ok": True}


@router.get("/pending-approvals")
async def pending_approvals():
    """FR01-04: the dashboard's "pending approvals" view — visible from
    anywhere, not just while watching the specific SSE stream a request
    came in on."""
    return approval.list_pending()


@router.post("/kill")
async def kill_switch():
    """FR01-07/FR06-09/NFR06-01: halts all active testing immediately.
    Two halves: killswitch.activate() stops any NEW command from starting
    (checked in Agents/coded_tools.py's _run, the single choke point every
    tool funnels through), and kill_all_tools() pkills whatever's already
    running inside Kali RIGHT NOW (a multi-minute sqlmap dump doesn't
    notice a flag on its own) — together that's what gets this under the
    1-second target instead of waiting for in-flight commands to finish."""
    activated_at = killswitch.activate()
    try:
        await OrchestratorAgent().docker_agent.kill_all_tools()
    except Exception as e:
        print(f"[KillSwitch] kill_all_tools failed (flag is still active): {e}")

    try:
        os.makedirs(settings.HISTORY_DIR, exist_ok=True)
        # Same "{technique}_{target}_{YYYYMMDD_HHMMSS_ffffff}.json" shape
        # every other log entry uses (server/routers/history.py's
        # _FILENAME_RE) — a different format here would write a real
        # file but make it invisible to the audit log's own filter/search.
        file_ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        path = f"{settings.HISTORY_DIR}/kill_switch_all_{file_ts}.json"
        with open(path, "w") as f:
            json.dump({"technique": "kill_switch", "target": "all", "command": [],
                       "result": f"activated at {activated_at}"}, f, indent=2)
    except Exception as e:
        print(f"[KillSwitch] halt-event log write failed: {e}")

    return {"ok": True, "activated_at": activated_at}


@router.get("/run-parallel/stream")
async def run_graph_parallel_stream(target: str, username: str = Depends(require_auth)):
    """
    Like GET /run/stream, but runs agent.py's run_parallel_agents(target)
    instead of run_agent() — a deterministic recon phase, then an LLM
    planning step that decides (at runtime, not from a fixed list) how
    many assignment agents to run concurrently and what each should
    investigate, possibly over several rounds until the standard
    black-box checklist is covered or the round budget runs out.

    Event payloads (`data:` is one JSON object per line):
        {"type": "log", "source": "<recon|planner|a1|...>", "text": "..."}
        {"type": "result", "payload": {...}} - final result, on success
        {"type": "error", "payload": "..."}  - exception message, on failure
        {"type": "done"}
    Same single process-wide _run_lock as /run and /run/stream — only one
    pipeline run (of any kind) at a time.
    """
    if _run_lock.locked():
        raise HTTPException(status_code=409, detail="A pipeline run is already in progress")

    _EVENT_MARKER = "\x00EVENT\x00"
    _DONE_MARKER = "\x00DONE\x00"

    queue: "asyncio.Queue" = asyncio.Queue()
    original_stdout = sys.stdout

    await _run_lock.acquire()
    sys.stdout = _MultiTeeStdout(queue, original_stdout)

    async def run_pipeline():
        try:
            try:
                orchestrator = OrchestratorAgent()
                await orchestrator.ensure_lab_ready({})
                from Agents.deploy import start_target
                await start_target(target)
                result = await run_parallel_agents(target, username)
                payload = _serialize_parallel_result(result)
                await queue.put(_EVENT_MARKER + json.dumps({"type": "result", "payload": payload}))
            except Exception as exc:
                await queue.put(_EVENT_MARKER + json.dumps({"type": "error", "payload": str(exc)}))
        finally:
            from Agents.deploy import schedule_idle_stop
            schedule_idle_stop(target)
            sys.stdout = original_stdout
            await queue.put(_DONE_MARKER)
            _run_lock.release()

    asyncio.create_task(run_pipeline())

    async def event_stream():
        while True:
            item = await queue.get()
            if item == _DONE_MARKER:
                yield f"data: {json.dumps({'type': 'done'})}\n\n"
                break
            if isinstance(item, tuple):
                source, text = item
                if source == "__plan__":
                    # text is already the JSON body printed after PLAN_MARKER
                    yield f"data: {json.dumps({'type': 'plan', **json.loads(text)})}\n\n"
                elif source == "__approval__":
                    yield f"data: {json.dumps({'type': 'approval_request', **json.loads(text)})}\n\n"
                else:
                    yield f"data: {json.dumps({'type': 'log', 'source': source, 'text': text})}\n\n"
            else:
                yield f"data: {item[len(_EVENT_MARKER):]}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
