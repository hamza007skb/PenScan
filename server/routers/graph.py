"""
Wraps the dynamic multi-agent core in agent.py — no pentest logic lives
here. This router bootstraps the Kali lab, runs the agent, and returns
its message transcript + report path as JSON (POST /run) or streams the
agent's own print() output live over SSE (GET /run/stream) exactly as the
old fixed pipeline's router did.
"""

import asyncio
import json
import sys
from typing import TextIO

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse

from agent import run_agent, serialize_messages
from Agents.orchestrator import OrchestratorAgent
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
    an SSE endpoint can stream the same text to the browser."""

    def __init__(self, queue: "asyncio.Queue[str]", original: TextIO):
        self._queue = queue
        self._original = original

    def write(self, text: str) -> int:
        if text:
            self._original.write(text)
            self._queue.put_nowait(text)
        return len(text)

    def flush(self) -> None:
        self._original.flush()


async def _run_once(target: str) -> dict:
    orchestrator = OrchestratorAgent()
    await orchestrator.ensure_lab_ready({})
    result = await run_agent(target)
    return {
        "target": result["target"],
        "messages": serialize_messages(result["messages"]),
        "report_path": result["report_path"],
        "done": True,
        "error": result.get("error"),
    }


@router.post("/run", response_model=RunGraphResponse)
async def run_graph(payload: RunGraphRequest):
    """
    Exactly main.py's flow: ensure the lab is up, then run_agent(target).
    Blocking: a full autonomous run (recon + several tool calls, each
    possibly its own LLM round-trip) can take minutes, same as running
    `python main.py` does today.
    """
    try:
        result = await _run_once(payload.target)
    except Exception as exc:
        # Surface the real agent/LLM/Docker error, don't swallow it.
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return RunGraphResponse(**result)


@router.get("/run/stream")
async def run_graph_stream(target: str):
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
                result = await _run_once(target)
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
