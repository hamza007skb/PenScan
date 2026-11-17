"""
A tiny pending-approval registry so a coded tool (Agents/coded_tools.py's
exploit_finding/sqli_exploit, via _request_approval) can pause mid-run
and wait for a real operator decision, delivered later by a separate
HTTP request (server/routers/graph.py's POST /approve) — not something
the agent can skip or fake its way past.

Deliberately a plain module-level dict, not a class: there's only ever
one pending-approval registry per process, same reasoning as
log_stream.py's module-level ContextVar.
"""
import asyncio
import uuid
from typing import Optional, TypedDict


class Decision(TypedDict):
    approved: bool
    # FR06-08: "approve, reject, OR MODIFY any escalated action" — an
    # operator can edit a field (e.g. exploit_finding's `code`,
    # sqli_exploit's `extra_flags`) before approving, instead of only
    # ever running the agent's original, unedited parameters verbatim.
    # Empty/absent means "approved as originally proposed."
    modified_params: dict


_pending: dict[str, "asyncio.Future[Decision]"] = {}
# req_id -> the same category/vuln_type/target_endpoint/parameter/proposed
# dict printed in the APPROVAL_MARKER event — kept here too so a pending
# approval is visible from a plain HTTP GET (FR01-04's dashboard "pending
# approvals" view), not only to whichever SSE stream happens to be open.
_metadata: dict[str, dict] = {}


def create_request(metadata: Optional[dict] = None) -> tuple[str, "asyncio.Future[Decision]"]:
    req_id = uuid.uuid4().hex[:8]
    fut = asyncio.get_event_loop().create_future()
    _pending[req_id] = fut
    _metadata[req_id] = metadata or {}
    return req_id, fut


def resolve(req_id: str, approved: bool, modified_params: Optional[dict] = None) -> bool:
    """Called by the /approve endpoint (a real decision) and by
    _request_approval's own timeout handler (cleanup after denying by
    default). Returns False if there was nothing pending with that id —
    already resolved, already timed out, or never existed."""
    fut = _pending.pop(req_id, None)
    _metadata.pop(req_id, None)
    if fut is None or fut.done():
        return False
    fut.set_result({"approved": approved, "modified_params": modified_params or {}})
    return True


def list_pending() -> list[dict]:
    return [{"req_id": req_id, **meta} for req_id, meta in _metadata.items()]
