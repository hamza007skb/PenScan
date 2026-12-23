"""
The real, enforced binary allowlist (nmap/sqlmap/hydra/...) now lives in
Postgres (db.py's allowlist_entries table — Agents/coded_tools.py's
_load_allowlist() reads the same table, so a PATCH here takes effect on
the very next tool call). GET is open to both roles (operators should be
able to see what bounds a tool); PATCH is admin-only, same reasoning as
targets.py's /deploy — this is a safety control, not an operational action.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

import db
from server.deps import require_admin

router = APIRouter(prefix="/api/allowlist", tags=["allowlist"])

# Every tool actually exposed to the agent (Agents/coded_tools.py), for
# display only — not read by the Safety Gate, and not state anything ever
# writes to, so it stays a plain constant rather than a DB table. Each
# entry either names the binary its allowed_flags/max_args actually
# bounds, or explains why there's nothing to bound.
_TOOL_CATALOG = {
    "nmap_scan": {"binary": "nmap"},
    "sqli_scan": {"binary": "sqlmap"},
    "sqli_exploit": {"binary": "sqlmap"},
    "run_security_tool": {"binary": None, "note": "Binary is chosen by the agent at call time — matched against this same list by name (nmap/sqlmap/hydra) if it happens to be one of them; any other binary has no flags restriction here."},
    "spider_site": {"binary": None, "note": "No CLI flags to bound — doesn't invoke an external binary with agent-supplied flags."},
    "directory_discovery": {"binary": None, "note": "No CLI flags to bound — doesn't invoke an external binary with agent-supplied flags."},
    "nuclei_scan": {"binary": None, "note": "No CLI flags to bound — doesn't invoke an external binary with agent-supplied flags."},
    "dalfox_scan": {"binary": None, "note": "No CLI flags to bound — doesn't invoke an external binary with agent-supplied flags."},
    "access_control_scan": {"binary": None, "note": "No CLI flags to bound — doesn't invoke an external binary with agent-supplied flags."},
    "authenticate": {"binary": None, "note": "No CLI flags to bound — doesn't invoke an external binary with agent-supplied flags."},
    "store_finding": {"binary": None, "note": "Records a finding already confirmed by another tool — no command execution of its own."},
    "exploit_finding": {"binary": None, "note": "Runs operator-approved exploit code under the Safety Gate's approval workflow, not a flags allowlist — see docs/security-and-safety.md."},
    "query_knowledge_graph": {"binary": None, "note": "Read-only Neo4j query — no command execution."},
    "fingerprint_and_match_cve": {"binary": None, "note": "Read-only CVE knowledge graph lookup — no command execution."},
    "attempt_cve_exploit": {"binary": None, "note": "Runs operator-approved exploit code under the Safety Gate's approval workflow, not a flags allowlist — see docs/security-and-safety.md."},
    "match_technique_by_description": {"binary": None, "note": "Read-only CVE knowledge graph lookup — no command execution."},
    "generate_report": {"binary": None, "note": "Reads already-stored findings and renders a report — no command execution."},
    "run_python_script": {"binary": None, "note": "Runs operator-approved Python under the Safety Gate's mutating-HTTP-call backstop, not a flags allowlist — see docs/security-and-safety.md."},
}


class UpdateBinaryRequest(BaseModel):
    allowed_flags: list[str]
    max_args: int


@router.get("")
async def get_allowlist():
    return {
        "_comment": "Flags the agent may pick for itself (via nmap_scan/sqli_scan/sqli_exploit's own parameters, or run_security_tool). Editable from the Allowlist panel (admin only).",
        **db.load_allowlist_entries(),
        "_tool_catalog": _TOOL_CATALOG,
    }


@router.patch("/{binary}", dependencies=[Depends(require_admin)])
async def update_binary(binary: str, payload: UpdateBinaryRequest):
    """Edit the real, enforced flags/max_args for one binary (nmap, sqlmap,
    hydra, or a new one)."""
    if binary in ("_comment", "_tool_catalog"):
        raise HTTPException(status_code=400, detail=f"'{binary}' is metadata, not an editable binary entry.")
    if payload.max_args < 1:
        raise HTTPException(status_code=400, detail="max_args must be at least 1.")
    db.save_allowlist_entry(binary, payload.allowed_flags, payload.max_args)
    return {"ok": True, "binary": binary, "allowed_flags": payload.allowed_flags, "max_args": payload.max_args}
