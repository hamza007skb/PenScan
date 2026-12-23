"""
Lists and reads the run-history JSON files Agents/coded_tools.py's
_write_history() writes to History/<technique>_<target>_<timestamp>.json.
Read-only for individual files; FR08-06/07 (filter/search/export) are the
only "write" here, and that's exporting what already exists, not adding
new entries.
"""

import io
import json
import os
import re
import zipfile

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse

import auth
from server.config import settings
from server.deps import require_auth

router = APIRouter(prefix="/api/history", tags=["history"])

# Matches "<technique>_<target>_<YYYYMMDD_HHMMSS_ffffff>.json" — the exact
# shape Agents/coded_tools.py's _write_history() writes (datetime.strftime
# with %f gives 6 digits of microseconds, not just HHMMSS; a previous
# version of this regex only expected \d{8}_\d{6} and silently failed to
# match ANY real file, so every entry's technique/target/timestamp came
# back as null).
_FILENAME_RE = re.compile(r"^(?P<technique>.+)_(?P<target>.+)_(?P<timestamp>\d{8}_\d{6}_\d{6})\.json$")


def _history_dir() -> str:
    return settings.HISTORY_DIR


def _read_username(full_path: str) -> str | None:
    """Agents/coded_tools.py's _write_history() tags every record it
    writes with who ran it — read it back here so entries can be filtered
    per-account. Records written before that field existed, or anything
    not even valid JSON, come back None (visible only to admin — see
    _visible_to below)."""
    try:
        with open(full_path) as f:
            data = json.load(f)
        return data.get("username") if isinstance(data, dict) else None
    except Exception:
        return None


def _list_entries(history_dir: str) -> list[dict]:
    """Walks History/ recursively, not just its top level — llm_logging.py
    writes FR05-08/FR08-04's prompt/response records into a llm_calls/
    subdirectory (kept separate since a run can produce dozens of them),
    which a flat os.listdir() would silently never surface here, breaking
    FR08-06's "view/filter/search the audit log" as a single place that
    covers every log type."""
    entries = []
    for root, _dirs, filenames in os.walk(history_dir):
        for name in sorted(filenames):
            if not name.endswith(".json"):
                continue
            rel_path = os.path.relpath(os.path.join(root, name), history_dir)
            match = _FILENAME_RE.match(name)
            entries.append({
                "filename": rel_path,
                "technique": match.group("technique") if match else None,
                "target": match.group("target") if match else None,
                "timestamp": match.group("timestamp") if match else None,
                "username": _read_username(os.path.join(root, name)),
            })
    entries.sort(key=lambda e: e["filename"])
    return entries


def _visible_to(entries: list[dict], current_user: str, is_admin: bool) -> list[dict]:
    """Admin sees everything, including records from before `username`
    existed (nothing else can attribute those). A normal user sees only
    their own runs."""
    if is_admin:
        return entries
    return [e for e in entries if e["username"] == current_user]


def _apply_filters(
    entries: list[dict], technique: str | None, target: str | None,
    date_from: str | None, date_to: str | None, q: str | None,
) -> list[dict]:
    """FR08-06: filter/search by date range, action type (technique), and
    component (approximated here as target, the closest existing field —
    no "executing component" concept exists yet, same gap the FR03
    investigation flagged)."""
    def keep(e: dict) -> bool:
        if technique and (not e["technique"] or technique.lower() not in e["technique"].lower()):
            return False
        if target and (not e["target"] or target.lower() not in e["target"].lower()):
            return False
        if e["timestamp"]:
            day = e["timestamp"][:8]
            if date_from and day < date_from:
                return False
            if date_to and day > date_to:
                return False
        if q and q.lower() not in e["filename"].lower():
            return False
        return True

    return [e for e in entries if keep(e)]


@router.get("")
async def list_history(
    technique: str | None = None,
    target: str | None = None,
    date_from: str | None = None,  # YYYYMMDD
    date_to: str | None = None,  # YYYYMMDD
    q: str | None = None,
    as_user: str | None = None,
    current_user: str = Depends(require_auth),
):
    """List history files with technique/target/timestamp parsed from the
    filename, optionally filtered (FR08-06). A normal user only sees
    their own runs; admin sees everyone's. `as_user` (admin-only — see
    server/routers/users.py's per-user drill-down) narrows that view to
    one specific account's own runs instead."""
    history_dir = _history_dir()
    if not os.path.isdir(history_dir):
        return []
    is_admin = auth.get_user_role(current_user) == "admin"
    if as_user and not is_admin:
        raise HTTPException(status_code=403, detail="as_user is admin-only.")
    entries = _list_entries(history_dir)
    if as_user:
        entries = _visible_to(entries, as_user, is_admin=False)
    elif not is_admin:
        entries = _visible_to(entries, current_user, is_admin=False)
    return _apply_filters(entries, technique, target, date_from, date_to, q)


@router.get("/export")
async def export_history(
    technique: str | None = None,
    target: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    q: str | None = None,
    current_user: str = Depends(require_auth),
):
    """FR08-07: audit log entries available for export, honoring the same
    filters as the list endpoint so an operator can export exactly what
    they're currently looking at, not always everything. Registered
    before /{filename} — same path shape, "export" would otherwise be
    swallowed as a literal filename."""
    history_dir = _history_dir()
    if not os.path.isdir(history_dir):
        raise HTTPException(status_code=404, detail="No history directory exists yet")
    is_admin = auth.get_user_role(current_user) == "admin"
    entries = _visible_to(_list_entries(history_dir), current_user, is_admin)
    entries = _apply_filters(entries, technique, target, date_from, date_to, q)
    if not entries:
        raise HTTPException(status_code=404, detail="No history entries match these filters")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for e in entries:
            full_path = os.path.join(history_dir, e["filename"])
            if os.path.isfile(full_path):
                zf.write(full_path, arcname=e["filename"])
    buf.seek(0)
    return StreamingResponse(
        buf, media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=audit_log_export.zip"},
    )


@router.get("/{filename:path}")
async def get_history_file(filename: str, current_user: str = Depends(require_auth)):
    """Return one history file's raw content, path-sanitized to stay
    inside the history dir. `:path` (not a plain string param) so nested
    entries like "llm_calls/llmcall_prompt_....json" resolve — a plain
    {filename} only matches one path segment and would 404 on those."""
    history_dir = os.path.abspath(_history_dir())
    requested_path = os.path.abspath(os.path.join(history_dir, filename))

    if not requested_path.startswith(history_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not os.path.isfile(requested_path):
        raise HTTPException(status_code=404, detail="History file not found")
    if auth.get_user_role(current_user) != "admin" and _read_username(requested_path) != current_user:
        raise HTTPException(status_code=403, detail="Not your history entry.")

    with open(requested_path, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            f.seek(0)
            return {"raw": f.read()}
