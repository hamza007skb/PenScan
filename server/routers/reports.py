"""
Lists and reads the pentest reports Agents/report.py writes to
History/reports/report_<target>_<timestamp>.{md,json,pdf} — the report
node that runs as the graph's last step on every exit path. Read-only,
same path-sanitization pattern as server/routers/history.py.
"""

import json
import os
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse

import auth
from server.config import settings
from server.deps import require_auth

router = APIRouter(prefix="/api/reports", tags=["reports"])

_FILENAME_RE = re.compile(r"^report_(?P<target>.+)_(?P<timestamp>\d{8}_\d{6})\.(?P<ext>md|json)$")

# History/*.json filenames (Agents/coded_tools.py's _write_history):
# "<technique>_<target>_<YYYYMMDD_HHMMSS_ffffff>.json"
_HISTORY_FILENAME_RE = re.compile(r"^.+_(?P<target>.+)_(?P<timestamp>\d{8}_\d{6})_\d{6}\.json$")


def _report_dir() -> str:
    return settings.REPORT_DIR


def _report_owner(target: str, report_ts: str) -> str | None:
    """Reports have no owner field of their own — attribute one by
    finding the History record for the same target whose timestamp is
    the closest one at-or-before the report's own timestamp (history
    entries are written throughout a run; the report is generated as
    that run's last step, so the last matching entry before it is from
    the same run). Returns None if nothing can be correlated — such a
    report is only visible to admin, same treatment as a History entry
    with no username."""
    history_dir = settings.HISTORY_DIR
    if not os.path.isdir(history_dir):
        return None
    best_ts, best_username = None, None
    for root, _dirs, filenames in os.walk(history_dir):
        for name in filenames:
            match = _HISTORY_FILENAME_RE.match(name)
            if not match or match.group("target") != target:
                continue
            ts = match.group("timestamp")
            if ts > report_ts:
                continue
            if best_ts is None or ts > best_ts:
                try:
                    with open(os.path.join(root, name)) as f:
                        data = json.load(f)
                    username = data.get("username") if isinstance(data, dict) else None
                except Exception:
                    username = None
                best_ts, best_username = ts, username
    return best_username


def _is_admin(username: str) -> bool:
    return auth.get_user_role(username) == "admin"


@router.get("")
async def list_reports(current_user: str = Depends(require_auth), as_user: str | None = None):
    """List generated reports (the .md file of each pair), newest first.
    A normal user only sees reports attributable to their own runs
    (_report_owner); admin sees every report, including ones that can't
    be attributed to anyone. `as_user` (admin-only — see
    server/routers/users.py's per-user drill-down) narrows that same
    admin view down to one specific account's reports, same filtering a
    normal user gets for their own, without admin having to actually
    log in as them."""
    report_dir = _report_dir()
    if not os.path.isdir(report_dir):
        return []

    is_admin = _is_admin(current_user)
    if as_user and not is_admin:
        raise HTTPException(status_code=403, detail="as_user is admin-only.")
    scope_user = as_user if (is_admin and as_user) else current_user
    show_all = is_admin and not as_user

    entries = []
    for filename in os.listdir(report_dir):
        if not filename.endswith(".md"):
            continue
        match = _FILENAME_RE.match(filename)
        target = match.group("target") if match else None
        timestamp = match.group("timestamp") if match else None
        owner = _report_owner(target, timestamp) if (target and timestamp) else None
        if not show_all and owner != scope_user:
            continue
        entries.append({
            "filename": filename,
            "target": target,
            "timestamp": timestamp,
        })
    entries.sort(key=lambda e: e.get("timestamp") or "", reverse=True)
    return entries


def _require_visible(filename: str, current_user: str) -> None:
    """`filename` always ends in .md or .json at both call sites below
    (get_report_pdf converts its own .pdf name from a .md one before
    calling this)."""
    if _is_admin(current_user):
        return
    match = _FILENAME_RE.match(filename)
    if not match or _report_owner(match.group("target"), match.group("timestamp")) != current_user:
        raise HTTPException(status_code=403, detail="Not your report.")


@router.get("/{filename}")
async def get_report(filename: str, current_user: str = Depends(require_auth)):
    """Return one report's raw content — markdown as text, json as JSON."""
    _require_visible(filename, current_user)
    report_dir = os.path.abspath(_report_dir())
    requested_path = os.path.abspath(os.path.join(report_dir, filename))

    if not requested_path.startswith(report_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not os.path.isfile(requested_path):
        raise HTTPException(status_code=404, detail="Report not found")

    if filename.endswith(".md"):
        with open(requested_path, "r") as f:
            return PlainTextResponse(f.read())

    with open(requested_path, "r") as f:
        return json.load(f)


@router.get("/{filename}/pdf")
async def get_report_pdf(filename: str, current_user: str = Depends(require_auth)):
    """`filename` is the report's .md name (as listed by GET /api/reports) —
    returns that same report rendered as a PDF. `inline` (not `attachment`)
    so a browser tab opens/renders it directly; the frontend's own
    "Download PDF" link still gets a real file via the `download`
    attribute on an anchor pointing at this same URL."""
    if not filename.endswith(".md"):
        raise HTTPException(status_code=400, detail="filename must be the report's .md name")
    _require_visible(filename, current_user)
    report_dir = os.path.abspath(_report_dir())
    pdf_name = filename[: -len(".md")] + ".pdf"
    requested_path = os.path.abspath(os.path.join(report_dir, pdf_name))

    if not requested_path.startswith(report_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not os.path.isfile(requested_path):
        raise HTTPException(status_code=404, detail="PDF not found for this report")

    return FileResponse(
        requested_path, media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="{pdf_name}"'},
    )
