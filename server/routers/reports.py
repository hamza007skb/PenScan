"""
Lists and reads the pentest reports Agents/report.py writes to
History/reports/report_<target>_<timestamp>.{md,json,pdf} — the report
node that runs as the graph's last step on every exit path. Read-only,
same path-sanitization pattern as server/routers/history.py.
"""

import os
import re

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse

from server.config import settings

router = APIRouter(prefix="/api/reports", tags=["reports"])

_FILENAME_RE = re.compile(r"^report_(?P<target>.+)_(?P<timestamp>\d{8}_\d{6})\.(?P<ext>md|json)$")


def _report_dir() -> str:
    return settings.REPORT_DIR


@router.get("")
async def list_reports():
    """List generated reports (the .md file of each pair), newest first."""
    report_dir = _report_dir()
    if not os.path.isdir(report_dir):
        return []

    entries = []
    for filename in os.listdir(report_dir):
        if not filename.endswith(".md"):
            continue
        match = _FILENAME_RE.match(filename)
        entries.append({
            "filename": filename,
            "target": match.group("target") if match else None,
            "timestamp": match.group("timestamp") if match else None,
        })
    entries.sort(key=lambda e: e.get("timestamp") or "", reverse=True)
    return entries


@router.get("/{filename}")
async def get_report(filename: str):
    """Return one report's raw content — markdown as text, json as JSON."""
    report_dir = os.path.abspath(_report_dir())
    requested_path = os.path.abspath(os.path.join(report_dir, filename))

    if not requested_path.startswith(report_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not os.path.isfile(requested_path):
        raise HTTPException(status_code=404, detail="Report not found")

    if filename.endswith(".md"):
        with open(requested_path, "r") as f:
            return PlainTextResponse(f.read())

    import json
    with open(requested_path, "r") as f:
        return json.load(f)


@router.get("/{filename}/pdf")
async def get_report_pdf(filename: str):
    """`filename` is the report's .md name (as listed by GET /api/reports) —
    returns that same report rendered as a PDF. `inline` (not `attachment`)
    so a browser tab opens/renders it directly; the frontend's own
    "Download PDF" link still gets a real file via the `download`
    attribute on an anchor pointing at this same URL."""
    report_dir = os.path.abspath(_report_dir())
    if not filename.endswith(".md"):
        raise HTTPException(status_code=400, detail="filename must be the report's .md name")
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
