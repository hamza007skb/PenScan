"""
Lists and reads the run-history JSON files Agents/execution.py already
writes to history/<technique>_<target>_<timestamp>.json (on this
filesystem the existing "History" directory is where they land).
Read-only — nothing here writes a new history file.
"""

import json
import os
import re

from fastapi import APIRouter, HTTPException

from server.config import settings

router = APIRouter(prefix="/api/history", tags=["history"])

# Matches "<technique>_<target>_<YYYYMMDD_HHMMSS>.json", same convention
# Agents/execution.py's `f"history/{technique}_{target}_{ts}.json"` writes.
_FILENAME_RE = re.compile(r"^(?P<technique>.+)_(?P<target>.+)_(?P<timestamp>\d{8}_\d{6})\.json$")


def _history_dir() -> str:
    return settings.HISTORY_DIR


@router.get("")
async def list_history():
    """List history files with technique/target/timestamp parsed from the filename."""
    history_dir = _history_dir()
    if not os.path.isdir(history_dir):
        return []

    entries = []
    for filename in sorted(os.listdir(history_dir)):
        full_path = os.path.join(history_dir, filename)
        if not os.path.isfile(full_path) or not filename.endswith(".json"):
            continue
        match = _FILENAME_RE.match(filename)
        entries.append({
            "filename": filename,
            "technique": match.group("technique") if match else None,
            "target": match.group("target") if match else None,
            "timestamp": match.group("timestamp") if match else None,
        })
    return entries


@router.get("/{filename}")
async def get_history_file(filename: str):
    """Return one history file's raw content, path-sanitized to stay inside the history dir."""
    history_dir = os.path.abspath(_history_dir())
    requested_path = os.path.abspath(os.path.join(history_dir, filename))

    if not requested_path.startswith(history_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not os.path.isfile(requested_path):
        raise HTTPException(status_code=404, detail="History file not found")

    with open(requested_path, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            f.seek(0)
            return {"raw": f.read()}
