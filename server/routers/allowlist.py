"""
Read-only display of scripts/allowlist.json — the same file
scripts/run_allowed.sh already enforces against. This router does not
change, re-validate, or enforce anything; it only reads the file.
"""

import json
import os

from fastapi import APIRouter, HTTPException

from server.config import settings

router = APIRouter(prefix="/api/allowlist", tags=["allowlist"])


@router.get("")
async def get_allowlist():
    path = settings.ALLOWLIST_PATH
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail=f"Allowlist file not found at {path}")
    with open(path, "r") as f:
        return json.load(f)
