"""
FR03-08: "The system shall report false positive rates for port scan
results by comparing discovered open ports against ground truth
records for the testbed."

Thin HTTP wrapper over ground_truth.py (project root) — all the actual
dataset + comparison/scoring logic lives there; this just exposes it.
Chosen as an HTTP endpoint (over a ReportAgent method) because every
other read-oriented capability in this app (reports.py, overview.py,
neo4j.py, history.py) is already exposed this way for the frontend to
call directly and on-demand, and FR03-08 reads as its own standalone
check ("report false positive rates for port scan results"), not
something that only makes sense bundled inside a full pentest report.
"""
from fastapi import APIRouter, HTTPException

from ground_truth import GROUND_TRUTH, ground_truth_comparison

router = APIRouter(prefix="/api/ground-truth", tags=["ground-truth"])


@router.get("")
async def list_ground_truth_targets():
    """Which targets this lab has a ground-truth record for, and what's
    in each one — lets the frontend render target choices without
    hardcoding the list a second time."""
    return {"targets": GROUND_TRUTH}


@router.get("/{target}")
async def get_ground_truth_comparison(target: str):
    """Compares `target`'s CURRENTLY STORED discovered ports (Neo4j) against
    its ground-truth record and returns true/false positives, false
    negatives, and the false-positive rate. 404s only when there's no
    ground-truth record at all for this target; a target with a record but
    nothing yet scanned/stored just comes back with empty `discovered`/
    `true_positives` and every ground-truth port listed under
    `false_negatives` (nothing has been found yet, so nothing's missing to
    report there — see ground_truth.py's docstring for the exact formula)."""
    result = await ground_truth_comparison(target)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result
