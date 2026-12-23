"""
Wraps the three existing (currently unwired-to-the-graph) RAG retriever
classes exactly as they are:
    nmap/nmap_rag_retrieval.py   -> RAGRetriever
    sqli/sqli_rag_retrieval.py   -> SQLiRAGRetriever
    fuff/fuff_rag_retrieval.py   -> FFUFRAGRetriever
No retrieval logic is added — this only calls .retrieve()/.get_context()
exactly as those classes already implement them.
"""

import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException

from server.config import settings
from server.models import RagSearchRequest, RagSearchResponse

router = APIRouter(prefix="/api/rag", tags=["rag"])

# nmap/, sqli/, fuff/ are not Python packages (no __init__.py) and their
# internal imports are flat (e.g. `nmap_rag_retrieval.py` has no package
# prefix), so each module's own directory must be on sys.path to import
# it unmodified.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
for _sub in ("nmap", "sqli", "fuff"):
    _path = str(_PROJECT_ROOT / _sub)
    if _path not in sys.path:
        sys.path.insert(0, _path)


def _common_kwargs():
    return {"host": settings.MILVUS_HOST, "port": settings.MILVUS_PORT}


_MISSING_DEP_HINT = (
    "{exc}. This RAG module needs Milvus running (docker: the 'milvus' lab "
    "service), and — with config.py's EMBEDDING_PROVIDER left at its default "
    "'openai' — a valid OPENAI_API_KEY; set EMBEDDING_PROVIDER=ollama instead "
    "for a fully local setup (needs Ollama running with the configured "
    "embedding model pulled)."
)


@router.post("/nmap/search", response_model=RagSearchResponse)
async def search_nmap(payload: RagSearchRequest):
    try:
        from nmap_rag_retrieval import RAGRetriever  # existing class, unmodified
        retriever = RAGRetriever(**_common_kwargs())
        docs = retriever.retrieve(payload.query)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=_MISSING_DEP_HINT.format(exc=exc)) from exc
    return RagSearchResponse(query=payload.query, context="\n\n".join(docs), documents=docs)


@router.post("/sqli/search", response_model=RagSearchResponse)
async def search_sqli(payload: RagSearchRequest):
    try:
        from sqli_rag_retrieval import SQLiRAGRetriever  # existing class, unmodified
        retriever = SQLiRAGRetriever(**_common_kwargs())
        docs = retriever.retrieve(payload.query)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=_MISSING_DEP_HINT.format(exc=exc)) from exc
    return RagSearchResponse(query=payload.query, context="\n\n".join(docs), documents=docs)


@router.post("/fuff/search", response_model=RagSearchResponse)
async def search_fuff(payload: RagSearchRequest):
    try:
        from fuff_rag_retrieval import FFUFRAGRetriever  # existing class, unmodified
        retriever = FFUFRAGRetriever(**_common_kwargs())
        docs = retriever.retrieve(payload.query, category=payload.category)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=_MISSING_DEP_HINT.format(exc=exc)) from exc
    return RagSearchResponse(query=payload.query, context="\n\n".join(docs), documents=docs)
