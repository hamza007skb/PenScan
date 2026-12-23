"""
The one place that constructs the chat model backing the whole system —
graph.py / main.py / server/routers/graph.py all call get_llm() instead of
constructing a provider's chat model directly.

FR05-07: supports both a cloud-hosted API (OpenAI) and a locally-deployed
open-source model (Ollama) as the planning backend, switched via
config.py's LLM_PROVIDER — not a hardcoded single provider.

Every model this returns carries llm_logging.PromptLoggingCallback, so
FR05-08/FR08-04 ("log every LLM prompt and response with a timestamp") is
satisfied for every call anywhere in the app — including the ones inside
create_react_agent's internal loop that no other call site can see —
without needing to touch each individual call site.
"""
from config import settings
from llm_logging import PromptLoggingCallback

_callbacks = [PromptLoggingCallback()]


def get_llm():
    provider = settings.LLM_PROVIDER.lower()

    # temperature=0: a ReAct tool-selection step (e.g. "an exact version
    # banner is visible, call fingerprint_and_match_cve, not the semantic
    # tool") is a decision this agent should make the same way every time
    # given the same evidence, not sample randomly across runs. Measured
    # on 4 repeated trials against the same target at the provider
    # default (~1.0): fingerprint_and_match_cve called in 3/4,
    # match_technique_by_description in 2/4 — see evaluation/METRICS.md.
    if provider == "ollama":
        from langchain_ollama import ChatOllama
        return ChatOllama(
            model=settings.OLLAMA_MODEL, base_url=settings.OLLAMA_BASE_URL,
            temperature=0, callbacks=_callbacks,
        )

    if not settings.OPENAI_API_KEY:
        raise RuntimeError(
            "OPENAI_API_KEY is empty. Put your key in FinalYearProject/.env "
            "(OPENAI_API_KEY=sk-...) and restart, or set LLM_PROVIDER=ollama "
            "to use a local model instead."
        )
    from langchain_openai import ChatOpenAI
    return ChatOpenAI(model=settings.OPENAI_MODEL, api_key=settings.OPENAI_API_KEY,
                       temperature=0, callbacks=_callbacks)


def get_embeddings():
    """The one place that constructs the embedding model backing the RAG
    knowledge bases (nmap/sqli/fuff *_rag_retrieval.py and *_rag_ingest.py)
    — same switch-by-provider pattern as get_llm() above, via config.py's
    EMBEDDING_PROVIDER, instead of each of the 6 call sites hardcoding
    OllamaEmbeddings directly (as they did before, with no base_url even
    passed, so OLLAMA_BASE_URL was silently ignored).

    Embedding spaces from different providers/models are NOT
    interchangeable — a Milvus collection ingested with one provider must
    be queried with that same provider, or results are meaningless. If
    this is ever switched, the three collections need re-ingesting, not
    just the retriever swapped."""
    provider = settings.EMBEDDING_PROVIDER.lower()

    if provider == "ollama":
        from langchain_ollama import OllamaEmbeddings
        return OllamaEmbeddings(model=settings.OLLAMA_EMBEDDING_MODEL, base_url=settings.OLLAMA_BASE_URL)

    if not settings.OPENAI_API_KEY:
        raise RuntimeError(
            "OPENAI_API_KEY is empty. Put your key in .env (OPENAI_API_KEY=sk-...) and restart, "
            "or set EMBEDDING_PROVIDER=ollama to use a local embedding model instead."
        )
    from langchain_openai import OpenAIEmbeddings
    return OpenAIEmbeddings(model=settings.OPENAI_EMBEDDING_MODEL, api_key=settings.OPENAI_API_KEY)
