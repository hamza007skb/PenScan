"""
The one place that constructs the chat model backing the whole system —
graph.py / main.py / server/routers/graph.py all call get_llm() instead of
constructing ChatOpenAI directly.
"""
from config import settings


def get_llm():
    if not settings.OPENAI_API_KEY:
        raise RuntimeError(
            "OPENAI_API_KEY is empty. Put your key in FinalYearProject/.env "
            "(OPENAI_API_KEY=sk-...) and restart."
        )
    from langchain_openai import ChatOpenAI
    return ChatOpenAI(model=settings.OPENAI_MODEL, api_key=settings.OPENAI_API_KEY)
