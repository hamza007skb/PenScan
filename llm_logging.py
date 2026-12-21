"""
FR05-08 / FR08-04: "log every LLM prompt and response with a timestamp."

A LangChain callback, not a wrapper around individual call sites — attached
once in llm.py's get_llm(), it transparently sees every LLM invocation
everywhere in the app, including the ones buried inside
create_react_agent's internal tool-calling loop that nothing else in this
codebase has direct access to. Writing per-call-site logging instead would
silently miss exactly those internal calls.
"""
import datetime
import json
import os
from typing import Any

from langchain_core.callbacks import BaseCallbackHandler

from config import settings

LLM_LOG_DIR = os.path.join(settings.HISTORY_DIR, "llm_calls")


class PromptLoggingCallback(BaseCallbackHandler):
    def _write(self, event: str, record: dict) -> None:
        try:
            os.makedirs(LLM_LOG_DIR, exist_ok=True)
            ts = datetime.datetime.now()
            # "llmcall_<event>_<timestamp>.json" — same {technique}_{target}_
            # {timestamp}.json shape server/routers/history.py's filename
            # regex expects everywhere else, so these are actually
            # filterable/searchable from the same audit-log UI (FR08-06),
            # not a parallel format that silently shows up as unparsed.
            path = os.path.join(LLM_LOG_DIR, f"llmcall_{event}_{ts.strftime('%Y%m%d_%H%M%S_%f')}.json")
            with open(path, "w") as f:
                json.dump({**record, "timestamp": ts.isoformat()}, f, indent=2, default=str)
        except Exception as e:
            print(f"[LLMLog] write failed: {e}")

    def on_llm_start(self, serialized: dict, prompts: list, *, run_id, **kwargs: Any) -> None:
        self._write("prompt", {"run_id": str(run_id), "event": "prompt", "prompts": prompts})

    def on_chat_model_start(self, serialized: dict, messages: list, *, run_id, **kwargs: Any) -> None:
        flat = [
            [{"type": m.__class__.__name__, "content": getattr(m, "content", str(m))} for m in batch]
            for batch in messages
        ]
        self._write("prompt", {"run_id": str(run_id), "event": "prompt", "messages": flat})

    def on_llm_end(self, response, *, run_id, **kwargs: Any) -> None:
        try:
            texts = [gen.text for batch in response.generations for gen in batch]
        except Exception:
            texts = [str(response)]
        # token_usage (OpenAI) lives on llm_output when the provider reports
        # it; Ollama's local models don't, so this stays best-effort rather
        # than something every call site can rely on existing.
        token_usage = None
        try:
            token_usage = (response.llm_output or {}).get("token_usage")
        except Exception:
            pass
        self._write("response", {"run_id": str(run_id), "event": "response", "texts": texts,
                                  "token_usage": token_usage})

    def on_llm_error(self, error: BaseException, *, run_id, **kwargs: Any) -> None:
        self._write("error", {"run_id": str(run_id), "event": "error", "error": str(error)})
