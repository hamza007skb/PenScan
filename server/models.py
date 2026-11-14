"""
Pydantic request/response schemas. Pure serialization — no business logic.
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel


# --- graph (the dynamic agent run) ---

class RunGraphRequest(BaseModel):
    target: str  # e.g. "dvwa", "juice-shop", "metasploitable2" — matches docker-compose service names


class AgentMessage(BaseModel):
    role: str  # "human" | "ai" | "tool" | "system"
    content: str
    tool_calls: Optional[List[Dict[str, Any]]] = None
    tool_name: Optional[str] = None


class RunGraphResponse(BaseModel):
    target: Optional[str] = None
    messages: Optional[List[AgentMessage]] = None
    report_path: Optional[str] = None
    done: Optional[bool] = None
    error: Optional[str] = None


# --- docker ---

class DockerStatusResponse(BaseModel):
    kali_running: bool


class DockerStartResponse(BaseModel):
    docker_status: str


# --- rag ---

class RagSearchRequest(BaseModel):
    query: str
    category: Optional[str] = None  # only meaningful for the ffuf retriever


class RagSearchResponse(BaseModel):
    query: str
    context: str
    documents: List[str]
