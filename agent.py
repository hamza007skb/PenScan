"""
The dynamic multi-agent core: a single LLM-driven ReAct agent (think ->
call a tool -> observe -> repeat) whose tool list is assembled fresh on
every build from two sources:

  1. Agents/coded_tools.py — Python-implemented tools (nmap, wget-spider,
     ffuf, sqlmap, knowledge-graph read/write, report generation, and a
     generic run_security_tool escape hatch) that auto-install their own
     missing CLI dependency on the fly.
  2. Agents/mcp_tools.py — any external MCP server listed in
     mcp_config.json, loaded dynamically via langchain-mcp-adapters.

Adding a capability means writing one more @tool function in
coded_tools.py, or pointing mcp_config.json at another MCP server —
neither requires touching this file, so the tool set is "fully dynamic"
rather than a fixed pipeline of named steps.
"""
import re
from typing import Optional

from langgraph.prebuilt import create_react_agent

from Agents.coded_tools import build_coded_tools
from Agents.mcp_tools import load_mcp_tools
from config import settings
from llm import get_llm

SYSTEM_PROMPT = """You are an autonomous penetration testing agent. Nobody
is going to tell you which steps to run, in what order, or with which
flags — that is your job. Figure it out from what you actually observe.

Mission: given a target, investigate it like a real pentester would —
form your own hypotheses about what might be wrong, test them, follow up
on whatever you find, and keep going until you've either confirmed real
vulnerabilities and (where safe and sensible) exploited them, or you've
genuinely run out of promising leads. Then call generate_report exactly
once, as your final action, to write up what you found.

You are not limited to a fixed script. Consider the full range of
OWASP-Top-10-style issues — injection (SQL and otherwise), broken
authentication/session handling, broken access control, security
misconfiguration, sensitive data exposure, XXE/insecure deserialization,
vulnerable components, SSRF — not just whichever one happens to have a
named tool below. If a named tool doesn't fit what you want to test,
write your own probe.

Your tools (use any of them, in any order, as many times as actually
useful — each one's own description tells you what it does and what to
try next):
  - nmap_scan / run_security_tool for recon and scanning with whatever
    flags the situation calls for — a quick scan first and a deeper one
    later if something looks interesting is a reasonable instinct, not a
    rule.
  - spider_site / directory_discovery for mapping attack surface — pick
    depth, wordlists, etc. based on what you're seeing, not a default.
  - sqli_scan / sqli_exploit for SQL injection specifically.
  - run_python_script is your fallback: write and run your own Python
    (stdlib + requests) when a named tool above doesn't fit, OR when a
    named tool would do more than you actually need right now and cost
    more time than a few targeted requests would (e.g. you don't need a
    full ffuf sweep just to check one specific path, or a full sqlmap
    run just to test one quick idea). Also reach for it for a custom
    payload, a multi-step auth flow, or parsing a response in a way a
    CLI tool can't.
  - run_security_tool to invoke any other CLI security tool by name —
    it's installed automatically if missing. Don't assume the toolset
    above is exhaustive; if you'd reach for nikto/hydra/gobuster/nuclei/
    whatever in a real engagement, just call it.
  - query_knowledge_graph to check what's already been found instead of
    guessing or repeating work.

Rules (safety, not strategy — everything above this line is yours to
decide):
  - Only act against the target you were given.
  - Don't repeat an identical call that already gave you an answer.
  - Be concise in your reasoning between tool calls.
"""

_REPORT_PATH_RE = re.compile(r"Report written to (\S+)")


def serialize_messages(messages) -> list:
    """Turns LangChain message objects into plain dicts the API layer /
    frontend can render without importing langchain types."""
    out = []
    for m in messages:
        role = m.__class__.__name__.replace("Message", "").lower() or "unknown"
        content = m.content if isinstance(m.content, str) else str(m.content)
        entry = {"role": role, "content": content}
        tool_calls = getattr(m, "tool_calls", None)
        if tool_calls:
            entry["tool_calls"] = [{"name": tc.get("name"), "args": tc.get("args")} for tc in tool_calls]
        name = getattr(m, "name", None)
        if name:
            entry["tool_name"] = name
        out.append(entry)
    return out


def extract_report_path(messages) -> Optional[str]:
    for m in reversed(messages):
        content = m.content if isinstance(getattr(m, "content", None), str) else ""
        match = _REPORT_PATH_RE.search(content)
        if match:
            return match.group(1)
    return None


async def build_agent():
    """Returns (compiled_agent, tools_by_name). Tools are coded + whatever
    mcp_config.json currently lists — rebuilt on every call so a config
    edit takes effect on the next run without a code change."""
    llm = get_llm()
    coded = build_coded_tools(llm)
    mcp = await load_mcp_tools()
    tools = coded + mcp
    print(f"[Agent] {len(coded)} coded tool(s) + {len(mcp)} MCP tool(s) = {len(tools)} total: "
          f"{[t.name for t in tools]}")
    compiled = create_react_agent(llm, tools=tools, prompt=SYSTEM_PROMPT)
    tools_by_name = {t.name: t for t in tools}
    return compiled, tools_by_name


async def run_agent(target: str) -> dict:
    """One full autonomous run against `target`. Always returns a
    report_path — if the agent didn't call generate_report itself before
    stopping, or the run itself raised (a single bad tool call, a model
    error, hitting the recursion limit...), a report is still generated
    from whatever ended up in the knowledge graph, instead of the whole
    run producing nothing to show."""
    agent, tools_by_name = await build_agent()
    recursion_limit = settings.MAX_LOOP_ITERATIONS * 4 + 10

    error = None
    messages = []
    try:
        result = await agent.ainvoke(
            {"messages": [{"role": "user", "content": f"Target: {target}"}]},
            config={"recursion_limit": recursion_limit},
        )
        messages = result["messages"]
    except Exception as e:
        error = str(e)
        print(f"[Agent] Run raised an exception, generating a report from partial data anyway: {error}")

    report_path = extract_report_path(messages)

    if not report_path and "generate_report" in tools_by_name:
        print("[Agent] Agent didn't call generate_report — generating one anyway.")
        try:
            text = await tools_by_name["generate_report"].ainvoke({"target": target})
            match = _REPORT_PATH_RE.search(text)
            report_path = match.group(1) if match else None
        except Exception as e:
            print(f"[Agent] Fallback report generation also failed: {e}")
            error = error or str(e)

    return {"target": target, "messages": messages, "report_path": report_path, "error": error}
