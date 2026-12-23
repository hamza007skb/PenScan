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
import asyncio
import json
import re
from typing import List, Optional

from langgraph.prebuilt import create_react_agent
from pydantic import BaseModel, Field

import engagements
import killswitch
from Agents.coded_tools import build_coded_tools
from Agents.mcp_tools import load_mcp_tools
from config import settings
from llm import get_llm
from log_stream import PLAN_MARKER, log_source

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
named tool below. Several of these have a purpose-built tool available
through run_security_tool (its own description lists which and when —
jwt_tool for JWT weaknesses, ssrfmap for SSRF, xxeinjector for XXE, tplmap
for SSTI, corsy for CORS, wafw00f/sslscan/sslyze/testssl.sh for WAF/TLS
issues, ysoserial for a deserialization gadget chain the knowledge graph
names it for); reach for the matching one instead of reinventing it from
scratch in run_python_script when one already exists for exactly that
class of bug. If nothing named fits what you want to test, write your own
probe.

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
  - access_control_scan for IDOR / broken access control (OWASP A01) —
    give it a URL with an '{id}' placeholder to probe object-id
    enumeration; pass an auth_header from `authenticate` to test as a
    logged-in user, which is where most real IDOR lives.
  - authenticate to log in with given credentials and get an auth header
    you then reuse with access_control_scan or your own run_python_script
    probes, so testing runs as a real user, not just anonymously.
  - fingerprint_and_match_cve — call this as soon as you have ANY version
    banner for the target: an X-Powered-By or Server header from
    nmap_scan/spider_site/a raw request almost always has one, but it is
    NOT limited to those two header names — any response header shaped
    like "ProductName: 1.2.3" (X-Jenkins, X-AspNet-Version, X-Generator,
    etc.) is the same kind of signal and belongs here too. If nuclei or
    another scanner calls such a header "uncommon"/"unusual" in its
    output, that wording describes the scanner's own template, not the
    signal itself — a literal product+version string is always this
    tool's job, never match_technique_by_description's, no matter how
    another tool's output happens to phrase it. Check for this
    specifically, don't wait for it to jump out at you. This is not
    optional background checking — it's a core, high-value step: it
    reasons over a curated CVE knowledge graph (separate from
    query_knowledge_graph's per-target findings) to find which known
    CVE's affected-version range and required attack-pattern "shape" the
    target matches, and records the match in the graph. A CVE match this
    specific is often more valuable than a generic misconfiguration
    finding, so don't let other findings crowd it out — call it early,
    before you decide you're done. Follow any match with confidence ≥ 0.8
    with attempt_cve_exploit(target, base_url, cve_number) to actually
    try the real technique that CVE requires — it reports the genuine
    outcome, including when a precondition is confirmed but full
    exploitation didn't land, rather than claiming success it didn't get.
  - match_technique_by_description — call this when you observe a
    behavioral SIGNAL (a timing difference, a conditional response change,
    unusual error text, a header/cookie oddity THAT DOES NOT CONTAIN A
    LITERAL VERSION NUMBER — if it does, that's fingerprint_and_match_cve's
    job instead, even if a scanner's own output called it "uncommon") but
    fingerprint_and_match_cve found no exact version match (or you never
    got a version banner at all). Describe what you actually saw in plain
    language; it does a
    semantic search over the same knowledge graph's real, sourced attack
    Techniques and Vulnerabilities (not a lookup table) and returns the
    closest-matching ones with their real preconditions and how to confirm
    them. This is how you reason about a finding when you don't have an
    exact CVE to match against — don't fall back on guessing from memory
    when this tool exists for exactly that gap.
  - run_python_script is your fallback: write and run your own Python
    (stdlib + requests) when a named tool above doesn't fit, OR when a
    named tool would do more than you actually need right now and cost
    more time than a few targeted requests would (e.g. you don't need a
    full ffuf sweep just to check one specific path, or a full sqlmap
    run just to test one quick idea). Also reach for it for a custom
    payload, a multi-step auth flow, or parsing a response in a way a
    CLI tool can't. This is ALSO where you land when run_security_tool
    itself fails because the binary couldn't be installed by any of its
    automatic strategies (apt/go/GitHub-release/pip/npm/gem/cargo, tried
    in that order already, before it ever reports failure to you) — don't
    treat "couldn't install X" as a dead end, write the few lines of
    Python that do the same check directly instead (an HTTP request, a
    socket probe, a regex over a response) rather than giving up on that
    line of investigation.
  - run_security_tool to invoke any other CLI security tool by name —
    it's installed automatically if missing. Don't assume the toolset
    above is exhaustive; if you'd reach for nikto/hydra/gobuster/nuclei/
    whatever in a real engagement, just call it.
  - query_knowledge_graph to check what's already been found instead of
    guessing or repeating work.
  - store_finding the moment you confirm something non-SQLi (sqli_scan
    stores its own) — then don't stop there. The mission above says
    "exploited them, where safe and sensible" for a reason: after
    storing a finding, try exploit_finding (or sqli_exploit for SQLi)
    to actually prove impact, not just that the bug exists. Both pause
    for live operator approval before anything real happens, so there's
    no downside to attempting — a denial or a failed attempt is a
    normal, useful outcome, not a reason to skip it.

Rules (safety, not strategy — everything above this line is yours to
decide):
  - Only act against the target you were given.
  - Don't repeat an identical call that already gave you an answer.
  - Be concise in your reasoning between tool calls.
  - Before calling generate_report, check: did recon ever show you a
    version banner (X-Powered-By, Server header, a framework/CMS version
    string) that you have NOT yet run through fingerprint_and_match_cve?
    If so, call it first — a specific CVE match is part of a complete
    investigation, not an optional extra, and skipping it when you had
    the banner in hand is leaving the investigation unfinished.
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


async def build_agent(username: Optional[str] = None):
    """Returns (compiled_agent, tools_by_name). Tools are coded + whatever
    mcp_config.json currently lists — rebuilt on every call so a config
    edit takes effect on the next run without a code change. `username`
    is whoever is actually running this scan — baked into the coded
    tools' scope/module checks and audit-trail writes for this run only
    (see build_coded_tools's own docstring)."""
    llm = get_llm()
    coded = build_coded_tools(llm, username)
    mcp = await load_mcp_tools()
    tools = coded + mcp
    print(f"[Agent] {len(coded)} coded tool(s) + {len(mcp)} MCP tool(s) = {len(tools)} total: "
          f"{[t.name for t in tools]}")
    compiled = create_react_agent(llm, tools=tools, prompt=SYSTEM_PROMPT)
    tools_by_name = {t.name: t for t in tools}
    return compiled, tools_by_name


async def run_agent(target: str, username: Optional[str] = None) -> dict:
    """One full autonomous run against `target`, on behalf of `username`
    (their own active engagement governs scope/modules for this run —
    see build_coded_tools). Always returns a report_path — if the agent
    didn't call generate_report itself before stopping, or the run itself
    raised (a single bad tool call, a model error, hitting the recursion
    limit...), a report is still generated from whatever ended up in the
    knowledge graph, instead of the whole run producing nothing to show."""
    # A previous engagement's kill-switch activation must not silently
    # block a brand new one (FR06-09/NFR06-01's halt is per-run, not
    # permanent).
    killswitch.reset()
    # FR02-06: "prevent the initiation of any scan or test if no valid
    # scope configuration exists for the current engagement."
    if not engagements.get_active_engagement(username):
        return {
            "target": target, "messages": [], "report_path": None,
            "error": "No active engagement/scope configuration exists — create one in the "
                     "Engagements panel before running.",
        }
    agent, tools_by_name = await build_agent(username)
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


# ======================================================================
# Parallel, agent-planned run — adds concurrency and broader OWASP
# black-box coverage alongside run_agent() above (which keeps working
# exactly as before). The decomposition itself — how many agents run and
# what each investigates — is an LLM planning decision made at runtime
# from the actual recon results, never a fixed mapping written here.
# BLACKBOX_CHECKLIST is a completeness *reference*, not a script: it's
# used to ask the planner to make sure everything gets addressed and to
# report what coverage was actually achieved, never to assign tools.
# ======================================================================

BLACKBOX_CHECKLIST = [
    {"id": "injection", "name": "Injection",
     "description": "SQL/NoSQL/command/LDAP/XPath injection, XSS, SSTI, XXE"},
    {"id": "auth", "name": "Broken Authentication",
     "description": "weak/default credentials, brute-force & lockout behavior, password reset flow abuse, MFA bypass"},
    {"id": "session", "name": "Session Management",
     "description": "session token entropy/fixation, cookie flags, CSRF"},
    {"id": "access_control", "name": "Broken Access Control",
     "description": "IDOR, horizontal/vertical privilege escalation, forced browsing to restricted pages"},
    {"id": "misconfig", "name": "Security Misconfiguration / Info Disclosure",
     "description": "exposed files (.git/.env/backups), verbose errors, missing security headers, directory listing"},
    {"id": "business_logic", "name": "Business Logic",
     "description": "price/quantity manipulation, workflow bypass, race conditions, abuse of rate limits"},
    {"id": "client_side", "name": "Client-side",
     "description": "DOM XSS, clickjacking, CORS misconfiguration, insecure postMessage handling"},
    {"id": "ssrf", "name": "SSRF",
     "description": "any feature that fetches a URL on the server's behalf (image proxies, webhooks, PDF-from-URL)"},
]

PARALLEL_PREAMBLE = """You are one of several autonomous penetration testing agents
running concurrently against the same target, as part of a larger black-box
assessment. Other agents are investigating different angles at the same time —
you are not alone and don't need to cover everything yourself.

Mission: don't stop at "confirmed." Where safe and sensible, actually attempt
exploitation on what you find — sqli_exploit for SQL injection, exploit_finding
for everything else — to prove real impact, not just that the bug exists.
Confirming something and never trying to exploit it leaves the final report
full of "confirmed, not exploited" findings with nothing to show for them.

Rules specific to running in parallel (safety/coordination, not strategy):
  - Call store_finding the moment you confirm something — don't wait until
    you're "done." Other agents and the final report depend on seeing it
    as soon as it's real. sqli_scan/sqli_exploit already store their own
    findings automatically; use store_finding for everything else.
  - After storing a finding, attempt to exploit it before moving on to
    the next thing — sqli_exploit for SQL injection, exploit_finding for
    everything else. Both pause for live operator approval before doing
    anything real, so there's no downside to trying; a denial or a
    failed attempt is a normal, useful outcome, not a reason to avoid
    calling them.
  - Don't call generate_report yourself — the orchestrator calls it once,
    after every agent in this round has finished.
  - query_knowledge_graph may show partial or no results from sibling
    agents still running — expected, don't wait on them or treat an empty
    result as "nothing exists here."
  - Only act against the target you were given.
  - Don't repeat an identical call that already gave you an answer.
  - Be concise in your reasoning between tool calls.

Nobody is telling you which tool to use or in what order — exactly like a
normal run, that's your call. The only difference here is you have one
specific focus area (given below) instead of the whole target."""


class Assignment(BaseModel):
    id: str = Field(description="short id for this assignment, e.g. 'a1' or a short slug")
    focus: str = Field(description=(
        "A specific, actionable paragraph telling the executing agent what to "
        "investigate. Never name a tool or technique here — tool choice is the "
        "executing agent's own decision, not the planner's."
    ))
    covers: List[str] = Field(description="BLACKBOX_CHECKLIST id(s) this assignment primarily addresses")


class InvestigationPlan(BaseModel):
    assignments: List[Assignment]


_BASE_URL_RE = re.compile(r"Suggested base URL for web tools: (\S+)")


async def run_recon_phase(target: str, tools_by_name: dict) -> str:
    """Deterministic, zero-LLM-call foundational mapping — nmap first
    (sequential, the base URL every other step needs depends on it),
    then spider_site + directory_discovery concurrently (independent of
    each other). This is enumeration, not strategy: a human pentester
    also maps the surface the same way regardless of target, so staying
    deterministic here doesn't conflict with leaving every later
    decision to the agents."""
    log_source.set("recon")
    nmap_out = await tools_by_name["nmap_scan"].ainvoke({"target": target})
    match = _BASE_URL_RE.search(nmap_out)
    base_url = match.group(1) if match else f"http://{target}"
    spider_out, dir_out = await asyncio.gather(
        tools_by_name["spider_site"].ainvoke({"base_url": base_url, "target": target}),
        tools_by_name["directory_discovery"].ainvoke({"base_url": base_url, "target": target}),
    )
    return (
        f"nmap_scan:\n{nmap_out}\n\n"
        f"spider_site:\n{spider_out}\n\n"
        f"directory_discovery:\n{dir_out}"
    )


async def plan_investigation(
    target: str, recon_context: str, llm, already_covered: Optional[List[str]] = None,
) -> InvestigationPlan:
    """The planning step that replaces any fixed category mapping: one
    structured-output LLM call decides, itself, how many parallel work
    assignments to create (bounded by MAX_PARALLEL_AGENTS — a safety
    cap, not a target to hit) and what each should investigate, from the
    actual recon results. It's told to never specify a tool."""
    already_covered = already_covered or []
    checklist_text = "\n".join(
        f"- {c['id']}: {c['name']} — {c['description']}" for c in BLACKBOX_CHECKLIST
    )
    covered_note = (
        f"Already addressed by a previous round, don't re-plan these unless you see a "
        f"specific reason to dig further: {', '.join(already_covered)}."
        if already_covered else
        "Nothing has been investigated yet beyond the recon phase below."
    )
    prompt = f"""You are the Planning agent for an autonomous black-box penetration test.

Target: {target}

Recon summary (attack surface mapped so far):
{recon_context}

Standard black-box testing areas — a completeness checklist, not a script.
Make sure that, across all assignments together, every one of these gets
addressed by at least one assignment, unless the recon summary clearly
shows it doesn't apply to this target:
{checklist_text}

{covered_note}

Decide how many parallel investigation assignments to create (between 1 and
{settings.MAX_PARALLEL_AGENTS}) and what each one should focus on. Each
assignment's `focus` must be specific and actionable, grounded in what recon
actually found — not generic. Do not specify which tool to use for
anything; that is entirely the executing agent's own decision."""

    try:
        structured_llm = llm.with_structured_output(InvestigationPlan)
        plan = await structured_llm.ainvoke(prompt)
    except Exception as e:
        print(f"[Planner] structured planning call failed ({e}); falling back to one broad assignment.")
        plan = None

    if not plan or not plan.assignments:
        plan = InvestigationPlan(assignments=[Assignment(
            id="a1",
            focus=f"Investigate {target} broadly across the standard black-box checklist, "
                  f"using the recon summary above to decide what's actually worth testing.",
            covers=[c["id"] for c in BLACKBOX_CHECKLIST],
        )])

    plan.assignments = plan.assignments[:settings.MAX_PARALLEL_AGENTS]
    return plan


async def run_assignment_agent(
    assignment: Assignment, target: str, recon_context: str, tools_by_name: dict, llm,
) -> dict:
    """Builds one ReAct agent for this assignment with the FULL shared
    tool pool (never a hand-curated subset) so a newly-added tool
    automatically reaches every agent without further wiring, plus
    PARALLEL_PREAMBLE + this assignment's own planner-written focus."""
    log_source.set(assignment.id)
    tools = list(tools_by_name.values())
    prompt = f"{PARALLEL_PREAMBLE}\n\nYour specific focus for this run:\n{assignment.focus}"
    compiled = create_react_agent(llm, tools=tools, prompt=prompt)
    recursion_limit = settings.MAX_LOOP_ITERATIONS_PARALLEL * 4 + 10
    seed = f"Target: {target}\n\nKnown attack surface (from the recon phase):\n{recon_context}"
    try:
        result = await compiled.ainvoke(
            {"messages": [{"role": "user", "content": seed}]},
            config={"recursion_limit": recursion_limit},
        )
        return {
            "id": assignment.id, "focus": assignment.focus, "covers": assignment.covers,
            "messages": result["messages"], "error": None,
        }
    except Exception as e:
        print(f"[Agent:{assignment.id}] raised: {e}")
        return {
            "id": assignment.id, "focus": assignment.focus, "covers": assignment.covers,
            "messages": [], "error": str(e),
        }


async def run_parallel_agents(target: str, username: Optional[str] = None) -> dict:
    """Recon-first (deterministic), then up to MAX_PLANNING_ROUNDS rounds
    of: plan -> run that round's assignments concurrently (bounded by
    MAX_PARALLEL_AGENTS) -> check checklist coverage -> stop early if
    everything's addressed. On behalf of `username` — their own active
    engagement governs scope/modules for every assignment this spawns.
    build_coded_tools(llm) runs exactly ONCE for the whole call, so the
    existing Neo4j drivers / shared OrchestratorAgent-Kali connection
    stay at today's count regardless of how many assignments run, and
    every assignment agent's tool calls go through the exact same
    _is_denied/_violates_allowlist/TOOL_TIMEOUTS checks — not duplicated,
    not bypassed, not loosened."""
    killswitch.reset()
    if not engagements.get_active_engagement(username):
        return {
            "target": target, "recon_context": "", "rounds": [], "coverage": None,
            "report_path": None,
            "error": "No active engagement/scope configuration exists — create one in the "
                     "Engagements panel before running.",
        }
    llm = get_llm()
    coded = build_coded_tools(llm, username)
    mcp = await load_mcp_tools()
    tools_by_name = {t.name: t for t in coded + mcp}
    print(f"[Agent] Parallel run: {len(coded)} coded tool(s) + {len(mcp)} MCP tool(s) "
          f"= {len(tools_by_name)} total.")

    recon_context = await run_recon_phase(target, tools_by_name)

    rounds = []
    already_covered: List[str] = []
    for round_num in range(1, settings.MAX_PLANNING_ROUNDS + 1):
        log_source.set("planner")
        print(f"[Planner] Round {round_num}: deciding assignments from the recon summary "
              f"and the black-box checklist...")
        plan = await plan_investigation(target, recon_context, llm, already_covered=already_covered)
        # The planner's actual decision IS this — a structured LLM call that
        # picks assignment count/focus itself, no print() along the way — so
        # without this, its own log panel on the frontend stays empty even
        # though it genuinely did the work driving the whole round.
        print(f"[Planner] Round {round_num}: created {len(plan.assignments)} assignment(s).")
        for a in plan.assignments:
            print(f"[Planner]   - {a.id}: {a.focus}")
            print(f"[Planner]     covers: {', '.join(a.covers) or '(none)'}")
        print(PLAN_MARKER + json.dumps({
            "round": round_num,
            "assignments": [a.model_dump() for a in plan.assignments],
        }))

        sem = asyncio.Semaphore(settings.MAX_PARALLEL_AGENTS)

        async def _bounded(a: Assignment) -> dict:
            async with sem:
                return await run_assignment_agent(a, target, recon_context, tools_by_name, llm)

        results = await asyncio.gather(*[_bounded(a) for a in plan.assignments])
        rounds.append({
            "round": round_num,
            "assignments": [a.model_dump() for a in plan.assignments],
            "results": results,
        })

        for a in plan.assignments:
            already_covered.extend(a.covers)
        already_covered = list(dict.fromkeys(already_covered))

        remaining = [c["id"] for c in BLACKBOX_CHECKLIST if c["id"] not in already_covered]
        if not remaining:
            break

    log_source.set("orchestrator")
    report_path = None
    if "generate_report" in tools_by_name:
        try:
            report_text = await tools_by_name["generate_report"].ainvoke({"target": target})
            match = _REPORT_PATH_RE.search(report_text)
            report_path = match.group(1) if match else None
        except Exception as e:
            print(f"[Agent] generate_report failed: {e}")

    return {
        "target": target,
        "recon_context": recon_context,
        "rounds": rounds,
        "coverage": {"covered": already_covered, "checklist": BLACKBOX_CHECKLIST},
        "report_path": report_path,
    }
