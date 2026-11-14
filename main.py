import asyncio

from Agents.orchestrator import OrchestratorAgent
from agent import run_agent


async def main():
    target = "juice-shop"

    orchestrator = OrchestratorAgent()
    await orchestrator.ensure_lab_ready({})

    result = await run_agent(target)

    for m in result["messages"]:
        content = m.content if isinstance(m.content, str) else str(m.content)
        print(f"[{m.__class__.__name__}] {content}")

    print("\nreport_path:", result["report_path"])


asyncio.run(main())
