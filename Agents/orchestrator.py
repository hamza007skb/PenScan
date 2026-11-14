from Agents.docker_cmds import DockerAgent
from Agents.tools import TOOL_TIMEOUTS
from config import settings


class OrchestratorAgent:
    def __init__(self):
        self.docker_agent = DockerAgent()

    async def ensure_lab_ready(self, state):
        print("[Orchestrator] Checking Kali container...")
        running = await self.docker_agent.is_kali_running()
        if not running:
            await self.docker_agent.start_lab()
            await self.docker_agent.run_in_kali(["mkdir", "-p", "/root/output"])
        return {**state, "docker_status": "ON"}

    def _tool_name(self, command: list[str]) -> str:
        # Some commands are wrapped as ["bash", "-c", "<tool> ..."]
        if len(command) >= 3 and command[0] == "bash" and command[1] == "-c":
            return command[2].split()[0]
        return command[0] if command else ""

    async def execute_command(self, state):
        command = state.get("command")
        if not command:
            return {**state, "error": "No command found in state", "docker_result": ""}

        tool_name = self._tool_name(command)
        print(f"[Orchestrator] Preparing command: {command}")

        try:
            await self.docker_agent.ensure_tool(tool_name)
        except RuntimeError as e:
            error_msg = str(e)
            print(f"[Orchestrator] {error_msg}")
            return {**state, "docker_result": "", "error": error_msg}

        print("[Orchestrator] Executing inside Kali...")
        # A caller can override the default per-tool timeout for a specific
        # invocation (e.g. ExecutionAgent's sqlmap --dump-all exploit phase
        # needs more room than a plain discovery run) by setting
        # "timeout_override" on the state dict it passes in.
        timeout = state.get("timeout_override") or TOOL_TIMEOUTS.get(tool_name, settings.TOOL_TIMEOUT_DEFAULT)

        try:
            result = await self.docker_agent.run_in_kali(command, timeout=timeout)
            return {**state, "docker_result": result, "error": None}
        except Exception as e:
            error_msg = str(e)
            print(f"[Orchestrator] Command failed: {error_msg}")
            return {**state, "docker_result": error_msg, "error": error_msg}
