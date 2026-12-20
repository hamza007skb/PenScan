import asyncio
import os

from Agents.tools import recipe_for
from config import settings

# The docker-compose directory lives at <repo>/docker, one level up from
# this file's Agents/ package — resolved absolutely so it's valid no matter
# what the process's current working directory is, and regardless of what
# the repo folder itself is named (the old hardcoded "../FinalYearProject/
# docker" relative default broke the instant the repo wasn't named exactly
# "FinalYearProject" or wasn't launched from its parent, since
# create_subprocess_exec requires cwd to exist — FileNotFoundError on every
# docker call otherwise).
_DEFAULT_DOCKER_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docker"
)


class CommandFailed(Exception):
    """A command inside the Kali container ran and returned non-zero —
    distinguished from asyncio.TimeoutError/OSError so callers can tell
    "tool/path doesn't exist" apart from "docker/infra itself is broken"."""

    def __init__(self, command, returncode, stderr):
        self.command = command
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"{' '.join(command)} exited {returncode}: {stderr.strip()[:500]}")


class DockerAgent:
    def __init__(self, working_dir=None,
                 kali_container="kali"):
        self.working_dir = working_dir or _DEFAULT_DOCKER_DIR
        self.kali_container = kali_container
        self._apt_updated = False  # avoid re-running `apt-get update` for every tool

    # --------------------------------
    # Generic shell execution on host
    # --------------------------------
    async def run_host_command(self, command: list[str], timeout: int = None) -> str:
        timeout = timeout or settings.TOOL_TIMEOUT_DEFAULT
        process = await asyncio.create_subprocess_exec(
            *command,
            cwd=self.working_dir,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
            raise TimeoutError(f"Command timed out after {timeout}s: {' '.join(command)}")

        if process.returncode != 0:
            raise CommandFailed(command, process.returncode, stderr.decode(errors="replace"))

        return stdout.decode(errors="replace")

    # --------------------------------
    # Execute command inside Kali container
    # --------------------------------
    async def run_in_kali(self, command: list[str], timeout: int = None) -> str:
        full_command = ["docker", "exec", self.kali_container] + command
        try:
            return await self.run_host_command(full_command, timeout=timeout)
        except TimeoutError:
            # run_host_command's process.kill() only kills the local `docker
            # exec` client — the actual process (e.g. sqlmap) keeps running
            # inside the container until it's killed there too.
            await self._kill_in_kali(command[0])
            raise

    async def _kill_in_kali(self, process_name: str) -> None:
        try:
            kill_proc = await asyncio.create_subprocess_exec(
                "docker", "exec", self.kali_container, "pkill", "-9", "-f", process_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(kill_proc.wait(), timeout=10)
        except Exception:
            pass  # best-effort cleanup — a timeout already failed the call

    # Every tool name coded_tools.py actually shells out to, so the
    # kill-switch (killswitch.py) can stop whatever is in flight — e.g. a
    # multi-minute sqlmap dump — in one shot instead of waiting for it to
    # finish on its own. Best-effort/concurrent: one slow or already-dead
    # process name shouldn't delay killing the rest.
    _KNOWN_TOOL_PROCESSES = [
        "nmap", "sqlmap", "ffuf", "nuclei", "dalfox", "wget", "hydra",
        "medusa", "patator", "ncrack", "commix", "nikto", "gobuster",
        "whatweb", "python3",
    ]

    async def kill_all_tools(self) -> None:
        """The actual 'halt within ~1s' half of the kill-switch (FR06-09 /
        NFR06-01) — flipping a flag alone doesn't stop a command already
        running inside the container, this does."""
        await asyncio.gather(*(self._kill_in_kali(name) for name in self._KNOWN_TOOL_PROCESSES))

    # --------------------------------
    # Check if Kali container is running
    # --------------------------------
    async def is_kali_running(self) -> bool:
        try:
            output = await self.run_host_command(
                ["docker", "inspect", "-f", "{{.State.Running}}", self.kali_container],
                timeout=15,
            )
            return "true" in output.lower()
        except (CommandFailed, TimeoutError):
            return False

    # --------------------------------
    # Start docker compose
    # --------------------------------
    async def start_lab(self):
        print("[DockerAgent] Starting docker compose lab...")
        await self.run_host_command(["docker", "compose", "up", "-d"], timeout=300)

    # --------------------------------
    # Check if tool exists inside Kali
    # --------------------------------
    async def is_tool_installed(self, tool: str) -> bool:
        try:
            await self.run_in_kali(["which", tool], timeout=15)
            return True
        except CommandFailed:
            return False

    # --------------------------------
    # Install ANY tool on the fly. Not limited to a curated list: a tool's
    # entry in Agents/tools.py (if it has one) is tried first since it
    # knows the right package/module name when that differs from the
    # binary name, but every tool — known or not — then falls through to
    # generic attempts across every common package ecosystem under its
    # own name, so "whatever tool a step needs" is covered, not just the
    # handful this project happens to use today.
    # --------------------------------
    async def install_tool(self, tool: str):
        recipe = recipe_for(tool)
        print(f"[DockerAgent] '{tool}' not found — attempting automatic install...")

        if recipe.apt_package and await self._try_apt(recipe.apt_package, tool):
            return
        if recipe.go_module and await self._try_go_install(recipe.go_module, tool):
            return
        if recipe.github_release and await self._try_github_release(tool, recipe.github_release):
            return

        # Generic, name-based fallbacks — these run for ANY tool, curated
        # or not, as long as the strategies above didn't already succeed.
        for installer in (self._try_pip, self._try_npm, self._try_gem, self._try_cargo):
            try:
                if await installer(tool):
                    return
            except (CommandFailed, TimeoutError) as e:
                print(f"[DockerAgent] {installer.__name__.lstrip('_')} install of '{tool}' failed: {e}")

        raise RuntimeError(
            f"Could not install '{tool}' automatically via any available strategy "
            f"(apt / go install / GitHub release / pip / npm / gem / cargo)."
        )

    async def _try_apt(self, package: str, tool: str) -> bool:
        try:
            if not self._apt_updated:
                await self.run_in_kali(["apt-get", "update", "-qq"], timeout=settings.TOOL_TIMEOUT_INSTALL)
                self._apt_updated = True
            await self.run_in_kali(["apt-get", "install", "-y", package], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] apt install of '{tool}' ({package}) failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via apt ({package})")
            return True
        return False

    async def _try_go_install(self, module: str, tool: str) -> bool:
        if not await self.is_tool_installed("go"):
            if not await self._try_apt("golang-go", "go"):
                return False
        try:
            await self.run_in_kali(
                ["bash", "-c", f"GOBIN=/usr/local/bin go install {module}@latest"],
                timeout=settings.TOOL_TIMEOUT_INSTALL,
            )
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] go install of '{tool}' ({module}) failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via go install ({module})")
            return True
        return False

    async def _try_github_release(self, tool: str, repo: str) -> bool:
        """Best-effort: downloads the latest release asset whose name
        mentions 'linux' and extracts a binary named `tool` into
        /usr/local/bin."""
        for dep in ("curl", "tar"):
            if not await self.is_tool_installed(dep):
                if not await self._try_apt(dep, dep):
                    return False

        script = f"""
set -e
cd /tmp
API="https://api.github.com/repos/{repo}/releases/latest"
URL=$(curl -s "$API" | grep -oE '"browser_download_url": *"[^"]*linux[^"]*"' | head -1 | cut -d'"' -f4)
if [ -z "$URL" ]; then echo "no linux release asset found" >&2; exit 1; fi
curl -sL "$URL" -o asset
mkdir -p extracted
(tar xzf asset -C extracted 2>/dev/null || unzip -o asset -d extracted 2>/dev/null) || true
BIN=$(find extracted -maxdepth 2 -type f -iname "{tool}" | head -1)
if [ -z "$BIN" ]; then echo "binary '{tool}' not found in release asset" >&2; exit 1; fi
chmod +x "$BIN"
mv "$BIN" /usr/local/bin/{tool}
"""
        try:
            await self.run_in_kali(["bash", "-c", script], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] GitHub release install of '{tool}' ({repo}) failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' from GitHub release ({repo})")
            return True
        return False

    async def _try_pip(self, tool: str) -> bool:
        if not await self.is_tool_installed("pip3"):
            if not await self._try_apt("python3-pip", "pip3"):
                return False
        try:
            await self.run_in_kali(
                ["pip3", "install", "--break-system-packages", "--quiet", tool],
                timeout=settings.TOOL_TIMEOUT_INSTALL,
            )
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] pip install of '{tool}' failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via pip")
            return True
        return False

    async def _try_npm(self, tool: str) -> bool:
        if not await self.is_tool_installed("npm"):
            if not await self._try_apt("npm", "npm"):
                return False
        try:
            await self.run_in_kali(["npm", "install", "-g", tool], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] npm install of '{tool}' failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via npm")
            return True
        return False

    async def _try_gem(self, tool: str) -> bool:
        if not await self.is_tool_installed("gem"):
            if not await self._try_apt("ruby", "gem"):
                return False
        try:
            await self.run_in_kali(["gem", "install", tool], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] gem install of '{tool}' failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via gem")
            return True
        return False

    async def _try_cargo(self, tool: str) -> bool:
        if not await self.is_tool_installed("cargo"):
            if not await self._try_apt("cargo", "cargo"):
                return False
        try:
            await self.run_in_kali(
                ["bash", "-c", f"CARGO_HOME=/usr/local cargo install {tool}"],
                timeout=settings.TOOL_TIMEOUT_INSTALL,
            )
        except (CommandFailed, TimeoutError) as e:
            print(f"[DockerAgent] cargo install of '{tool}' failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via cargo")
            return True
        return False

    async def ensure_tool(self, tool: str):
        """Make sure `tool` is runnable inside Kali, installing it on the
        fly if it isn't. Raises RuntimeError if it truly can't be made
        available — the caller decides whether that's fatal for the step."""
        if await self.is_tool_installed(tool):
            return
        await self.install_tool(tool)
