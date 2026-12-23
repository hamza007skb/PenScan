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
        self._install_failures: list[str] = []  # reset per install_tool() call; see _record_failure

    # --------------------------------
    # Generic shell execution on host
    # --------------------------------
    async def run_host_command(self, command: list[str], timeout: int = None) -> str:
        """`timeout` used to wrap only `process.communicate()`, leaving
        `create_subprocess_exec` itself unprotected — if spawning the
        `docker` CLI process ever stalls (Docker Desktop's daemon has
        done this intermittently on this machine), there was no timeout
        at all and this could block forever. Now the whole thing — spawn
        and communicate — is one `wait_for`, defense in depth even though
        it wasn't the cause of the one hang this was written to fix (that
        turned out to be unflushed stdout — see server/main.py)."""
        timeout = timeout or settings.TOOL_TIMEOUT_DEFAULT
        process = None

        async def _run():
            nonlocal process
            process = await asyncio.create_subprocess_exec(
                *command,
                cwd=self.working_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            return await process.communicate()

        try:
            stdout, stderr = await asyncio.wait_for(_run(), timeout=timeout)
        except asyncio.TimeoutError:
            if process is not None:
                try:
                    process.kill()
                    await process.wait()
                except ProcessLookupError:
                    pass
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
        "wpscan", "sslscan", "sslyze", "wafw00f", "amass", "arjun",
        "feroxbuster", "subfinder", "testssl.sh", "ssrfmap", "jwt_tool",
        "corsy", "xxeinjector", "tplmap", "java",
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
    # Health overview — every container this app might have started
    # --------------------------------
    async def list_containers(self) -> list[dict]:
        """`docker ps -a` (not just `docker ps`) so a stopped-but-idle
        fixed/deployed target still shows up as 'stopped' rather than
        silently missing — one combined health view covering infra
        (Kali/Neo4j/Postgres/...), fixed lab targets, and deployed
        GitHub-repo targets alike, instead of three separate checks."""
        try:
            output = await self.run_host_command(
                ["docker", "ps", "-a", "--format", "{{.Names}}|{{.Status}}|{{.State}}|{{.Image}}"],
                timeout=15,
            )
        except (CommandFailed, TimeoutError):
            return []
        containers = []
        for line in output.strip().splitlines():
            parts = line.split("|", 3)
            if len(parts) != 4:
                continue
            name, status_text, state, image = parts
            containers.append({"name": name, "status": status_text, "state": state, "image": image})
        return sorted(containers, key=lambda c: c["name"])

    # --------------------------------
    # Start docker compose
    # --------------------------------
    async def start_lab(self):
        print("[DockerAgent] Starting docker compose lab (infra only)...")
        # Named explicitly rather than a bare `up -d` (every service): compose
        # fails the whole command if ANY one service can't come up, and
        # hrms-db/hrms-web's build context (`../../../sgi-hrms-main`) points
        # outside this repo entirely and doesn't exist on this machine — a
        # stale legacy pairing superseded by the separately AI-deployed
        # `sgi-hr` target (its own mssql container, `hrms-mssql`, isn't part
        # of this compose file at all). Without naming services, that one
        # broken definition silently took Kali/Neo4j/everything else down
        # with it every time this ran.
        #
        # Only real infrastructure here — never itself a pentest target —
        # so it's always up: the sandbox executor (Kali), both knowledge
        # graphs, artifact storage, and the RAG vector store. dvwa/
        # juice-shop/vulnerable-host/mariadb are pentest TARGETS, not
        # infrastructure, and start on demand instead (Agents/deploy.py's
        # start_target()) so they aren't left running when nothing is
        # actually being tested.
        services = ["kali", "neo4j", "neo4j-knowledge", "minio", "etcd", "milvus", "postgres"]
        await self.run_host_command(["docker", "compose", "up", "-d", *services], timeout=300)

    # --------------------------------
    # Check if tool exists inside Kali
    # --------------------------------
    async def is_tool_installed(self, tool: str) -> bool:
        try:
            await self.run_in_kali(["which", tool], timeout=15)
            return True
        except CommandFailed:
            return False

    def _record_failure(self, msg: str) -> None:
        """Prints (for the live console) and keeps the reason so
        install_tool()'s final error actually tells the caller WHY every
        strategy failed instead of just that they all did — the
        difference between an agent that can act on "no apt package named
        X" vs. one that only sees "could not install" and has no idea
        whether to retry, use a different name, or give up."""
        print(f"[DockerAgent] {msg}")
        self._install_failures.append(msg)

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
        self._install_failures = []
        print(f"[DockerAgent] '{tool}' not found — attempting automatic install...")

        if recipe.apt_package and await self._try_apt(recipe.apt_package, tool):
            return
        if recipe.go_module and await self._try_go_install(recipe.go_module, tool):
            return
        if recipe.github_release and await self._try_github_release(tool, recipe.github_release):
            return
        if recipe.git_clone and await self._try_git_clone(recipe, tool):
            return
        if recipe.jar_release and await self._try_jar_release(recipe.jar_release, tool):
            return

        # Generic, name-based fallbacks — these run for ANY tool, curated
        # or not, as long as the strategies above didn't already succeed.
        for installer in (self._try_pip, self._try_npm, self._try_gem, self._try_cargo):
            try:
                if await installer(tool):
                    return
            except (CommandFailed, TimeoutError) as e:
                self._record_failure(f"{installer.__name__.lstrip('_')} install of '{tool}' failed: {e}")

        reasons = "; ".join(self._install_failures) or "no install strategy matched this tool at all"
        raise RuntimeError(
            f"Could not install '{tool}' automatically via any available strategy "
            f"(apt / go install / GitHub release / git clone / jar release / pip / npm / gem / cargo). "
            f"What was actually tried and why each failed: {reasons}"
        )

    # Sentinel file inside the Kali container, not an in-memory flag —
    # `self._apt_updated` resets to False every time build_coded_tools()
    # makes a fresh OrchestratorAgent (once per agent run), so without this
    # every single run re-ran `apt-get update` from scratch even seconds
    # after the last run already did it, eating into the same
    # TOOL_TIMEOUT_INSTALL budget the actual install needs. 30 minutes is
    # arbitrary but generous — a security-tool package list doesn't go
    # stale that fast.
    _APT_UPDATE_MARKER = "/tmp/.penscan_apt_updated_at"
    _APT_UPDATE_MAX_AGE_MIN = 30

    async def _apt_update_is_fresh(self) -> bool:
        try:
            await self.run_in_kali(
                ["bash", "-c", f"test -f {self._APT_UPDATE_MARKER} "
                               f"&& find {self._APT_UPDATE_MARKER} -mmin -{self._APT_UPDATE_MAX_AGE_MIN} | grep -q ."],
                timeout=15,
            )
            return True
        except CommandFailed:
            return False

    async def _recover_dpkg_lock(self) -> None:
        """A previous apt-get killed mid-transaction (e.g. by this same
        orchestrator's own TimeoutError path, which kills the local
        `docker exec` client but not necessarily the process it started
        inside the container in time) can leave dpkg's lock held or the
        package database half-configured — every apt call after that
        fails, which is exactly the "installs fail every time" symptom
        this exists to prevent. Both steps are idempotent/harmless no-ops
        when nothing is actually wrong."""
        try:
            await self.run_in_kali(
                ["bash", "-c",
                 "for i in $(seq 1 10); do "
                 "fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || break; sleep 2; done; "
                 "dpkg --configure -a || true"],
                timeout=60,
            )
        except (CommandFailed, TimeoutError):
            pass  # best-effort; the apt-get call right after this will surface any real problem

    async def _try_apt(self, package: str, tool: str) -> bool:
        try:
            await self._recover_dpkg_lock()
            if not self._apt_updated and not await self._apt_update_is_fresh():
                await self.run_in_kali(["apt-get", "update", "-qq"], timeout=settings.TOOL_TIMEOUT_INSTALL)
                await self.run_in_kali(["bash", "-c", f"touch {self._APT_UPDATE_MARKER}"], timeout=15)
            self._apt_updated = True
            await self.run_in_kali(["apt-get", "install", "-y", package], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            self._record_failure(f"apt install of '{tool}' ({package}) failed: {e}")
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
            self._record_failure(f"go install of '{tool}' ({module}) failed: {e}")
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
            self._record_failure(f"GitHub release install of '{tool}' ({repo}) failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' from GitHub release ({repo})")
            return True
        return False

    async def _try_git_clone(self, recipe, tool: str) -> bool:
        """For tools that are just a GitHub repo with no package manager
        entry and no compiled release binary (jwt_tool, Corsy,
        XXEinjector, tplmap...): clone it to /opt/tools/<tool>, pip-install
        its requirements.txt if `recipe.git_pip_requirements` says it has
        one, then write a one-line wrapper into /usr/local/bin/<tool> that
        just execs the real entry script — so `run_security_tool` can call
        it as a plain binary name like every other tool, instead of every
        caller needing to know its install path and interpreter."""
        for dep in ("git", recipe.git_interpreter):
            if not await self.is_tool_installed(dep):
                if not await self._try_apt(dep, dep):
                    return False

        clone_dir = f"/opt/tools/{tool}"
        script = f"""
set -e
mkdir -p /opt/tools
if [ ! -d "{clone_dir}" ]; then
    git clone --depth 1 "https://github.com/{recipe.git_clone}.git" "{clone_dir}"
fi
"""
        if recipe.git_pip_requirements:
            script += f"""
if [ -f "{clone_dir}/requirements.txt" ]; then
    pip3 install --break-system-packages --quiet -r "{clone_dir}/requirements.txt" || true
fi
"""
        wrapper = (
            f"#!/bin/bash\nexec {recipe.git_interpreter} \"{clone_dir}/{recipe.git_entry}\" \"$@\"\n"
        )
        script += f"""
cat > /usr/local/bin/{tool} << 'WRAPPER_EOF'
{wrapper}WRAPPER_EOF
chmod +x /usr/local/bin/{tool}
"""
        try:
            await self.run_in_kali(["bash", "-c", script], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            self._record_failure(f"git-clone install of '{tool}' ({recipe.git_clone}) failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' via git clone ({recipe.git_clone})")
            return True
        return False

    async def _try_jar_release(self, repo: str, tool: str) -> bool:
        """For a tool whose GitHub Release asset IS the runnable artifact
        (a .jar), not a packaged/archived binary — github_release's
        tar/unzip-then-find-by-name logic has nothing to extract here,
        since there's no archive, just the jar itself. Downloads it
        straight to /opt/tools/<tool>.jar and wraps `java -jar` around it."""
        for dep in ("curl", "default-jre"):
            check_name = "java" if dep == "default-jre" else dep
            if not await self.is_tool_installed(check_name):
                if not await self._try_apt(dep, check_name):
                    return False

        jar_path = f"/opt/tools/{tool}.jar"
        script = f"""
set -e
mkdir -p /opt/tools
API="https://api.github.com/repos/{repo}/releases/latest"
URL=$(curl -s "$API" | grep -oE '"browser_download_url": *"[^"]*\\.jar"' | head -1 | cut -d'"' -f4)
if [ -z "$URL" ]; then echo "no .jar release asset found" >&2; exit 1; fi
curl -sL "$URL" -o "{jar_path}"
cat > /usr/local/bin/{tool} << 'WRAPPER_EOF'
#!/bin/bash
exec java -jar {jar_path} "$@"
WRAPPER_EOF
chmod +x /usr/local/bin/{tool}
"""
        try:
            await self.run_in_kali(["bash", "-c", script], timeout=settings.TOOL_TIMEOUT_INSTALL)
        except (CommandFailed, TimeoutError) as e:
            self._record_failure(f"jar-release install of '{tool}' ({repo}) failed: {e}")
            return False
        if await self.is_tool_installed(tool):
            print(f"[DockerAgent] Installed '{tool}' from jar release ({repo})")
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
            self._record_failure(f"pip install of '{tool}' failed: {e}")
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
            self._record_failure(f"npm install of '{tool}' failed: {e}")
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
            self._record_failure(f"gem install of '{tool}' failed: {e}")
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
            self._record_failure(f"cargo install of '{tool}' failed: {e}")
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
