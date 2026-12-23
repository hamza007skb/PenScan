"""
GitHub-repo -> live, pentestable target.

Given any valid public GitHub repo URL, DeployAgent:
  1. shallow-clones it into docker/deployed_repos/<slug>,
  2. ANALYZES how to run it — an existing docker-compose, an existing
     Dockerfile, or (when neither exists) an LLM-GENERATED Dockerfile
     inferred from the repo's stack files (package.json / requirements.txt
     / go.mod / *.csproj / composer.json / ...),
  3. BUILDS a container image (or brings a compose project up),
  4. RUNS it on the SAME isolated docker bridge network the lab targets
     use (docker_labnet), hardened (memory / cpu / pids caps,
     no-new-privileges) because the repo's build+run is untrusted code,
  5. HEALTH-CHECKS it from inside the Kali container (lab hostnames only
     resolve there),
  6. REGISTERS the new hostname into the active engagement's scope so the
     Safety Gate (scope.py) permits scanning it, then
  7. the existing agent pipeline black-box pentests it unchanged.

Long builds run as a background asyncio task; callers poll _status(slug).
Teardown removes the container, the scope entry and the persisted record.
"""
import asyncio
import datetime
import json
import os
import re
import shutil
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

import engagements
from config import settings

# The lab's docker-compose network (project "docker" -> "docker_labnet").
# Every deployed target joins it so Kali can reach it by hostname, exactly
# like dvwa / juice-shop.
LAB_NETWORK = os.getenv("PENSCAN_LAB_NETWORK", "docker_labnet")
KALI_CONTAINER = "kali"
_REPO_ROOT = Path(__file__).resolve().parent.parent
DEPLOY_WORKDIR = _REPO_ROOT / "docker" / "deployed_repos"
DEPLOYED_TARGETS_PATH = os.getenv(
    "DEPLOYED_TARGETS_PATH", str(_REPO_ROOT / "scripts" / "deployed_targets.json")
)

# Hardening for `docker run` of an untrusted image. Deliberately moderate:
# memory/cpu/pids caps + no-new-privileges stop runaway resource use and
# privilege escalation without breaking ordinary web apps the way
# --read-only / --cap-drop ALL often would.
RUN_SECURITY_FLAGS = [
    # 2g (not 512m) because Node/Angular/JVM apps OOM below that; swap==mem
    # so a target can't swap-thrash the host. --cap-drop ALL / --read-only
    # are deliberately NOT used: they break the common cases (binding :80
    # needs NET_BIND_SERVICE, SQLite-backed apps need a writable rootfs),
    # which defeats "any repo just works". no-new-privileges + pids/cpu/mem
    # caps are the hardening that holds without breaking ordinary web apps.
    "--memory=2g", "--memory-swap=2g", "--cpus=2.0", "--pids-limit=512",
    "--security-opt", "no-new-privileges",
]

BUILD_TIMEOUT = int(os.getenv("DEPLOY_BUILD_TIMEOUT", "1200"))   # 20 min
MAX_BUILD_ATTEMPTS = int(os.getenv("DEPLOY_MAX_BUILD_ATTEMPTS", "5"))  # 1 initial + up to 4 auto-corrections

# Patterns that mean "the network/registry hiccuped", not "the Dockerfile is
# wrong" — observed for real (an npm install ECONNRESET mid-build burned a
# whole auto-correction attempt on a Dockerfile that wasn't actually broken,
# starving the budget meant for the real bug). These get a plain retry of the
# SAME Dockerfile, no LLM call, so they don't eat into MAX_BUILD_ATTEMPTS's
# budget for actually fixing something.
_TRANSIENT_BUILD_ERROR_RE = re.compile(
    r"ECONNRESET|ETIMEDOUT|EAI_AGAIN|network aborted|network timeout|"
    r"temporary failure in name resolution|TLS handshake timeout|"
    r"i/o timeout|connection reset by peer|http 5\d\d|50[234] (bad gateway|"
    r"service unavailable|gateway timeout)",
    re.IGNORECASE,
)
CLONE_TIMEOUT = int(os.getenv("DEPLOY_CLONE_TIMEOUT", "180"))
HEALTH_TIMEOUT = int(os.getenv("DEPLOY_HEALTH_TIMEOUT", "180"))

_COMPOSE_NAMES = ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]

# stack signal file -> (human stack name, default listen port)
_STACK_SIGNALS = [
    ("package.json", ("node", 3000)),
    ("requirements.txt", ("python", 8000)),
    ("Pipfile", ("python", 8000)),
    ("pyproject.toml", ("python", 8000)),
    ("manage.py", ("python-django", 8000)),
    ("go.mod", ("go", 8080)),
    ("pom.xml", ("java", 8080)),
    ("build.gradle", ("java", 8080)),
    ("composer.json", ("php", 80)),
    ("Gemfile", ("ruby", 3000)),
]


# ---------------------------------------------------------------------------
# Persistence: scripts/deployed_targets.json
# ---------------------------------------------------------------------------
def _load_targets() -> dict:
    if os.path.exists(DEPLOYED_TARGETS_PATH):
        try:
            with open(DEPLOYED_TARGETS_PATH) as f:
                return json.load(f)
        except Exception:
            return {"targets": {}}
    return {"targets": {}}


def _save_targets(data: dict) -> None:
    os.makedirs(os.path.dirname(DEPLOYED_TARGETS_PATH) or ".", exist_ok=True)
    with open(DEPLOYED_TARGETS_PATH, "w") as f:
        json.dump(data, f, indent=2)


def list_targets() -> list[dict]:
    """Persisted targets merged with any live in-flight deploy status."""
    data = _load_targets()
    out = []
    for slug, rec in data.get("targets", {}).items():
        merged = dict(rec)
        if slug in _STATUS:
            merged.update({k: _STATUS[slug][k] for k in ("status", "step", "error") if k in _STATUS[slug]})
        out.append(merged)
    # include deploys that are in-flight but not yet persisted
    for slug, st in _STATUS.items():
        if slug not in data.get("targets", {}):
            out.append({"slug": slug, **st})
    return sorted(out, key=lambda r: r.get("created_at", ""), reverse=True)


def get_target(slug: str) -> Optional[dict]:
    rec = _load_targets().get("targets", {}).get(slug)
    if rec and slug in _STATUS:
        rec = {**rec, **{k: _STATUS[slug][k] for k in ("status", "step", "error") if k in _STATUS[slug]}}
    if not rec and slug in _STATUS:
        return {"slug": slug, **_STATUS[slug]}
    return rec


# In-memory live status for in-flight/background deploys.
# slug -> {"status", "step", "log": [...], "error"}
_STATUS: dict[str, dict] = {}


def status(slug: str) -> Optional[dict]:
    live = _STATUS.get(slug)
    rec = _load_targets().get("targets", {}).get(slug)
    if live and rec:
        return {**rec, **live}
    return live or rec


# ---------------------------------------------------------------------------
class EnvVar(BaseModel):
    key: str
    value: str


class GeneratedBuild(BaseModel):
    """Structured output when we have to synthesise a Dockerfile. `env` is a
    LIST of {key,value} (not a free-form dict) because OpenAI strict
    structured-output rejects an open-ended object — a dict's JSON schema
    lacks the required `additionalProperties: false`."""
    dockerfile: str = Field(description="A complete, valid Dockerfile that builds and runs this repo as a web service. Must end with a CMD/ENTRYPOINT that starts the server in the foreground and EXPOSE the listen port.")
    port: int = Field(description="The TCP port the app listens on inside the container.")
    env: list[EnvVar] = Field(default_factory=list, description="Environment variables the app needs, with safe lab defaults, as key/value pairs.")
    notes: str = Field(default="", description="One line on how the app was detected / any caveat.")


def _slugify(repo_url: str) -> str:
    name = repo_url.rstrip("/").split("/")[-1]
    name = re.sub(r"\.git$", "", name)
    name = re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()
    return (name or "repo")[:40]


class DeployAgent:
    def __init__(self, llm=None):
        self._llm = llm  # lazily created via get_llm() only if AI-gen is needed
        DEPLOY_WORKDIR.mkdir(parents=True, exist_ok=True)

    # -- subprocess helper (host side), same shape as DockerAgent --
    async def _run(self, cmd: list[str], timeout: int, cwd: Optional[str] = None,
                    redact: Optional[str] = None) -> tuple[int, str]:
        """`redact`, when given, is a secret (e.g. a GitHub token embedded
        in a clone URL) that must never appear in anything this returns —
        git's own stdout/stderr can echo the URL it was given back
        verbatim on a failure, and the timeout path below joins `cmd`
        itself into its message, so both get scrubbed, not just the
        obvious one."""
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=cwd,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            msg = f"timed out after {timeout}s: {' '.join(cmd)}"
            return 124, msg.replace(redact, "***") if redact else msg
        text = out.decode(errors="replace")
        return proc.returncode, text.replace(redact, "***") if redact else text

    def _log(self, slug: str, line: str) -> None:
        st = _STATUS.setdefault(slug, {"status": "deploying", "step": "", "log": [], "error": None})
        st["log"].append(line)
        st["log"] = st["log"][-200:]  # bound
        print(f"[Deploy:{slug}] {line}")

    def _step(self, slug: str, step: str) -> None:
        st = _STATUS.setdefault(slug, {"status": "deploying", "step": "", "log": [], "error": None})
        st["step"] = step
        self._log(slug, f"== {step} ==")

    # -- stage 1: clone --
    async def clone(self, slug: str, repo_url: str, branch: Optional[str],
                     github_token: Optional[str] = None) -> Path:
        """`github_token`, when given, authenticates the clone so a
        private repo the token's account can see works exactly like a
        public one — GitHub's own documented pattern for this is a
        token embedded in the URL (`https://x-access-token:<token>@...`),
        which `_run`'s `redact` param makes safe to use here: the token
        never appears in a raised error, a status log, or anything else
        this method's caller might surface to the UI."""
        dest = DEPLOY_WORKDIR / slug
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        clone_url = repo_url
        if github_token:
            scheme, _, rest = repo_url.partition("://")
            clone_url = f"{scheme}://x-access-token:{github_token}@{rest}"
        cmd = ["git", "clone", "--depth", "1"]
        if branch:
            cmd += ["--branch", branch]
        cmd += [clone_url, str(dest)]
        rc, out = await self._run(cmd, timeout=CLONE_TIMEOUT, redact=github_token)
        if rc != 0:
            raise RuntimeError(f"git clone failed: {out[-400:]}")
        return dest

    # -- stage 2: analyze --
    def analyze(self, repo_dir: Path) -> dict:
        for name in _COMPOSE_NAMES:
            if (repo_dir / name).exists():
                return {"method": "compose", "compose_file": name}
        if (repo_dir / "Dockerfile").exists():
            port = self._port_from_dockerfile(repo_dir / "Dockerfile")
            return {"method": "dockerfile", "dockerfile": "Dockerfile", "port": port}
        # nested Dockerfile (e.g. src/App/Dockerfile) — pick the shallowest
        nested = sorted(repo_dir.rglob("Dockerfile"), key=lambda p: len(p.parts))
        if nested:
            rel = nested[0].relative_to(repo_dir)
            return {"method": "dockerfile", "dockerfile": str(rel),
                    "port": self._port_from_dockerfile(nested[0])}
        return {"method": "ai"}

    @staticmethod
    def _port_from_dockerfile(path: Path) -> Optional[int]:
        try:
            for line in path.read_text(errors="replace").splitlines():
                m = re.match(r"\s*EXPOSE\s+(\d+)", line, re.IGNORECASE)
                if m:
                    return int(m.group(1))
        except Exception:
            pass
        return None

    def _detect_stack(self, repo_dir: Path) -> tuple[str, int]:
        for fname, (stack, port) in _STACK_SIGNALS:
            if (repo_dir / fname).exists():
                return stack, port
        return "unknown", 8080

    def _detect_dotnet(self, repo_dir: Path) -> Optional[dict]:
        """A .NET repo has no manifest in _STACK_SIGNALS, so detect it from
        *.csproj and pick the web entrypoint project (the one whose folder
        has Program.cs/Startup.cs), reading its TargetFramework so the build
        uses a matching SDK/runtime image instead of guessing a version."""
        csprojs = [p for p in repo_dir.rglob("*.csproj")
                   if not any(part in {"bin", "obj", ".git"} for part in p.parts)]
        if not csprojs:
            return None

        def score(p: Path) -> int:
            d, name, s = p.parent, p.stem.lower(), 0
            if (d / "Program.cs").exists() or (d / "Startup.cs").exists():
                s += 10
            if any(k in name for k in ("web", "api", "server", "site", "app")):
                s += 3
            if any(k in name for k in ("test", "mobile", "maui", "benchmark")):
                s -= 8
            return s

        main = max(csprojs, key=score)
        tfm = "net8.0"
        try:
            m = re.search(r"<TargetFramework>\s*([^<\s]+)\s*</TargetFramework>",
                          main.read_text(errors="replace"))
            if m:
                tfm = m.group(1).strip()
        except Exception:
            pass
        return {"tfm": tfm, "csproj": main.relative_to(repo_dir).as_posix()}

    def _detect_php(self, repo_dir: Path) -> Optional[dict]:
        """A plain PHP site often has no manifest in _STACK_SIGNALS — detect
        it from a top-level index.php / *.php presence (or composer.json) so
        the build uses an official php:-apache image with the common
        extensions, instead of the model guessing a base image."""
        if (repo_dir / "composer.json").exists():
            return {"composer": True}
        shallow_php = [p for p in repo_dir.rglob("*.php")
                       if len(p.relative_to(repo_dir).parts) <= 2
                       and not any(part in {"vendor", ".git"} for part in p.parts)]
        if (repo_dir / "index.php").exists() or len(shallow_php) >= 3:
            return {"composer": False}
        return None

    def _repo_digest(self, repo_dir: Path) -> str:
        """A compact description of the repo for the LLM: a shallow file
        tree plus the content of the key manifest files it finds."""
        lines = ["FILE TREE (top levels):"]
        for p in sorted(repo_dir.rglob("*")):
            rel = p.relative_to(repo_dir)
            if len(rel.parts) > 3 or any(part in {".git", "node_modules", "vendor", "dist", "build"} for part in rel.parts):
                continue
            lines.append(("  " * (len(rel.parts) - 1)) + rel.parts[-1] + ("/" if p.is_dir() else ""))
            if len(lines) > 400:
                break
        lines.append("\nKEY MANIFEST FILES:")
        for fname, _ in _STACK_SIGNALS:
            f = repo_dir / fname
            if f.exists() and f.is_file():
                try:
                    content = f.read_text(errors="replace")[:2500]
                except Exception:
                    continue
                lines.append(f"\n----- {fname} -----\n{content}")
        return "\n".join(lines)[:12000]

    # -- stage 2b: AI-generated Dockerfile --
    async def ai_generate(self, slug: str, repo_dir: Path) -> dict:
        if self._llm is None:
            from llm import get_llm
            self._llm = get_llm()
        stack, default_port = self._detect_stack(repo_dir)
        dotnet = self._detect_dotnet(repo_dir)
        if dotnet:
            stack, default_port = f"dotnet {dotnet['tfm']}", 8080
        php = None if dotnet else self._detect_php(repo_dir)
        if php:
            stack, default_port = "php", 80
        digest = self._repo_digest(repo_dir)
        prompt = (
            "You are a DevOps engineer. Below is a GitHub repo's file tree and key manifest "
            "files. Produce a COMPLETE, working Dockerfile that builds and runs this repository "
            "as a single foreground web service, suitable to run in an isolated lab for security "
            "testing. Rules:\n"
            "- use an appropriate official base image for the detected stack; install dependencies; "
            "build if needed; end with a CMD that starts the server in the FOREGROUND.\n"
            "- If the framework needs a build step before it can start in production mode (e.g. "
            "`next build` before `next start`/`npm start` for Next.js, `tsc`/`vite build` for a "
            "TypeScript or Vite app, `ng build` for Angular), that RUN step MUST be present in the "
            "Dockerfile — starting the production server without it fails immediately with a "
            "missing-build-output error. Copy the full app source (not a hand-picked subset of "
            "folders/files) before running the build, so nothing the build needs is silently "
            "missing.\n"
            "- Before picking the base image's runtime version, actually read the version "
            "constraints in the manifest below (package.json's dependencies, requirements.txt, "
            "go.mod, etc.) and cross-check them against what that exact version of the framework "
            "needs to run — e.g. Next.js 15+ needs Node 18.18+, Next.js 16 needs Node 20.9+, a "
            "Django 5.x app needs Python 3.10+. Do not default to a generic/older runtime tag "
            "(e.g. `node:16`, `python:3.8`) just because it's a common base image — check the "
            "actual declared framework version first. When in doubt after checking, prefer a "
            "current LTS runtime version with headroom over the oldest one that might work.\n"
            "- Determine the ACTUAL port the app listens on by reading the code/config (look for "
            "app.listen(...), .run(port=...), runserver 0.0.0.0:PORT, server.port, process.env.PORT "
            "fallbacks, etc.) — do NOT just assume the stack default.\n"
            "- The app MUST bind 0.0.0.0, not localhost/127.0.0.1, or it is unreachable on the network.\n"
            "- If the app reads its port from a PORT environment variable, you MUST also add "
            "`ENV PORT=<port>` so it binds the port you EXPOSE. Keep EXPOSE, ENV PORT and the real "
            "listen port all equal. Report that same number as `port`.\n"
            "Do not use docker-compose. Keep it minimal and correct. "
            f"Detected stack hint: {stack} (typical port {default_port}, but VERIFY from the code).\n\n"
            f"{digest}"
        )
        if dotnet:
            _sdk = dotnet["tfm"].replace("net", "")
            _dll = Path(dotnet["csproj"]).stem
            prompt += (
                "\n\n=== .NET BUILD RULES (FOLLOW EXACTLY) ===\n"
                f"This is a .NET project, TargetFramework {dotnet['tfm']}. "
                f"Main web project: {dotnet['csproj']}.\n"
                "Produce a multi-stage Dockerfile with these EXACT lines (only change nothing):\n"
                f"FROM mcr.microsoft.com/dotnet/sdk:{_sdk} AS build\n"
                "WORKDIR /src\n"
                "COPY . .\n"
                f"RUN dotnet restore \"{dotnet['csproj']}\"\n"
                f"RUN dotnet publish \"{dotnet['csproj']}\" -c Release -o /app/publish --no-restore\n"
                f"FROM mcr.microsoft.com/dotnet/aspnet:{_sdk}\n"
                "WORKDIR /app\n"
                "COPY --from=build /app/publish .\n"
                "ENV ASPNETCORE_URLS=http://0.0.0.0:8080\n"
                "EXPOSE 8080\n"
                f"CMD [\"dotnet\", \"{_dll}.dll\"]\n"
                "Report port 8080. Do NOT add HEALTHCHECK, extra services, or a database container.\n"
            )
        if php:
            prompt += (
                "\n\n=== PHP BUILD RULES (FOLLOW EXACTLY) ===\n"
                "This is a PHP web app. Produce a Dockerfile with these EXACT lines:\n"
                "FROM php:8.3-apache\n"
                "RUN apt-get update && apt-get install -y --no-install-recommends "
                "libzip-dev libpng-dev libonig-dev unzip && "
                "docker-php-ext-install mbstring gd zip && a2enmod rewrite && "
                "rm -rf /var/lib/apt/lists/*\n"
                + ("COPY . /var/www/html/\n" if not php.get("composer") else
                   "COPY . /var/www/html/\nRUN if [ -f /var/www/html/composer.json ]; then "
                   "curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin "
                   "--filename=composer && cd /var/www/html && composer install --no-dev --no-interaction "
                   "|| true; fi\n")
                + "RUN chown -R www-data:www-data /var/www/html\n"
                "EXPOSE 80\n"
                "CMD [\"apache2-foreground\"]\n"
                "The app is served by Apache on port 80. Report port 80. Do NOT add a database container.\n"
            )
        self._log(slug, f"AI: detected stack '{stack}', asking the model for a Dockerfile...")
        structured = self._llm.with_structured_output(GeneratedBuild)
        plan: GeneratedBuild = await structured.ainvoke(prompt)
        dockerfile_path = repo_dir / "Dockerfile.penscan"
        dockerfile_path.write_text(plan.dockerfile)
        env = {e.key: e.value for e in (plan.env or [])}
        self._log(slug, f"AI: generated Dockerfile (port {plan.port}). {plan.notes}")
        return {"method": "ai", "dockerfile": "Dockerfile.penscan",
                "port": plan.port, "env": env}

    # -- stage 2c: self-correction when a build fails --
    async def ai_fix_dockerfile(self, slug: str, repo_dir: Path, dockerfile_rel: str,
                                 build_error: str) -> dict:
        """A build just failed (AI-generated Dockerfile OR one supplied by the
        repo itself) — feed the real `docker build` error back to the model
        and ask for a corrected Dockerfile, rather than giving up on the
        first failure. Always written to Dockerfile.penscan, never
        overwriting a Dockerfile that came from the repo, so this is safe to
        retry against a repo-supplied one too. A version mismatch between the
        base image and what the app actually needs (e.g. an old Node base
        image with a framework that requires a much newer runtime) is a real,
        observed failure mode this is meant to catch — not just a missing
        system package."""
        if self._llm is None:
            from llm import get_llm
            self._llm = get_llm()
        existing = (repo_dir / dockerfile_rel).read_text()
        prompt = (
            "The following Dockerfile failed to build. Read the actual error "
            "carefully and fix the real cause, then produce a COMPLETE "
            "corrected Dockerfile — keep the same app/intent and exposed port "
            "unless the error itself shows the port was wrong. A common real "
            "cause is a version mismatch: the base image's runtime version "
            "(Node/Python/Java/.NET/etc.) is too old for what a dependency in "
            "the project actually requires — check the project's own manifest "
            "(package.json/requirements.txt/etc.) for a version requirement "
            "before assuming it's a missing package.\n\n"
            "If the error itself states an exact minimum version requirement "
            "(e.g. \"Node.js version >=20.9.0 is required\"), do not make a "
            "small, conservative bump that might still fall short — jump "
            "straight to a current stable/LTS release that clearly clears the "
            "stated minimum with headroom (e.g. Node 22, Python 3.12) instead "
            "of the smallest version that technically satisfies it, so a "
            "slightly stricter follow-up requirement doesn't cause the same "
            "failure again on the next retry.\n\n"
            "While fixing this specific error, do not drop anything that was "
            "already correct in the Dockerfile being fixed — in particular, "
            "keep any required build step (e.g. `next build`/`tsc`/`vite "
            "build`) and keep copying the app's full source, not a "
            "hand-picked subset of files/folders. A fix that solves this "
            "error but removes something else that was working is not a "
            "correct fix.\n\n"
            f"=== Dockerfile that failed ===\n{existing}\n\n"
            f"=== docker build error (tail) ===\n{build_error[-3000:]}\n"
        )
        self._log(slug, "AI: build failed — asking the model to diagnose and fix the Dockerfile...")
        structured = self._llm.with_structured_output(GeneratedBuild)
        plan: GeneratedBuild = await structured.ainvoke(prompt)
        dockerfile_path = repo_dir / "Dockerfile.penscan"
        dockerfile_path.write_text(plan.dockerfile)
        env = {e.key: e.value for e in (plan.env or [])}
        self._log(slug, f"AI: corrected Dockerfile (port {plan.port}). {plan.notes}")
        return {"dockerfile": "Dockerfile.penscan", "port": plan.port, "env": env}

    # -- stage 3: build + run --
    async def _build_image(self, slug: str, repo_dir: Path, dockerfile_rel: str) -> str:
        image = f"penscan-target-{slug}:latest"
        self._step(slug, f"Building image (Dockerfile: {dockerfile_rel})")
        rc, out = await self._run(
            ["docker", "build", "-t", image, "-f", str(repo_dir / dockerfile_rel), str(repo_dir)],
            timeout=BUILD_TIMEOUT,
        )
        self._log(slug, out[-1200:])
        if rc != 0:
            raise RuntimeError(f"docker build failed (rc={rc}). Tail: {out[-500:]}")
        return image

    async def _run_container(self, slug: str, image: str, port: int, env: dict) -> str:
        container = f"penscan-target-{slug}"
        await self._run(["docker", "rm", "-f", container], timeout=30)  # clear any stale one
        self._step(slug, f"Starting container on {LAB_NETWORK} (hostname '{slug}', port {port})")
        cmd = ["docker", "run", "-d", "--name", container,
               "--network", LAB_NETWORK, "--network-alias", slug, "--hostname", slug,
               "--restart", "unless-stopped", *RUN_SECURITY_FLAGS]
        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [image]
        rc, out = await self._run(cmd, timeout=120)
        if rc != 0:
            raise RuntimeError(f"docker run failed: {out[-400:]}")
        return container

    async def _compose_up(self, slug: str, repo_dir: Path, compose_file: str) -> tuple[str, int]:
        """Best-effort path for repos that ship their own compose file:
        bring the project up, then attach its web container to the lab
        network with the slug as alias so Kali can reach it by hostname."""
        project = f"penscan-{slug}"
        self._step(slug, f"Bringing up compose project '{project}'")
        rc, out = await self._run(
            ["docker", "compose", "-p", project, "-f", str(repo_dir / compose_file), "up", "-d", "--build"],
            timeout=BUILD_TIMEOUT, cwd=str(repo_dir),
        )
        self._log(slug, out[-1200:])
        if rc != 0:
            raise RuntimeError(f"docker compose up failed: {out[-500:]}")
        # find the project's containers and their published/exposed ports
        rc, ps = await self._run(
            ["docker", "ps", "--filter", f"label=com.docker.compose.project={project}",
             "--format", "{{.Names}}|{{.Ports}}"], timeout=30)
        rows = [r for r in ps.splitlines() if r.strip()]
        if not rows:
            raise RuntimeError("compose came up but no running containers were found.")
        # pick the container that looks like the web service (lowest exposed port)
        best_name, best_port = None, None
        for row in rows:
            name = row.split("|", 1)[0]
            ports = re.findall(r"(?::|->)(\d+)", row)
            cport = re.findall(r"(\d+)/tcp", row)
            candidate = None
            for p in (cport or ports):
                pi = int(p)
                if pi in (80, 443, 3000, 8000, 8080, 5000, 8081, 4000, 9000):
                    candidate = pi
                    break
            if candidate and (best_port is None or candidate < best_port):
                best_name, best_port = name, candidate
        if not best_name:
            best_name = rows[0].split("|", 1)[0]
            best_port = 80
        await self._run(["docker", "network", "connect", "--alias", slug, LAB_NETWORK, best_name], timeout=30)
        self._log(slug, f"Attached compose web container '{best_name}' to {LAB_NETWORK} as '{slug}' (port {best_port})")
        return best_name, best_port

    # -- stage 4: health check from Kali --
    async def health_check(self, slug: str, port: int) -> bool:
        # The probe runs via `docker exec` into Kali, so if Kali itself isn't
        # running the exec fails outright (a Docker-daemon error, not "DOWN")
        # and was previously indistinguishable from the target genuinely
        # being unreachable — observed for real: a correctly built, actually
        # running target got reported "unreachable" only because Kali had
        # stopped. Start it first so a stopped Kali doesn't masquerade as a
        # broken target.
        await self._run(["docker", "start", KALI_CONTAINER], timeout=30)
        self._step(slug, f"Health check: waiting for {slug}:{port} from Kali")
        deadline = HEALTH_TIMEOUT
        probe = (f"for i in $(seq 1 {deadline // 3}); do "
                 f"(exec 3<>/dev/tcp/{slug}/{port}) 2>/dev/null && {{ echo UP; exit 0; }}; sleep 3; done; echo DOWN; exit 1")
        rc, out = await self._run(
            ["docker", "exec", KALI_CONTAINER, "bash", "-c", probe], timeout=deadline + 20)
        if "UP" not in out and "DOWN" not in out:
            # Neither marker appeared at all — the exec itself failed
            # (Kali not running/not found), not a real connectivity result.
            self._log(slug, f"Health check: could not run the probe from Kali at all "
                             f"(rc={rc}): {out[-300:]} — this is a checker problem, "
                             f"not evidence the target itself is down.")
            return False
        up = "UP" in out
        self._log(slug, f"Health check: {'reachable' if up else 'NOT reachable'} at {slug}:{port}")
        return up

    async def _detect_listening_port(self, container: str) -> Optional[int]:
        """When the declared/EXPOSE port is wrong (a very common AI-gen /
        Heroku-style case: the app reads PORT and binds something else), find
        the port the container is ACTUALLY listening on by parsing
        /proc/net/tcp{,6} inside it — no tools needed, works on any image
        with a shell. Returns the lowest 0.0.0.0-bound LISTEN port (ignoring
        loopback-only and SSH), or None."""
        rc, out = await self._run(
            ["docker", "exec", container, "sh", "-c",
             "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"], timeout=20)
        if rc != 0 or not out:
            return None
        ports = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":  # 0A == LISTEN
                continue
            try:
                addr_hex, port_hex = parts[1].rsplit(":", 1)
                p = int(port_hex, 16)
            except ValueError:
                continue
            # only ports bound to all interfaces are reachable over the bridge
            if addr_hex in ("00000000", "00000000000000000000000000000000") and p not in (22,):
                ports.add(p)
        return min(ports) if ports else None

    # -- orchestration --
    async def deploy(self, repo_url: str, branch: Optional[str] = None,
                     env_overrides: Optional[dict] = None, port_override: Optional[int] = None,
                     github_token: Optional[str] = None) -> dict:
        slug = _slugify(repo_url)
        _STATUS[slug] = {"status": "deploying", "step": "starting", "log": [], "error": None}
        self._log(slug, f"Deploying {repo_url} (branch={branch or 'default'}) as '{slug}'")
        try:
            self._step(slug, "Cloning repository" + (" (authenticated)" if github_token else ""))
            repo_dir = await self.clone(slug, repo_url, branch, github_token=github_token)

            plan = self.analyze(repo_dir)
            self._log(slug, f"Analysis: method={plan['method']}")

            container = None
            if plan["method"] == "compose":
                container, port = await self._compose_up(slug, repo_dir, plan["compose_file"])
                env = {}
                build_method = "compose"
            else:
                if plan["method"] == "ai":
                    plan = await self.ai_generate(slug, repo_dir)
                    build_method = "ai-dockerfile"
                else:
                    build_method = "dockerfile"
                port = port_override or plan.get("port") or self._detect_stack(repo_dir)[1]
                env = {**(plan.get("env") or {}), **(env_overrides or {})}
                dockerfile_rel = plan["dockerfile"]

                # Self-correcting build: a failed build is fed back to the
                # model (real docker build error + the Dockerfile that
                # produced it) instead of failing the whole deploy on the
                # first bad guess — e.g. the AI picking a base-image runtime
                # version too old for what the app's own manifest requires.
                # A transient registry/network error (observed for real: an
                # npm-install ECONNRESET mid-build) gets a plain retry of the
                # SAME Dockerfile instead — it isn't a bug to fix, and asking
                # the model to "fix" it would just burn a real attempt on
                # nothing, as happened before this was added.
                attempt = 1
                transient_retries = 0
                max_transient_retries = 2
                while True:
                    try:
                        image = await self._build_image(slug, repo_dir, dockerfile_rel)
                        break
                    except RuntimeError as build_err:
                        err_text = str(build_err)
                        if _TRANSIENT_BUILD_ERROR_RE.search(err_text) and transient_retries < max_transient_retries:
                            transient_retries += 1
                            self._log(slug, f"Build failed on what looks like a transient network/"
                                             f"registry error (not the Dockerfile) — retrying as-is "
                                             f"({transient_retries}/{max_transient_retries}).")
                            await asyncio.sleep(5)
                            continue
                        if attempt >= MAX_BUILD_ATTEMPTS:
                            raise
                        attempt += 1
                        self._log(slug, f"Build attempt {attempt - 1} failed "
                                         f"({attempt}/{MAX_BUILD_ATTEMPTS}) — auto-correcting and retrying.")
                        fix = await self.ai_fix_dockerfile(slug, repo_dir, dockerfile_rel, err_text)
                        dockerfile_rel = fix["dockerfile"]
                        if fix.get("port") and not port_override:
                            port = fix["port"]
                        env = {**env, **(fix.get("env") or {}), **(env_overrides or {})}
                        build_method = "ai-dockerfile (auto-corrected)"
                container = await self._run_container(slug, image, port, env)

            reachable = await self.health_check(slug, port)
            # Port-detection fallback: the declared/EXPOSE port is often wrong
            # for apps that pick their own port (PORT env, Heroku-style). If
            # it's unreachable but the container is up, find the port it's
            # really listening on and switch to it.
            if not reachable and container:
                detected = await self._detect_listening_port(container)
                if detected and detected != port:
                    self._log(slug, f"Declared port {port} unreachable — container is actually "
                                     f"listening on {detected}; switching and re-checking.")
                    if await self.health_check(slug, detected):
                        port = detected
                        reachable = True

            self._step(slug, "Registering target in engagement scope")
            engagements.register_deployed_host(slug)

            record = {
                "slug": slug, "repo_url": repo_url, "branch": branch,
                "hostname": slug, "port": port, "container_name": container,
                "build_method": build_method, "env": env,
                "status": "running" if reachable else "unreachable",
                "created_at": datetime.datetime.now().isoformat(),
                "error": None if reachable else "Built and started but not reachable on its port yet — it may still be booting, or the detected port is wrong.",
            }
            data = _load_targets()
            data.setdefault("targets", {})[slug] = record
            _save_targets(data)

            _STATUS[slug].update({"status": record["status"], "step": "done",
                                  "error": record["error"], "target": record})
            self._log(slug, f"DONE — status={record['status']}, reachable from Kali at {slug}:{port}")
            return record
        except Exception as e:
            msg = str(e)
            self._log(slug, f"FAILED: {msg}")
            _STATUS[slug].update({"status": "failed", "step": "error", "error": msg})
            # persist the failure so the UI can show it + offer teardown/retry
            data = _load_targets()
            data.setdefault("targets", {})[slug] = {
                "slug": slug, "repo_url": repo_url, "branch": branch, "hostname": slug,
                "status": "failed", "error": msg,
                "created_at": datetime.datetime.now().isoformat(),
            }
            _save_targets(data)
            return {"slug": slug, "status": "failed", "error": msg}

    async def logs(self, slug: str, tail: int = 200) -> str:
        container = f"penscan-target-{slug}"
        rec = _load_targets().get("targets", {}).get(slug)
        if rec and rec.get("container_name"):
            container = rec["container_name"]
        rc, out = await self._run(["docker", "logs", "--tail", str(tail), container], timeout=30)
        return out

    async def teardown(self, slug: str) -> dict:
        rec = _load_targets().get("targets", {}).get(slug)
        container = (rec or {}).get("container_name") or f"penscan-target-{slug}"
        await self._run(["docker", "rm", "-f", container], timeout=60)
        # if it was a compose project, best-effort down it too
        if rec and rec.get("build_method") == "compose":
            repo_dir = DEPLOY_WORKDIR / slug
            for name in _COMPOSE_NAMES:
                if (repo_dir / name).exists():
                    await self._run(["docker", "compose", "-p", f"penscan-{slug}", "-f",
                                     str(repo_dir / name), "down", "-v"], timeout=120, cwd=str(repo_dir))
                    break
        await self._run(["docker", "rmi", "-f", f"penscan-target-{slug}:latest"], timeout=60)
        engagements.unregister_deployed_host(slug)
        shutil.rmtree(DEPLOY_WORKDIR / slug, ignore_errors=True)
        data = _load_targets()
        data.get("targets", {}).pop(slug, None)
        _save_targets(data)
        _STATUS.pop(slug, None)
        return {"slug": slug, "status": "removed"}


def restore_deployed_scope() -> None:
    """On server startup, re-add every persisted running target's hostname
    to the runtime master range so scope.py keeps permitting it after a
    restart (settings.ALLOWED_TARGET_HOSTS is rebuilt fresh each process).
    Deliberately does NOT start any target's container anymore — targets
    (fixed lab or deployed) only start on demand now (start_target, called
    right before a pentest run or from the manual Run button), not at
    server boot, so nothing sits running that isn't actually being used."""
    for slug, rec in _load_targets().get("targets", {}).items():
        if rec.get("status") in ("running", "unreachable"):
            settings.ALLOWED_TARGET_HOSTS.add((rec.get("hostname") or slug).lower())


# The fixed docker-compose lab targets — never infrastructure, never
# auto-started with it (Agents/docker_cmds.py's start_lab() only brings up
# kali/neo4j/neo4j-knowledge/minio/milvus). hrms-web/hrms-db are
# deliberately excluded: that compose service's build context points
# outside this repo and doesn't exist on this machine (see start_lab()'s
# own docstring) — the real HRMS target is the AI-deployed `sgi-hr`
# instead. Vulhub-style names (jenkins-vuln, grafana-vuln, ...) aren't
# here either: those are one-off manual evaluation targets, never reached
# through the production Deploy panel, so there's nothing for a Run
# button to control.
FIXED_TARGETS = {
    # mariadb has no explicit `container_name:` in docker-compose.yml, so
    # compose auto-names it <project>-mariadb-1 — confirmed directly on
    # this machine as "docker-mariadb-1" (the compose project name comes
    # from the `docker/` directory it lives in).
    "dvwa": {"container": "dvwa", "depends_on": ["docker-mariadb-1"]},
    "juice-shop": {"container": "juice-shop", "depends_on": []},
    "vulnerable-host": {"container": "vulnerable-host", "depends_on": []},
}

# Idle-auto-stop timers, one pending asyncio.Task per target at most — a
# fresh start_target() call (a new run, or the manual Run button) cancels
# whatever was pending and the caller re-arms it, so a target only ever
# stops after IDLE_STOP_SECONDS of genuinely nothing happening against it,
# never mid-use (scheduling only ever happens after a run/request
# finishes, not during one).
_pending_stops: dict[str, asyncio.Task] = {}
IDLE_STOP_SECONDS = int(os.getenv("TARGET_IDLE_STOP_SECONDS", "600"))


def resolve_target_container(target: str) -> Optional[dict]:
    """Fixed lab target first, then an AI-deployed one. Returns
    {"container": name, "depends_on": [names]} or None for an unrecognized
    hostname."""
    fixed = FIXED_TARGETS.get(target)
    if fixed:
        return fixed
    rec = _load_targets().get("targets", {}).get(target)
    if rec and rec.get("container_name"):
        return {"container": rec["container_name"], "depends_on": []}
    return None


async def _docker_start(container: str) -> None:
    proc = await asyncio.create_subprocess_exec(
        "docker", "start", container,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.wait()


async def _docker_stop(container: str) -> None:
    proc = await asyncio.create_subprocess_exec(
        "docker", "stop", container,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.wait()


def _cancel_pending_stop(target: str) -> None:
    task = _pending_stops.pop(target, None)
    if task and not task.done():
        task.cancel()


async def start_target(target: str) -> bool:
    """Called right before a pentest run (single or parallel), and by the
    manual Run button — a target (fixed lab or deployed) can be stopped
    between uses to save resources, and should still just work the next
    time it's needed, the same way infra does via OrchestratorAgent.
    ensure_lab_ready. Cancels any pending idle-auto-stop for this target
    first, since starting it again means it's back in use. Returns False
    for an unrecognized hostname (a no-op, not an error — plenty of targets
    this is called for aren't ours to manage)."""
    info = resolve_target_container(target)
    if not info:
        return False
    _cancel_pending_stop(target)
    for dep in info["depends_on"]:
        await _docker_start(dep)
    await _docker_start(info["container"])
    return True


def schedule_idle_stop(target: str, delay_s: int = IDLE_STOP_SECONDS) -> None:
    """Arm the idle-auto-stop for `target`, replacing any timer already
    pending for it. Call this once a run against `target` has finished (or
    right after a manual start) — never while it's still in use, since the
    whole point is the target keeps running for as long as it's actually
    being used and only counts down once it's idle."""
    if not resolve_target_container(target):
        return
    _cancel_pending_stop(target)

    async def _stop_later():
        try:
            await asyncio.sleep(delay_s)
            info = resolve_target_container(target)
            if info:
                await _docker_stop(info["container"])
                print(f"[Deploy] '{target}' stopped after {delay_s}s idle.")
        except asyncio.CancelledError:
            pass

    _pending_stops[target] = asyncio.create_task(_stop_later())


async def stop_target(target: str) -> bool:
    """Manual Stop button — stops immediately and cancels any pending
    idle-auto-stop so nothing redundant fires later."""
    info = resolve_target_container(target)
    if not info:
        return False
    _cancel_pending_stop(target)
    await _docker_stop(info["container"])
    return True


async def is_target_running(target: str) -> Optional[bool]:
    """Live docker state for a fixed-or-deployed target's container — not
    the persisted JSON `status` field, which only reflects what happened at
    deploy time. None for an unrecognized hostname (so the API can tell
    "not ours" apart from "ours, but stopped")."""
    info = resolve_target_container(target)
    if not info:
        return None
    proc = await asyncio.create_subprocess_exec(
        "docker", "inspect", "-f", "{{.State.Running}}", info["container"],
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    out, _ = await proc.communicate()
    return out.decode().strip() == "true"
