"""
What's needed to get each CLI tool this pipeline shells out to onto the
Kali container, and how to fetch it automatically if it's missing.
Install strategies are tried in order (apt -> go install -> GitHub
release download); the first one that leaves `which <tool>` succeeding
wins. Add an entry here when a new technique needs a new tool — nothing
else in Agents/docker_cmds.py needs to change.
"""
from typing import Dict, NamedTuple, Optional


class InstallRecipe(NamedTuple):
    apt_package: Optional[str] = None       # apt-get install -y <pkg>
    go_module: Optional[str] = None         # go install <module>@latest
    github_release: Optional[str] = None    # "owner/repo" latest-release binary


# Binary name -> recipe. A tool with no entry here falls back to an apt
# package of the same name (true for most Kali tools).
TOOL_RECIPES: Dict[str, InstallRecipe] = {
    "nmap": InstallRecipe(apt_package="nmap"),
    "sqlmap": InstallRecipe(apt_package="sqlmap"),
    "ffuf": InstallRecipe(apt_package="ffuf", github_release="ffuf/ffuf"),
    "curl": InstallRecipe(apt_package="curl"),
    "wget": InstallRecipe(apt_package="wget"),
    "git": InstallRecipe(apt_package="git"),
    "go": InstallRecipe(apt_package="golang-go"),
    "nikto": InstallRecipe(apt_package="nikto"),
    "whatweb": InstallRecipe(apt_package="whatweb"),
    # apt_package deliberately left unset on these two — install_tool()
    # tries apt first only if apt_package is set, so leaving it None routes
    # straight to `go install` (which bootstraps `go` itself via its own
    # apt fallback) instead of a likely-stale/missing apt package.
    "nuclei": InstallRecipe(go_module="github.com/projectdiscovery/nuclei/v3/cmd/nuclei"),
    "dalfox": InstallRecipe(go_module="github.com/hahwul/dalfox/v2"),
}

# Per-tool execution timeout overrides (seconds). Anything not listed uses
# config.settings.TOOL_TIMEOUT_DEFAULT.
TOOL_TIMEOUTS: Dict[str, int] = {
    "nmap": 600,
    "sqlmap": 600,
    "ffuf": 180,
    "nuclei": 420,
    "dalfox": 300,
}


def recipe_for(tool: str) -> InstallRecipe:
    return TOOL_RECIPES.get(tool, InstallRecipe(apt_package=tool))
