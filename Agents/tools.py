"""
What's needed to get each CLI tool this pipeline shells out to onto the
Kali container, and how to fetch it automatically if it's missing.
Install strategies are tried in order (apt -> go install -> GitHub
release binary -> git clone -> jar release -> generic pip/npm/gem/cargo);
the first one that leaves `which <tool>` succeeding wins. Add an entry
here when a new technique needs a new tool — nothing else in
Agents/docker_cmds.py needs to change.

git_clone/jar_release exist because several real offensive-security tools
(jwt_tool, Corsy, XXEinjector, ysoserial...) are plain GitHub repos or a
single downloadable jar, not an apt/go/pip package and not a compiled
binary in a GitHub Release archive — github_release's existing tar/zip
extraction genuinely can't produce a runnable binary for either shape, so
pretending they'd work through it would just fail at run time instead of
install time.
"""
from typing import Dict, NamedTuple, Optional


class InstallRecipe(NamedTuple):
    apt_package: Optional[str] = None       # apt-get install -y <pkg>
    go_module: Optional[str] = None         # go install <module>@latest
    github_release: Optional[str] = None    # "owner/repo" latest-release binary
    git_clone: Optional[str] = None         # "owner/repo" to clone to /opt/tools/<tool>
    git_entry: Optional[str] = None         # script path (relative to the clone) the wrapper runs
    git_interpreter: str = "python3"        # "python3" or "ruby" — how the wrapper invokes git_entry
    git_pip_requirements: bool = False      # pip install -r requirements.txt after cloning
    jar_release: Optional[str] = None       # "owner/repo" whose latest release IS a single .jar asset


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

    # Standard Kali-included tools — apt already has these under this
    # exact package name, listed explicitly so TOOL_TIMEOUTS can reference
    # them and so it's documented that they were deliberately checked, not
    # just assumed to work through the generic apt-package-of-same-name
    # fallback every unlisted tool already gets.
    "wpscan": InstallRecipe(apt_package="wpscan"),
    "sslscan": InstallRecipe(apt_package="sslscan"),
    "sslyze": InstallRecipe(apt_package="sslyze"),
    "wafw00f": InstallRecipe(apt_package="wafw00f"),
    "amass": InstallRecipe(apt_package="amass"),
    "arjun": InstallRecipe(apt_package="arjun"),
    "feroxbuster": InstallRecipe(apt_package="feroxbuster", github_release="epi052/feroxbuster"),
    "subfinder": InstallRecipe(go_module="github.com/projectdiscovery/subfinder/v2/cmd/subfinder"),
    # Not an apt package in Kali; its GitHub Releases publish a tarball
    # containing the testssl.sh script itself, which github_release's
    # existing tar-extract-and-find-by-name logic already handles.
    "testssl.sh": InstallRecipe(github_release="drwetter/testssl.sh"),

    # Plain GitHub repos with no package/binary release — see git_clone's
    # own docstring note above for why these can't go through
    # github_release instead.
    "ssrfmap": InstallRecipe(git_clone="swisskyrepo/SSRFmap", git_entry="ssrfmap.py", git_pip_requirements=True),
    "jwt_tool": InstallRecipe(git_clone="ticarpi/jwt_tool", git_entry="jwt_tool.py", git_pip_requirements=True),
    "corsy": InstallRecipe(git_clone="s0md3v/Corsy", git_entry="corsy.py", git_pip_requirements=True),
    # Wrapper name is lowercase ("xxeinjector") even though the upstream
    # repo/script are mixed-case, so the agent has one consistent
    # lowercase convention to call every tool by, same as sqlmap/nikto/etc.
    "xxeinjector": InstallRecipe(git_clone="enjoiz/XXEinjector", git_entry="XXEinjector.rb", git_interpreter="ruby"),
    "tplmap": InstallRecipe(git_clone="epinna/tplmap", git_entry="tplmap.py", git_pip_requirements=True),

    # A single downloadable .jar, not a binary — see jar_release's own
    # docstring note above.
    "ysoserial": InstallRecipe(jar_release="frohoff/ysoserial"),
}

# Per-tool execution timeout overrides (seconds). Anything not listed uses
# config.settings.TOOL_TIMEOUT_DEFAULT.
TOOL_TIMEOUTS: Dict[str, int] = {
    "nmap": 600,
    "sqlmap": 600,
    "ffuf": 180,
    "nuclei": 420,
    "dalfox": 300,
    "wpscan": 300,
    "amass": 300,
    "feroxbuster": 180,
    "subfinder": 180,
    "testssl.sh": 240,
}


def recipe_for(tool: str) -> InstallRecipe:
    return TOOL_RECIPES.get(tool, InstallRecipe(apt_package=tool))
