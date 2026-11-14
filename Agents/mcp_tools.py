"""
Loads tools from any number of externally-configured MCP servers so the
agent can call them exactly like a coded tool in Agents/coded_tools.py.
Add a server to mcp_config.json (stdio command, or an HTTP/SSE url) and
its tools appear on the next run — no code change here, in agent.py, or
anywhere else.

An MCP server being unreachable or misconfigured never crashes the whole
agent build: that one server's tools are skipped with a printed warning,
and everything else still loads.
"""
import json
import os

MCP_CONFIG_PATH = os.getenv("MCP_CONFIG_PATH", "mcp_config.json")


async def load_mcp_tools() -> list:
    if not os.path.exists(MCP_CONFIG_PATH):
        return []

    try:
        with open(MCP_CONFIG_PATH) as f:
            config = json.load(f)
    except Exception as e:
        print(f"[MCP] Could not read {MCP_CONFIG_PATH}: {e}")
        return []

    servers = {
        name: {k: v for k, v in cfg.items() if k != "enabled"}
        for name, cfg in config.get("servers", {}).items()
        if cfg.get("enabled", True)
    }
    if not servers:
        return []

    from langchain_mcp_adapters.client import MultiServerMCPClient

    all_tools = []
    # Loaded one server at a time (not all at once in a single
    # MultiServerMCPClient) so one bad/unreachable server's connection
    # error can't prevent every other configured server's tools from
    # loading.
    for name, server_config in servers.items():
        try:
            client = MultiServerMCPClient({name: server_config})
            tools = await client.get_tools()
            print(f"[MCP] Loaded {len(tools)} tool(s) from '{name}': {[t.name for t in tools]}")
            all_tools.extend(tools)
        except Exception as e:
            print(f"[MCP] Could not load tools from '{name}' (check mcp_config.json): {e}")

    return all_tools
