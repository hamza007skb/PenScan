# Data Model

## Neo4j graph schema

The AI Agent sits at the centre of the design, operating over a small set of
core data entities — Engagement, User, Vulnerability/Finding, ExploitScript,
and CVERef — which it reads from and writes to as it works. Rather than
selecting from a fixed set of predefined action types, the agent dynamically
calls whichever tool fits the current step from its full toolset, grouped by
purpose: reconnaissance (`nmap_scan`, `spider_site`, `directory_discovery`),
web-vulnerability testing (`sqli_scan`, `sqli_exploit`, `nuclei_scan`,
`dalfox_scan`, `access_control_scan`), exploitation and findings
(`store_finding`, `exploit_finding`, `run_python_script`,
`run_security_tool`), the CVE knowledge graph (`fingerprint_and_match_cve`,
`attempt_cve_exploit`, `match_technique_by_description`,
`query_knowledge_graph`), and reporting/authentication (`generate_report`,
`authenticate`).

### Live Working Graph (Neo4j, port 7687 — one per engagement)

The engagement's knowledge graph is centred on the Host node, which connects
outward along two lines: a reconnaissance line to the Port and Service nodes
discovered on it, and a findings line to any Vulnerability or
SQLiVulnerability node confirmed against it. A Vulnerability that has
actually been exploited links to the ExploitScript that proved it, and where
a successful exploit's endpoint matches a path already discovered during
spidering, a DiscoveredPath node links to that Vulnerability too — together
forming a traversable attack path from host to proof of exploitation.

| Node | Key properties |
|---|---|
| `Host` | `ip` |
| `Port` | `number`, `protocol`, `state` |
| `Service` | `name`, `version`, raw banner |
| `Vulnerability` | `category`, `vuln_type`, `target_endpoint`, `parameter`, `evidence`, `severity`, `exploited`, `cve_number`, `cvss` |
| `SQLiVulnerability` | `type`, `parameter`, `payload`, `exploited` |
| `ExploitScript` | code / proof of exploitation |
| `DiscoveredPath` | `endpoint` (from spidering) |

| Relationship | Meaning |
|---|---|
| `(Host)-[:HAS_PORT]->(Port)` | reconnaissance |
| `(Port)-[:RUNS]->(Service)` | reconnaissance |
| `(Host)-[:HAS_VULNERABILITY]->(Vulnerability \| SQLiVulnerability)` | a confirmed finding |
| `(Vulnerability)-[:EXPLOITED_VIA]->(ExploitScript)` | reproducible proof once exploited |
| `(DiscoveredPath)-[:LED_TO]->(Vulnerability)` | best-effort, when endpoints match |

### CVE Knowledge Graph (Neo4j, port 7688 — curated, separate instance)

A separate, curated CVE knowledge graph holds `CVERef` nodes (`number`,
`cvss`, affected version range, `exploited` flag) — 752 entries sourced from
the CISA Known Exploited Vulnerabilities catalogue and vendor advisories.
It's queried by product and version whenever a Vulnerability's details need
matching against a known CVE (`fingerprint_and_match_cve`,
`attempt_cve_exploit`) — a cross-instance lookup, not a graph edge, since the
two graphs are physically separate Neo4j instances. `ENABLE_CVE_KNOWLEDGE_GRAPH`
(see [setup.md](setup.md)) controls whether these tools are exposed to the
agent at all.

## Non-graph data stores

The Data Layer also keeps:

- **`History/`** — one timestamped JSON file per tool invocation
  (`technique`, `target`, `command`, `result` excerpt), the source the audit
  trail and the "Steps Executed" report section both read from.
- **JSON config stores** — `engagements.json`, `users.json`,
  `allowlist.json` (scope, RBAC roles, per-tool allowed flags).
- **Milvus** — vector embeddings for the sqlmap/nmap/ffuf RAG knowledge
  bases used at planning time.

See [security-and-safety.md](security-and-safety.md) for how the audit trail
and allowlist feed into the Safety Gate.
