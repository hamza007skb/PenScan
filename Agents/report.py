"""
The missing piece: aggregates everything a run produced — Neo4j recon and
vulnerability data plus the History/*.json step records — into an actual
report. Runs as the graph's last node on every exit path (success, "no web
service", fatal error, max-iterations-hit) so a run always leaves behind a
report, even a partial one, instead of just scattered JSON files and
stdout.
"""
import datetime
import glob
import io
import json
import os
from typing import Optional

import markdown as md_lib
import weasyprint
from neo4j import AsyncGraphDatabase

import evaluator
from config import settings

# FR07-04: "recommended remediations" — a short, standard, rule-based
# lookup (not an ML output; remediation advice is well-established
# per-category security guidance, not something to learn from a
# payload-classification dataset). Matched by substring against a
# finding's category, case-insensitive; a category with no match just
# gets a generic line rather than nothing.
_REMEDIATION_BY_CATEGORY = {
    "sql injection": "Use parameterized queries/prepared statements everywhere user input "
                      "reaches a SQL query; never build queries via string concatenation.",
    "xss": "Encode/escape all user-supplied output in the response context (HTML, attribute, "
           "JS, URL) and set a restrictive Content-Security-Policy header.",
    "broken authentication": "Enforce strong password policy, rate-limit/lock out repeated "
                              "failed logins, and never reveal whether a username vs password was wrong.",
    "session": "Regenerate the session identifier on login/privilege change, mark cookies "
               "Secure+HttpOnly+SameSite, and expire sessions server-side on logout.",
    "access control": "Re-check authorization server-side on every request to a protected "
                       "resource — never rely on a client-supplied ID alone to decide access.",
    "business logic": "Validate price/quantity/state-transition values server-side against "
                       "the actual catalog/order record, never trust a client-supplied value.",
    "ssrf": "Validate and allowlist any server-side outbound request target; block requests "
            "to internal/link-local address ranges by default.",
    "misconfiguration": "Remove or restrict access to the exposed endpoint/file in production; "
                         "set standard security headers (CSP, X-Frame-Options, HSTS, etc).",
}


def _remediation_for(category: str) -> str:
    cat_lower = (category or "").lower()
    for key, advice in _REMEDIATION_BY_CATEGORY.items():
        if key in cat_lower:
            return advice
    return "Review this finding against OWASP guidance for its category and remediate accordingly."


class ReportAgent:
    def __init__(self, llm):
        self.llm = llm
        self.driver = AsyncGraphDatabase.driver(
            settings.NEO4J_URI, auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )

    async def run(self, state):
        target = state.get("target", "unknown")
        print(f"\n[Report] Generating report for {target}...")

        hosts = await self._fetch_hosts(target)
        paths = await self._fetch_paths(target)
        vulns = await self._fetch_vulnerabilities(target)
        history = self._load_history(target)

        summary = await self._write_summary(target, hosts, vulns)
        graph_image = await self._render_graph_image(target)

        os.makedirs(settings.REPORT_DIR, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"{settings.REPORT_DIR}/report_{target}_{ts}"

        data = {
            "target": target,
            "generated_at": ts,
            "summary": summary,
            "hosts": hosts,
            "discovered_paths": paths,
            "vulnerabilities": vulns,
            "steps_executed": history,
            "final_message": state.get("message"),
            "final_error": state.get("error"),
        }

        with open(f"{base}.json", "w") as f:
            json.dump(data, f, indent=2, default=str)

        with open(f"{base}.md", "w") as f:
            f.write(self._render_markdown(data))

        try:
            with open(f"{base}.pdf", "wb") as f:
                f.write(self.generate_pdf(data, graph_image))
        except Exception as e:
            # The .md/.json report is already written either way — a PDF
            # rendering failure (e.g. a missing system font library) should
            # never cost the run its report.
            print(f"[Report] PDF generation failed: {e}")

        print(f"[Report] Written to {base}.md")

        return {
            **state,
            "done": True,
            "report_path": f"{base}.md",
            "message": state.get("message") or f"Report written to {base}.md",
        }

    async def _fetch_hosts(self, target):
        q = """
        MATCH (h:Host {ip: $target})-[:HAS_PORT]->(p:Port)-[:RUNS]->(s:Service)
        RETURN p.number AS port, p.protocol AS protocol, s.name AS service,
               s.product AS product, s.version AS version
        ORDER BY p.number
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target)
                return [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] host query failed: {e}")
            return []

    async def _fetch_paths(self, target):
        q = """
        MATCH (h:Host {ip: $target})-[:HAS_PATH]->(p:DiscoveredPath)
        RETURN p.path AS path, p.source AS source
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target)
                return [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] path query failed: {e}")
            return []

    async def _fetch_vulnerabilities(self, target):
        """Merges both vulnerability node types into one shape:
        SQLiVulnerability (sqli_scan/sqli_exploit's own dedicated label)
        and the generalized Vulnerability label (store_finding /
        nuclei_scan / dalfox_scan — every non-SQLi category). A
        differently-labeled node that isn't matched here simply
        wouldn't show up in the report at all, so both labels are
        queried explicitly rather than relying on a wildcard."""
        q = """
        MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v)
        WHERE v:SQLiVulnerability OR v:Vulnerability
        RETURN labels(v) AS labels, v.parameter AS parameter, v.type AS type, v.dbms AS dbms,
               v.category AS category, v.vuln_type AS vuln_type, v.target_endpoint AS target_endpoint,
               v.evidence AS evidence, v.severity AS severity, v.exploited AS exploited,
               v.exploit_script AS exploit_script, v.payload AS payload
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target)
                rows = [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] vulnerability query failed: {e}")
            return []

        normalized = []
        for r in rows:
            if "SQLiVulnerability" in (r.get("labels") or []):
                finding = {
                    "category": "SQL Injection", "vuln_type": r.get("type") or "unknown",
                    "target_endpoint": None, "parameter": r.get("parameter"),
                    "evidence": None, "severity": "high", "exploited": r.get("exploited"),
                    "exploit_script": r.get("exploit_script"), "payload": r.get("payload"),
                }
            else:
                finding = {
                    "category": r.get("category") or "unknown", "vuln_type": r.get("vuln_type") or "unknown",
                    "target_endpoint": r.get("target_endpoint"), "parameter": r.get("parameter"),
                    "evidence": r.get("evidence"), "severity": r.get("severity") or "medium",
                    "exploited": r.get("exploited"), "exploit_script": r.get("exploit_script"),
                    "payload": r.get("payload"),
                }
            # FR07-01/02/03/FR04-07: the Evaluator's confidence score +
            # classification + top SHAP features, computed fresh for
            # every report (not stored on the node — the model can be
            # retrained later and a re-generated report should reflect
            # that, not a stale score frozen at finding-creation time).
            try:
                score = evaluator.score_payload_finding(
                    finding["category"], finding["vuln_type"], finding.get("evidence"),
                    finding.get("payload"), bool(finding.get("exploited")),
                )
            except Exception as e:
                print(f"[Report] Evaluator scoring failed for a finding: {e}")
                score = {"confidence": None, "classification": "unknown", "top_features": []}
            finding["confidence"] = score.get("confidence")
            finding["evaluator_classification"] = score.get("classification")
            finding["top_features"] = score.get("top_features", [])
            finding["needs_human_validation"] = evaluator.needs_human_validation(score.get("confidence"))
            finding["remediation"] = _remediation_for(finding["category"])
            normalized.append(finding)
        return normalized

    def _load_history(self, target):
        records = []
        for path in sorted(glob.glob(f"{settings.HISTORY_DIR}/*_{target}_*.json")):
            try:
                with open(path) as f:
                    data = json.load(f)
                records.append({
                    "technique": data.get("technique"),
                    "command": data.get("command"),
                    "result_excerpt": (data.get("result") or "")[:500],
                })
            except Exception:
                continue
        return records

    async def _write_summary(self, target, hosts, vulns):
        if vulns:
            fallback = f"{len(vulns)} vulnerability finding(s) on {target}: " + ", ".join(
                f"{v.get('category')} — {v.get('vuln_type')} "
                f"{'(parameter ' + v.get('parameter') + ')' if v.get('parameter') else ''} "
                f"({'exploited' if v.get('exploited') else 'confirmed, not exploited'})"
                for v in vulns
            )
        elif hosts:
            fallback = f"No vulnerabilities confirmed on {target}. {len(hosts)} open port(s) discovered."
        else:
            fallback = f"No open services or vulnerabilities found on {target}."

        prompt = f"""
Write a 3-5 sentence executive summary for a penetration test report.
Target: {target}
Open ports/services: {json.dumps(hosts)}
Vulnerabilities found: {json.dumps(vulns)}
Plain text only.
"""
        try:
            res = await self.llm.ainvoke([{"role": "user", "content": prompt}])
            text = res.content.strip()
            return text or fallback
        except Exception as e:
            print(f"[Report] LLM summary failed, using fallback: {e}")
            return fallback

    def _render_markdown(self, data):
        vulns = data["vulnerabilities"]
        exploited = [v for v in vulns if v.get("exploited")]
        confirmed_only = [v for v in vulns if not v.get("exploited")]

        lines = [
            f"# Pentest Report — {data['target']}",
            f"_Generated: {data['generated_at']}_",
            "",
            "## Executive Summary",
            data["summary"],
        ]

        # Findings come first and are split by what actually matters most:
        # did this go beyond "the bug exists" to "real impact was proven"?
        lines += ["", "## Confirmed & Exploited Findings"]
        if exploited:
            lines.append(
                "Each finding below was not just detected but actually exploited — real "
                "impact was demonstrated against the target. The exact script/command "
                "that proved it is included so the exploit can be reproduced verbatim."
            )
            for v in exploited:
                lines += self._render_finding_lines(v, proven=True)
        else:
            lines.append("_None yet — see Confirmed, Not Yet Exploited below._")

        lines += ["", "## Confirmed, Not Yet Exploited"]
        if confirmed_only:
            lines.append(
                "These findings were confirmed (the vulnerability genuinely exists) but "
                "exploitation was not attempted or did not succeed yet — no proof-of-impact "
                "script is attached."
            )
            for v in confirmed_only:
                lines += self._render_finding_lines(v, proven=False)
        else:
            lines.append("_None — every confirmed finding above was also exploited._")

        lines += ["", "## Coverage", (
            "Derived from what's actually stored for this target — a category with no "
            "finding listed above means nothing was confirmed there, not necessarily that "
            "it was never investigated (this report can't currently distinguish \"tested, "
            "found nothing\" from \"not tested\")."
        ), ""]
        covered = sorted({v.get("category") for v in vulns if v.get("category")})
        if covered:
            for c in covered:
                count = sum(1 for v in vulns if v.get("category") == c)
                exploited_count = sum(1 for v in vulns if v.get("category") == c and v.get("exploited"))
                lines.append(f"- **{c}** — {count} finding(s), {exploited_count} exploited")
        else:
            lines.append("_No categories with confirmed findings yet._")

        lines += ["", "## Discovered Services"]
        if data["hosts"]:
            lines.append("| Port | Protocol | Service | Product | Version |")
            lines.append("|---|---|---|---|---|")
            for h in data["hosts"]:
                lines.append(
                    f"| {h.get('port')} | {h.get('protocol')} | {h.get('service')} | "
                    f"{h.get('product') or ''} | {h.get('version') or ''} |"
                )
        else:
            lines.append("_None discovered._")

        lines += ["", "## Discovered Paths"]
        if data["discovered_paths"]:
            # Capped — a real spidered site can surface thousands of these;
            # the full list is still in the .json report alongside this one.
            preview = data["discovered_paths"][:50]
            for p in preview:
                lines.append(f"- `{p.get('path')}` (source: {p.get('source') or 'unknown'})")
            remaining = len(data["discovered_paths"]) - len(preview)
            if remaining > 0:
                lines.append(f"- _...and {remaining} more (see the full .json report)._")
        else:
            lines.append("_None discovered._")

        lines += ["", "## Steps Executed"]
        if data["steps_executed"]:
            for s in data["steps_executed"]:
                lines.append(f"- **{s.get('technique')}** — `{' '.join(s.get('command') or [])}`")
        else:
            lines.append("_None recorded._")

        if data.get("final_error"):
            lines += ["", "## Errors", data["final_error"]]

        return "\n".join(lines) + "\n"

    def _render_finding_lines(self, v, proven: bool) -> list:
        detail_bits = []
        if v.get("parameter"):
            detail_bits.append(f"parameter `{v['parameter']}`")
        if v.get("target_endpoint"):
            detail_bits.append(f"endpoint `{v['target_endpoint']}`")
        detail = ", ".join(detail_bits)

        out = ["", f"### {v.get('category') or 'Unknown'} — {v.get('vuln_type') or 'unknown'}"]
        if detail:
            out.append(f"- {detail}")
        out.append(f"- severity: {v.get('severity') or 'unknown'}")
        if v.get("evidence"):
            out.append(f"- evidence: {v['evidence']}")
        # FR07-02/FR04-07: the Evaluator's confidence score + 3-tier
        # classification — independent of (and may disagree with) the
        # agent's own "exploited" flag; a confirmed/exploited finding
        # the Evaluator still scores low is exactly FR07-08's "flag for
        # human validation" case, surfaced right here, not hidden.
        confidence = v.get("confidence")
        if confidence is not None:
            out.append(f"- Evaluator confidence: {confidence:.2f} ({v.get('evaluator_classification') or 'unknown'})")
            if v.get("needs_human_validation"):
                out.append("- ⚠ Evaluator confidence is low — recommend human validation before relying on this finding.")
        if v.get("remediation"):
            out.append(f"- recommended remediation: {v['remediation']}")
        if proven and v.get("exploit_script"):
            out += [
                "",
                "**Proof of exploitation — reproduce with this exact script/command:**",
                "```",
                v["exploit_script"],
                "```",
            ]
        return out

    def generate_pdf(self, data: dict, graph_image: Optional[bytes] = None) -> bytes:
        """Renders the same `_render_markdown` content to a styled PDF —
        one source of truth for the report's substance, this method only
        adds presentation. `graph_image` (from `_render_graph_image`) is
        embedded inline as a data URI so the PDF is a single self-
        contained file, no external image reference."""
        body_html = md_lib.markdown(
            self._render_markdown(data), extensions=["tables", "fenced_code"]
        )

        image_html = ""
        if graph_image:
            import base64
            b64 = base64.b64encode(graph_image).decode()
            image_html = (
                "<h2>Attack Path Graph</h2>"
                "<p class=\"caption\">Host, its services, its confirmed/exploited "
                "vulnerabilities, and any proof-of-exploit script — recon and attack-"
                "path context only, not the full discovered-paths graph.</p>"
                f'<img src="data:image/png;base64,{b64}" alt="attack path graph" />'
            )

        html = f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
body {{ font-family: -apple-system, 'Segoe UI', Helvetica, sans-serif; color: #1e293b;
        margin: 2.5em; line-height: 1.55; font-size: 11pt; }}
h1 {{ color: #581c87; border-bottom: 2px solid #a855f7; padding-bottom: 0.3em; }}
h2 {{ color: #581c87; margin-top: 1.7em; }}
h3 {{ color: #334155; margin-top: 1.2em; }}
table {{ border-collapse: collapse; width: 100%; margin: 1em 0; }}
th, td {{ border: 1px solid #cbd5e1; padding: 6px 10px; text-align: left; font-size: 0.85em; }}
th {{ background: #f1f5f9; }}
code {{ background: #f1f5f9; padding: 0.1em 0.35em; border-radius: 4px; font-size: 0.85em; }}
pre {{ background: #0f172a; padding: 0.8em; border-radius: 8px; overflow-x: auto; }}
pre code {{ background: none; color: #86efac; padding: 0; font-size: 0.8em; }}
.caption {{ color: #64748b; font-size: 0.85em; margin-top: -0.3em; }}
img {{ max-width: 100%; margin-top: 0.5em; border: 1px solid #cbd5e1; border-radius: 8px; }}
</style></head><body>
{body_html}
{image_html}
</body></html>"""

        return weasyprint.HTML(string=html).write_pdf()

    async def _render_graph_image(self, target: str) -> Optional[bytes]:
        """A small, curated PNG for the PDF/graph roadmap — Host + its
        Services (brief recon summary) + its Vulnerabilities (red =
        exploited, amber = confirmed-only) + any linked ExploitScript
        proof. Deliberately excludes DiscoveredPath entirely — that's
        the 1000s-of-nodes noise the user explicitly asked to leave out;
        this is "how to follow certain points to exploit", not the full
        discovered-paths dump."""
        try:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
            import networkx as nx
        except Exception as e:
            print(f"[Report] graph image libraries unavailable: {e}")
            return None

        try:
            async with self.driver.session() as session:
                services_res = await session.run(
                    "MATCH (h:Host {ip: $target})-[:HAS_PORT]->(:Port)-[:RUNS]->(s:Service) "
                    "RETURN DISTINCT s.name AS name",
                    target=target,
                )
                services = [r["name"] async for r in services_res if r.get("name")]

                vulns_res = await session.run(
                    """
                    MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v)
                    WHERE v:SQLiVulnerability OR v:Vulnerability
                    OPTIONAL MATCH (v)-[:EXPLOITED_VIA]->(script:ExploitScript)
                    RETURN labels(v) AS labels, v.category AS category, v.vuln_type AS vuln_type,
                           v.type AS type, v.exploited AS exploited, script IS NOT NULL AS has_script
                    """,
                    target=target,
                )
                vulns = [dict(r) async for r in vulns_res]
        except Exception as e:
            print(f"[Report] graph image query failed: {e}")
            return None

        if not services and not vulns:
            return None

        g = nx.DiGraph()
        host_node = "host"
        g.add_node(host_node, kind="host", label=f"Host\n{target}")

        pos = {host_node: (0.0, 0.0)}
        n_services = len(services)
        for i, s in enumerate(services):
            node_id = f"svc:{i}"
            g.add_node(node_id, kind="service", label=s)
            g.add_edge(host_node, node_id)
            x = (i - (n_services - 1) / 2) * 1.6
            pos[node_id] = (x, 1.6)

        n_vulns = len(vulns)
        node_colors_by_id = {}
        for i, v in enumerate(vulns):
            is_sqli = "SQLiVulnerability" in (v.get("labels") or [])
            category = "SQL Injection" if is_sqli else (v.get("category") or "unknown")
            vuln_type = v.get("type") if is_sqli else v.get("vuln_type")
            node_id = f"vuln:{i}"
            g.add_node(node_id, kind="vuln", label=f"{category}\n{vuln_type or ''}".strip())
            g.add_edge(host_node, node_id)
            x = (i - (n_vulns - 1) / 2) * 1.8
            pos[node_id] = (x, -1.8)
            node_colors_by_id[node_id] = "#dc2626" if v.get("exploited") else "#d97706"
            if v.get("has_script"):
                script_id = f"script:{i}"
                g.add_node(script_id, kind="script", label="proof\nscript")
                g.add_edge(node_id, script_id)
                pos[script_id] = (x, -3.0)

        width = max(6.0, max(n_services, n_vulns, 1) * 1.4)
        fig, ax = plt.subplots(figsize=(width, 6.0))
        fig.patch.set_facecolor("#0f172a")
        ax.set_facecolor("#0f172a")

        kind_color = {"host": "#7c3aed", "service": "#0284c7", "script": "#16a34a"}
        node_colors = [
            node_colors_by_id.get(n) or kind_color.get(attrs.get("kind"), "#64748b")
            for n, attrs in g.nodes(data=True)
        ]
        labels = {n: attrs.get("label", n) for n, attrs in g.nodes(data=True)}

        nx.draw_networkx_edges(g, pos, ax=ax, edge_color="#475569", arrows=True, arrowsize=10)
        nx.draw_networkx_nodes(g, pos, ax=ax, node_color=node_colors, node_size=1800)
        nx.draw_networkx_labels(g, pos, labels=labels, ax=ax, font_size=7, font_color="white")

        ax.set_axis_off()
        ax.margins(0.25)
        fig.tight_layout()

        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=150, facecolor="#0f172a")
        plt.close(fig)
        return buf.getvalue()
