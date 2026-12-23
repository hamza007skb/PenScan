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
import re
from typing import Optional

import markdown as md_lib
import weasyprint
from neo4j import AsyncGraphDatabase
from pydantic import BaseModel, Field

import engagements
import evaluator
from config import settings

# VAPT risk-rating methodology — standard NVD/Qualys CVSS-score bands, not
# invented. Every finding's `severity` string is free text in practice
# (see Agents/coded_tools.py) but only these 5 values are ever actually
# set, so this is a complete, not partial, mapping.
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEVERITY_CVSS_BAND = {
    "critical": "9.0 – 10.0", "high": "7.0 – 8.9", "medium": "4.0 – 6.9",
    "low": "0.1 – 3.9", "info": "N/A",
}
_SEVERITY_BADGE_COLOR = {
    "critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04",
    "low": "#2563eb", "info": "#64748b",
}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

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
    """Fallback only — used when the LLM-grounded explanation/remediation
    call below fails, so a finding never ships with no advice at all."""
    cat_lower = (category or "").lower()
    for key, advice in _REMEDIATION_BY_CATEGORY.items():
        if key in cat_lower:
            return advice
    return "Review this finding against OWASP guidance for its category and remediate accordingly."


class FindingExplanation(BaseModel):
    """One LLM call per finding, replacing the old static per-category
    remediation sentence with something grounded in what was actually
    found — a reader without a security background should be able to
    follow both fields without looking anything up."""
    explanation: str = Field(description=(
        "One paragraph, plain language, explaining what this specific vulnerability means "
        "and why it matters — no jargon a non-expert wouldn't know. Include exactly one "
        "short, concrete real-world analogy that makes the risk intuitive."
    ))
    remediation: str = Field(description=(
        "Specific, actionable remediation advice grounded in the actual endpoint, parameter, "
        "and evidence given below — not generic category advice a reader could get from any "
        "OWASP cheat sheet. Name the real endpoint/parameter where relevant."
    ))


class ReportAgent:
    def __init__(self, llm, username: Optional[str] = None):
        self.llm = llm
        self.username = username  # whose active engagement this report's scope section describes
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
        MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_PORT]->(p:Port)-[:RUNS]->(s:Service)
        RETURN p.number AS port, p.protocol AS protocol, s.name AS service,
               s.product AS product, s.version AS version
        ORDER BY p.number
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target, username=self.username)
                return [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] host query failed: {e}")
            return []

    async def _fetch_paths(self, target):
        q = """
        MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_PATH]->(p:DiscoveredPath)
        RETURN p.path AS path, p.source AS source
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target, username=self.username)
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
        MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_VULNERABILITY]->(v)
        WHERE v:SQLiVulnerability OR v:Vulnerability
        RETURN labels(v) AS labels, v.parameter AS parameter, v.type AS type, v.dbms AS dbms,
               v.category AS category, v.vuln_type AS vuln_type, v.target_endpoint AS target_endpoint,
               v.evidence AS evidence, v.severity AS severity, v.exploited AS exploited,
               v.exploit_script AS exploit_script, v.payload AS payload
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target, username=self.username)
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
            explanation = await self._explain_finding(finding)
            finding["explanation"] = explanation["explanation"]
            finding["remediation"] = explanation["remediation"]
            # VAPT risk rating: pull the REAL CVSS from the CVERef node
            # (fingerprint_and_match_cve/attempt_cve_exploit write it
            # there — see coded_tools.py:_write_cve_match) when this
            # finding's vuln_type names a CVE, instead of ever inventing
            # a per-finding score for one that doesn't have a real one.
            finding["cve_number"] = None
            finding["cvss"] = None
            cve_match = _CVE_RE.search(finding["vuln_type"] or "")
            if cve_match:
                finding["cve_number"] = cve_match.group(0)
                finding["cvss"] = await self._fetch_real_cvss(finding["cve_number"])
            normalized.append(finding)
        return normalized

    async def _explain_finding(self, finding: dict) -> dict:
        prompt = (
            f"A penetration test confirmed the following finding:\n"
            f"Category: {finding.get('category')}\n"
            f"Type: {finding.get('vuln_type')}\n"
            f"Affected endpoint: {finding.get('target_endpoint') or 'not recorded'}\n"
            f"Parameter: {finding.get('parameter') or 'none'}\n"
            f"Severity: {finding.get('severity')}\n"
            f"Actually exploited (real impact demonstrated): {bool(finding.get('exploited'))}\n"
            f"Evidence: {(finding.get('evidence') or 'none recorded')[:600]}\n\n"
            "Write the plain-language explanation (with one analogy) and the grounded "
            "remediation advice described in the schema."
        )
        try:
            structured = self.llm.with_structured_output(FindingExplanation)
            result: FindingExplanation = await structured.ainvoke(prompt)
            return {"explanation": result.explanation, "remediation": result.remediation}
        except Exception as e:
            print(f"[Report] LLM explanation/remediation failed for a finding: {e}")
            return {"explanation": None, "remediation": _remediation_for(finding.get("category"))}

    async def _fetch_real_cvss(self, cve_number: str) -> Optional[float]:
        try:
            async with self.driver.session() as session:
                res = await session.run(
                    "MATCH (ref:CVERef {number: $num}) RETURN ref.cvss AS cvss", num=cve_number,
                )
                row = await res.single()
                return row["cvss"] if row else None
        except Exception as e:
            print(f"[Report] CVSS lookup failed for {cve_number}: {e}")
            return None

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

    @staticmethod
    def _finding_id(index: int) -> str:
        return f"F-{index + 1:02d}"

    @staticmethod
    def _sorted_by_severity(vulns: list) -> list:
        return sorted(vulns, key=lambda v: _SEVERITY_ORDER.get((v.get("severity") or "info").lower(), 5))

    def _render_markdown(self, data):
        vulns = self._sorted_by_severity(data["vulnerabilities"])
        active_eng = engagements.get_active_engagement(self.username)
        sev_counts = {s: sum(1 for v in vulns if (v.get("severity") or "info").lower() == s) for s in _SEVERITY_ORDER}

        lines = [
            f"# Vulnerability Assessment & Penetration Test Report",
            "",
            f"**Target:** {data['target']}  ",
            f"**Report generated:** {data['generated_at']}  ",
            f"**Prepared by:** {settings.REPORT_ORG_NAME}  ",
            f"**Classification:** {settings.REPORT_CONFIDENTIALITY}",
            "",
            "---",
            "",
            "## 1. Executive Summary",
            "",
            data["summary"],
            "",
        ]

        # --- 2. Scope & Methodology ---
        lines += ["## 2. Scope & Methodology", ""]
        if active_eng:
            lines += [
                f"**Engagement:** {active_eng.get('name')}  ",
                f"**Environment:** {active_eng.get('target_environment') or 'not specified'}  ",
                f"**In-scope hosts:** {', '.join(active_eng.get('allowed_hosts') or []) or 'none'}  ",
                f"**In-scope networks:** {', '.join(active_eng.get('allowed_cidrs') or []) or 'none'}  ",
                f"**Enabled test modules:** {', '.join(active_eng.get('enabled_modules') or []) or 'none'}",
                "",
            ]
        techniques_used = sorted({s.get("technique") for s in data["steps_executed"] if s.get("technique")})
        lines += [
            "Testing followed an OWASP Testing Guide-aligned methodology: reconnaissance "
            "and service enumeration, automated and manual vulnerability identification, "
            "confirmation/exploitation of candidate findings where safe and in scope, and "
            "reporting. Techniques actually exercised during this engagement: "
            + (", ".join(f"`{t}`" for t in techniques_used) if techniques_used else "none recorded") + ".",
            "",
        ]

        # --- 3. Risk Rating Methodology ---
        lines += [
            "## 3. Risk Rating Methodology", "",
            "Severity follows the standard NVD/Qualys CVSS band convention. Where a finding "
            "matches a real, knowledge-graph-sourced CVE, its actual CVSS score is shown "
            "instead of just the band (never a fabricated score for a finding that has no "
            "CVE behind it).", "",
            "| Severity | CVSS Range |", "|---|---|",
        ]
        for sev in _SEVERITY_ORDER:
            lines.append(f"| {sev.capitalize()} | {_SEVERITY_CVSS_BAND[sev]} |")
        lines.append("")

        lines += [
            "**Understanding these scores.** CVSS (Common Vulnerability Scoring System) is "
            "the industry-standard way to rate how serious a vulnerability is, on a scale "
            "from 0 to 10. It's built from several real factors, not a single opinion: how "
            "the attack is reached (over the network vs. only locally), how hard it is to "
            "pull off, whether the attacker needs any valid credentials first, whether a "
            "victim has to be tricked into doing something, and how much damage it does to "
            "confidentiality (can data be read that shouldn't be), integrity (can data be "
            "changed that shouldn't be), and availability (can the system be taken down or "
            "made unusable). A higher score means more of these factors line up against the "
            "defender. Where a finding matches a real, published CVE, the score shown above "
            "is that CVE's own real CVSS score — never invented for this report. Everything "
            "else is shown as the severity band above instead of a fabricated precise score, "
            "since no official CVSS calculation exists for it.", "",
        ]

        # --- 4. Summary of Findings ---
        lines += ["## 4. Summary of Findings", ""]
        if vulns:
            lines += [
                f"**{len(vulns)} finding(s)**: "
                + ", ".join(f"{sev_counts[s]} {s}" for s in _SEVERITY_ORDER if sev_counts[s]) + ".",
                "",
                "| ID | Title | Severity | CVSS | Status | Affected Asset |",
                "|---|---|---|---|---|---|",
            ]
            for i, v in enumerate(vulns):
                sev = (v.get("severity") or "info").lower()
                cvss_cell = f"{v['cvss']:.1f}" if v.get("cvss") is not None else _SEVERITY_CVSS_BAND[sev]
                status = "Exploited" if v.get("exploited") else "Confirmed"
                asset = v.get("target_endpoint") or data["target"]
                lines.append(
                    f"| {self._finding_id(i)} | {v.get('category') or 'Unknown'} — {v.get('vuln_type') or 'unknown'} "
                    f"| {sev.capitalize()} | {cvss_cell} | {status} | `{asset}` |"
                )
            lines.append("")
        else:
            lines += ["_No vulnerabilities were confirmed against this target._", ""]

        # --- 5. Detailed Findings (grouped by severity, most severe first) ---
        lines += ["## 5. Detailed Findings", ""]
        if vulns:
            for i, v in enumerate(vulns):
                lines += self._render_finding_lines(v, self._finding_id(i))
        else:
            lines.append("_None._")

        # --- 6. Appendix ---
        lines += ["", "## 6. Appendix", "", "### 6.1 Discovered Services"]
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

        lines += ["", "### 6.2 Discovered Paths"]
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

        lines += ["", "### 6.3 Steps Executed"]
        if data["steps_executed"]:
            for s in data["steps_executed"]:
                lines.append(f"- **{s.get('technique')}** — `{' '.join(s.get('command') or [])}`")
        else:
            lines.append("_None recorded._")

        if data.get("final_error"):
            lines += ["", "### 6.4 Errors", data["final_error"]]

        # --- 7. Conclusion ---
        lines += ["", "## 7. Conclusion", ""]
        if sev_counts["critical"] or sev_counts["high"]:
            lines.append(
                f"This engagement identified {sev_counts['critical']} critical and "
                f"{sev_counts['high']} high-severity finding(s) requiring immediate "
                f"remediation. {sev_counts['medium']} medium and {sev_counts['low']} "
                f"low-severity finding(s) should be addressed per standard patch "
                f"management timelines. Re-testing is recommended once remediations "
                f"are in place."
            )
        elif vulns:
            lines.append(
                f"No critical or high-severity issues were identified. "
                f"{sev_counts['medium']} medium and {sev_counts['low']} low-severity "
                f"finding(s) should still be remediated per standard timelines."
            )
        else:
            lines.append(
                "No vulnerabilities were confirmed during this engagement within the "
                "tested scope. This should not be read as a guarantee of overall security "
                "posture — only of the specific checks this engagement actually performed."
            )

        return "\n".join(lines) + "\n"

    def _render_finding_lines(self, v, finding_id: str) -> list:
        sev = (v.get("severity") or "info").lower()
        cvss_line = f"{v['cvss']:.1f} (real, CVE {v['cve_number']})" if v.get("cvss") is not None else _SEVERITY_CVSS_BAND[sev]

        out = ["", f"### {finding_id}: {v.get('category') or 'Unknown'} — {v.get('vuln_type') or 'unknown'}", ""]
        if v.get("explanation"):
            out += [v["explanation"], ""]
        out.append(f"- **Severity:** {sev.capitalize()}")
        out.append(f"- **CVSS:** {cvss_line}")
        out.append(f"- **Status:** {'Exploited (proven impact)' if v.get('exploited') else 'Confirmed, not exploited'}")
        if v.get("target_endpoint"):
            out.append(f"- **Affected component:** `{v['target_endpoint']}`")
        if v.get("parameter"):
            out.append(f"- **Parameter:** `{v['parameter']}`")
        if v.get("evidence"):
            out.append(f"- **Evidence:** {v['evidence']}")
        # FR07-02/FR04-07: the Evaluator's confidence score + 3-tier
        # classification — independent of (and may disagree with) the
        # agent's own "exploited" flag; a confirmed/exploited finding
        # the Evaluator still scores low is exactly FR07-08's "flag for
        # human validation" case, surfaced right here, not hidden.
        confidence = v.get("confidence")
        if confidence is not None:
            out.append(f"- **Evaluator confidence:** {confidence:.2f} ({v.get('evaluator_classification') or 'unknown'})")
            if v.get("needs_human_validation"):
                out.append("- ⚠ Evaluator confidence is low — recommend human validation before relying on this finding.")
        if v.get("remediation"):
            out.append(f"- **Recommended remediation:** {v['remediation']}")
        if v.get("exploited") and v.get("exploit_script"):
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
        # Severity-colored badges — same 5-color convention as the VAPT
        # risk-rating table it's describing, applied by wrapping the exact
        # severity word wherever the rendered markdown produced it bare
        # (table cells, "**Severity:** X" lines) rather than hand-building
        # per-cell HTML in _render_markdown, which would duplicate the
        # same severity text the Markdown source already has once.
        for sev, color in _SEVERITY_BADGE_COLOR.items():
            label = sev.capitalize()
            badge = (f'<span style="display:inline-block;padding:1px 8px;border-radius:999px;'
                     f'background:{color}1a;color:{color};font-weight:600;font-size:0.85em;">{label}</span>')
            body_html = re.sub(rf"(?<=[>:])\s*{label}(?=\s*[<\n])", f" {badge}", body_html)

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
@page {{
    margin: 2.2cm 2.5cm;
    @bottom-center {{ content: "Page " counter(page) " of " counter(pages); font-size: 8.5pt; color: #94a3b8; }}
    @bottom-left {{ content: "{settings.REPORT_CONFIDENTIALITY}"; font-size: 8pt; color: #94a3b8; }}
}}
body {{ font-family: -apple-system, 'Segoe UI', Helvetica, sans-serif; color: #1e293b;
        line-height: 1.55; font-size: 11pt; }}
h1 {{ color: #581c87; border-bottom: 3px solid #a855f7; padding-bottom: 0.35em; font-size: 1.8em; }}
h1 + p {{ color: #475569; }}
h2 {{ color: #581c87; margin-top: 1.9em; border-bottom: 1px solid #e9d5ff; padding-bottom: 0.2em; }}
h3 {{ color: #334155; margin-top: 1.3em; page-break-inside: avoid; }}
hr {{ border: none; border-top: 1px solid #e2e8f0; margin: 1.2em 0; }}
table {{ border-collapse: collapse; width: 100%; margin: 1em 0; page-break-inside: avoid; }}
th, td {{ border: 1px solid #cbd5e1; padding: 6px 10px; text-align: left; font-size: 0.85em; }}
th {{ background: #f1f5f9; }}
code {{ background: #f1f5f9; padding: 0.1em 0.35em; border-radius: 4px; font-size: 0.85em; }}
pre {{ background: #0f172a; padding: 0.8em; border-radius: 8px; overflow-x: auto; page-break-inside: avoid; }}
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
                    "MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_PORT]->(:Port)-[:RUNS]->(s:Service) "
                    "RETURN DISTINCT s.name AS name",
                    target=target, username=self.username,
                )
                services = [r["name"] async for r in services_res if r.get("name")]

                vulns_res = await session.run(
                    """
                    MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_VULNERABILITY]->(v)
                    WHERE v:SQLiVulnerability OR v:Vulnerability
                    OPTIONAL MATCH (v)-[:EXPLOITED_VIA]->(script:ExploitScript)
                    RETURN labels(v) AS labels, v.category AS category, v.vuln_type AS vuln_type,
                           v.type AS type, v.exploited AS exploited, script IS NOT NULL AS has_script
                    """,
                    target=target, username=self.username,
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
