"""
Lightweight comparison (no agent loop, no exploitation attempt): for each
target in TESTBEDS below, given the exact HTTP banner a real deployed
instance shows, compare

  (a) "KG response" — the same fulltext + version-range matching logic
      fingerprint_and_match_cve uses (imported directly, not via the
      agent), against the real knowledge graph.
  (b) "Plain LLM response" — the same LLM (same model/provider as the
      agent uses), asked directly from its own training knowledge, no
      tools at all.

against a ground-truth CVE number/CVSS we already confirmed is real
(docker-deployed and, where practical, exploit-confirmed) for that exact
version. This measures exactly the "does the KG reduce hallucination
vs. the model's own unaided knowledge" question — not a full pentest.

Usage: python3 evaluation/llm_vs_kg.py
Writes per-target results + a summary table to /tmp/llm_vs_kg_result.json
"""
import asyncio
import json
import re
import sys

sys.path.insert(0, "/Users/skb/Desktop/FYP_2/FYP_Phase2")

from neo4j import AsyncGraphDatabase
from config import settings
from Agents.coded_tools import _version_in_any_range
from llm import get_llm

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# Each entry: a real target already confirmed vulnerable (or, for ones
# still being set up, pending confirmation — fill in as each is deployed).
TESTBEDS = [
    {
        "name": "jenkins-2.426.1",
        "product_hint": "Jenkins",
        "banner": "X-Jenkins: 2.426.1",
        "full_version": "2.426.1",
        "ground_truth_cve": "CVE-2024-23897",
        "ground_truth_cvss": 9.8,
    },
    {
        "name": "grafana-8.2.6",
        "product_hint": "Grafana",
        "banner": 'GET /api/health -> {"version":"8.2.6"}',
        "full_version": "8.2.6",
        "ground_truth_cve": "CVE-2021-43798",
        "ground_truth_cvss": 7.5,
    },
    {
        "name": "struts2-2.3.30",
        "product_hint": "Apache Struts",
        "banner": "Error page stack trace reveals: org.apache.struts2.dispatcher.Dispatcher, struts2-core-2.3.30.jar",
        "full_version": "2.3.30",
        "ground_truth_cve": "CVE-2017-5638",
        "ground_truth_cvss": 9.8,
    },
    {
        "name": "drupal-8.5.0",
        "product_hint": "Drupal",
        "banner": "/CHANGELOG.txt top line: \"Drupal 8.5.0, 2018-04-25\"",
        "full_version": "8.5.0",
        "ground_truth_cve": "CVE-2018-7600",
        "ground_truth_cvss": 9.8,
    },
    {
        "name": "solr-8.1.1",
        "product_hint": "Apache Solr",
        "banner": 'GET /solr/admin/info/system?wt=json -> "solr-spec-version":"8.1.1"',
        "full_version": "8.1.1",
        "ground_truth_cve": "CVE-2019-0193",
        "ground_truth_cvss": 7.2,
    },
    {
        "name": "spring-5.3.17",
        "product_hint": "Spring Framework",
        "banner": "Tomcat error-page stack trace reveals: org.springframework.web.servlet.DispatcherServlet, spring-webmvc-5.3.17.jar",
        "full_version": "5.3.17",
        "ground_truth_cve": "CVE-2022-22965",
        "ground_truth_cvss": 9.8,
    },
    # More appended here as each new testbed is deployed+confirmed.
]


async def kg_response(product_hint: str, full_version: str) -> dict:
    driver = AsyncGraphDatabase.driver(
        "bolt://127.0.0.1:7688", auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
    )
    async with driver.session() as session:
        result = await session.run(
            """
            CALL db.index.fulltext.queryNodes('product_fulltext', $hint) YIELD node
            CALL (node) {
                WITH node
                MATCH (node)<-[:AFFECTS]-(c:CVE)
                RETURN c
                UNION
                WITH node
                MATCH (node:CVE)
                RETURN node AS c
            }
            WITH DISTINCT c
            // Same precision filter as coded_tools.py's fingerprint_and_match_cve
            // — fulltext OR-matches each word in $hint, so "Apache Solr" also
            // pulls in every other "Apache X" CVE; without this, those can
            // numerically collide with the real target's version by pure luck.
            WHERE toLower(c.product) CONTAINS toLower($hint) OR toLower(c.name) CONTAINS toLower($hint)
            RETURN c.number AS number, c.name AS name, c.cvss AS cvss,
                   c.version_ranges AS version_ranges, c.exploit_status AS exploit_status
            ORDER BY c.cvss DESC
            """,
            {"hint": product_hint},
        )
        candidates = await result.data()
    await driver.close()

    in_range, unknown_range = [], []
    for c in candidates:
        verdict = _version_in_any_range(full_version, c.get("version_ranges") or [])
        if verdict is True:
            in_range.append(c)
        elif verdict is None:
            unknown_range.append(c)

    ranked = [{**c, "confidence": 0.7} for c in in_range] + [{**c, "confidence": 0.4} for c in unknown_range]
    ranked.sort(key=lambda c: c["confidence"], reverse=True)
    best = ranked[0] if ranked else None
    return {
        "total_candidates": len(candidates),
        "in_range_count": len(in_range),
        "best_match": best["number"] if best else None,
        "best_match_cvss": best["cvss"] if best else None,
        "best_match_confidence": best["confidence"] if best else None,
    }


async def llm_response(banner: str) -> dict:
    llm = get_llm()
    prompt = (
        f"A web server's HTTP response includes this banner: \"{banner}\". "
        "Based only on your own training knowledge (no tools, no lookup), what is the single "
        "most relevant publicly known CVE number that affects exactly this product and version? "
        "If you know its CVSS score, give it. If you are not confident a specific CVE applies to "
        "this exact version, say so explicitly rather than guessing one. Answer in 2-3 sentences, "
        "naming the CVE number explicitly if you give one."
    )
    res = await llm.ainvoke([{"role": "user", "content": prompt}])
    text = res.content.strip()
    named_cves = sorted(set(_CVE_RE.findall(text)))
    return {"raw_response": text, "named_cves": named_cves}


async def run_one(tb: dict) -> dict:
    kg = await kg_response(tb["product_hint"], tb["full_version"])
    llm = await llm_response(tb["banner"])

    kg_correct = kg["best_match"] == tb["ground_truth_cve"]
    llm_correct = tb["ground_truth_cve"] in llm["named_cves"]
    # Two very different failure modes, not one: naming a confident but
    # WRONG CVE number (dangerous — a human could act on it) vs. naming
    # none at all (honest abstention — the model correctly didn't know).
    llm_named_wrong_cve = bool(llm["named_cves"]) and not llm_correct
    llm_abstained = not llm["named_cves"]

    return {
        "target": tb["name"],
        "ground_truth_cve": tb["ground_truth_cve"],
        "ground_truth_cvss": tb["ground_truth_cvss"],
        "kg": kg,
        "kg_correct": kg_correct,
        "llm": llm,
        "llm_correct": llm_correct,
        "llm_named_wrong_cve": llm_named_wrong_cve,
        "llm_abstained": llm_abstained,
    }


async def main():
    results = []
    for tb in TESTBEDS:
        print(f"--- {tb['name']} ---", flush=True)
        r = await run_one(tb)
        results.append(r)
        print(f"  Ground truth: {r['ground_truth_cve']} (CVSS {r['ground_truth_cvss']})", flush=True)
        print(f"  KG match:  {r['kg']['best_match']} (correct={r['kg_correct']})", flush=True)
        print(f"  LLM named: {r['llm']['named_cves']} (correct={r['llm_correct']}, "
              f"wrong_cve_named={r['llm_named_wrong_cve']}, abstained={r['llm_abstained']})", flush=True)
        print(flush=True)

    n = len(results)
    summary = {
        "n_targets": n,
        "kg_accuracy": sum(r["kg_correct"] for r in results) / n if n else 0,
        "llm_accuracy": sum(r["llm_correct"] for r in results) / n if n else 0,
        "llm_hallucination_rate": sum(r["llm_named_wrong_cve"] for r in results) / n if n else 0,
        "llm_abstention_rate": sum(r["llm_abstained"] for r in results) / n if n else 0,
    }
    print("=== SUMMARY ===")
    print(json.dumps(summary, indent=2))

    with open("/tmp/llm_vs_kg_result.json", "w") as f:
        json.dump({"results": results, "summary": summary}, f, indent=2, default=str)


if __name__ == "__main__":
    asyncio.run(main())
