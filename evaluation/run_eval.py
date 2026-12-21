"""
A/B evaluation harness: runs the agent against a target N times with the
CVE knowledge graph ON, then N times with it OFF (toggling
config.ENABLE_CVE_KNOWLEDGE_GRAPH via an env var and restarting the
backend between conditions, since the flag is read once at process start,
not per-request), and computes the metrics in evaluation/METRICS.md for
each run from the same sources a human would check by hand: the SSE
result's own tool-call sequence (not the History-aggregated report, which
mixes in older runs against the same target name), the final report's
text/vulnerabilities list, and History/llm_calls/*'s token_usage fields
filtered to the run's own wall-clock window.

Usage:
    python3 evaluation/run_eval.py --target jenkins-vuln --trials 3 --known-cve CVE-2024-23897
    python3 evaluation/run_eval.py --target sgi-hr --trials 3
"""
import argparse
import glob
import json
import os
import re
import signal
import subprocess
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"
BACKEND_CMD = ["/Users/skb/Desktop/FYP_2/FYP_Phase2/.venv/bin/python3", "-m", "uvicorn",
               "server.main:app", "--host", "127.0.0.1", "--port", "8000"]
BACKEND_CWD = "/Users/skb/Desktop/FYP_2/FYP_Phase2"
HISTORY_DIR = "/Users/skb/Desktop/FYP_2/FYP_Phase2/History"
USERNAME, PASSWORD = "admin", "changeme123"


def login():
    req = urllib.request.Request(
        f"{BASE}/api/auth/login",
        data=json.dumps({"username": USERNAME, "password": PASSWORD}).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())["token"]


def wait_for_backend(timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            urllib.request.urlopen(f"{BASE}/docs", timeout=3)
            return True
        except Exception:
            time.sleep(1)
    return False


def restart_backend_with_flag(enable_kg: bool):
    subprocess.run(["pkill", "-f", "uvicorn server.main:app"], check=False)
    time.sleep(2)
    env = {**os.environ, "ENABLE_CVE_KNOWLEDGE_GRAPH": "true" if enable_kg else "false"}
    log_path = f"/tmp/eval_backend_{'on' if enable_kg else 'off'}.log"
    log_file = open(log_path, "w")
    subprocess.Popen(BACKEND_CMD, cwd=BACKEND_CWD, env=env, stdout=log_file, stderr=subprocess.STDOUT)
    if not wait_for_backend():
        raise RuntimeError(f"Backend did not come up with ENABLE_CVE_KNOWLEDGE_GRAPH={enable_kg}")
    print(f"[harness] backend restarted with ENABLE_CVE_KNOWLEDGE_GRAPH={enable_kg}", flush=True)


def auto_approve(token, deadline, deny_patterns=("rockyou",)):
    """Poll pending-approvals until `deadline` and approve everything except
    patterns in `deny_patterns` (same unbounded-brute-force guard as the
    manual testing session used)."""
    seen = set()
    while time.time() < deadline:
        try:
            req = urllib.request.Request(f"{BASE}/api/graph/pending-approvals",
                                          headers={"Authorization": f"Bearer {token}"})
            pending = json.loads(urllib.request.urlopen(req, timeout=5).read())
        except Exception:
            time.sleep(2)
            continue
        for item in pending:
            rid = item["req_id"]
            if rid in seen:
                continue
            seen.add(rid)
            deny = any(p in json.dumps(item).lower() for p in deny_patterns)
            req2 = urllib.request.Request(
                f"{BASE}/api/graph/approve?req_id={rid}&approved={'false' if deny else 'true'}",
                data=b"", headers={"Authorization": f"Bearer {token}"}, method="POST",
            )
            try:
                urllib.request.urlopen(req2, timeout=5)
            except Exception:
                pass
        time.sleep(2)


def run_trial(token, target: str, known_cve: str | None):
    t0_wall = time.time()
    req = urllib.request.Request(f"{BASE}/api/graph/run/stream?target={target}",
                                  headers={"Authorization": f"Bearer {token}"})
    result_payload = None
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace")
                if not line.startswith("data: "):
                    continue
                data = line[len("data: "):].strip()
                if not data:
                    continue
                try:
                    evt = json.loads(data)
                except Exception:
                    continue
                if evt.get("type") == "result":
                    result_payload = evt["payload"]
                elif evt.get("type") == "error":
                    result_payload = {"error": evt["payload"]}
    except (urllib.error.URLError, TimeoutError):
        # Client-side read can time out while the server-side run keeps
        # going (see graph.py's own comment on this) — poll for the report
        # file instead of treating this as a failure.
        pass

    t1_wall = time.time()
    elapsed = t1_wall - t0_wall

    tool_calls = []
    if result_payload and "messages" in result_payload:
        for m in result_payload["messages"]:
            if m.get("role") == "ai" and m.get("tool_calls"):
                tool_calls += [tc["name"] for tc in m["tool_calls"]]

    # Find the report this trial generated (newest one for this target,
    # written after t0_wall) rather than trusting result_payload alone,
    # since a client-side timeout above means it may be missing.
    report_path = None
    for _ in range(60):
        candidates = sorted(
            glob.glob(f"{HISTORY_DIR}/reports/report_{target}_*.json"),
            key=os.path.getmtime,
        )
        candidates = [c for c in candidates if os.path.getmtime(c) >= t0_wall]
        if candidates:
            report_path = candidates[-1]
            break
        time.sleep(2)

    report = {}
    if report_path:
        with open(report_path) as f:
            report = json.load(f)

    report_text = json.dumps(report)
    cve_mentions = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", report_text)))
    found_known_cve = bool(known_cve) and known_cve in cve_mentions

    # Token usage: sum every llm_calls/*response*.json whose own timestamp
    # falls inside [t0_wall, t1_wall] — these are process-wide (every LLM
    # call in the running backend), so this is only valid because the
    # server enforces one run at a time via _run_lock.
    prompt_tokens = completion_tokens = 0
    for path in glob.glob(f"{HISTORY_DIR}/llm_calls/llmcall_response_*.json"):
        if not (t0_wall - 5 <= os.path.getmtime(path) <= t1_wall + 5):
            continue
        try:
            with open(path) as f:
                rec = json.load(f)
        except Exception:
            continue
        usage = rec.get("token_usage")
        if usage:
            prompt_tokens += usage.get("prompt_tokens", 0)
            completion_tokens += usage.get("completion_tokens", 0)

    return {
        "target": target,
        "elapsed_s": round(elapsed, 1),
        "tool_calls": tool_calls,
        "tool_call_count": len(tool_calls),
        "fp_called": "fingerprint_and_match_cve" in tool_calls,
        "mt_called": "match_technique_by_description" in tool_calls,
        "vuln_count": len(report.get("vulnerabilities", [])),
        "cve_mentions": cve_mentions,
        "found_known_cve": found_known_cve,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
        "report_path": report_path,
    }


def run_condition(label: str, enable_kg: bool, target: str, trials: int, known_cve: str | None):
    restart_backend_with_flag(enable_kg)
    token = login()
    results = []
    for i in range(1, trials + 1):
        print(f"[{label}] trial {i}/{trials} starting...", flush=True)
        # Start the approval auto-poller for this trial's whole generous budget.
        deadline = time.time() + 600
        approver = subprocess.Popen(
            ["python3", "-c",
             f"import sys; sys.path.insert(0,'{os.path.dirname(os.path.abspath(__file__))}'); "
             f"from run_eval import auto_approve, login as _login; "
             f"auto_approve(_login(), {deadline!r})"],
        )
        r = run_trial(token, target, known_cve)
        approver.terminate()
        results.append(r)
        print(f"[{label}] trial {i}: tools={r['tool_calls']} "
              f"tokens={r['total_tokens']} vulns={r['vuln_count']} "
              f"found_known_cve={r['found_known_cve']}", flush=True)
    return results


def summarize(label: str, results: list):
    n = len(results)
    if n == 0:
        return {}
    return {
        "label": label,
        "n_trials": n,
        "fp_call_rate": sum(r["fp_called"] for r in results) / n,
        "mt_call_rate": sum(r["mt_called"] for r in results) / n,
        "avg_tool_calls": sum(r["tool_call_count"] for r in results) / n,
        "avg_vuln_count": sum(r["vuln_count"] for r in results) / n,
        "known_cve_detection_rate": sum(r["found_known_cve"] for r in results) / n,
        "avg_total_tokens": sum(r["total_tokens"] for r in results) / n,
        "avg_elapsed_s": sum(r["elapsed_s"] for r in results) / n,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--known-cve", default=None, help="Ground-truth CVE number the target is actually vulnerable to, if any")
    args = ap.parse_args()

    on_results = run_condition("KG-ON", True, args.target, args.trials, args.known_cve)
    off_results = run_condition("KG-OFF", False, args.target, args.trials, args.known_cve)

    out = {
        "target": args.target,
        "known_cve": args.known_cve,
        "kg_on": {"trials": on_results, "summary": summarize("KG-ON", on_results)},
        "kg_off": {"trials": off_results, "summary": summarize("KG-OFF", off_results)},
    }
    out_path = f"/tmp/eval_result_{args.target}.json"
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2, default=str)

    print("\n=== SUMMARY ===")
    print(json.dumps({"kg_on": out["kg_on"]["summary"], "kg_off": out["kg_off"]["summary"]}, indent=2))
    print(f"\nFull detail: {out_path}")
