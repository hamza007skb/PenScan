"""
The REAL agent-level benchmark: runs the actual LangGraph agent (not a
direct Cypher/LLM call like llm_vs_kg.py) against each of the 6 already-
confirmed CVE targets, once with ENABLE_CVE_KNOWLEDGE_GRAPH=true and once
with it =false, restarting the backend between conditions since the flag
is read once at process start.

A real run walks nmap -> spider -> nuclei -> (sqli/dalfox/etc as relevant)
-> CVE match/exploit -> report, which legitimately takes a few minutes,
not seconds — an earlier 180s cap looked like every trial was "hanging"
when it was actually unflushed stdout (PYTHONUNBUFFERED=1 below fixes
the visibility) plus a timeout that was just too tight for the real tool
chain. TRIAL_TIMEOUT_S is long enough for that chain to finish normally;
it still exists as a backstop ("skip long executions") for a trial that
is genuinely stuck (e.g. a tool wedged waiting on input), not as the
expected outcome.

Targets are started one at a time (not all 6 together) to keep this
light on a resource-constrained machine, matching this session's
explicit instruction.
"""
import glob
import json
import os
import re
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
TRIAL_TIMEOUT_S = 480  # real backstop, not the expected outcome — see module docstring

def _connect_to_labnet(container, alias):
    """Every one of these containers was deployed via its OWN vulhub
    docker-compose, each creating its own isolated bridge network — kali
    (on docker_labnet) can't resolve them by name until they're also
    attached there with the alias the agent will use as `target`. Safe to
    call every time: a container already connected just gets a harmless
    'already exists' error, ignored."""
    subprocess.run(["docker", "network", "connect", "--alias", alias, "docker_labnet", container],
                    capture_output=True)


TARGETS = [
    {
        "name": "jenkins-vuln", "known_cve": "CVE-2024-23897",
        "up_cmd": ["docker", "start", "penscan-target-jenkins"],
        "down_cmd": ["docker", "stop", "penscan-target-jenkins"],
        "ready_check": lambda: _http_ok("http://jenkins-vuln:8080/login", via_kali=True),
    },
    {
        "name": "grafana-vuln", "known_cve": "CVE-2021-43798",
        "up_cmd": ["docker", "start", "vulhub-grafana-web-1"],
        "down_cmd": ["docker", "stop", "vulhub-grafana-web-1"],
        "post_up": lambda: _connect_to_labnet("vulhub-grafana-web-1", "grafana-vuln"),
        "ready_check": lambda: _http_ok("http://grafana-vuln:3000/api/health", via_kali=True),
    },
    {
        "name": "struts2-vuln", "known_cve": "CVE-2017-5638",
        "up_cmd": ["docker", "start", "vulhub-struts2-struts2-1"],
        "down_cmd": ["docker", "stop", "vulhub-struts2-struts2-1"],
        "post_up": lambda: _connect_to_labnet("vulhub-struts2-struts2-1", "struts2-vuln"),
        "ready_check": lambda: _http_ok("http://struts2-vuln:8080/", via_kali=True),
    },
    {
        "name": "drupal-vuln", "known_cve": "CVE-2018-7600",
        "up_cmd": ["docker", "start", "vulhub-drupal-web-1"],
        "down_cmd": ["docker", "stop", "vulhub-drupal-web-1"],
        "post_up": lambda: _connect_to_labnet("vulhub-drupal-web-1", "drupal-vuln"),
        "ready_check": lambda: _http_ok("http://drupal-vuln:80/", via_kali=True),
    },
    {
        "name": "solr-vuln", "known_cve": "CVE-2019-0193",
        "up_cmd": ["docker", "start", "vulhub-solr-solr-1"],
        "down_cmd": ["docker", "stop", "vulhub-solr-solr-1"],
        "post_up": lambda: _connect_to_labnet("vulhub-solr-solr-1", "solr-vuln"),
        "ready_check": lambda: _http_ok("http://solr-vuln:8983/solr/", via_kali=True),
    },
    {
        "name": "spring4shell-vuln", "known_cve": "CVE-2022-22965",
        "up_cmd": ["docker", "start", "vulhub-spring-spring-1"],
        "down_cmd": ["docker", "stop", "vulhub-spring-spring-1"],
        "post_up": lambda: _connect_to_labnet("vulhub-spring-spring-1", "spring4shell-vuln"),
        "ready_check": lambda: _http_ok("http://spring4shell-vuln:8080/", via_kali=True),
    },
]


def _http_ok(url, via_kali=False, host=None):
    try:
        if via_kali:
            r = subprocess.run(["docker", "exec", "kali", "curl", "-s", "-o", "/dev/null",
                                 "-w", "%{http_code}", "--max-time", "5", url],
                                capture_output=True, text=True, timeout=10)
            return r.stdout.strip() in ("200", "302")
        else:
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status in (200, 302)
    except Exception:
        return False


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
    env = {**os.environ, "ENABLE_CVE_KNOWLEDGE_GRAPH": "true" if enable_kg else "false",
           "PYTHONUNBUFFERED": "1"}
    log_path = f"/tmp/bench_backend_{'on' if enable_kg else 'off'}.log"
    log_file = open(log_path, "w")
    subprocess.Popen(BACKEND_CMD, cwd=BACKEND_CWD, env=env, stdout=log_file, stderr=subprocess.STDOUT)
    if not wait_for_backend():
        raise RuntimeError(f"Backend did not come up with ENABLE_CVE_KNOWLEDGE_GRAPH={enable_kg}")


def run_trial(token, target_name, timeout_s):
    """Returns (status, elapsed, tool_calls, report_mentions_known_cve).
    status is one of: "ok", "timed_out", "error"."""
    t0 = time.time()
    url = f"{BASE}/api/graph/run/stream?target={target_name}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    result_payload = None
    status = "ok"
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            for raw_line in resp:
                if time.time() - t0 > timeout_s:
                    status = "timed_out"
                    break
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
                    status = "error"
    except (urllib.error.URLError, TimeoutError, OSError):
        status = "timed_out"

    elapsed = time.time() - t0
    tool_calls = []
    if result_payload and "messages" in result_payload:
        for m in result_payload["messages"]:
            if m.get("role") == "ai" and m.get("tool_calls"):
                tool_calls += [tc["name"] for tc in m["tool_calls"]]
    return status, elapsed, tool_calls


def run_one_target(target):
    name = target["name"]
    print(f"\n=== {name} (known CVE: {target['known_cve']}) ===", flush=True)

    print(f"  starting container...", flush=True)
    subprocess.run(target["up_cmd"], capture_output=True)
    if target.get("post_up"):
        time.sleep(2)  # give the container a moment to exist before network-connect
        target["post_up"]()
    t0 = time.time()
    while time.time() - t0 < 60:
        if target["ready_check"]():
            break
        time.sleep(3)
    else:
        print(f"  NOT READY after 60s — skipping this target entirely.", flush=True)
        subprocess.run(target["down_cmd"], capture_output=True)
        return {"target": name, "skipped": True, "reason": "container not ready"}

    result = {"target": name, "known_cve": target["known_cve"]}
    for label, enable_kg in [("kg_on", True), ("kg_off", False)]:
        print(f"  [{label}] restarting backend...", flush=True)
        restart_backend_with_flag(enable_kg)
        token = login()
        print(f"  [{label}] running agent (hard timeout {TRIAL_TIMEOUT_S}s)...", flush=True)
        status, elapsed, tool_calls = run_trial(token, name, TRIAL_TIMEOUT_S)
        fp_called = "fingerprint_and_match_cve" in tool_calls
        mt_called = "match_technique_by_description" in tool_calls
        result[label] = {
            "status": status, "elapsed_s": round(elapsed, 1), "tool_calls": tool_calls,
            "fp_called": fp_called, "mt_called": mt_called,
        }
        print(f"  [{label}] status={status} elapsed={elapsed:.0f}s "
              f"fp_called={fp_called} mt_called={mt_called} tools={tool_calls}", flush=True)

    print(f"  tearing down {name}...", flush=True)
    subprocess.run(target["down_cmd"], capture_output=True)
    return result


if __name__ == "__main__":
    all_results = []
    for target in TARGETS:
        try:
            all_results.append(run_one_target(target))
        except Exception as e:
            print(f"  FATAL for {target['name']}: {e} — skipping.", flush=True)
            subprocess.run(target["down_cmd"], capture_output=True)
            all_results.append({"target": target["name"], "skipped": True, "reason": str(e)})

    with open("/tmp/agent_benchmark_result.json", "w") as f:
        json.dump(all_results, f, indent=2, default=str)

    print("\n=== FULL SUMMARY ===")
    print(json.dumps(all_results, indent=2, default=str))
