"""Runs one command in a task's worker the way the panel does: POST /v1/tasks/{id}/exec to the runner with the panel's
bearer token. Fed to `python3 -` inside the panel container, so the request comes from the panel's namespace.

    python3 - TASK_ID APP_HOST CIDR -- argv... < runner_exec.py
"""
import json
import os
import sys
import urllib.error
import urllib.request

task, host, cidr, _, *argv = sys.argv[1:]
body = {"argv": argv, "timeout_ms": 30000, "scope_domains": [host], "scope_cidrs": [cidr]}
req = urllib.request.Request(
    f"{os.environ['ARTEX_RUNNER_URL'].rstrip('/')}/v1/tasks/{task}/exec", json.dumps(body).encode(),
    {"Authorization": "Bearer " + os.environ["ARTEX_RUNNER_TOKEN"], "Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=60) as resp:
        print(json.dumps({"http": resp.status, **json.load(resp)}))
except urllib.error.HTTPError as exc:
    print(json.dumps({"http": exc.code, "error": exc.read().decode()[:500]}))
