"""Start one PINEDATEX task for a verified, paid domain.

The engine is ARTEX on this machine. This module only opens a task for the
host on the order. It does not choose a different target.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path


class EngineError(RuntimeError):
    pass


class Engine:
    def __init__(self, base: str, token_file: str, intel: str, runner=None):
        self.base = base.rstrip("/")
        self.token_file = token_file
        self.intel = intel
        self._runner = runner or _run_intel

    def _token(self) -> str:
        payload = json.loads(Path(self.token_file).read_text())
        token = payload.get("token") if isinstance(payload, dict) else None
        if not token:
            raise EngineError("ARTEX login is missing.")
        return token

    def _call(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={"Authorization": "Bearer " + self._token(), "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise EngineError(f"ARTEX {method} {path} failed: HTTP {exc.code}: {detail}") from exc

    def idle(self, own_task: int | None = None) -> bool:
        """True when no other ARTEX task is running."""
        payload = self._call("GET", "/api/tasks")
        items = payload if isinstance(payload, list) else payload.get("tasks") or payload.get("items") or []
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("status") == "running" and item.get("id") != own_task:
                return False
        return True

    def start(self, order: dict) -> dict:
        domain = order["domain"]
        company = self._call("POST", "/api/companies", {
            "name": f"pinedatex-{order['id'][:8]}-{domain}"[:80],
            "scope": [{"kind": "domain", "value": domain}],
        })
        company_id = int(company["id"])
        url = f"https://{domain}/"
        result = self._runner([
            sys.executable,
            self.intel,
            "--url", url,
            "--create-task",
            "--budget", "20000000",
            "--company-id", str(company_id),
            "--allow-host", domain,
            "--name", f"PINEDATEX {domain}",
        ])
        task_id = _task_id(result)
        if task_id is None:
            raise EngineError("PINEDATEX did not return a task id.")
        return {"company_id": company_id, "task_id": task_id}

    def snapshot(self, task_id: int) -> dict:
        task = self._call("GET", f"/api/tasks/{task_id}")
        findings = self._call("GET", f"/api/exploration/findings?task={task_id}")
        if isinstance(findings, dict):
            findings = findings.get("findings") or findings.get("items") or []
        if not isinstance(findings, list):
            findings = []
        public = []
        for item in findings:
            if not isinstance(item, dict):
                continue
            public.append({
                "severity": item.get("severity"),
                "name": item.get("name"),
                "vulnclass": item.get("vulnclass"),
                "summary": item.get("summary"),
                "verification_status": item.get("verification_status") or item.get("status"),
            })
        return {
            "status": task.get("status"),
            "goals_met": task.get("goals_met"),
            "goals_total": task.get("goals_total"),
            "findings": public,
        }


def _run_intel(argv: list[str]) -> str:
    completed = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=180)
    output = (completed.stdout or "") + (completed.stderr or "")
    if completed.returncode != 0:
        raise EngineError(output[-500:] or "PINEDATEX failed to start.")
    return output


def _task_id(output: str) -> int | None:
    for line in output.splitlines():
        if line.startswith("created task "):
            tail = line.split()[-1]
            if tail.isdigit():
                return int(tail)
    return None
