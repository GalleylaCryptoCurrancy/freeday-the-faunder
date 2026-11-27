"""Planner + workers (Phase 2).

The planner turns one scoped target into an intent pipeline:
  recon (subdomains, probe, ports) -> crawl -> scan/fuzz/xss (gated)
Workers execute intents; independent recon intents run in a small
thread pool, gated active steps run sequentially after approval.
Results land in the store as assets + LEAD findings. Nothing here
verifies a finding — that stays a human PoC job, by design.
"""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .gate import Gate
from .scope import Scope
from .store import Store
from .tools import TOOLCHAIN, run_tool

PIPELINE: list[tuple[str, str]] = [
    ("recon", "subdomains"),
    ("recon", "probe"),
    ("recon", "ports"),
    ("crawl", "crawl"),
    ("scan", "scan"),
    ("scan", "fuzz"),
    ("scan", "xss"),
]


class Runner:
    def __init__(self, scope: Scope, store: Store, gate: Gate, workdir: Path, workers: int = 3):
        self.scope = scope
        self.store = store
        self.gate = gate
        self.workdir = workdir
        self.workers = max(1, workers)

    def plan(self, target: str) -> list[dict]:
        self.scope.require(target)  # fail closed before planning anything
        return [{"step": step, "tool_step": ts, "target": target} for step, ts in PIPELINE]

    def _execute(self, run_id: str, intent: dict) -> None:
        iid = self.store.add_intent(run_id, intent["step"], intent["target"],
                                    TOOLCHAIN[intent["tool_step"]]["bin"], "running")
        res = run_tool(intent["tool_step"], intent["target"], self.workdir / "evidence")
        status = "done" if res.ok else "failed"
        self.store.set_intent(iid, status, f"{res.lines} lines -> {res.output_file} {res.note}".strip())
        if res.ok and res.lines:
            self._absorb(intent, res)

    def _absorb(self, intent: dict, res) -> None:
        """Fold raw tool output into the asset graph + lead findings."""
        try:
            lines = Path(res.output_file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        ts = intent["tool_step"]
        if ts == "subdomains":
            parent = self.store.add_asset("domain", intent["target"])
            for ln in lines:
                host = ln.strip()
                if host:
                    self.store.add_asset("subdomain", host, parent)
        elif ts in ("scan", "xss"):
            asset = self.store.add_asset("endpoint", intent["target"])
            for ln in lines[:50]:
                if ln.strip():
                    self.store.add_finding(
                        title=ln.strip()[:200], severity="info", asset_id=asset,
                        source_tool=res.tool, evidence=res.output_file,
                        detail="raw scanner output — LEAD only, needs human PoC",
                    )

    def run(self, target: str) -> str:
        self.scope.require(target)
        run_id = uuid.uuid4().hex[:12]
        self.store.start_run(run_id, self.scope.program, target)
        intents = self.plan(target)
        passive = [i for i in intents if not TOOLCHAIN[i["tool_step"]]["active"]]
        active = [i for i in intents if TOOLCHAIN[i["tool_step"]]["active"]]
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(lambda i: self._execute(run_id, i), passive))
        for intent in active:
            if self.gate.ask(intent["tool_step"], target, active=True):
                self._execute(run_id, intent)
            else:
                self.store.add_intent(run_id, intent["step"], target,
                                      TOOLCHAIN[intent["tool_step"]]["bin"], "blocked",
                                      "approval gate denied")
        self.store.finish_run(run_id, "pipeline complete")
        return run_id
