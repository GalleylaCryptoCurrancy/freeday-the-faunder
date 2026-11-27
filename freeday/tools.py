"""Tool runner: wraps the house warehouse (~/workspace/tools/bin + PATH).

Every invocation is argv-based (no shell), time-boxed, rate-capped by the
caller's scope, and written to an evidence file. A tool that is not
installed is reported, never faked.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

WAREHOUSE = Path.home() / "workspace" / "tools" / "bin"
SECLISTS = Path.home() / "workspace" / "tools" / "SecLists"

# step -> (binary, argv template, active?)
# "active" steps touch the target beyond plain requests and need the gate.
TOOLCHAIN: dict[str, dict] = {
    "subdomains": {
        "bin": "subfinder", "active": False,
        "argv": lambda t, out: ["-d", _host(t), "-silent", "-o", str(out)],
    },
    "probe": {
        "bin": "httpx", "active": False,
        "argv": lambda t, out: ["-u", t, "-silent", "-status-code", "-title", "-tech-detect"],
    },
    "ports": {
        "bin": "nmap", "active": False,
        # -sT: connect scan (works without raw-socket privileges)
        "argv": lambda t, out: ["-sT", "-sV", "--top-ports", "100", "-oN", str(out), _host(t)],
    },
    "crawl": {
        "bin": "katana", "active": False,
        "argv": lambda t, out: ["-u", t, "-silent", "-o", str(out)],
    },
    "scan": {
        "bin": "nuclei", "active": True,
        "argv": lambda t, out: ["-u", t, "-silent", "-o", str(out), "-severity", "low,medium,high,critical"],
    },
    "fuzz": {
        "bin": "ffuf", "active": True,
        "argv": lambda t, out: [
            "-u", t.rstrip("/") + "/FUZZ", "-w",
            str(SECLISTS / "Discovery/Web-Content/big.txt"),
            "-mc", "200,204,301,302,307,401,403", "-s",
        ],
    },
    "xss": {
        "bin": "dalfox", "active": True,
        "argv": lambda t, out: ["url", t, "--silence", "-o", str(out)],
    },
}


def _host(target: str) -> str:
    from .scope import _host_of
    return _host_of(target)


@dataclass
class ToolResult:
    tool: str
    ok: bool
    output_file: str
    lines: int
    note: str = ""


def find_binary(name: str) -> str | None:
    cand = WAREHOUSE / name
    if cand.exists() and os.access(cand, os.X_OK):
        return str(cand)
    return shutil.which(name)


def run_tool(step: str, target: str, evidence_dir: Path, timeout: int = 600) -> ToolResult:
    spec = TOOLCHAIN[step]
    binary = find_binary(spec["bin"])
    out = evidence_dir / f"{step}-{int(time.time())}.txt"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if binary is None:
        return ToolResult(spec["bin"], False, str(out), 0, f"{spec['bin']} not installed")
    argv = [binary] + spec["argv"](target, out)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        text = proc.stdout or ""
        if not out.exists() or out.stat().st_size == 0:
            out.write_text(text, encoding="utf-8", errors="replace")
        lines = len([ln for ln in text.splitlines() if ln.strip()])
        return ToolResult(spec["bin"], proc.returncode == 0, str(out), lines,
                          "" if proc.returncode == 0 else (proc.stderr or "")[:300])
    except subprocess.TimeoutExpired:
        return ToolResult(spec["bin"], False, str(out), 0, f"timeout after {timeout}s")
    except Exception as exc:  # never let one tool kill the run
        return ToolResult(spec["bin"], False, str(out), 0, f"{type(exc).__name__}: {exc}")
