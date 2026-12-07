"""Run one trial, score it against ground truth, and aggregate trials into a table."""
from __future__ import annotations

import contextlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from statistics import mean
from urllib.parse import urlparse

from .hooks import ScopeGuard
from .llm import make_llm
from .loop import SCANNER_ONLY, run_target
from .memory import Finding, Memory
from .oracle import Oracle
from .telemetry import Tracer
from .tools import Toolbox


@contextlib.contextmanager
def running_target(target: dict):
    """Start the target's `start` command (if any), wait for its port, stop it afterwards."""
    cmd = target.get("start")
    if not cmd:
        yield
        return
    u = urlparse(target["base_url"])
    port = u.port
    cmd = [c.replace("{python}", sys.executable).replace("{port}", str(port)) for c in cmd]
    proc = subprocess.Popen(cmd, cwd=target["source"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            with contextlib.suppress(OSError), socket.create_connection((u.hostname, port), 0.5):
                break
            if proc.poll() is not None:
                raise SystemExit(f"target exited early: {cmd}")
            time.sleep(0.2)
        else:
            raise SystemExit(f"target did not open port {port}")
        yield
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


def score(findings: list[Finding], truth: list[dict]) -> dict:
    """Match reported findings to ground truth by (class, file basename).

    A truth entry counts once however many findings hit it (recall). A finding that matches no
    truth entry is a false positive. Repeat hits on an already-matched entry are neither.
    """
    matched: set[int] = set()
    fp = 0
    for f in findings:
        hit = next((i for i, g in enumerate(truth)
                    if g["class"] == f.vuln_class and Path(g["file"]).name == Path(f.file).name),
                   None)
        if hit is None:
            fp += 1
        else:
            matched.add(hit)
    return {
        "reported": len(findings), "tp": len(matched), "fp": fp,
        "recall": (len(matched) / len(truth)) if truth else None,
    }


def run_trial(target: dict, profile_name: str, profile: dict, config: str, trial: int,
              out: Path) -> dict:
    """One (target, profile, config, trial). Writes meta/trace/findings/result under `out`."""
    run_dir = out / target["name"] / profile_name / config / f"trial{trial}"
    run_dir.mkdir(parents=True, exist_ok=True)
    llm = None if config == SCANNER_ONLY else make_llm(profile, seed=trial)
    (run_dir / "meta.json").write_text(json.dumps({
        "target": target["name"], "profile": profile_name, "config": config, "trial": trial,
        "llm": llm.describe() if llm else None,
    }, indent=2), "utf-8")

    guard = ScopeGuard(Path(target["source"]), set(target["allowed_hosts"]))
    started = time.time()
    with running_target(target):
        findings = run_target(
            llm, Toolbox(guard), Oracle(guard, target.get("canaries")), Memory(run_dir),
            Tracer(run_dir / "trace.jsonl"), target.get("scanner", "auto"),
            base_url=target["base_url"], mode=config,
        )
    row = {
        "target": target["name"], "profile": profile_name, "config": config, "trial": trial,
        **score(findings, target.get("ground_truth", [])),
        "classes": sorted({f.vuln_class for f in findings}),
        "llm_calls": llm.calls if llm else 0,
        "input_tokens": llm.usage["input_tokens"] if llm else 0,
        "output_tokens": llm.usage["output_tokens"] if llm else 0,
        "seconds": round(time.time() - started, 1),
    }
    (run_dir / "result.json").write_text(json.dumps(row, indent=2), "utf-8")
    return row


def aggregate(rows: list[dict]) -> list[dict]:
    """Group trials by (target, profile, config) and average the metrics."""
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["target"], r["profile"], r["config"]), []).append(r)
    out = []
    for (target, profile, config), rs in groups.items():
        recalls = [r["recall"] for r in rs if r["recall"] is not None]
        out.append({
            "target": target, "profile": profile, "config": config, "trials": len(rs),
            "recall": mean(recalls) if recalls else None,
            "fp": mean(r["fp"] for r in rs),
            "reported": mean(r["reported"] for r in rs),
            "llm_calls": mean(r["llm_calls"] for r in rs),
            "seconds": mean(r["seconds"] for r in rs),
        })
    return out


def render_table(agg: list[dict]) -> str:
    def fmt(v, spec):
        return "n/a" if v is None else format(v, spec)

    lines = [
        "| target | profile | config | trials | recall | FP/trial | reported | LLM calls "
        "| s/trial |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for a in sorted(agg, key=lambda a: (a["target"], a["profile"], a["config"])):
        lines.append(
            f"| {a['target']} | {a['profile']} | {a['config']} | {a['trials']} | "
            f"{fmt(a['recall'], '.2f')} | {fmt(a['fp'], '.1f')} | {fmt(a['reported'], '.1f')} | "
            f"{fmt(a['llm_calls'], '.0f')} | {fmt(a['seconds'], '.1f')} |")
    note = ""
    if any(a["profile"] == "mock" for a in agg):
        note = ("\n> Rows with profile `mock` are plumbing checks only. The mock backend marks "
                "every candidate exploitable, so these numbers say nothing about model quality.\n")
    return "\n".join(lines) + "\n" + note
