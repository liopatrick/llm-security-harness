from __future__ import annotations

import argparse
import contextlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .hooks import ScopeGuard
from .llm import LLMError, make_llm
from .loop import run_target
from .memory import Memory
from .oracle import Oracle
from .telemetry import Tracer
from .tools import Toolbox


def load_profile(name_or_path: str) -> dict:
    p = Path(name_or_path)
    if not p.exists():
        p = Path("eval/profiles") / f"{name_or_path}.yaml"
    if not p.exists():
        raise SystemExit(f"profile not found: {name_or_path}")
    return yaml.safe_load(p.read_text("utf-8"))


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


def cmd_run(args: argparse.Namespace) -> int:
    profile = load_profile(args.profile)
    targets = yaml.safe_load(Path(args.targets).read_text("utf-8"))["targets"]
    target = next((t for t in targets if t["name"] == args.target), None)
    if target is None:
        print(f"unknown target: {args.target}", file=sys.stderr)
        return 2

    summary = []
    for trial in range(args.trials):
        run_dir = Path(args.out) / args.target / Path(args.profile).stem / f"trial{trial}"
        run_dir.mkdir(parents=True, exist_ok=True)
        try:
            llm = make_llm(profile, seed=trial)
        except LLMError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        (run_dir / "meta.json").write_text(json.dumps(
            {"target": args.target, "trial": trial, "llm": llm.describe()}, indent=2), "utf-8")
        guard = ScopeGuard(Path(target["source"]), set(target["allowed_hosts"]))
        started = time.time()
        with running_target(target):
            findings = run_target(
                llm, Toolbox(guard), Oracle(guard), Memory(run_dir),
                Tracer(run_dir / "trace.jsonl"), target.get("scanner", "auto"),
                base_url=target["base_url"],
            )
        row = {"trial": trial, "confirmed": len(findings), "llm_calls": llm.calls,
               "seconds": round(time.time() - started, 1), **llm.usage,
               "classes": sorted({f.vuln_class for f in findings})}
        summary.append(row)
        (run_dir / "result.json").write_text(json.dumps(row, indent=2), "utf-8")
        print(f"{args.target} [{Path(args.profile).stem}] trial {trial}: {row}")

    truth = {g["class"] for g in target.get("ground_truth", [])}
    if truth:
        hit = [bool(truth & set(r["classes"])) for r in summary]
        print(f"ground-truth classes {sorted(truth)}: found in {sum(hit)}/{len(hit)} trials")
    else:
        fp = [r["confirmed"] for r in summary]
        print(f"negative control: confirmed findings per trial = {fp} (should be all 0)")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="harness")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the agent against one target")
    r.add_argument("--target", required=True)
    r.add_argument("--profile", default="mock", help="name in eval/profiles/ or a yaml path")
    r.add_argument("--trials", type=int, default=1)
    r.add_argument("--targets", default="eval/targets.yaml")
    r.add_argument("--out", default="runs")
    r.set_defaults(func=cmd_run)
    e = sub.add_parser("eval", help="full evaluation (not implemented yet)")
    e.set_defaults(func=lambda a: print("eval: not implemented yet") or 1)
    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
