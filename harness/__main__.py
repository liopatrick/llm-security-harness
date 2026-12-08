from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from .llm import LLMError
from .loop import FULL, MODES, SCANNER_ONLY
from .runner import aggregate, render_table, run_trial


def load_profile(name_or_path: str) -> dict:
    p = Path(name_or_path)
    if not p.exists():
        p = Path("eval/profiles") / f"{name_or_path}.yaml"
    if not p.exists():
        raise SystemExit(f"profile not found: {name_or_path}")
    return yaml.safe_load(p.read_text("utf-8"))


def load_targets(path: str) -> list[dict]:
    return yaml.safe_load(Path(path).read_text("utf-8"))["targets"]


def cmd_run(args: argparse.Namespace) -> int:
    target = next((t for t in load_targets(args.targets) if t["name"] == args.target), None)
    if target is None:
        print(f"unknown target: {args.target}", file=sys.stderr)
        return 2
    profile, name = load_profile(args.profile), Path(args.profile).stem
    rows = []
    for trial in range(args.trials):
        try:
            row = run_trial(target, name, profile, args.config, trial, Path(args.out))
        except (LLMError, RuntimeError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        rows.append(row)
        print(f"{args.target} [{name}/{args.config}] trial {trial}: {row}")
    print()
    print(render_table(aggregate(rows)))
    failed = [r for r in rows if r["status"] != "ok"]
    if failed:
        print(f"error: {len(failed)} trial(s) had every LLM call fail; see trace.jsonl "
              "(excluded from the table)", file=sys.stderr)
        return 2
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    """profile x target x config x trial. scanner_only needs no LLM, so it runs once per
    target (its result is deterministic) under the profile label `none`."""
    all_targets = load_targets(args.targets)
    wanted = args.target or [t["name"] for t in all_targets]
    unknown = set(wanted) - {t["name"] for t in all_targets}
    if unknown:
        print(f"unknown target(s): {sorted(unknown)}", file=sys.stderr)
        return 2
    targets = [t for t in all_targets if t["name"] in wanted]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    rows: list[dict] = []
    for target in targets:
        if SCANNER_ONLY in args.configs:
            rows.append(run_trial(target, "none", {}, SCANNER_ONLY, 0, out))
        for pname in args.profiles:
            profile = load_profile(pname)
            for config in (c for c in args.configs if c != SCANNER_ONLY):
                for trial in range(args.trials):
                    try:
                        rows.append(run_trial(target, Path(pname).stem, profile, config,
                                              trial, out))
                    except (LLMError, RuntimeError) as e:
                        print(f"skip {target['name']}/{pname}/{config}: {e}", file=sys.stderr)
                        break
    (out / "results.jsonl").write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n", "utf-8")
    failed = [r for r in rows if r.get("status", "ok") != "ok"]
    for r in failed:
        print(f"warning: {r['target']}/{r['profile']}/{r['config']} trial {r['trial']}: every "
              "LLM call failed; excluded from the table", file=sys.stderr)
    table = render_table(aggregate(rows))
    (out / "results.md").write_text(table, "utf-8")
    print(table)
    print(f"wrote {out / 'results.jsonl'} and {out / 'results.md'}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run one configuration against one target")
    r.add_argument("--target", required=True)
    r.add_argument("--profile", default="mock", help="name in eval/profiles/ or a yaml path")
    r.add_argument("--config", default=FULL, choices=MODES)
    r.add_argument("--trials", type=int, default=1)
    r.add_argument("--targets", default="eval/targets.yaml")
    r.add_argument("--out", default="runs")
    r.set_defaults(func=cmd_run)

    e = sub.add_parser("eval", help="run profiles x targets x configurations x trials")
    e.add_argument("--profiles", nargs="+", default=["mock"])
    e.add_argument("--target", nargs="*", help="target names (default: all)")
    e.add_argument("--configs", nargs="+", default=list(MODES), choices=MODES)
    e.add_argument("--trials", type=int, default=1)
    e.add_argument("--targets", default="eval/targets.yaml")
    e.add_argument("--out", default="runs/eval")
    e.set_defaults(func=cmd_eval)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
