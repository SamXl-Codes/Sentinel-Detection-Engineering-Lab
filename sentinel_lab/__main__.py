"""Run: python -m sentinel_lab replay --events data/synthetic_events.jsonl"""
import argparse
import json
from pathlib import Path
from .engine import load_events, summary


def main() -> int:
    p = argparse.ArgumentParser(description="Offline Microsoft Sentinel detection replay")
    p.add_argument("command", choices=["replay"])
    p.add_argument("--events", default="data/synthetic_events.jsonl")
    p.add_argument("--output", help="Write findings JSON to path")
    args = p.parse_args()
    result = json.dumps(summary(load_events(args.events)), indent=2)
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(result + "\n", encoding="utf-8")
        print(f"Wrote {path}")
    else:
        print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
