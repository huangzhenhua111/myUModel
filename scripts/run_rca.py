#!/usr/bin/env python3
"""Run one Main Agent RCA investigation through the stdio MCP boundary."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from umodel.main_agent import MainAgent  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--incident-id", required=True)
    parser.add_argument("--max-calls", type=int, default=12)
    parser.add_argument("--max-rounds", type=int, default=16)
    return parser.parse_args()


async def run() -> None:
    args = parse_args()
    agent = MainAgent(
        PROJECT_ROOT,
        max_calls=args.max_calls,
        max_rounds=args.max_rounds,
    )
    result = await agent.run(args.incident_id)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(run())
