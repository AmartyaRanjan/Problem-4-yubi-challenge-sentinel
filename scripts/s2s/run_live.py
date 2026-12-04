"""Run the Gemini Live S2S experiment: python scripts/s2s/run_live.py [scenario ...]"""
import asyncio
import json
import sys
from pathlib import Path

from sentinel.voice.s2s.gemini_live import SCENARIOS, run_all

ROOT = Path(__file__).resolve().parents[2]

if __name__ == "__main__":
    names = sys.argv[1:] or list(SCENARIOS)
    out = ROOT / "reports" / "s2s"
    res = asyncio.run(run_all(names, ROOT / "data" / "audio", out))
    (out / "summary.json").write_text(json.dumps(res, indent=2, default=str))
