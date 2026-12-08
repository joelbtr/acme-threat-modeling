#!/usr/bin/env python3
"""Run the whole pipeline: LOADER -> MAPPER -> AG -> STRIDE -> MITIGATE (+ sensitivity).

  python script/run_all.py                # uses data/network.json and the assumptions in config/
  python script/run_all.py --skip-sensitivity
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def step(*args):
    print("\n$ python", " ".join(args), flush=True)
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-sensitivity", action="store_true")
    a = ap.parse_args()
    modified = os.path.join("data", "network.modified.json")
    step("script/loader.py", os.path.join("data", "network.json"), "--apply-assumptions")
    step("script/mapper.py", modified)
    step("script/ag.py", modified)
    step("script/stride.py", modified)
    step("script/mitigate.py", modified)
    if not a.skip_sensitivity:
        step("script/mitigate.py", modified, "--sensitivity")
