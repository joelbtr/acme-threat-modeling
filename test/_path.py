import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "script"))
NET = os.path.join(ROOT, "data", "network.modified.json")
RAW = os.path.join(ROOT, "data", "network.json")
