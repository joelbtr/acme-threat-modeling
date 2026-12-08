"""Small shared helpers (paths, JSON IO, privilege ordering)."""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
OUT = os.path.join(ROOT, "output")
CONFIG = os.path.join(ROOT, "config")

PRIV_ORDER = {"none": 0, "user": 1, "root": 2}
INTERNET = "INTERNET"


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, ensure_ascii=False)


def out_path(name):
    os.makedirs(OUT, exist_ok=True)
    return os.path.join(OUT, name)


def priv_ge(have, need):
    return PRIV_ORDER[have] >= PRIV_ORDER[need]
