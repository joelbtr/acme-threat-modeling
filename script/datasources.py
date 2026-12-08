"""Pinned external data sources used by MAPPER and AG.

Every file is downloaded from raw.githubusercontent.com at an exact commit SHA
(or a versioned file name for ATT&CK), cached under data/cache/ and recorded in
data/cache/manifest.json together with its SHA-256, so a run is reproducible and
auditable.  NVD is not used because its API is not reachable from every
environment; the CVE List V5 (CNA + CISA-ADP containers) is the CVE source.
"""
import hashlib
import json
import os
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "data", "cache")

PINS = {
    "cvelistV5": {"repo": "CVEProject/cvelistV5",
                  "sha": "7fb56d0f3ab370b54e627014b537f5fef7ac4588"},
    "mitre-cti": {"repo": "mitre/cti",
                  "sha": "e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07"},
    "attack-stix-data": {"repo": "mitre-attack/attack-stix-data",
                         "sha": "a8db2f52eb933c9c99060c123e088b3326d3a607"},
    "kev-data": {"repo": "cisagov/kev-data",
                 "sha": "2b7b13557a4f585212ef3c4725cd2d8f7281d61a"},
}


def raw_url(pin, path):
    p = PINS[pin]
    return f"https://raw.githubusercontent.com/{p['repo']}/{p['sha']}/{path}"


def cve_path(cve):
    _, year, num = cve.split("-")
    return f"cves/{year}/{int(num) // 1000}xxx/{cve}.json"


def _manifest():
    path = os.path.join(CACHE, "manifest.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def _save_manifest(m):
    os.makedirs(CACHE, exist_ok=True)
    with open(os.path.join(CACHE, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=1, sort_keys=True)


def fetch(name, pin, path, retries=3):
    """Return local path of a pinned file, downloading it if not cached."""
    os.makedirs(CACHE, exist_ok=True)
    local = os.path.join(CACHE, name)
    if os.path.exists(local):
        return local
    url = raw_url(pin, path)
    last = None
    for _ in range(retries):
        try:
            data = urllib.request.urlopen(url, timeout=120).read()
            with open(local, "wb") as fh:
                fh.write(data)
            m = _manifest()
            m[name] = {"url": url, "pin": pin, "commit": PINS[pin]["sha"],
                       "sha256": hashlib.sha256(data).hexdigest(),
                       "bytes": len(data),
                       "retrieved_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            _save_manifest(m)
            return local
        except Exception as exc:  # network errors are reported with the URL
            last = exc
            time.sleep(2)
    raise RuntimeError(f"cannot download {url}: {last}. "
                       f"Place the file manually at {local} (see README).")


def attack_bundle():
    return fetch("enterprise-attack-20.1.json", "attack-stix-data",
                 "enterprise-attack/enterprise-attack-20.1.json")


def capec_bundle():
    return fetch("stix-capec.json", "mitre-cti", "capec/2.1/stix-capec.json")


def kev_catalog():
    return fetch("known_exploited_vulnerabilities.json", "kev-data",
                 "known_exploited_vulnerabilities.json")


def cve_record(cve):
    return fetch(f"{cve}.json", "cvelistV5", cve_path(cve))


if __name__ == "__main__":
    for fn in (attack_bundle, capec_bundle, kev_catalog):
        print(fn.__name__, fn())
