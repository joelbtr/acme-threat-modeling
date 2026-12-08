"""Vulnerability model shared by MAPPER and AG.

Methodology ("CVSS rules + text reconciliation"):
  1. take the best CVSS v3.x vector in the CVE record (CNA 3.1 > CISA-ADP 3.1 > CNA 3.0);
     if the record has none, impute a vector from the English description (flagged);
  2. derive the *effective* attack vector from the service port declared in network.json
     (a vulnerable service that listens on a port is network-reachable even when the
     vector says AV:L) and the effective privilege requirement from the wording
     ("unauthenticated" => PR:N);
  3. classify the consequence (rce | lpe | authbypass | remote_privesc | info_disclosure |
     enumeration) from vector impact + CVE/KEV wording; text confirmed by the KEV
     catalogue wins over a conflicting vector;
  4. every override is written to an evidence list so a reviewer can audit it.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import datasources as ds  # noqa: E402

WEIGHTS = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
           "UI": {"N": 0.85, "R": 0.62}}
PR_W = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
MAX_EXPLOITABILITY = 8.22 * 0.85 * 0.77 * 0.85 * 0.85  # 3.887


def parse_vector(vec):
    parts = vec.split("/")
    d = {"version": parts[0].split(":")[1]}
    for p in parts[1:]:
        k, v = p.split(":")
        d[k] = v
    return d


def load_record(cve):
    """Return a flat dict with description, cwe list, vector candidates and metadata."""
    with open(ds.cve_record(cve), encoding="utf-8") as fh:
        d = json.load(fh)
    cna = d["containers"]["cna"]
    adp = d["containers"].get("adp", [])
    text = [x["value"] for x in cna.get("descriptions", []) if x.get("lang", "en").startswith("en")]
    cands = []

    def grab(metrics, src):
        for m in metrics or []:
            for k, v in m.items():
                if k.startswith("cvssV3") and isinstance(v, dict) and v.get("vectorString"):
                    cands.append({"source": src, "version": v["version"], "vector": v["vectorString"],
                                  "score": v.get("baseScore")})
    grab(cna.get("metrics"), "CNA:" + d["cveMetadata"].get("assignerShortName", "?"))
    for a in adp:
        grab(a.get("metrics"), "ADP:" + a["providerMetadata"]["shortName"])
    cwes = []
    for blk in [cna] + adp:
        for pt in blk.get("problemTypes", []) or []:
            for dd in pt.get("descriptions", []):
                if dd.get("cweId") and dd["cweId"] not in [c["id"] for c in cwes]:
                    cwes.append({"id": dd["cweId"], "name": dd.get("description", "")})
    return {"cve": cve, "title": cna.get("title") or "", "description": text[0] if text else "",
            "cwes": cwes, "cvss_candidates": cands,
            "published": d["cveMetadata"].get("datePublished"), "updated": d["cveMetadata"].get("dateUpdated")}


def best_vector(cands):
    order = lambda c: (0 if c["version"] == "3.1" else 1, 0 if c["source"].startswith("CNA") else 1)  # noqa: E731
    return sorted(cands, key=order)[0] if cands else None


def impute_vector(text):
    """Vector imputed from the description for records without CVSS v3 (flagged 'imputed')."""
    t = text.lower()
    av = "N" if re.search(r"remote attacker|remotely|over the network|opens a shell on port", t) else \
        ("L" if "local user" in t else "N")
    ac = "H" if re.search(r"certain environments|repeatedly|race condition", t) else "L"
    pr = "N" if re.search(r"remote attacker|unauthenticated|backdoor|bypass authentication", t) else "L"
    full = re.search(r"execute arbitrary|backdoor|bypass authentication|gain privileges|opens a shell", t)
    c, i, a = ("H", "H", "H") if full else ("L", "N", "N")
    vec = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:N/S:U/C:{c}/I:{i}/A:{a}"
    return {"source": "imputed-from-description", "version": "3.1", "vector": vec, "score": None}


def classify(rec, kev, port):
    """Effective vector, consequence class and success probability for one CVE on a service."""
    ev = []
    chosen = best_vector(rec["cvss_candidates"])
    if chosen is None:
        chosen = impute_vector(rec["description"])
        ev.append("no CVSS v3 in the CVE record: vector imputed from the description (flagged)")
    elif chosen["version"] != "3.1":
        ev.append(f"only CVSS {chosen['version']} available ({chosen['source']})")
    v = parse_vector(chosen["vector"])
    text = " ".join([rec["title"], rec["description"], (kev or {}).get("shortDescription", ""),
                     (kev or {}).get("vulnerabilityName", "")]).lower()

    av_eff = {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}[v["AV"]]
    if v["AV"] == "L" and port > 0:
        av_eff = "network"
        ev.append(f"vector says AV:L but the vulnerable service listens on port {port}: treated as network-reachable")
    if v["AV"] == "N" and port == 0:
        av_eff = "local"
        ev.append("vector says AV:N but the component has no listening port in network.json: treated as local")

    pr_eff = v["PR"]
    if re.search(r"unauthenticated|pre-auth", text) and pr_eff != "N":
        ev.append(f"text states 'unauthenticated': PR {pr_eff} -> N")
        pr_eff = "N"

    c, i, a = v["C"], v["I"], v["A"]
    if "user enumeration" in text:
        cons = "enumeration"
    elif av_eff == "local" and (i == "H" or re.search(r"privilege", text)):
        cons = "lpe"
    elif re.search(r"remote code execution|execute arbitrary (code|commands)|remote command execution|"
                   r"run arbitrary code|opens a shell|code execution", text):
        cons = "rce"
        if i != "H":
            ev.append(f"vector impact is C:{c}/I:{i}/A:{a} but CVE/KEV text confirms code execution: consequence = rce")
    elif "bypass authentication" in text:
        cons = "authbypass"
    elif re.search(r"privilege escalation|elevation of privilege", text) and av_eff == "network":
        cons = "remote_privesc"
        if (c, i) != ("H", "H"):
            ev.append(f"vector impact is C:{c}/I:{i}/A:{a} but text states privilege escalation: consequence = remote_privesc")
    elif c == "H" and i == "H":
        cons = "rce"
        ev.append("vector impact C:H/I:H: modelled as code execution / credential theft giving service-account access")
    else:
        cons = "info_disclosure"

    ui = v["UI"]
    expl = 8.22 * 0.85 * WEIGHTS["AC"][v["AC"]] * PR_W[v["S"]][pr_eff] * WEIGHTS["UI"][ui]  # AV fixed: reach is a graph precondition
    p = round(min(1.0, expl / MAX_EXPLOITABILITY), 3)
    return {"vector": chosen["vector"], "vector_source": chosen["source"], "cvss_score": chosen["score"],
            "av_eff": av_eff, "pr_eff": pr_eff, "consequence": cons, "p": p,
            "system_level": bool(re.search(r"system privileges", text)) or cons in ("lpe", "remote_privesc"),
            "evidence": ev}


def pr_needed(pr_eff):
    """Privilege the attacker must already hold on the SOURCE host (user for PR:L, root for PR:H)."""
    return {"N": "none", "L": "user", "H": "root"}[pr_eff]


def load_kev():
    with open(ds.kev_catalog(), encoding="utf-8") as fh:
        return {v["cveID"]: v for v in json.load(fh)["vulnerabilities"]}
