#!/usr/bin/env python3
"""MAPPER - link every vulnerability and weakness to attack libraries.

Strict chain      : CVE -> CWE (CVE record: CNA + CISA-ADP) -> CAPEC (CAPEC STIX 'cwe' refs)
                    -> ATT&CK technique (CAPEC STIX 'ATTACK' refs) -> tactic (ATT&CK kill chain phase)
Alternative chain : CVE -> exploitation class (vulnmodel) -> ATT&CK technique -> tactic
Non-CVE weaknesses (misconfigurations, trust relations) use the same two chains starting from an
analyst-assigned CWE (config/weakness_map.json).

Unmapped entries are never dropped: they stay in the table with an explicit reason.

Usage:  python script/mapper.py data/network.modified.json
"""
import argparse
import collections
import csv
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import datasources as ds  # noqa: E402
import loader  # noqa: E402
import vulnmodel as vm  # noqa: E402
from common import CONFIG, INTERNET, out_path, read_json, write_json  # noqa: E402

GENERIC_THRESHOLD = 15  # a CWE linked to more CAPEC entries than this has no discriminating power
ZONE_ORDER = ["dmz", "corp-lan", "server-lan", "db-zone", "dev-lan", "mgmt"]


def load_attack():
    raw = read_json(ds.attack_bundle())
    objs = raw["objects"]
    byid = {o["id"]: o for o in objs}
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    tactics = [(byid[r]["x_mitre_shortname"], byid[r]["name"]) for r in matrix["tactic_refs"]]
    techs = {}
    for o in objs:
        if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            tid = next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
            techs[tid] = {"id": tid, "name": o["name"],
                          "tactics": [k["phase_name"] for k in o.get("kill_chain_phases", [])]}
    version = next(o["x_mitre_version"] for o in objs if o["type"] == "x-mitre-collection")
    return {"version": version, "tactics": tactics, "techniques": techs}


def load_capec():
    raw = read_json(ds.capec_bundle())
    caps, cwe_to = {}, collections.defaultdict(list)
    ver = None
    for o in raw["objects"]:
        ver = ver or o.get("x_capec_version")
        if o["type"] != "attack-pattern":
            continue
        refs = o["external_references"]
        cid = refs[0]["external_id"]
        cwes = [r["external_id"] for r in refs if r["source_name"] == "cwe"]
        caps[cid] = {"id": cid, "name": o["name"], "cwes": cwes, "likelihood": o.get("x_capec_likelihood_of_attack"),
                     "attack": [r["external_id"] for r in refs if r["source_name"] == "ATTACK"]}
        for c in cwes:
            cwe_to[c].append(cid)
    return {"version": ver, "capec": caps, "cwe_to_capec": dict(cwe_to)}


def stride_tags(tid, tactics, rule):
    base = tid.split(".")[0]
    if tid in rule["technique_override"]:
        return rule["technique_override"][tid], f"technique override for {tid}"
    if base in rule["technique_override"]:
        return rule["technique_override"][base], f"technique override inherited from {base}"
    tags = []
    for t in tactics:
        for s in rule["tactic"].get(t, []):
            if s not in tags:
                tags.append(s)
    return tags, "tactic rule: " + ", ".join(tactics)


def strict_chain(cwe_ids, capec, attack):
    """Return (rows, status, reason). rows = (cwe, capec, technique)."""
    if not cwe_ids:
        return [], "UNMAPPED", "NO_CWE: the CVE record carries no CWE, so the first hop is empty"
    rows, notes = [], []
    seen_capec = False
    for cwe in cwe_ids:
        caps = capec["cwe_to_capec"].get(cwe, [])
        if len(caps) > GENERIC_THRESHOLD:
            notes.append(f"{cwe} skipped: generic class-level weakness ({len(caps)} CAPEC entries)")
            continue
        if not caps:
            notes.append(f"{cwe} has no CAPEC entry in the pinned CAPEC data")
            continue
        seen_capec = True
        for c in caps:
            for t in capec["capec"][c]["attack"]:
                if t in attack["techniques"]:
                    rows.append((cwe, c, t))
                else:
                    notes.append(f"{c}->{t} dropped: technique revoked/deprecated in ATT&CK {attack['version']}")
    if rows:
        return rows, "MAPPED", "; ".join(notes)
    if seen_capec:
        notes.append("CAPEC entries found but none carries an ATT&CK cross-reference")
    return [], "UNMAPPED", "; ".join(notes) or "no path"


def alt_techniques(cons, public, text, rules):
    key = {"rce": "rce_public" if public else "rce_internal"}.get(cons, cons)
    ids = list(rules.get(key, []))
    if cons == "info_disclosure" and public:
        ids += rules["info_disclosure_public"]
    if "backdoor" in text.lower():
        ids += rules["backdoor_extra"]
    return ids, key


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(net_path):
    net = loader.load(net_path)
    attack, capec, kev = load_attack(), load_capec(), vm.load_kev()
    rules_alt = read_json(os.path.join(CONFIG, "attack_alt_rules.json"))
    stride_rule = read_json(os.path.join(CONFIG, "stride_tactic_map.json"))
    wmap = read_json(os.path.join(CONFIG, "weakness_map.json"))
    for key, v in rules_alt.items():
        for t in (v if isinstance(v, list) else []):
            if t not in attack["techniques"]:
                raise SystemExit(f"config error: technique {t} (rule {key}) not in ATT&CK {attack['version']}")

    inst = collections.defaultdict(list)
    for hid in net.host_ids():
        for v in net.hosts[hid].get("vulnerabilities", []):
            svc = next(s for s in net.hosts[hid]["services"] if s["name"] == v["service"])
            public = bool(net.chains(INTERNET, hid, svc["port"])) if svc["port"] > 0 else False
            inst[v["cve"]].append({"host": hid, "zone": net.hosts[hid]["zone"], "service": v["service"],
                                   "port": svc["port"], "public": public})

    def tech_rec(tid):
        t = attack["techniques"][tid]
        tags, why = stride_tags(tid, t["tactics"], stride_rule)
        return {"id": tid, "name": t["name"], "tactics": t["tactics"], "stride": tags, "stride_rule": why}

    catalog, rows = {}, []
    for cve in sorted(inst):
        rec = vm.load_record(cve)
        k = kev.get(cve)
        cl = vm.classify(rec, k, inst[cve][0]["port"])
        cwe_ids = [c["id"] for c in rec["cwes"]]
        srows, status, reason = strict_chain(cwe_ids, capec, attack)
        text = " ".join([rec["description"], (k or {}).get("shortDescription", "")])
        public_any = any(i["public"] for i in inst[cve])
        alt_ids, alt_key = alt_techniques(cl["consequence"], public_any, text, rules_alt)
        entry = {"cve": cve, **{f: rec[f] for f in ("title", "description", "published", "updated", "cwes")},
                 "cvss_candidates": rec["cvss_candidates"], "class": cl,
                 "kev": None if not k else {"added": k["dateAdded"], "ransomware": k["knownRansomwareCampaignUse"],
                                            "name": k["vulnerabilityName"]},
                 "instances": inst[cve], "strict_status": status, "strict_reason": reason,
                 "strict": [{"cwe": c, "capec": p, "technique": tech_rec(t)} for c, p, t in srows],
                 "alt_rule": alt_key, "alt": [tech_rec(t) for t in alt_ids]}
        catalog[cve] = entry
        hosts = ",".join(i["host"] for i in inst[cve])
        for c, p, t in srows:
            tr = tech_rec(t)
            rows.append([cve, hosts, "CVE", "STRICT", c, p, capec["capec"][p]["name"], t, tr["name"],
                         "|".join(tr["tactics"]), "".join(tr["stride"]), "mapped"])
        for t in alt_ids:
            tr = tech_rec(t)
            rows.append([cve, hosts, "CVE", "ALT:" + alt_key, ";".join(cwe_ids), "", "", t, tr["name"],
                         "|".join(tr["tactics"]), "".join(tr["stride"]), "mapped"])
        if not srows:
            rows.append([cve, hosts, "CVE", "STRICT", ";".join(cwe_ids), "", "", "", "", "", "",
                         "UNMAPPED: " + reason])

    # non-CVE weaknesses
    weak = {}
    items = [(m["id"], "MC", m["description"], "MC1" if m["id"] == "MC1" else "MC2", h)
             for h in net.hosts.values() for m in h.get("misconfigurations", [])]
    for wid, kind, desc, key, h in items:
        weak[wid] = _weak_entry(wid, kind, wmap[key], h["id"], h["zone"], capec, attack, tech_rec, rows)
    for tid, t in net.trusts.items():
        weak[tid] = _weak_entry(tid, "TRUST", wmap[t["type"]], t["from_host"], net.hosts[t["from_host"]]["zone"],
                                capec, attack, tech_rec, rows)

    # summary
    n = len(catalog)
    strict_ok = [c for c, e in catalog.items() if e["strict"]]
    any_ok = [c for c, e in catalog.items() if e["strict"] or e["alt"]]
    unmapped = {c: e["strict_reason"] for c, e in catalog.items() if not e["strict"]}
    reasons = collections.Counter(r.split(":")[0].split(" skipped")[0][:9] for r in unmapped.values())
    summary = {
        "versions": {"attack": attack["version"], "capec": capec["version"],
                     "kev_catalog": read_json(ds.kev_catalog())["catalogVersion"],
                     "files": {k: {"commit": v["commit"], "sha256": v["sha256"]}
                               for k, v in read_json(os.path.join(ds.CACHE, "manifest.json")).items()
                               if not k.startswith("CVE-")},
                     "cve_records": "CVE List V5, commit " + ds.PINS["cvelistV5"]["sha"]},
        "cves": n, "strict_mapped": len(strict_ok), "strict_pct": round(100 * len(strict_ok) / n, 1),
        "any_mapped": len(any_ok), "any_pct": round(100 * len(any_ok) / n, 1),
        "with_cwe": sum(1 for e in catalog.values() if e["cwes"]),
        "with_capec": sum(1 for e in catalog.values() if any(
            capec["cwe_to_capec"].get(c["id"]) and len(capec["cwe_to_capec"][c["id"]]) <= GENERIC_THRESHOLD
            for c in e["cwes"])),
        "unmapped_strict": unmapped,
        "kev_listed": sum(1 for e in catalog.values() if e["kev"]),
        "vector_source": dict(collections.Counter(e["class"]["vector_source"].split(":")[0] for e in catalog.values())),
        "overrides": {c: e["class"]["evidence"] for c, e in catalog.items() if e["class"]["evidence"]},
        "non_cve": {k: {"cwe": w["cwe"], "capec": [x["capec"] for x in w["strict"]],
                        "strict_techniques": sorted({x["technique"]["id"] for x in w["strict"]}),
                        "direct_techniques": [t["id"] for t in w["alt"]]} for k, w in weak.items()},
    }
    # heatmap zone x tactic: two panels (alternative chain = reliable, strict CAPEC chain = sparse/noisy)
    tactic_names = attack["tactics"]
    counts = {z: collections.Counter() for z in ZONE_ORDER}
    counts_strict = {z: collections.Counter() for z in ZONE_ORDER}
    for c, e in catalog.items():
        for i in e["instances"]:
            for t in e["alt"]:
                for tac in t["tactics"]:
                    counts[i["zone"]][tac] += 1
            for t in {x["technique"]["id"]: x["technique"] for x in e["strict"]}.values():
                for tac in t["tactics"]:
                    counts_strict[i["zone"]][tac] += 1
    for w in weak.values():
        for t in w["alt"]:
            for tac in t["tactics"]:
                counts[w["zone"]][tac] += 1
        for t in {x["technique"]["id"]: x["technique"] for x in w["strict"]}.values():
            for tac in t["tactics"]:
                counts_strict[w["zone"]][tac] += 1
    summary["heatmap"] = {z: dict(counts[z]) for z in ZONE_ORDER}
    summary["heatmap_strict"] = {z: dict(counts_strict[z]) for z in ZONE_ORDER}
    write_json(out_path("cve_catalog.json"), {"cves": catalog, "weaknesses": weak,
                                              "attack_tactics": tactic_names, "summary": summary})
    write_json(out_path("mapping_summary.json"), summary)
    with open(out_path("mapping_table.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["source_id", "hosts", "source_kind", "chain", "cwe", "capec", "capec_name", "technique",
                    "technique_name", "tactics", "stride", "status"])
        w.writerows(rows)
    render_heatmap(counts, counts_strict, tactic_names, attack["version"])
    return catalog, weak, summary


def _weak_entry(wid, kind, spec, host, zone, capec, attack, tech_rec, rows):
    srows, status, reason = strict_chain([spec["cwe"]], capec, attack)
    seen = set()
    strict = []
    for c, p, t in srows:
        if (p, t) not in seen:
            seen.add((p, t))
            strict.append({"cwe": c, "capec": p, "technique": tech_rec(t)})
    alt = [tech_rec(t) for t in spec["attack_direct"] if t in attack["techniques"]]
    for s in strict:
        rows.append([wid, host, kind, "STRICT", s["cwe"], s["capec"], capec["capec"][s["capec"]]["name"],
                     s["technique"]["id"], s["technique"]["name"], "|".join(s["technique"]["tactics"]),
                     "".join(s["technique"]["stride"]), "mapped"])
    for t in alt:
        rows.append([wid, host, kind, "ALT:direct", spec["cwe"], "", "", t["id"], t["name"],
                     "|".join(t["tactics"]), "".join(t["stride"]), "mapped"])
    if not strict:
        rows.append([wid, host, kind, "STRICT", spec["cwe"], "", "", "", "", "", "", "UNMAPPED: " + reason])
    cp = spec.get("capec_for_p")
    return {"id": wid, "kind": kind, "label": spec["label"], "host": host, "zone": zone, "cwe": spec["cwe"],
            "capec_for_p": cp, "capec_likelihood": capec["capec"][cp]["likelihood"] if cp else None,
            "cwe_reason": spec["cwe_reason"], "strict": strict, "alt": alt, "strict_status": status}


def render_heatmap(counts, counts_strict, tactics, version):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    cols = [t for t, _ in tactics]
    labels = [n for _, n in tactics]
    panels = [("Alternative chain (exploitation class / direct weakness techniques): reliable", counts, "YlOrRd"),
              ("Strict chain CVE>CWE>CAPEC>ATT&CK: sparse, semantically weak", counts_strict, "Blues")]
    with open(out_path("attack_heatmap.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        for title, cnt, _ in panels:
            w.writerow([title])
            w.writerow(["zone"] + cols)
            tot = [0] * len(cols)
            for z in ZONE_ORDER:
                row = [cnt[z].get(t, 0) for t in cols]
                tot = [a + b for a, b in zip(tot, row)]
                w.writerow([z] + row)
            w.writerow(["TOTAL"] + tot)
            w.writerow([])
    fig, axes = plt.subplots(2, 1, figsize=(13, 8.6))
    for ax, (title, cnt, cmap) in zip(axes, panels):
        data = np.array([[cnt[z].get(t, 0) for t in cols] for z in ZONE_ORDER])
        full = np.vstack([data, data.sum(axis=0)])
        im = ax.imshow(full, cmap=cmap, aspect="auto", vmin=0, vmax=max(1, full.max()))
        ax.set_xticks(range(len(cols)), labels=labels, rotation=35, ha="right", fontsize=8)
        ax.set_yticks(range(len(full)), labels=ZONE_ORDER + ["TOTAL"], fontsize=8)
        for i in range(full.shape[0]):
            for j in range(full.shape[1]):
                if full[i, j]:
                    ax.text(j, i, int(full[i, j]), ha="center", va="center", fontsize=8,
                            color="white" if full[i, j] > full.max() * 0.6 else "black")
        ax.set_title(f"ATT&CK Enterprise v{version} - {title}", fontsize=9)
        fig.colorbar(im, ax=ax, shrink=0.8)
    fig.tight_layout()
    fig.savefig(out_path("attack_heatmap.png"), dpi=140)
    plt.close(fig)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network")
    a = ap.parse_args()
    cat, weak, s = run(a.network)
    print(f"ATT&CK {s['versions']['attack']} | CAPEC {s['versions']['capec']} | KEV {s['versions']['kev_catalog']}")
    print(f"CVEs: {s['cves']} | strict chain mapped: {s['strict_mapped']} ({s['strict_pct']}%) | "
          f"strict+alternative: {s['any_mapped']} ({s['any_pct']}%)")
    for c, r in s["unmapped_strict"].items():
        print(f"  unmapped (strict) {c}: {r}")
