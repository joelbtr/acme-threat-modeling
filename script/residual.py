"""Residual-risk check (part of MITIGATE).

For the exact 60% plan, re-evaluate every Task-2 threat on the mitigated model:
  eliminated : the evidence element is gone or the host state is no longer reachable
  reduced    : the threat remains but a selected mitigation lowers its likelihood (EDR)
  uncovered  : no selected mitigation touches it
Uncovered threats receive a treatment (reduce / transfer / avoid / accept) from a documented rule table.
"""
import collections
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ag  # noqa: E402
import loader  # noqa: E402
import mitigate  # noqa: E402
import stride  # noqa: E402
from common import CONFIG, INTERNET, out_path, read_json, write_json  # noqa: E402

EOL = ("Windows 7", "Ubuntu 14", "Ubuntu 16", "Ubuntu 18", "Embedded")


def treatment(t, net, still_reachable):
    cat, et, ev = t["stride"], t["element_type"], t["evidence"]
    hosts = t["hosts"].split(",")
    h0 = hosts[0]
    if et == "data flow" and t["element"][:1] == "R" and t["element"][1:3].isdigit():
        return "reduce", "replace the zone-wide rule by host- and port-specific rules backed by a documented business flow"
    if et == "external entity" and cat == "S":
        return "reduce", "enforce multi-factor authentication on the VPN and key-based SFTP for partners; patching alone does not stop stolen credentials"
    if et == "data store" and cat == "D":
        return "reduce", "keep an offline/immutable copy of the backups and test restores; transfer the residual ransomware cost with cyber insurance"
    if cat == "R":
        return "reduce", "extend log shipping to H19:5044 from every zone (or a SIEM) and make logs append-only; the IDS (M18) only detects"
    if cat == "D":
        crit = max(net.hosts[h]["criticality"] for h in hosts if h in net.hosts)
        if crit >= 4:
            return "transfer", "buy DDoS scrubbing / CDN for the shop and VPN, and cover residual downtime with cyber insurance"
        return "accept", "low criticality and cheap to restore; document the acceptance and review yearly"
    if et == "data flow" and cat in ("T", "I") and t["id"] and ("FTP" in ev or "HTTP" in ev or "MYSQL" in ev.upper() or "POSTGRES" in ev.upper()):
        return "reduce", "wrap the flow in TLS (or replace by SFTP/HTTPS); configuration change, no new product"
    if h0 in net.hosts and any(e in net.hosts[h0]["os"] for e in EOL) and still_reachable:
        return "avoid", f"{net.hosts[h0]['os']} is end-of-life: retire or replace {h0} instead of patching around it"
    if cat in ("E", "S", "I", "T") and still_reachable:
        return "reduce", "no catalogue mitigation targets this CVE/credential: extend the catalogue (patch or remove the secret) and budget it"
    return "accept", "no modelled attacker can reach the element after the plan; keep monitoring and re-run the model after changes"


def run(net, plan, catalog):
    threats = read_json(out_path("threats.json"))["threats"]
    params = read_json(os.path.join(CONFIG, "model_params.json"))
    sel = plan["budgets"]["60"]["exact"]["mitigations"]
    new, blocked, edr = mitigate.apply_mitigations(net.raw, sel)
    net2 = loader.Network(new, blocked=blocked)
    g2 = ag.build_attack_graph(net2, catalog, params)
    starts = set()
    for sc in net2.scenarios:
        starts.add((INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"]))
    reached = stride.reachable(g2, starts)
    prio = {h: max({"none": 0, "user": 1, "root": 2}[p] for hh, p in reached if hh == h) for h, _ in reached if h != INTERNET}
    used_rules = set()
    for e in g2.edges:
        if e["src"] in reached:
            for hop in e["chain"]:
                if net2.zone_of(hop[0]) != net2.zone_of(hop[1]):
                    r = net2.rule_for(*hop)
                    if r:
                        used_rules.add(r)
    remaining_trust = set(net2.trusts)
    remaining_cve = {(h, v["cve"]) for h, hd in net2.hosts.items() for v in hd.get("vulnerabilities", [])}
    rows, counts = [], collections.Counter()
    for t in threats:
        status, why = "uncovered", ""
        hosts = [h for h in t["hosts"].split(",") if h]
        ev = t["evidence"]
        cat, et = t["stride"], t["element_type"]
        h0 = t["element"].split()[0].replace("DS-", "") if et in ("process", "data store") else (hosts[0] if hosts else "")
        if et == "data store" and prio.get(h0, 0) == 0:
            status, why = "eliminated", f"{h0} no longer reachable by S1/S2 under the plan"
        elif cat in ("S", "E", "T", "I") and et == "process" and "no-path" not in ev:
            if prio.get(h0, 0) == 0:
                status, why = "eliminated", f"{h0} no longer reachable by S1/S2 under the plan"
            elif edr > 1:
                status, why = "reduced", "EDR lowers exploit success"
        elif et == "data flow" and t["element"].startswith("R") and t["element"][1:3].isdigit():
            if int(t["element"][1:3]) not in used_rules:
                status, why = "eliminated", "rule no longer used by any reachable attack step"
        elif et == "data flow" and t["element"].startswith("T") and t["element"][1:2].isdigit():
            tid = t["element"].split()[0]
            if tid not in remaining_trust:
                status, why = "eliminated", "trust relation removed"
            elif (net2.trusts[tid]["from_host"], "user") not in reached and (net2.trusts[tid]["from_host"], "root") not in reached:
                status, why = "eliminated", "source host no longer reachable"
        if "M04" in sel and "F8" in t["element"] and cat in ("T", "I", "S"):
            status, why = "eliminated", "M04 moves the partner exchange to SFTP"
        if status == "uncovered" and "CVE-2021-44228" in ev:
            status = "uncovered" if prio.get("H19", 0) else "eliminated"
        still = prio.get(h0, 0) > 0
        tr, rat = ("", "")
        if status == "uncovered":
            tr, rat = treatment(t, net, still)
        counts[status] += 1
        rows.append({**{k: t[k] for k in ("id", "rank", "element", "stride", "severity", "security_goals")},
                     "status": status, "why": why, "treatment": tr, "rationale": rat})
    with open(out_path("residual_threats.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    unc = [r for r in rows if r["status"] == "uncovered"]
    by_cat = collections.Counter(r["stride"] for r in unc)
    by_tr = collections.Counter(r["treatment"] for r in unc)
    reach_after = sorted(h for h, v in prio.items() if v)
    covered = {(h, c) for m in sel for h, c in []}
    patch_targets = {(h, c) for m in net.mitigations.values() if m["type"] == "patch" for h, c in m["targets"]}
    uncat = [{"host": h, "cve": v["cve"], "cvss": catalog["cves"][v["cve"]]["class"]["cvss_score"],
              "kev": bool(catalog["cves"][v["cve"]]["kev"]), "still_reachable": bool(prio.get(h, 0))}
             for h, hd in net.hosts.items() for v in hd.get("vulnerabilities", []) if (h, v["cve"]) not in patch_targets]
    write_json(out_path("residual_summary.json"), {
        "uncatalogued_vulnerabilities": uncat,
        "plan": sel, "plan_cost": plan["budgets"]["60"]["exact"]["cost"], "counts": dict(counts),
        "uncovered_by_stride": dict(by_cat), "uncovered_by_treatment": dict(by_tr),
        "hosts_still_compromisable": reach_after,
        "top_uncovered": [r for r in sorted(unc, key=lambda r: -r["severity"])[:12]]})
    return rows


if __name__ == "__main__":
    net = loader.load(sys.argv[1])
    plan = read_json(out_path("mitigation_plan.json"))
    run(net, plan, read_json(out_path("cve_catalog.json")))
    print(read_json(out_path("residual_summary.json"))["counts"])
