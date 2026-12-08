#!/usr/bin/env python3
"""STRIDE - enumerate threats per DFD element, keeping only those that can occur.

Element types and applicable categories (classic STRIDE-per-element):
  external entity : S R          process : S T R I D E
  data store      : T R I D      data flow : T I D (trust relations: S/I as credential flows)
A rule fires only when its precondition holds in THIS network (evidence + feasibility basis are
recorded).  Candidates that cannot occur are written to output/excluded_threats.csv with the reason.
Feasibility of a host-level threat comes from the attack graph (is the host state reachable by S1/S2?).

Usage: python script/stride.py data/network.modified.json
"""
import argparse
import collections
import csv
import heapq
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ag  # noqa: E402
import dfd  # noqa: E402
import loader  # noqa: E402
from common import CONFIG, INTERNET, out_path, read_json, write_json  # noqa: E402

PROP = {"S": "Authenticity", "T": "Integrity", "R": "Non-repudiation", "I": "Confidentiality",
        "D": "Availability", "E": "Authorization"}
NAME = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
        "D": "Denial of service", "E": "Elevation of privilege"}


def reachable(g, starts):
    seen, stack = set(starts), list(starts)
    while stack:
        s = stack.pop()
        for e in g.adj.get(s, []):
            if e["dst"] not in seen:
                seen.add(e["dst"])
                stack.append(e["dst"])
    return seen


def host_risk(net, g, params, starts):
    """Best (min-MTAO) path per state, then risk = crit/5*10 * prod(p) * (1-exp(-W/MTAO))."""
    best, heap = {}, []
    for s in starts:
        heapq.heappush(heap, (0.0, 1.0, s))
    while heap:
        t, p, s = heapq.heappop(heap)
        if s in best:
            continue
        best[s] = (t, p)
        for e in g.adj.get(s, []):
            if e["dst"] not in best:
                heapq.heappush(heap, (t + e["t"], p * e["p"], e["dst"]))
    out = {}
    for (h, priv), (t, p) in best.items():
        if h == INTERNET or t == 0:
            continue
        r = params["impact_scale"] * net.hosts[h]["criticality"] / 5 * p * (1 - math.exp(-params["window_days"] / t))
        out[h] = max(out.get(h, 0.0), round(r, 3))
    return out


def run(net_path):
    net = loader.load(net_path)
    params = read_json(os.path.join(CONFIG, "model_params.json"))
    catalog = read_json(out_path("cve_catalog.json"))
    sgs = read_json(os.path.join(CONFIG, "security_goals.json"))
    sg_of = collections.defaultdict(list)
    for sg in sgs:
        for h in sg["hosts"]:
            sg_of[h].append(sg["id"])
    g = ag.build_attack_graph(net, catalog, params)
    starts = set()
    for sc in net.scenarios:
        starts.add((INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"]))
    reached = reachable(g, starts)
    best_priv = {}
    for h, p in reached:
        if h != INTERNET:
            best_priv[h] = max(best_priv.get(h, 0), {"none": 0, "user": 1, "root": 2}[p])
    hrisk = host_risk(net, g, params, starts)
    used_edges = [e for e in g.edges if e["src"] in reached]
    d = dfd.build_dfd(net)

    threats, excluded = [], []
    counter = collections.Counter()

    def sg_list(hosts):
        out = []
        for h in hosts:
            for s in sg_of.get(h, []):
                if s not in out:
                    out.append(s)
        return ",".join(out) or "SG8"

    def add(el, el_type, cat, desc, boundary, evidence, basis, hosts, severity, atoms=()):
        counter[cat] += 1
        threats.append({"id": f"TH-{len(threats) + 1:03d}", "element": el, "element_type": el_type,
                        "stride": cat, "category": NAME[cat], "violated_property": PROP[cat], "description": desc,
                        "trust_boundary_crossed": boundary, "evidence": ";".join(evidence), "feasibility_basis": basis,
                        "security_goals": sg_list(hosts), "severity": round(severity, 2),
                        "hosts": ",".join(hosts)})

    def exclude(el, cat, reason, evidence=""):
        excluded.append({"element": el, "stride": cat, "evidence": evidence, "reason": reason})

    def boundaries_to(h):
        zs = set()
        for s in [INTERNET] + net.host_ids():
            if s != h and net.exposes(s, h):
                z = net.zone_of(s)
                if z != net.hosts[h]["zone"]:
                    zs.add(z)
        return ",".join(f"{z}->{net.hosts[h]['zone']}" for z in sorted(zs)) or "(none)"

    def sev_host(h, floor=0.0):
        return max(hrisk.get(h, 0.0), floor)

    cv = catalog["cves"]
    # ------------------------------------------------------------- external entities
    for e in d["external"]:
        name = e["id"]
        flows = [f for f in d["flows"] if f["kind"] == "documented" and (f["src"] == name or f["dst"] == name)]
        for f in flows:
            tgt = f["dst"] if f["src"] == name else f["src"]
            if f["src"] != name:
                continue
            crit = net.hosts[tgt]["criticality"]
            if f["protocol"].upper() in dfd.ENCRYPTED and name in ("ext-employee",):
                add(name, "external entity", "S",
                    f"An attacker impersonates a remote employee to the VPN gateway {tgt} using stolen or sprayed credentials "
                    f"({f['id']} {f['protocol']}); the gateway is exposed on the Internet and runs a vulnerable Pulse Secure.",
                    "internet->dmz", [f["id"], f"{tgt}:CVE-2019-11510"], "VPN login exposed to the Internet; session/credential theft CVE present",
                    [tgt], sev_host(tgt))
            if not f["encrypted"]:
                add(name, "external entity", "S",
                    f"{name[4:].capitalize()} credentials travel in clear text over {f['protocol']} ({f['id']}) to {tgt}; "
                    f"anyone on the path can capture and replay them and impersonate the partner.",
                    "internet->dmz", [f["id"], f"{tgt}:{f['protocol']}"], "cleartext protocol crossing the Internet boundary",
                    [tgt], crit * 2 * 0.6)
            add(name, "external entity", "R",
                f"{name[4:].capitalize()} can deny having sent '{f['data']}' via {f['id']}: {tgt} is not in the central "
                f"log collection path (no rule to H19:5044 from {net.hosts[tgt]['zone']}), so there is no trustworthy audit trail.",
                "internet->" + net.hosts[tgt]["zone"], [f["id"], f"no-log-path:{tgt}"],
                "firewall has no flow from the DMZ to the log server", [tgt], crit * 2 * 0.4)
    # ------------------------------------------------------------- processes
    logable = {h for h in net.host_ids() if net.chains(h, "H19", 5044)}
    for p in d["processes"]:
        h = p["id"]
        el = f"{h} {p['name']}"
        crit = net.hosts[h]["criticality"]
        bnd = boundaries_to(h)
        comp = best_priv.get(h, 0) > 0
        used_in = [e for e in used_edges if e["target"] == h]
        vul_here = [v for v in net.hosts[h].get("vulnerabilities", [])]
        # spoofing / elevation / information disclosure from reachable attack edges
        by_atom = {}
        for e in used_in:
            by_atom.setdefault(tuple(e["atoms"][0]), e)
        for atom, e in by_atom.items():
            kind = e["kind"]
            ev = atom_label(atom)
            if kind == "trust":
                t = net.trusts[atom[2]]
                add(el, "process", "S",
                    f"{h} accepts the {t['type']} stored on {t['from_host']} (trust {atom[2]}): whoever holds user access on "
                    f"{t['from_host']} authenticates to {h} as {t['grants']} without any further factor.",
                    f"{net.hosts[t['from_host']]['zone']}->{net.hosts[h]['zone']}", [atom[2]],
                    f"source state ({t['from_host']}) is reachable in the attack graph", [h, t["from_host"]], sev_host(h))
            elif kind == "misconfig":
                add(el, "process", "S",
                    f"{atom[2]} on {h}: {net.hosts[h]['misconfigurations'][0]['description']}. Any host that can reach port "
                    f"{e['port']} can log in as {net.hosts[h]['misconfigurations'][0]['grants']}.",
                    bnd, [atom[2], f"flow:{e['port']}"], "service reachable from an attacker-controlled state", [h], sev_host(h))
            else:
                cl = cv[atom[2]]["class"]
                if cl["consequence"] in ("rce", "remote_privesc", "authbypass"):
                    add(el, "process", "E",
                        f"{atom[2]} lets an attacker on the network obtain {'administrative' if e['dst'][1] == 'root' else 'user'} "
                        f"code execution on {h} through port {e['port']} ({cl['consequence']}; KEV-listed: {bool(cv[atom[2]]['kev'])}).",
                        bnd, [atom[2]], "network path and no authentication barrier in the attack graph", [h], sev_host(h))
                elif cl["consequence"] == "lpe":
                    add(el, "process", "E",
                        f"{atom[2]} lets any local user on {h} become root (local privilege escalation).",
                        "(local, no boundary)", [atom[2]], "user state on this host is reachable", [h], sev_host(h))
        for v in vul_here:
            c = cv[v["cve"]]["class"]["consequence"]
            if c in ("info_disclosure", "enumeration"):
                port = next(s["port"] for s in net.hosts[h]["services"] if s["name"] == v["service"])
                if any(net.chains(s, h, port) for s in [INTERNET] + net.host_ids() if s != h):
                    add(el, "process", "I",
                        f"{v['cve']} on {h} exposes {'configuration and credential files' if c == 'info_disclosure' else 'valid account names'} "
                        f"to any host that can reach port {port}; this feeds credential attacks against the same or other hosts.",
                        bnd, [v["cve"]], "service reachable; no privilege required", [h], sev_host(h, crit * 0.8))
        # tampering for integrity-critical hosts that are compromisable
        if comp and any(sg in ("SG2", "SG4", "SG6") for sg in sg_of.get(h, [])) and crit >= 3:
            add(el, "process", "T",
                f"Because {h} can be compromised, an attacker can modify what it serves or stores "
                f"({', '.join(net.hosts[h].get('data_assets', [])) or 'configuration'}), which other systems then trust.",
                bnd, [f"reachable:{h}"], "host state reachable in the attack graph", [h], sev_host(h))
        elif not comp and vul_here:
            exclude(el, "E/T", "host state is not reachable from S1 or S2 in the attack graph (no inbound path or credential)",
                    ";".join(v["cve"] for v in vul_here))
        # repudiation: no log path
        if h not in logable and h != "H19":
            add(el, "process", "R",
                f"Actions performed on {h} cannot be reconstructed centrally: the firewall allows log shipping to H19:5044 only "
                f"from server-lan, so events from {net.hosts[h]['zone']} stay on the host and an intruder can erase them.",
                f"{net.hosts[h]['zone']}->server-lan (missing)", [f"no-path:{h}->H19:5044"],
                "no firewall rule from this zone to the log server", [h, "H19"], crit * 2 * 0.35)
        # denial of service
        exposed_inet = [s["port"] for s in net.hosts[h]["services"] if s["port"] > 0 and net.chains(INTERNET, h, s["port"])]
        if exposed_inet:
            add(el, "process", "D",
                f"{h} listens on Internet-reachable ports {exposed_inet}; request floods or exploit crashes make "
                f"{p['role'].lower()} unavailable.", f"internet->{net.hosts[h]['zone']}", [f"inet-ports:{exposed_inet}"],
                "directly reachable from the Internet", [h], crit * 2 * 0.5)
    # ------------------------------------------------------------- data stores
    for s in d["stores"]:
        h = s["host"]
        crit = s["crit"]
        priv = best_priv.get(h, 0)
        el = f"{s['id']} ({', '.join(s['assets'])})"
        bnd = boundaries_to(h)
        if priv:
            level = "root" if priv == 2 else "user"
            add(el, "data store", "I",
                f"An attacker with {level} access on {h} can read {', '.join(s['assets'])}.", bnd, [f"reachable:{h}:{level}"],
                "host state reachable in the attack graph", [h], sev_host(h))
            add(el, "data store", "T",
                f"An attacker with {level} access on {h} can alter or plant records in {', '.join(s['assets'])}.", bnd,
                [f"reachable:{h}:{level}"], "host state reachable in the attack graph", [h], sev_host(h) * 0.9)
            if crit >= 4 or "db-backups" in s["assets"]:
                add(el, "data store", "D",
                    f"{h} holds {', '.join(s['assets'])}; destructive or ransomware activity after compromise makes them unavailable"
                    f"{' (backups are on the same network as production)' if 'db-backups' in s['assets'] else ''}.",
                    bnd, [f"reachable:{h}"], "host state reachable; criticality >= 4", [h], sev_host(h) * 0.8)
            if "audit-logs" in s["assets"]:
                add(el, "data store", "R",
                    f"Log4Shell on H19 allows code execution on the log server, so logs of all server-lan activity can be deleted or forged.",
                    bnd, ["CVE-2021-44228@H19"], "H19 state reachable from server-lan footholds", [h], sev_host(h))
        else:
            exclude(el, "I/T/D", "host state not reachable from S1 or S2 in the attack graph",
                    ",".join(s["assets"]))
    # ------------------------------------------------------------- data flows (documented)
    for f in d["flows"]:
        if f["kind"] != "documented":
            continue
        hs = [x for x in (f["src"], f["dst"]) if x in net.hosts]
        crit = max([net.hosts[x]["criticality"] for x in hs] or [1])
        bnd = f"{f['src_zone']}->{f['dst_zone']}"
        crossing = f["src_zone"] != f["dst_zone"]
        zones = {f["src_zone"], f["dst_zone"]}
        foothold = [h2 for h2 in net.host_ids() if net.hosts[h2]["zone"] in zones and best_priv.get(h2, 0) > 0]
        on_path = "internet" in zones or bool(foothold)
        if not f["encrypted"] and crossing and on_path:
            basis = ("the flow traverses the Internet" if "internet" in zones else
                     f"attacker-reachable hosts in the endpoint zones ({','.join(foothold[:4])}) can sniff/modify it")
            for cat, txt in (("I", f"{f['data']} ({f['protocol']}) is sent unencrypted from {f['src']} to {f['dst']} and can be read by anyone on the path."),
                             ("T", f"{f['data']} ({f['protocol']}) can be modified in transit between {f['src']} and {f['dst']}: no integrity protection.")):
                add(f["id"] + f" {f['src']}->{f['dst']}", "data flow", cat, txt, bnd, [f["id"], f["protocol"]],
                    basis, hs, crit * 2 * (0.6 if "internet" in zones else 0.45))
        elif not f["encrypted"] and not crossing:
            exclude(f["id"], "T/I", "cleartext flow stays inside one zone", f["protocol"])
        if "internet" in zones and f["dst"] in net.hosts:
            add(f["id"] + f" {f['src']}->{f['dst']}", "data flow", "D",
                f"The {f['id']} flow ({f['protocol']}) enters from the Internet and can be flooded, interrupting {f['data']}.",
                bnd, [f["id"]], "entry flow from the Internet", hs, crit * 2 * 0.4)
    # ------------------------------------------------------------- trust relations as credential flows
    for t in net.trusts.values():
        used = [e for e in used_edges if e["kind"] == "trust" and e["trust"] == t["id"]]
        bnd = f"{net.hosts[t['from_host']]['zone']}->{net.hosts[t['to_host']]['zone']}"
        if used:
            add(f"{t['id']} {t['from_host']}->{t['to_host']} ({t['type']})", "data flow", "I",
                f"The {t['type']} stored on {t['from_host']} is a reusable secret: reading it (user access suffices) gives "
                f"{t['grants']} on {t['to_host']}; it is not bound to a device, time or purpose.",
                bnd, [t["id"]], "source state reachable and firewall path exists", [t["from_host"], t["to_host"]],
                sev_host(t["to_host"]))
        else:
            reason = ("no firewall path from source to target (dormant)" if not net.chains(t["from_host"], t["to_host"], loader.trust_port(net, t))
                      else f"source state ({t['from_host']} with the required privilege) is not reachable by S1 or S2")
            exclude(f"{t['id']} {t['from_host']}->{t['to_host']}", "I/S", reason, t["type"])
    # ------------------------------------------------------------- firewall rules actually used by attack edges
    used_hops = collections.defaultdict(set)
    for e in used_edges:
        for hop in e["chain"]:
            if net.zone_of(hop[0]) != net.zone_of(hop[1]):
                r = net.rule_for(*hop)
                if r:
                    used_hops[r].add(hop)
    for f in d["flows"]:
        if f["kind"] != "policy":
            continue
        idx = int(f["id"][1:])
        if idx in used_hops:
            hops = sorted(used_hops[idx])
            hs = sorted({x for hop in hops for x in hop[:2] if x in net.hosts})
            add(f"{f['id']} firewall rule {f['src_zone']}->{f['dst_zone']} ports {f['ports']}", "data flow", "E",
                f"Rule {f['id']} is exercised by modelled attack steps (e.g. {hops[0][0]}->{hops[0][1]}:{hops[0][2]}); "
                f"{'it is not backed by a documented business flow' if not f['documented'] else 'it is documented'} and is broader than "
                f"least privilege ({'any host in the destination zone' if f['dst'].startswith('zone:') else 'specific hosts'}).",
                f"{f['src_zone']}->{f['dst_zone']}", [f["id"]], "used by at least one attack-graph step",
                hs, max(sev_host(x) for x in hs))
        elif not f["documented"] and f["src_zone"] != f["dst_zone"]:
            exclude(f["id"], "E", "rule is undocumented but no modelled attack step uses it", f["protocol"])
    # ranking
    threats.sort(key=lambda t: (-t["severity"], t["id"]))
    for i, t in enumerate(threats, 1):
        t["rank"] = i
    cols = ["id", "rank", "element", "element_type", "stride", "category", "violated_property", "description",
            "trust_boundary_crossed", "severity", "security_goals", "hosts", "evidence", "feasibility_basis"]
    with open(out_path("threat_table.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(threats)
    with open(out_path("excluded_threats.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["element", "stride", "evidence", "reason"])
        w.writeheader()
        w.writerows(excluded)
    write_json(out_path("threats.json"), {"threats": threats, "excluded": excluded,
                                          "by_category": dict(counter), "host_risk": hrisk})
    return threats, excluded, counter


def atom_label(atom):
    return f"{atom[2]}@{atom[1]}"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network")
    a = ap.parse_args()
    th, ex, c = run(a.network)
    print(f"{len(th)} feasible threats, {len(ex)} candidates excluded; by category: {dict(c)}")
    for t in th[:8]:
        print(f"  {t['id']} [{t['stride']}] sev={t['severity']} {t['element']}: {t['description'][:100]}")
