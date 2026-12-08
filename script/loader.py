#!/usr/bin/env python3
"""LOADER - parse and validate network.json, build the system model.

* strict validation: malformed input is rejected with one clear message per problem
* consistency findings (warnings) between flows, trust relations, services and rules
* graph model (networkx) of zones, hosts, services and flows
* host-to-host reachability matrix derived from firewall rules
* documented assumptions applied to produce data/network.modified.json

Usage:
  python script/loader.py data/network.json --apply-assumptions
  python script/loader.py data/network.modified.json
"""
import argparse
import copy
import csv
import os
import re
import sys

import networkx as nx

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import CONFIG, DATA, INTERNET, out_path, read_json, write_json  # noqa: E402

HOST_RE = re.compile(r"^H\d{2}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
PRIVS = ("user", "root")
MIT_TYPES = ("patch", "block_flow", "remove_trust", "scale_time", "fix_misconfig", "detect_only")
TOP_KEYS = ("metadata", "network", "attacker_scenarios", "goals", "mitigations", "total_mitigation_cost")
NET_KEYS = ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows")
CLEARTEXT = {"HTTP", "FTP", "MYSQL", "POSTGRESQL", "TELNET", "SMTP", "LDAP"}


class NetworkModelError(Exception):
    """Raised with every validation problem found, one per line."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("network.json rejected (%d problem%s):\n  - %s" % (
            len(self.problems), "" if len(self.problems) == 1 else "s", "\n  - ".join(self.problems)))


# --------------------------------------------------------------------------- validation
def validate(raw):
    """Return (problems, warnings). problems => reject the file."""
    P, W = [], []
    if not isinstance(raw, dict):
        return ["top level must be a JSON object"], W
    for k in TOP_KEYS:
        if k not in raw:
            P.append(f"missing top-level key '{k}'")
    net = raw.get("network")
    if not isinstance(net, dict):
        P.append("'network' must be an object")
        return P, W
    for k in NET_KEYS:
        if not isinstance(net.get(k), list):
            P.append(f"network.{k} must be a list")
    if P:
        return P, W

    zones = {}
    for z in net["zones"]:
        if not isinstance(z, dict) or "id" not in z or not isinstance(z.get("trusted"), bool):
            P.append(f"zone entry malformed (needs id and boolean trusted): {z!r}")
            continue
        if z["id"] in zones:
            P.append(f"duplicate zone id '{z['id']}'")
        zones[z["id"]] = z
    if "internet" not in zones:
        P.append("zone 'internet' is required (attacker entry zone)")

    hosts = {}
    for h in net["hosts"]:
        hid = h.get("id", "?") if isinstance(h, dict) else "?"
        if not isinstance(h, dict):
            P.append(f"host entry is not an object: {h!r}")
            continue
        if not HOST_RE.match(str(hid)):
            P.append(f"host id '{hid}' does not match H<2 digits>")
        if hid in hosts:
            P.append(f"duplicate host id '{hid}'")
        hosts[hid] = h
        for f in ("name", "zone", "os", "role", "criticality", "services", "accounts"):
            if f not in h:
                P.append(f"{hid}: missing field '{f}'")
        if h.get("zone") not in zones:
            P.append(f"{hid}: unknown zone '{h.get('zone')}'")
        c = h.get("criticality")
        if not isinstance(c, int) or isinstance(c, bool) or not 1 <= c <= 5:
            P.append(f"{hid}: criticality must be an integer 1..5, got {c!r}")
        sv_names = set()
        for s in h.get("services", []):
            port = s.get("port")
            if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
                P.append(f"{hid}: service '{s.get('name')}' has invalid port {port!r}")
            sv_names.add(s.get("name"))
        for a in h.get("accounts", []):
            if a.get("privilege") not in PRIVS:
                P.append(f"{hid}: account '{a.get('user')}' has privilege {a.get('privilege')!r} (user|root)")
        for v in h.get("vulnerabilities", []):
            if not CVE_RE.match(str(v.get("cve"))):
                P.append(f"{hid}: malformed CVE id {v.get('cve')!r}")
            if v.get("service") not in sv_names:
                P.append(f"{hid}: {v.get('cve')} refers to service '{v.get('service')}' not declared on the host")
        for m in h.get("misconfigurations", []):
            if m.get("service") not in sv_names:
                P.append(f"{hid}: {m.get('id')} refers to undeclared service '{m.get('service')}'")
            if m.get("grants") not in PRIVS:
                P.append(f"{hid}: {m.get('id')} grants invalid privilege {m.get('grants')!r}")
    n_decl = raw.get("metadata", {}).get("hosts")
    if n_decl is not None and n_decl != len(hosts):
        P.append(f"metadata.hosts={n_decl} but {len(hosts)} hosts are defined")

    for i, r in enumerate(net["firewall_rules"], 1):
        tag = f"firewall rule #{i}"
        if r.get("action") not in ("allow", "deny"):
            P.append(f"{tag}: action must be allow|deny, got {r.get('action')!r}")
        for side in ("src", "dst"):
            z, h = r.get(f"{side}_zone"), r.get(f"{side}_host")
            if z not in zones:
                P.append(f"{tag}: unknown {side}_zone {z!r}")
            elif h != "*" and (h not in hosts or hosts[h].get("zone") != z):
                if not (z == "internet" and h == "*"):
                    P.append(f"{tag}: {side}_host {h!r} is not '*' nor a host of zone '{z}'")
        ports = r.get("ports")
        if not isinstance(ports, list) or not ports or not all(
                isinstance(p, int) and 1 <= p <= 65535 for p in ports):
            P.append(f"{tag}: ports must be a non-empty list of integers 1..65535")

    tids = set()
    for t in net["trust_relations"]:
        tid = t.get("id")
        if tid in tids:
            P.append(f"duplicate trust id '{tid}'")
        tids.add(tid)
        for side in ("from_host", "to_host"):
            if t.get(side) not in hosts:
                P.append(f"trust {tid}: unknown {side} {t.get(side)!r}")
        if t.get("grants") not in PRIVS:
            P.append(f"trust {tid}: grants must be user|root, got {t.get('grants')!r}")

    fids = set()
    ext = set()
    for f in net["data_flows"]:
        if f.get("id") in fids:
            P.append(f"duplicate flow id '{f.get('id')}'")
        fids.add(f.get("id"))
        for side in ("src", "dst"):
            e = f.get(side)
            if e in hosts:
                continue
            if isinstance(e, str) and e.startswith("ext-"):
                ext.add(e)
            else:
                P.append(f"flow {f.get('id')}: unknown {side} {e!r} (host id or ext-*)")

    mids, tot = set(), 0
    mcs = {m["id"] for h in hosts.values() for m in h.get("misconfigurations", [])}
    for m in raw["mitigations"]:
        mid = m.get("id")
        if mid in mids:
            P.append(f"duplicate mitigation id '{mid}'")
        mids.add(mid)
        if m.get("type") not in MIT_TYPES:
            P.append(f"{mid}: unknown mitigation type {m.get('type')!r}")
        if not isinstance(m.get("cost"), int) or m["cost"] < 0:
            P.append(f"{mid}: cost must be a non-negative integer")
        else:
            tot += m["cost"]
        ty = m.get("type")
        if ty == "patch":
            for tgt in m.get("targets", []):
                h, c = (tgt + [None, None])[:2] if isinstance(tgt, list) else (None, None)
                if h not in hosts or not any(v.get("cve") == c for v in hosts[h].get("vulnerabilities", [])):
                    P.append(f"{mid}: patch target {tgt!r} does not exist in the network")
        elif ty == "fix_misconfig":
            for tgt in m.get("targets", []):
                if tgt not in mcs:
                    P.append(f"{mid}: unknown misconfiguration {tgt!r}")
        elif ty == "remove_trust":
            for tgt in m.get("trusts", []):
                if tgt not in tids:
                    P.append(f"{mid}: unknown trust relation {tgt!r}")
        elif ty == "block_flow":
            for fl in m.get("flows", []):
                if not (isinstance(fl, list) and len(fl) == 3 and isinstance(fl[2], int)
                        and all(x in hosts or x in zones for x in fl[:2])):
                    P.append(f"{mid}: malformed flow {fl!r} (needs [src host|zone, dst host|zone, port])")
        elif ty == "scale_time":
            if not isinstance(m.get("factor"), (int, float)) or m["factor"] <= 1:
                P.append(f"{mid}: factor must be a number > 1")
    if raw.get("total_mitigation_cost") != tot and not any("cost" in p for p in P):
        P.append(f"total_mitigation_cost={raw.get('total_mitigation_cost')} but mitigation costs sum to {tot}")

    for s in raw["attacker_scenarios"]:
        if s.get("entry_zone") not in (None, *zones) or (s.get("entry_host") not in (None, *hosts)):
            P.append(f"scenario {s.get('id')}: unknown entry point")
        if s.get("initial_privilege") not in ("none", "user", "root"):
            P.append(f"scenario {s.get('id')}: bad initial_privilege")
    for g in raw["goals"]:
        if g.get("host") not in hosts:
            P.append(f"goal {g.get('id')}: unknown host {g.get('host')!r}")
        if g.get("privilege") not in PRIVS:
            P.append(f"goal {g.get('id')}: bad privilege {g.get('privilege')!r}")
    return P, W


# --------------------------------------------------------------------------- model
class Network:
    """Validated network with reachability helpers."""

    def __init__(self, raw, intrazone=None, use_relays=True, blocked=None):
        self.raw = raw
        self.blocked = [tuple(b) for b in (blocked or [])]  # deny overrides: (src host|zone, dst host|zone, port)
        net = raw["network"]
        self.zones = {z["id"]: z for z in net["zones"]}
        self.hosts = {h["id"]: h for h in net["hosts"]}
        self.rules = [r for r in net["firewall_rules"]]
        self.trusts = {t["id"]: t for t in net["trust_relations"]}
        self.flows = {f["id"]: f for f in net["data_flows"]}
        self.mitigations = {m["id"]: m for m in raw["mitigations"]}
        self.scenarios = raw["attacker_scenarios"]
        self.goals = raw["goals"]
        self.default_policy = net.get("default_policy", "deny")
        self.intrazone = intrazone or net.get("intra_zone_policy", "allow")
        self.relays = net.get("relays", []) if use_relays else []

    # -- basic accessors
    def zone_of(self, node):
        return "internet" if node == INTERNET else self.hosts[node]["zone"]

    def service_ports(self, hid):
        return {s["port"]: s for s in self.hosts[hid].get("services", []) if s["port"] > 0}

    def host_ids(self):
        return sorted(self.hosts)

    # -- reachability
    def rule_for(self, src, dst, port):
        """Return the allow rule index (1-based) permitting src->dst:port, or None."""
        zs, zd = self.zone_of(src), self.zone_of(dst)
        for i, r in enumerate(self.rules, 1):
            if r["action"] != "allow":
                continue
            if r["src_zone"] == zs and r["dst_zone"] == zd and port in r["ports"] \
                    and r["src_host"] in ("*", src) and r["dst_host"] in ("*", dst):
                return i
        return None

    def reach(self, src, dst, port):
        """L3/L4 permission for src->dst:port (does not require a listening service)."""
        if src == dst:
            return True
        zs, zd = self.zone_of(src), self.zone_of(dst)
        for bs, bd, bp in self.blocked:  # explicit deny always wins
            if bp == port and bs in (src, zs) and bd in (dst, zd):
                return False
        if zs == zd and zs != "internet":
            if self.intrazone == "allow":
                return True
            return self.rule_for(src, dst, port) is not None
        return self.rule_for(src, dst, port) is not None

    def chains(self, src, dst, port):
        """Permission chains for src->dst:port: list of hop lists [(a, b, port), ...]."""
        if self.reach(src, dst, port):
            return [[(src, dst, port)]]
        out = []
        for r in self.relays:
            if r["to_host"] == dst and r["to_port"] == port and self.zone_of(src) == r["from_zone"]:
                a = (src, r["via"], r["via_port"])
                b = (r["via"], dst, port)
                if self.reach(*a) and self.reach(*b):
                    out.append([a, b])
        return out

    def exposes(self, src, dst):
        """Declared service ports of dst reachable from src (direct or relayed)."""
        return sorted(p for p in self.service_ports(dst) if self.chains(src, dst, p))

    def reach_matrix(self):
        nodes = [INTERNET] + self.host_ids()
        mat = {s: {d: self.exposes(s, d) if s != d else [] for d in self.host_ids()} for s in nodes}
        return nodes, mat

    # -- graph model
    def graph(self):
        g = nx.MultiDiGraph()
        for zid, z in self.zones.items():
            g.add_node(f"zone:{zid}", kind="zone", trusted=z["trusted"])
        for hid, h in self.hosts.items():
            g.add_node(hid, kind="host", zone=h["zone"], criticality=h["criticality"], role=h["role"])
            g.add_edge(hid, f"zone:{h['zone']}", kind="member")
            for s in h["services"]:
                sid = f"{hid}/{s['name']}"
                g.add_node(sid, kind="service", port=s["port"], product=s.get("product"))
                g.add_edge(hid, sid, kind="runs")
        for fid, f in self.flows.items():
            g.add_edge(f["src"], f["dst"], kind="flow", id=fid, protocol=f["protocol"], data=f["data"])
        for tid, t in self.trusts.items():
            g.add_edge(t["from_host"], t["to_host"], kind="trust", id=tid, type=t["type"])
        return g


def load(path, intrazone=None, use_relays=True):
    """Load + validate. Raises NetworkModelError listing all problems."""
    try:
        raw = read_json(path)
    except FileNotFoundError:
        raise NetworkModelError([f"file not found: {path}"])
    except ValueError as exc:
        raise NetworkModelError([f"not valid JSON: {exc}"])
    problems, _ = validate(raw)
    if problems:
        raise NetworkModelError(problems)
    return Network(raw, intrazone=intrazone, use_relays=use_relays)


# --------------------------------------------------------------------------- consistency findings
TRUST_PORT = {"ssh-key": 22, "backup-agent-credentials": 22, "ci-deploy-key": 22, "runner-token": 443,
              "cached-domain-admin-credentials": 445, "db-credentials-in-config": 3306}


def trust_port(net, t):
    """Port needed to use a trust relation (by credential type, then by target OS)."""
    if t["type"] in TRUST_PORT:
        return TRUST_PORT[t["type"]]
    declared = net.service_ports(t["to_host"])
    for port in (445, 22):  # domain-admin: SMB if the target offers it, else SSH
        if port in declared:
            return port
    return 22


def findings(net):
    """Consistency findings between documents inside network.json."""
    out = []
    # services needed by flows / trusts
    need = []
    for f in net.flows.values():
        proto = {"SSH": 22, "MYSQL": 3306, "POSTGRESQL": 5432, "FTP": 21}.get(f["protocol"].upper())
        if f["dst"] in net.hosts and proto:
            need.append((f["id"], f["dst"], proto))
    for t in net.trusts.values():
        need.append((t["id"], t["to_host"], trust_port(net, t)))
    for ident, dst, port in need:
        if port not in net.service_ports(dst):
            out.append({"id": f"W-SVC-{ident}", "severity": "medium",
                        "text": f"{ident} needs port {port} on {dst} but {dst} declares no such service"})
    # trust relations without network path
    for t in net.trusts.values():
        p = trust_port(net, t)
        if not net.chains(t["from_host"], t["to_host"], p):
            out.append({"id": f"W-TRUST-{t['id']}", "severity": "medium",
                        "text": f"trust {t['id']} ({t['type']}, {t['from_host']}->{t['to_host']}:{p}) has no "
                                f"firewall path: dormant unless a rule is added"})
    # documented flows without a rule
    for f in net.flows.values():
        if f["src"] in net.hosts and f["dst"] in net.hosts:
            port = {"HTTP": None}.get(f["protocol"].upper())
            ports = [p for p in net.service_ports(f["dst"])]
            if not any(net.chains(f["src"], f["dst"], p) for p in ports):
                out.append({"id": f"W-FLOW-{f['id']}", "severity": "high",
                            "text": f"documented flow {f['id']} {f['src']}->{f['dst']} has no firewall rule"})
    # rules with no documented flow behind them, wildcard rules
    for i, r in enumerate(net.rules, 1):
        if r["dst_host"] == "*" and not net.zones[r["src_zone"]]["trusted"] and r["src_zone"] != "internet":
            out.append({"id": f"W-RULE-{i:02d}", "severity": "high",
                        "text": f"rule R{i:02d}: untrusted zone '{r['src_zone']}' ({r['src_host']}) may reach EVERY host "
                                f"of '{r['dst_zone']}' on ports {r['ports']}"})
        elif r["src_host"] == "*" and r["dst_host"] == "*":
            sev = "medium" if r["dst_zone"] == "mgmt" else "low"
            out.append({"id": f"W-RULE-{i:02d}", "severity": sev,
                        "text": f"rule R{i:02d} {r['src_zone']}->{r['dst_zone']} ports {r['ports']} is zone-to-zone "
                                f"(any host to any host)"})
        if r["src_zone"] == r["dst_zone"]:
            out.append({"id": f"W-RULE-{i:02d}", "severity": "low",
                        "text": f"rule R{i:02d} is intra-zone and redundant when intra_zone_policy=allow"})
    # trusted zones that contain end-of-life or misconfigured hosts
    for hid, h in net.hosts.items():
        if net.zones[h["zone"]]["trusted"] and re.search(r"Windows 7|Ubuntu 14|Ubuntu 16|Ubuntu 18|Embedded", h["os"]):
            out.append({"id": f"W-TRUSTZONE-{hid}", "severity": "medium",
                        "text": f"{hid} ({h['os']}) sits in trusted zone '{h['zone']}' although the platform is "
                                f"end-of-life/unmanaged: 'trusted' is not justified"})
    return out


# --------------------------------------------------------------------------- assumptions
def apply_assumptions(raw, assumptions):
    new = copy.deepcopy(raw)
    log = []
    for a in assumptions:
        ch = a["change"]
        if ch["op"] == "set_network_field":
            new["network"][ch["field"]] = ch["value"]
        elif ch["op"] == "add_service":
            for h in new["network"]["hosts"]:
                if h["id"] in ch["hosts"] and not any(s["port"] == ch["service"]["port"] for s in h["services"]):
                    h["services"].append(dict(ch["service"]))
        elif ch["op"] == "add_relay":
            new["network"].setdefault("relays", []).append(dict(ch["relay"]))
        else:
            raise ValueError(f"unknown assumption op {ch['op']}")
        log.append({"id": a["id"], "title": a["title"]})
    new["metadata"] = dict(new["metadata"], note=new["metadata"]["note"] +
                           " | modified by LOADER with assumptions " + ",".join(x["id"] for x in log))
    return new, log


# --------------------------------------------------------------------------- CLI
def write_matrix(net, path_csv):
    nodes, mat = net.reach_matrix()
    with open(path_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["src\\dst"] + net.host_ids())
        for s in nodes:
            w.writerow([s] + [("/".join(map(str, mat[s][d])) if mat[s][d] else "") for d in net.host_ids()])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", help="path to network.json")
    ap.add_argument("--apply-assumptions", action="store_true",
                    help="write data/network.modified.json using config/assumptions.json")
    ap.add_argument("--intrazone", choices=["allow", "deny"], help="override intra-zone policy")
    ap.add_argument("--no-dfd", action="store_true", help="skip DFD rendering")
    args = ap.parse_args(argv)
    try:
        net = load(args.network, intrazone=args.intrazone)
    except NetworkModelError as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 2
    print(f"OK: {len(net.hosts)} hosts, {len(net.zones)} zones, {len(net.rules)} rules, "
          f"{len(net.trusts)} trust relations, {len(net.flows)} flows, {len(net.mitigations)} mitigations")
    if args.apply_assumptions:
        new, log = apply_assumptions(net.raw, read_json(os.path.join(CONFIG, "assumptions.json")))
        target = os.path.join(DATA, "network.modified.json")
        write_json(target, new)
        write_json(out_path("assumptions_applied.json"), log)
        print("wrote", target, "with", [a["id"] for a in log])
        net = load(target, intrazone=args.intrazone)
    fnd = findings(net)
    write_json(out_path("loader_findings.json"), fnd)
    for f in fnd:
        print(f"  [{f['severity']:6}] {f['id']}: {f['text']}")
    write_matrix(net, out_path("reachability_matrix.csv"))
    if not args.no_dfd:
        import dfd
        dfd.render_all(net)
    return 0


if __name__ == "__main__":
    sys.exit(main())
