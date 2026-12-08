#!/usr/bin/env python3
"""AG - multiple-prerequisite attack graph (host x privilege states), path enumeration and risk.

Model (MultiGraph / NetSPA family):
  state   = (host, privilege) with privilege in {none, user, root}; the Internet is (INTERNET, none)
  edge    = one attack step whose preconditions are
              (a) privilege on the source host  (b) a permitted network path source -> target:port
              (c) a vulnerable service, misconfiguration or trust relation on the target
            and whose postcondition is a (target, privilege) state.
  Preconditions/postconditions come from vulnmodel.classify (CVSS rules + text reconciliation).

Path enumeration: all shortcut-free (chordless) simple paths up to max_path_steps; the number of
ALL simple paths is counted separately (depth-bounded) to show why the reduction is needed.

Risk per path:  likelihood = prod(p_i) * (1 - exp(-W / MTAO)),  MTAO = sum(tau_i / p_i),
                impact = 10 * criticality(goal host) / 5,       risk = likelihood * impact.
Target risk of a goal = maximum over its paths (and scenarios).
"""
import argparse
import collections
import csv
import itertools
import math
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loader  # noqa: E402
from common import CONFIG, INTERNET, PRIV_ORDER, out_path, read_json, write_json  # noqa: E402
from vulnmodel import pr_needed  # noqa: E402

CAPEC_P_DEFAULT = "Medium"


class AttackGraph:
    def __init__(self):
        self.edges = []                      # list of dict
        self.adj = collections.defaultdict(list)
        self.pairs = set()                   # (src_state, dst_state) existing
        self.non_edge = []                   # vulnerabilities that give no privilege (enablers)

    def add(self, **e):
        e["id"] = f"E{len(self.edges) + 1:04d}"
        self.edges.append(e)
        self.adj[e["src"]].append(e)
        self.pairs.add((e["src"], e["dst"]))
        return e


def block_matches(net, spec, hop):
    a, b, port = hop
    s, d, p = spec
    return p == port and s in (a, net.zone_of(a)) and d in (b, net.zone_of(b))


def build_attack_graph(net, catalog, params):
    cves, weak = catalog["cves"], catalog["weaknesses"]
    g = AttackGraph()
    mit = net.mitigations
    kill_patch, kill_mc, kill_trust, blocks = collections.defaultdict(set), collections.defaultdict(set), \
        collections.defaultdict(set), []
    for mid, m in mit.items():
        if m["type"] == "patch":
            for h, c in m["targets"]:
                kill_patch[(h, c)].add(mid)
        elif m["type"] == "fix_misconfig":
            for t in m["targets"]:
                kill_mc[t].add(mid)
        elif m["type"] == "remove_trust":
            for t in m["trusts"]:
                kill_trust[t].add(mid)
        elif m["type"] == "block_flow":
            blocks.append((mid, m["flows"]))
    tau = params["tau_days"]

    def flow_kill(chain):
        ks = set()
        for hop in chain:
            for mid, flows in blocks:
                if any(block_matches(net, f, hop) for f in flows):
                    ks.add(mid)
        return ks

    def sources(min_priv, host_only=False):
        """Source states able to satisfy a privilege requirement on the source."""
        out = []
        if min_priv == "none" and not host_only:
            out.append((INTERNET, "none"))
        for h in net.host_ids():
            for pr in ("user", "root"):
                if PRIV_ORDER[pr] >= PRIV_ORDER[min_priv]:
                    out.append((h, pr))
        return out

    def best_chain(src, dst, port):
        ch = net.chains(src, dst, port)
        return ch[0] if ch else None

    # ---- CVE exploits
    for hid in net.host_ids():
        h = net.hosts[hid]
        acc = max((PRIV_ORDER[a["privilege"]] for a in h["accounts"]), default=1)
        svc_port = {s["name"]: s["port"] for s in h["services"]}
        for v in h.get("vulnerabilities", []):
            cve = v["cve"]
            e = cves[cve]
            cl = e["class"]
            port = svc_port[v["service"]]
            kev = bool(e["kev"])
            cons = cl["consequence"]
            if cons in ("enumeration", "info_disclosure"):
                g.non_edge.append({"host": hid, "cve": cve, "class": cons, "service": v["service"], "port": port,
                                   "note": "no privilege gain; credential/intel enabler"})
                continue
            gain_priv = "root" if (cl["system_level"] or cons == "remote_privesc") else ("root" if acc == 2 else "user")
            if cons == "lpe":
                gain_priv = "root"
            t_base = (tau["exploit_local"] if cl["av_eff"] == "local" else tau["exploit_remote"]) * \
                (params["kev_time_factor"] if kev else 1.0)
            t_step = round(t_base / cl["p"], 4)
            base = {"kind": "exploit", "cve": cve, "target": hid, "port": port, "p": cl["p"], "t": t_step,
                    "atoms": [("vuln", hid, cve)], "label": f"{cve} @{hid}:{port}" if port else f"{cve} @{hid} (local)"}
            if cl["av_eff"] == "local":
                need = "user"
                for s_state in sources(need):
                    if s_state[0] != hid:
                        continue
                    dst = (hid, gain_priv)
                    if PRIV_ORDER[dst[1]] <= PRIV_ORDER[s_state[1]]:
                        continue
                    g.add(src=s_state, dst=dst, kill=sorted(kill_patch[(hid, cve)]), chain=[], **base)
                continue
            need = pr_needed(cl["pr_eff"])
            for s_state in sources(need):
                s = s_state[0]
                if s == hid:
                    if need == "none":
                        continue
                    chain = []
                else:
                    chain = best_chain(s, hid, port)
                    if chain is None:
                        continue
                dst = (hid, gain_priv)
                if s == hid and PRIV_ORDER[gain_priv] <= PRIV_ORDER[s_state[1]]:
                    continue
                atoms = base["atoms"] + [("flow",) + hop for hop in chain if net.zone_of(hop[0]) != net.zone_of(hop[1])]
                e2 = dict(base, atoms=atoms)
                g.add(src=s_state, dst=dst, kill=sorted(kill_patch[(hid, cve)] | flow_kill(chain)), chain=chain, **e2)

    # ---- misconfigurations
    for hid, h in net.hosts.items():
        for m in h.get("misconfigurations", []):
            w = weak[m["id"]]
            lik = w.get("capec_likelihood") or CAPEC_P_DEFAULT
            p = params["capec_likelihood_to_p"][lik]
            port = next(s["port"] for s in h["services"] if s["name"] == m["service"])
            for s_state in sources("none"):
                s = s_state[0]
                if s == hid:
                    continue
                chain = best_chain(s, hid, port)
                if chain is None:
                    continue
                atoms = [("misconfig", hid, m["id"])] + [("flow",) + hop for hop in chain
                                                         if net.zone_of(hop[0]) != net.zone_of(hop[1])]
                g.add(src=s_state, dst=(hid, m["grants"]), kind="misconfig", cve=None, mc=m["id"], target=hid,
                      port=port, p=p, t=round(tau["misconfig"] / p, 4), atoms=atoms,
                      kill=sorted(kill_mc[m["id"]] | flow_kill(chain)), chain=chain,
                      label=f"{m['id']} {m['description'][:38]} @{hid}:{port}")

    # ---- trust relations
    for tid, t in net.trusts.items():
        port = loader.trust_port(net, t)
        need = "root" if "root" in t.get("requires", "") else "user"
        for s_state in sources(need, host_only=True):
            if s_state[0] != t["from_host"]:
                continue
            chain = best_chain(t["from_host"], t["to_host"], port)
            if chain is None:
                g.non_edge.append({"host": t["to_host"], "cve": None, "class": "dormant-trust", "service": tid,
                                   "port": port, "note": f"trust {tid} has no firewall path"})
                continue
            atoms = [("trust", t["from_host"], tid)] + [("flow",) + hop for hop in chain
                                                         if net.zone_of(hop[0]) != net.zone_of(hop[1])]
            dst = (t["to_host"], t["grants"])
            if t["from_host"] == t["to_host"]:
                continue
            g.add(src=s_state, dst=dst, kind="trust", cve=None, trust=tid, target=t["to_host"], port=port,
                  p=params["p_trust"], t=round(params["tau_days"]["trust_reuse"] / params["p_trust"], 4),
                  atoms=atoms, kill=sorted(kill_trust[tid] | flow_kill(chain)), chain=chain,
                  label=f"{tid} {t['type']} {t['from_host']}->{t['to_host']}")
    # de-duplicate non-edge notes
    seen, uniq = set(), []
    for n in g.non_edge:
        k = (n["host"], n["cve"], n["service"])
        if k not in seen:
            seen.add(k)
            uniq.append(n)
    g.non_edge = uniq
    return g


# ------------------------------------------------------------------ paths
def goal_states(goal):
    return {(goal["host"], p) for p in ("user", "root") if PRIV_ORDER[p] >= PRIV_ORDER[goal["privilege"]]}


def enumerate_paths(g, start, goals, max_steps, chordless=True, cap=2_000_000):
    """Depth-first enumeration. chordless=True drops paths that contain a shortcut."""
    out, count = [], 0

    def dfs(node_path, edge_path):
        nonlocal count
        cur = node_path[-1]
        if cur in goals and edge_path:
            count += 1
            if chordless:
                out.append(list(edge_path))
            return
        if len(edge_path) >= max_steps or count > cap:
            return
        for e in g.adj.get(cur, []):
            w = e["dst"]
            if w in node_path:
                continue
            if chordless and any((v, w) in g.pairs for v in node_path[:-1]):
                continue
            node_path.append(w)
            edge_path.append(e)
            dfs(node_path, edge_path)
            node_path.pop()
            edge_path.pop()

    dfs([start], [])
    return out, count


def count_all_simple(g, start, goals, max_steps, budget_s=20):
    """Count ALL simple paths (no shortcut filter), depth-bounded and time-boxed."""
    t0 = time.time()
    n, truncated = 0, False
    stack = [(start, {start}, 0)]
    # iterative DFS over (node, visited, depth) with explicit edge iteration
    iters = [(start, iter(g.adj.get(start, [])), {start})]
    while iters:
        if time.time() - t0 > budget_s:
            truncated = True
            break
        node, it, vis = iters[-1]
        e = next(it, None)
        if e is None:
            iters.pop()
            continue
        w = e["dst"]
        if w in vis:
            continue
        if w in goals:
            n += 1
            continue
        if len(iters) >= max_steps:
            continue
        iters.append((w, iter(g.adj.get(w, [])), vis | {w}))
    return n, truncated, round(time.time() - t0, 2)


def path_metrics(path, params, goal_crit, edr=1.0):
    k = len(path)
    prod_p = math.prod(e["p"] / edr for e in path)
    mtao = edr * sum(e["t"] for e in path)
    window = 1 - math.exp(-params["window_days"] / mtao)
    likelihood = prod_p * window
    impact = params["impact_scale"] * goal_crit / 5
    return {"steps": k, "mtao_days": round(mtao, 3), "likelihood": round(likelihood, 5), "impact": impact,
            "risk": round(likelihood * impact, 4)}


def describe(path, start):
    s = f"{start[0]}" + ("" if start[1] == "none" else f"({start[1]})")
    for e in path:
        s += f" -[{e['label']}]-> {e['dst'][0]}({e['dst'][1]})"
    return s


def analyse(net, g, params, edr=1.0, max_steps=None):
    max_steps = max_steps or params["max_path_steps"]
    res = {"paths": [], "summary": {}}
    for sc in net.scenarios:
        start = (INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"])
        for goal in net.goals:
            gs = goal_states(goal)
            t0 = time.time()
            paths, _ = enumerate_paths(g, start, gs, max_steps)
            dt = time.time() - t0
            crit = net.hosts[goal["host"]]["criticality"]
            rows = []
            for p in paths:
                m = path_metrics(p, params, crit, edr)
                rows.append({"scenario": sc["id"], "goal": goal["id"], "path": p, "start": start, **m})
            res["paths"].extend(rows)
            best = max((r["risk"] for r in rows), default=0.0)
            res["summary"][f"{sc['id']}/{goal['id']}"] = {"chordless_paths": len(rows), "target_risk": best,
                                                          "enum_seconds": round(dt, 3)}
    return res


# ------------------------------------------------------------------ outputs
def write_outputs(net, g, params, res, simple_counts):
    rows = sorted(res["paths"], key=lambda r: (-r["risk"], r["mtao_days"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    with open(out_path("attack_paths.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rank", "scenario", "goal", "steps", "mtao_days", "likelihood", "impact", "risk", "path"])
        for r in rows:
            w.writerow([r["rank"], r["scenario"], r["goal"], r["steps"], r["mtao_days"], r["likelihood"],
                        r["impact"], r["risk"], describe(r["path"], r["start"])])
    goals = {gl["id"]: gl for gl in net.goals}
    summ = {"parameters": params, "states": len({e["src"] for e in g.edges} | {e["dst"] for e in g.edges}),
            "edges": len(g.edges), "per_scenario_goal": {}, "goal_target_risk": {}, "non_edge": g.non_edge}
    for key, v in res["summary"].items():
        v = dict(v)
        v.update(simple_counts.get(key, {}))
        summ["per_scenario_goal"][key] = v
    for gid in goals:
        summ["goal_target_risk"][gid] = max((v["target_risk"] for k, v in res["summary"].items()
                                              if k.endswith("/" + gid)), default=0.0)
    summ["overall_target_risk"] = max(summ["goal_target_risk"].values())
    summ["total_chordless_paths"] = len(rows)
    summ["top10"] = [{"rank": r["rank"], "scenario": r["scenario"], "goal": r["goal"], "risk": r["risk"],
                      "mtao_days": r["mtao_days"], "likelihood": r["likelihood"], "path": describe(r["path"], r["start"])}
                     for r in rows[:10]]
    write_json(out_path("ag_summary.json"), summ)
    write_json(out_path("attack_graph.json"), {"edges": [{k: (list(v) if isinstance(v, tuple) else v)
                                                          for k, v in e.items() if k not in ("atoms", "chain")}
                                                         for e in g.edges]})
    return rows, summ


def node_id(state):
    return f"{state[0]}_{state[1]}"


def render_graph(net, g, rows, fname, title, highlight, only_goal=None):
    """DOT rendering of the relevant subgraph with the highlighted paths in colour."""
    colors = ["#c0392b", "#e67e22", "#1f77b4"]
    used_nodes, used_pairs = set(), {}
    for r in rows:
        if only_goal and r["goal"] != only_goal:
            continue
        cur = r["start"]
        used_nodes.add(cur)
        for e in r["path"]:
            used_nodes.add(e["dst"])
            used_pairs[(e["src"], e["dst"])] = used_pairs.get((e["src"], e["dst"]), 0) + 1
    hl = {}
    for i, r in enumerate(highlight[:3]):
        for e in r["path"]:
            hl.setdefault((e["src"], e["dst"]), colors[i])
    goal_nodes = {s for gl in net.goals for s in goal_states(gl)}
    L = [f'digraph AG {{ rankdir=LR; fontname="Helvetica"; labelloc=t; label="{title}"; fontsize=14;',
         'node [fontname="Helvetica", fontsize=9, shape=box, style="rounded,filled", fillcolor="#ffffff"]; '
         'edge [fontname="Helvetica", fontsize=7, color="#bbbbbb", arrowsize=0.6];']
    by_zone = collections.defaultdict(list)
    for n in used_nodes:
        by_zone["internet" if n[0] == INTERNET else net.hosts[n[0]]["zone"]].append(n)
    for z, ns in by_zone.items():
        L.append(f'subgraph "cluster_{z}" {{ label="{z}"; style="dashed"; color="#999999"; fontsize=10;')
        for n in ns:
            fill = "#f5b7b1" if n in goal_nodes and (not only_goal or True) and any(
                n in goal_states(gl) for gl in net.goals if (not only_goal or gl["id"] == only_goal)) else "#ffffff"
            lab = "Internet" if n[0] == INTERNET else f"{n[0]} {net.hosts[n[0]]['name']}\\n[{n[1]}]"
            L.append(f'"{node_id(n)}" [label="{lab}", fillcolor="{fill}"];')
        L.append("}")
    for (a, b), cnt in used_pairs.items():
        if (a, b) in hl:
            lab = next(e["label"] for r in highlight[:3] for e in r["path"] if (e["src"], e["dst"]) == (a, b))
            L.append(f'"{node_id(a)}" -> "{node_id(b)}" [color="{hl[(a, b)]}", penwidth=2.8, fontcolor="{hl[(a, b)]}", '
                     f'label="{lab}"];')
        else:
            L.append(f'"{node_id(a)}" -> "{node_id(b)}" [];')
    for i, r in enumerate(highlight[:3]):
        L.append(f'"leg{i}" [label="#{i + 1} {r["scenario"]}/{r["goal"]} risk {r["risk"]:.2f} MTAO {r["mtao_days"]:.1f} d", '
                 f'shape=plaintext, fontcolor="{colors[i]}", fontsize=11];')
    L.append("}")
    dot = out_path(fname[:-4] + ".dot")
    open(dot, "w", encoding="utf-8").write("\n".join(L))
    subprocess.run(["dot", "-Tpng", "-Gdpi=80", dot, "-o", out_path(fname)], check=True)


def run(net_path, catalog_path=None, params_path=None, depth=None, simple_budget=15):
    net = loader.load(net_path)
    catalog_path = catalog_path or out_path("cve_catalog.json")
    if not os.path.exists(catalog_path):
        import mapper
        mapper.run(net_path)
    catalog = read_json(catalog_path)
    params = read_json(params_path or os.path.join(CONFIG, "model_params.json"))
    if depth:
        params["max_path_steps"] = depth
    t0 = time.time()
    g = build_attack_graph(net, catalog, params)
    build_s = time.time() - t0
    t0 = time.time()
    res = analyse(net, g, params)
    enum_s = time.time() - t0
    simple = {}
    for sc in net.scenarios:
        start = (INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"])
        for goal in net.goals:
            n, trunc, secs = count_all_simple(g, start, goal_states(goal), params["max_path_steps"], simple_budget)
            simple[f"{sc['id']}/{goal['id']}"] = {"all_simple_paths_depth_bounded": n, "all_simple_truncated": trunc,
                                                 "all_simple_seconds": secs}
    rows, summ = write_outputs(net, g, params, res, simple)
    summ["build_seconds"] = round(build_s, 3)
    summ["enumeration_seconds"] = round(enum_s, 3)
    write_json(out_path("ag_summary.json"), summ)
    render_graph(net, g, rows, "attack_graph_top3.png", "Attack graph: paths on any goal, top-3 by risk highlighted",
                 rows[:3])
    for gl in net.goals:
        sel = [r for r in rows if r["goal"] == gl["id"]]
        render_graph(net, g, rows, f"attack_graph_{gl['id']}.png",
                     f"{gl['id']} {gl['description']}: top-3 paths highlighted", sel[:3], only_goal=gl["id"])
    return net, g, res, rows, summ


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network")
    ap.add_argument("--depth", type=int, help="override max_path_steps")
    a = ap.parse_args()
    net, g, res, rows, s = run(a.network, depth=a.depth)
    print(f"states={s['states']} edges={s['edges']} chordless paths={s['total_chordless_paths']} "
          f"(build {s['build_seconds']}s, enumeration {s['enumeration_seconds']}s)")
    for k, v in s["per_scenario_goal"].items():
        print(f"  {k}: chordless={v['chordless_paths']} all-simple(<=depth)={v['all_simple_paths_depth_bounded']}"
              f"{'+' if v['all_simple_truncated'] else ''} target_risk={v['target_risk']}")
    print("goal target risk:", s["goal_target_risk"], "overall:", s["overall_target_risk"])
    for t in s["top10"][:5]:
        print(f"  #{t['rank']} {t['scenario']}/{t['goal']} risk={t['risk']} mtao={t['mtao_days']}d :: {t['path']}")
