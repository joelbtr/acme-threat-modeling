#!/usr/bin/env python3
"""MITIGATE - apply mitigations to the model, recompute risk, select under a budget.

apply_mitigations(): removes patched CVEs, fixed misconfigurations and trust relations, adds deny
                     overrides for blocked flows, and scales success probability for EDR (scale_time).
Selection          : minimise the sum over goals of the target risk (max over paths and scenarios)
                     subject to cost <= budget.
  * greedy baseline  - highest risk reduction per euro (ties broken by surviving paths removed)
  * exact method     - exhaustive search over every subset of the mitigations that can influence at
                       least one attack path (provably equivalent to searching all 2^18 subsets,
                       because the others change nothing).  Subsets are scored on ALL simple paths up
                       to the depth bound, so a mitigation that removes a shortcut correctly exposes
                       the former detour.
Usage: python script/mitigate.py data/network.modified.json
"""
import argparse
import copy
import csv
import itertools
import math
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ag  # noqa: E402
import loader  # noqa: E402
from common import CONFIG, INTERNET, out_path, read_json, write_json  # noqa: E402

BUDGET_PCTS = (30, 60)


# ----------------------------------------------------------------------- applying mitigations
def apply_mitigations(raw, mids):
    """Return (new_raw, blocked_flows, edr_factor) with the mitigations applied to the model."""
    new = copy.deepcopy(raw)
    blocked, edr = [], 1.0
    by_id = {m["id"]: m for m in raw["mitigations"]}
    hosts = {h["id"]: h for h in new["network"]["hosts"]}
    for mid in mids:
        m = by_id[mid]
        if m["type"] == "patch":
            for hid, cve in m["targets"]:
                hosts[hid]["vulnerabilities"] = [v for v in hosts[hid].get("vulnerabilities", []) if v["cve"] != cve]
        elif m["type"] == "fix_misconfig":
            for h in hosts.values():
                h["misconfigurations"] = [x for x in h.get("misconfigurations", []) if x["id"] not in m["targets"]]
        elif m["type"] == "remove_trust":
            new["network"]["trust_relations"] = [t for t in new["network"]["trust_relations"]
                                                 if t["id"] not in m["trusts"]]
        elif m["type"] == "block_flow":
            blocked.extend(tuple(f) for f in m["flows"])
        elif m["type"] == "scale_time":
            edr *= m["factor"]
    return new, blocked, edr


def evaluate_model(raw, catalog, params, mids, simple_budget=10, extra_scenarios=None):
    """Slow, independent evaluation: rebuild the model, regenerate the graph, enumerate paths."""
    new, blocked, edr = apply_mitigations(raw, mids)
    net = loader.Network(new, blocked=blocked)
    if extra_scenarios:
        net.scenarios = list(net.scenarios) + list(extra_scenarios)
    g = ag.build_attack_graph(net, catalog, params)
    res = ag.analyse(net, g, params, edr=edr)
    goals = {}
    for gl in net.goals:
        rs = [v["target_risk"] for k, v in res["summary"].items() if k.endswith("/" + gl["id"])]
        goals[gl["id"]] = max(rs) if rs else 0.0
    chordless = len(res["paths"])
    simple = 0
    for sc in net.scenarios:
        start = (INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"])
        for gl in net.goals:
            n, _, _ = ag.count_all_simple(g, start, ag.goal_states(gl), params["max_path_steps"], simple_budget)
            simple += n
    seen = set()
    starts = {(INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"])
              for sc in net.scenarios}
    seen, stack = set(starts), list(starts)
    while stack:
        st = stack.pop()
        for e in g.adj.get(st, []):
            if e["dst"] not in seen:
                seen.add(e["dst"])
                stack.append(e["dst"])
    best = {}
    for h, p in seen:
        if (h, p) not in starts and h != INTERNET:
            best[h] = max(best.get(h, 0), 1 if p == "user" else 2)
    exposure = sum(net.hosts[h]["criticality"] * v for h, v in best.items())
    return {"goal_risk": {k: round(v, 4) for k, v in goals.items()}, "total_risk": round(sum(goals.values()), 4),
            "chordless_paths": chordless, "simple_paths": simple, "exposure": exposure}


# ----------------------------------------------------------------------- fast evaluator
class FastEval:
    """All simple paths (depth-bounded) as arrays with mitigation kill masks."""

    def __init__(self, net, g, params):
        self.net, self.params = net, params
        self.mids = sorted(net.mitigations)
        self.bit = {m: i for i, m in enumerate(self.mids)}
        self.edr_ids = [m for m, v in net.mitigations.items() if v["type"] == "scale_time"]
        self.edr_factor = {m: net.mitigations[m]["factor"] for m in self.edr_ids}
        emask = {e["id"]: sum(1 << self.bit[m] for m in e["kill"]) for e in g.edges}
        self.edge_by_id = {e["id"]: e for e in g.edges}
        self.groups = {}
        t0 = time.time()
        W = params["window_days"]
        for sc in net.scenarios:
            start = (INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"])
            for goal in net.goals:
                gs = ag.goal_states(goal)
                crit = net.hosts[goal["host"]]["criticality"]
                impact = params["impact_scale"] * crit / 5
                rec = []
                maxs = params["max_path_steps"]

                def dfs(node, vis, depth, mask, prod, st, elist):
                    if node in gs and depth > 0:
                        rec.append((mask, depth, prod, st, elist))
                        return
                    if depth >= maxs:
                        return
                    for e in g.adj.get(node, []):
                        w = e["dst"]
                        if w in vis:
                            continue
                        dfs(w, vis | {w}, depth + 1, mask | emask[e["id"]], prod * e["p"], st + e["t"],
                            elist + (e["id"],))
                dfs(start, {start}, 0, 0, 1.0, 0.0, ())
                key = (sc["id"], goal["id"])
                if not rec:
                    self.groups[key] = None
                    continue
                masks = np.array([r[0] for r in rec], dtype=np.int64)
                k = np.array([r[1] for r in rec], dtype=np.float64)
                prod = np.array([r[2] for r in rec])
                st = np.array([r[3] for r in rec])
                f = max(self.edr_factor.values(), default=1.0)
                r1 = prod * (1 - np.exp(-W / st)) * impact
                r2 = (prod / f ** k) * (1 - np.exp(-W / (f * st))) * impact
                o1, o2 = np.argsort(-r1), np.argsort(-r2)
                self.groups[key] = {"masks": masks, "elists": [r[4] for r in rec], "k": k, "prod": prod, "st": st,
                                    "m1": masks[o1], "r1": r1[o1], "m2": masks[o2], "r2": r2[o2], "goal": goal["id"],
                                    "impact": impact}
        self.starts = set()
        for sc in net.scenarios:
            self.starts.add((INTERNET, "none") if "entry_zone" in sc else (sc["entry_host"], sc["initial_privilege"]))
        self.eadj = {}
        for e in g.edges:
            self.eadj.setdefault(e["src"], set()).add((e["dst"], emask[e["id"]]))
        self.eadj = {k: sorted(v) for k, v in self.eadj.items()}
        self.crit = {h: net.hosts[h]["criticality"] for h in net.hosts}
        self.enum_seconds = round(time.time() - t0, 2)
        self.total_paths = sum(len(v["masks"]) for v in self.groups.values() if v)
        self.relevant = 0
        for e in g.edges:  # any mitigation that removes any edge can change exposure
            self.relevant |= emask[e["id"]]

    def score(self, smask, edr, count=False):
        """Per-goal max risk for a subset (smask = kill bits, edr = bool)."""
        goal_risk = {gl["id"]: 0.0 for gl in self.net.goals}
        surviving = 0
        for (sc, gid), v in self.groups.items():
            if not v:
                continue
            m, r = (v["m2"], v["r2"]) if edr else (v["m1"], v["r1"])
            surv = (m & smask) == 0
            if count:
                surviving += int(surv.sum())
            i = int(surv.argmax())
            if surv[i] and r[i] > goal_risk[gid]:
                goal_risk[gid] = float(r[i])
        return goal_risk, surviving

    def exposure(self, smask):
        """Criticality-weighted set of hosts an attacker can still compromise (user=1, root=2)."""
        seen = set(self.starts)
        stack = list(self.starts)
        while stack:
            st = stack.pop()
            for w, m in self.eadj.get(st, ()):
                if (m & smask) == 0 and w not in seen:
                    seen.add(w)
                    stack.append(w)
        best = {}
        for st in seen:
            if st in self.starts:
                continue
            h, p = st
            if h != INTERNET:
                best[h] = max(best.get(h, 0), 1 if p == "user" else 2)
        return sum(self.crit[h] * v for h, v in best.items()), len(best)

    def mask_of(self, mids):
        s = 0
        for m in mids:
            if m in self.bit:
                s |= 1 << self.bit[m]
        return s, any(m in self.edr_ids for m in mids)


def total(goal_risk):
    return sum(goal_risk.values())


def exhaustive(fe, net):
    """Score every subset of the relevant mitigations (+EDR). Returns list of (cost, mids tuple, goal_risk)."""
    cost = {m: net.mitigations[m]["cost"] for m in fe.mids}
    cands = [m for m in fe.mids if (fe.relevant >> fe.bit[m]) & 1 or m in fe.edr_ids]
    out = []
    t0 = time.time()
    for r in range(len(cands) + 1):
        for sub in itertools.combinations(cands, r):
            sm, edr = fe.mask_of(sub)
            gr, _ = fe.score(sm, edr)
            out.append((sum(cost[m] for m in sub), sub, gr, fe.exposure(sm)[0]))
    return out, cands, round(time.time() - t0, 2)


def greedy(fe, net, budget):
    """Greedy baseline: highest risk reduction per euro; when no mitigation reduces goal risk any more,
    highest exposure reduction per euro (so the remaining budget is not left idle)."""
    cost = {m: net.mitigations[m]["cost"] for m in fe.mids}
    cands = [m for m in fe.mids if (fe.relevant >> fe.bit[m]) & 1 or m in fe.edr_ids]
    chosen, spent, trace = [], 0, []
    sm, edr = fe.mask_of(chosen)
    cur, cur_n = fe.score(sm, edr, count=True)
    cur_x = fe.exposure(sm)[0]
    while True:
        best, best_key = None, (0.0, 1e-12)
        for m in cands:
            if m in chosen or spent + cost[m] > budget:
                continue
            s2, e2 = fe.mask_of(chosen + [m])
            gr, n = fe.score(s2, e2, count=True)
            x = fe.exposure(s2)[0]
            d_risk = (total(cur) - total(gr)) / max(cost[m], 1)
            d_exp = (cur_x - x) / max(cost[m], 1) if total(cur) < 1e-9 or d_risk <= 0 else 0.0
            key = (d_risk if d_risk > 1e-12 else 0.0, d_exp)
            if key > best_key:
                best, best_key = m, key
        if best is None:
            break
        chosen.append(best)
        trace.append((best, round(best_key[0], 8), round(best_key[1], 6)))
        spent += cost[best]
        s2, e2 = fe.mask_of(chosen)
        cur, cur_n = fe.score(s2, e2, count=True)
        cur_x = fe.exposure(s2)[0]
    return chosen, spent


def best_under(all_scored, budget):
    """Exact optimum: lexicographic (goal risk, exposure, cost, number of mitigations)."""
    feas = [x for x in all_scored if x[0] <= budget]
    return min(feas, key=lambda x: (round(total(x[2]), 9), x[3], x[0], len(x[1])))


# ----------------------------------------------------------------------- critical elements
def atom_name(a):
    if a[0] == "vuln":
        return f"{a[2]} @{a[1]}"
    if a[0] in ("trust", "misconfig"):
        return f"{a[2]} (from/at {a[1]})"
    return f"flow {a[1]}->{a[2]}:{a[3]}"


def critical_atoms(fe, base_chordless_rows):
    cnt_simple, cnt_chord = {}, {}
    total_simple = fe.total_paths
    for v in fe.groups.values():
        if not v:
            continue
        for el in v["elists"]:
            atoms = set()
            for eid in el:
                atoms.update(fe.edge_by_id[eid]["atoms"])
            for a in atoms:
                cnt_simple[a] = cnt_simple.get(a, 0) + 1
    for r in base_chordless_rows:
        atoms = set()
        for e in r["path"]:
            atoms.update(e["atoms"])
        for a in atoms:
            cnt_chord[a] = cnt_chord.get(a, 0) + 1
    rows = []
    for a in set(cnt_simple) | set(cnt_chord):
        rows.append({"element": atom_name(a), "type": a[0], "chordless_paths_broken": cnt_chord.get(a, 0),
                     "chordless_pct": round(100 * cnt_chord.get(a, 0) / max(len(base_chordless_rows), 1), 1),
                     "simple_paths_broken": cnt_simple.get(a, 0),
                     "simple_pct": round(100 * cnt_simple.get(a, 0) / max(total_simple, 1), 1)})
    rows.sort(key=lambda r: (-r["simple_paths_broken"], -r["chordless_paths_broken"]))
    return rows


# ----------------------------------------------------------------------- main
def solve(net, catalog, params, with_detail=True):
    """Full optimisation for one model variant. Returns (plan, fe, all_scored)."""
    g = ag.build_attack_graph(net, catalog, params)
    base = ag.analyse(net, g, params)
    fe = FastEval(net, g, params)
    cost_total = sum(m["cost"] for m in net.mitigations.values())
    all_scored, cands, secs = exhaustive(fe, net)
    cost = {m: net.mitigations[m]["cost"] for m in fe.mids}
    irrelevant = [m for m in fe.mids if m not in cands]

    def describe(sel):
        sm, edr = fe.mask_of(sel)
        gr, n = fe.score(sm, edr, count=True)
        d = {"mitigations": sorted(sel), "cost": sum(cost[m] for m in sel), "fast_total_risk": round(total(gr), 4),
             "goal_risk": {k: round(v, 4) for k, v in gr.items()}, "total_risk": round(total(gr), 4),
             "simple_paths": n, "exposure": fe.exposure(sm)[0], "hosts_compromisable": fe.exposure(sm)[1]}
        if with_detail:  # independent re-evaluation by rebuilding the model
            mv = evaluate_model(net.raw, catalog, params, sel, extra_scenarios=getattr(net, "extra", None))
            d["goal_risk"], d["total_risk"] = mv["goal_risk"], mv["total_risk"]
            d["chordless_paths"], d["simple_paths"] = mv["chordless_paths"], mv["simple_paths"]
            d["exposure_rebuilt"] = mv["exposure"]
        return d

    plan = {"total_cost": cost_total, "relevant_mitigations": cands, "irrelevant_mitigations": irrelevant,
            "subsets_scored": len(all_scored), "exhaustive_seconds": secs, "paths_scored": fe.total_paths,
            "path_enumeration_seconds": fe.enum_seconds, "baseline": describe([]),
            "all_mitigations": describe(list(net.mitigations)), "budgets": {}}
    for pct in BUDGET_PCTS:
        B = int(cost_total * pct / 100)
        gsel, _ = greedy(fe, net, B)
        esel = list(best_under(all_scored, B)[1])
        plan["budgets"][str(pct)] = {"budget": B, "greedy": describe(gsel), "exact": describe(esel)}
    zero = [x for x in all_scored if total(x[2]) < 1e-9]
    if zero:
        z = min(zero, key=lambda x: (x[0], x[3]))
        plan["cheapest_zero_goal_risk"] = {"cost": z[0], "mitigations": list(z[1])}
    else:
        plan["cheapest_zero_goal_risk"] = None
    plan["fe_baseline_total"] = total(fe.score(0, False)[0])
    return plan, fe, all_scored, base, g


def run(net_path, residual=True):
    net = loader.load(net_path)
    params = read_json(os.path.join(CONFIG, "model_params.json"))
    catalog = read_json(out_path("cve_catalog.json"))
    plan, fe, all_scored, base, g = solve(net, catalog, params)
    cost = {m: net.mitigations[m]["cost"] for m in fe.mids}
    # per-mitigation analysis (single application)
    single = []
    base_total = plan["fe_baseline_total"]
    base_exp = fe.exposure(0)[0]
    for m in fe.mids:
        sm, edr = fe.mask_of([m])
        gr, n = fe.score(sm, edr, count=True)
        mt = net.mitigations[m]
        cv = []
        if mt["type"] == "patch":
            for h, c in mt["targets"]:
                cv.append(catalog["cves"][c]["class"]["cvss_score"])
        single.append({"id": m, "name": mt["name"], "type": mt["type"], "cost": mt["cost"],
                       "max_cvss_of_targets": max([x for x in cv if x is not None], default=None),
                       "risk_after": round(total(gr), 3), "risk_reduction": round(base_total - total(gr), 3),
                       "simple_paths_surviving": n, "simple_paths_total": fe.total_paths,
                       "exposure_reduction": base_exp - fe.exposure(sm)[0],
                       "reduction_per_10k_eur": round((base_total - total(gr)) / max(mt["cost"], 1) * 10000, 3)})
    plan["single"] = single
    plan["critical_elements"] = critical_atoms(fe, base["paths"])[:25]
    frontier = {}
    for c, sub, gr, x in sorted(all_scored, key=lambda x: (x[0], total(x[2]), x[3])):
        t = (round(total(gr), 9), x)
        if not frontier or t < list(frontier.values())[-1][0]:
            frontier[c] = (t, sub)
    plan["frontier"] = [{"cost": c, "total_risk": t[0], "exposure": t[1], "mitigations": list(sub)}
                        for c, (t, sub) in frontier.items()]
    write_json(out_path("mitigation_plan.json"), plan)
    write_tables(net, plan)
    render_frontier(plan, all_scored)
    if residual and os.path.exists(out_path("threats.json")):
        residual_analysis(net, plan, catalog)
    return net, plan


VARIANTS = [
    ("V0", "Baseline model (assumptions A1-A4)", {}),
    ("V1", "Strict segmentation inside zones (A2 reversed: intra-zone traffic denied unless a rule allows it)",
     {"intrazone": "deny"}),
    ("V2", "No application relay through the reverse proxy (A4 removed)", {"relays": False}),
    ("V3", "Dormant trust T8 activated (firewall rule H13 to H26:22 added)", {"t8": True}),
    ("V4", "Additional attacker S3: phished domain administrator on H11 (user)", {"s3": True}),
]


def sensitivity(net_path):
    params = read_json(os.path.join(CONFIG, "model_params.json"))
    catalog = read_json(out_path("cve_catalog.json"))
    base_raw = loader.load(net_path).raw
    results, v0_exact = [], None
    for vid, label, opt in VARIANTS:
        raw = copy.deepcopy(base_raw)
        if opt.get("t8"):
            raw["network"]["firewall_rules"].append({"src_zone": "server-lan", "src_host": "H13", "dst_zone": "mgmt",
                                                    "dst_host": "H26", "ports": [22], "action": "allow"})
        net = loader.Network(raw, intrazone=opt.get("intrazone"), use_relays=opt.get("relays", True))
        if opt.get("s3"):
            net.scenarios = list(net.scenarios) + [{"id": "S3", "name": "Phished domain administrator",
                                                    "entry_host": "H11", "initial_privilege": "user"}]
        t0 = time.time()
        plan, fe, all_scored, base, g = solve(net, catalog, params, with_detail=False)
        if vid == "V0":
            v0_exact = plan["budgets"]["60"]["exact"]["mitigations"]
        ref = [m for m in ("M07", "M09", "M17")]
        sm, edr = fe.mask_of(ref)
        gr, _ = fe.score(sm, edr)
        sm2, edr2 = fe.mask_of(v0_exact)
        gr2, _ = fe.score(sm2, edr2)
        results.append({"id": vid, "label": label, "edges": len(g.edges), "simple_paths": fe.total_paths,
                        "baseline_goal_risk": plan["baseline"]["goal_risk"],
                        "reference_set_M07_M09_M17_residual": {k: round(v, 3) for k, v in gr.items()},
                        "exact_plan_of_V0_residual": {k: round(v, 3) for k, v in gr2.items()},
                        "exact_plan_of_V0": v0_exact,
                        "cheapest_zero_goal_risk": plan["cheapest_zero_goal_risk"],
                        "budgets": {pct: {"budget": b["budget"],
                                          "greedy": {k: b["greedy"][k] for k in ("mitigations", "cost", "total_risk", "exposure")},
                                          "exact": {k: b["exact"][k] for k in ("mitigations", "cost", "total_risk", "exposure")}}
                                    for pct, b in plan["budgets"].items()},
                        "seconds": round(time.time() - t0, 1)})
        print(vid, label, "-> reference set residual", results[-1]["reference_set_M07_M09_M17_residual"],
              "| cheapest zero-risk set:", plan["cheapest_zero_goal_risk"])
    write_json(out_path("sensitivity.json"), results)
    return results


def write_tables(net, plan):
    with open(out_path("mitigation_table.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["scenario", "method", "budget_eur", "spent_eur", "mitigations", "risk_G1", "risk_G2", "risk_G3",
                    "total_risk", "exposure", "chordless_paths", "simple_paths_depth8"])

        def row(name, method, budget, d):
            w.writerow([name, method, budget, d["cost"], " ".join(d["mitigations"]),
                        d["goal_risk"]["G1"], d["goal_risk"]["G2"], d["goal_risk"]["G3"], d["total_risk"],
                        d["exposure"], d["chordless_paths"], d["simple_paths"]])
        row("baseline", "none", 0, plan["baseline"])
        for pct, b in plan["budgets"].items():
            row(f"{pct}% budget", "greedy", b["budget"], b["greedy"])
            row(f"{pct}% budget", "exact", b["budget"], b["exact"])
        row("all", "all 18 mitigations", plan["total_cost"], plan["all_mitigations"])
    with open(out_path("single_mitigation_effect.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        cols = ["id", "name", "type", "cost", "max_cvss_of_targets", "risk_after", "risk_reduction",
                "simple_paths_surviving", "simple_paths_total", "exposure_reduction", "reduction_per_10k_eur"]
        w.writerow(cols)
        for s in plan["single"]:
            w.writerow([s[c] for c in cols])
    with open(out_path("critical_elements.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        cols = ["element", "type", "chordless_paths_broken", "chordless_pct", "simple_paths_broken", "simple_pct"]
        w.writerow(cols)
        for r in plan["critical_elements"]:
            w.writerow([r[c] for c in cols])


def render_frontier(plan, all_scored):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(12, 4.6))
    # left: goal risk versus cost
    best = {}
    for c, sub, gr, x in all_scored:
        t = total(gr)
        if c not in best or t < best[c]:
            best[c] = t
    xs = sorted(best)
    run, fx, fy = None, [], []
    for c in xs:
        if run is None or best[c] < run - 1e-9:
            run = best[c]
            fx.append(c)
            fy.append(run)
    ax.step(fx + [max(xs)], fy + [fy[-1]], where="post", color="#1f4e9c", lw=2, label="exact frontier (min risk per cost)")
    for pct, b in plan["budgets"].items():
        ax.axvline(b["budget"], ls="--", color="#999999")
        ax.text(b["budget"], ax.get_ylim()[1] * 0.97, f" {pct}% budget", rotation=90, va="top", ha="left", fontsize=8)
    ax.set_xlabel("mitigation cost (EUR)")
    ax.set_ylabel("sum of goal target risks (0-30)")
    ax.set_title("Goal risk versus cost", fontsize=10)
    ax.legend(fontsize=8, loc="upper right")
    # right: exposure among subsets with zero goal risk
    zero = [(c, x) for c, sub, gr, x in all_scored if total(gr) < 1e-9]
    bx.scatter([c for c, _ in zero], [x for _, x in zero], s=5, color="#cccccc", label="subsets with zero goal risk")
    bestx = {}
    for c, x in zero:
        bestx[c] = min(x, bestx.get(c, 10 ** 9))
    run, gx, gy = None, [], []
    for c in sorted(bestx):
        if run is None or bestx[c] < run:
            run = bestx[c]
            gx.append(c)
            gy.append(run)
    bx.step(gx + [max(bestx)], gy + [gy[-1]], where="post", color="#1f4e9c", lw=2, label="exact frontier (min exposure per cost)")
    for pct, b in plan["budgets"].items():
        bx.axvline(b["budget"], ls="--", color="#999999")
        bx.scatter([b["greedy"]["cost"]], [b["greedy"]["exposure"]], marker="s", s=70, color="#e67e22", zorder=5,
                   label="greedy pick" if pct == "30" else None)
        bx.scatter([b["exact"]["cost"]], [b["exact"]["exposure"]], marker="o", s=70, color="#1f4e9c", zorder=5,
                   label="exact pick" if pct == "30" else None, edgecolor="white")
        bx.text(b["budget"], bx.get_ylim()[1] * 0.97, f" {pct}% budget", rotation=90, va="top", ha="left", fontsize=8)
    bx.set_xlabel("mitigation cost (EUR)")
    bx.set_ylabel("exposure (criticality-weighted hosts still compromisable)")
    bx.set_title("Exposure versus cost, among plans that secure all goals", fontsize=10)
    bx.legend(fontsize=8, loc="upper right")
    fig.tight_layout()
    fig.savefig(out_path("mitigation_frontier.png"), dpi=140)
    plt.close(fig)


def residual_analysis(net, plan, catalog):
    """Which Task-2 threats remain after the exact 60% plan, and with what treatment."""
    import residual
    residual.run(net, plan, catalog)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network")
    ap.add_argument("--sensitivity", action="store_true", help="re-run the optimisation for the model variants")
    a = ap.parse_args()
    if a.sensitivity:
        sensitivity(a.network)
        sys.exit(0)
    net, plan = run(a.network)
    b = plan["baseline"]
    print(f"baseline: goals {b['goal_risk']} total {b['total_risk']} chordless {b['chordless_paths']} "
          f"simple {b['simple_paths']}")
    print(f"scored {plan['subsets_scored']} subsets over {plan['paths_scored']} simple paths "
          f"in {plan['exhaustive_seconds']}s; irrelevant mitigations: {plan['irrelevant_mitigations']}")
    for pct, bd in plan["budgets"].items():
        for meth in ("greedy", "exact"):
            d = bd[meth]
            print(f"{pct}% (EUR {bd['budget']}) {meth:6}: cost {d['cost']:>6} {d['mitigations']} "
                  f"goals {d['goal_risk']} total {d['total_risk']} (fast {d['fast_total_risk']}) "
                  f"chordless {d['chordless_paths']} simple {d['simple_paths']} exposure {d['exposure']} "
                  f"(rebuilt {d['exposure_rebuilt']})")
