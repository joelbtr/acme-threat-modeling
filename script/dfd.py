"""DFD model (used by STRIDE) and renderers.

Level-0 is hand-authored (static DOT, see LEVEL0_DOT).  Level-1 is generated
from the validated model: processes = hosts, data stores = hosts holding
sensitive assets, external entities = ext-* endpoints, trust boundaries = zones.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import INTERNET, out_path  # noqa: E402

SENSITIVE = {"customer-pii", "payment-tokens", "ledger", "payroll", "hr-records", "ad-database",
             "password-hashes", "db-backups", "source-code", "deploy-keys", "ssh-keys", "vpn-credentials",
             "domain-admin-credentials-cached", "mailboxes", "audit-logs", "db-credentials", "session-data"}
ENCRYPTED = {"HTTPS", "SSH", "TLS", "SFTP"}

ZONE_COLOR = {"internet": "#f8d7da", "dmz": "#fff3cd", "corp-lan": "#e2efda", "server-lan": "#d9e8f5",
              "db-zone": "#e8daef", "dev-lan": "#ececec", "mgmt": "#fde9d9"}


def build_dfd(net):
    ext = sorted({e for f in net.flows.values() for e in (f["src"], f["dst"]) if str(e).startswith("ext-")})
    d = {"external": [{"id": e, "name": e[4:].capitalize(), "zone": "internet"} for e in ext],
         "processes": [], "stores": [], "flows": []}
    for hid in net.host_ids():
        h = net.hosts[hid]
        d["processes"].append({"id": hid, "name": h["name"], "zone": h["zone"], "crit": h["criticality"],
                               "services": [s["name"] for s in h["services"]], "role": h["role"]})
        sens = [a for a in h.get("data_assets", []) if a in SENSITIVE]
        if sens:
            d["stores"].append({"id": f"DS-{hid}", "host": hid, "zone": h["zone"], "assets": sens,
                                "crit": h["criticality"]})
    documented_pairs = set()
    for fid, f in net.flows.items():
        enc = f["protocol"].upper() in ENCRYPTED
        src_z = "internet" if f["src"].startswith("ext-") else net.hosts[f["src"]]["zone"]
        dst_z = "internet" if f["dst"].startswith("ext-") else net.hosts[f["dst"]]["zone"]
        d["flows"].append({"id": fid, "kind": "documented", "src": f["src"], "dst": f["dst"],
                           "protocol": f["protocol"], "data": f["data"], "encrypted": enc,
                           "src_zone": src_z, "dst_zone": dst_z})
        documented_pairs.add((f["src"], f["dst"]))
    for i, r in enumerate(net.rules, 1):
        pair = (r["src_host"], r["dst_host"])
        d["flows"].append({"id": f"R{i:02d}", "kind": "policy", "src": r["src_host"] if r["src_host"] != "*" else f"zone:{r['src_zone']}",
                           "dst": r["dst_host"] if r["dst_host"] != "*" else f"zone:{r['dst_zone']}",
                           "ports": r["ports"], "src_zone": r["src_zone"], "dst_zone": r["dst_zone"],
                           "documented": pair in documented_pairs, "protocol": "/".join(map(str, r["ports"])),
                           "data": "undocumented" if pair not in documented_pairs else "see data flow"})
    for tid, t in net.trusts.items():
        d["flows"].append({"id": tid, "kind": "trust", "src": t["from_host"], "dst": t["to_host"],
                           "protocol": t["type"], "data": "credentials", "grants": t["grants"],
                           "src_zone": net.hosts[t["from_host"]]["zone"], "dst_zone": net.hosts[t["to_host"]]["zone"]})
    return d


# ---------------------------------------------------------------------- Level-0 (hand-authored)
LEVEL0_DOT = r'''
digraph L0 {
  rankdir=LR; compound=true; fontname="Helvetica"; nodesep=0.5; ranksep=0.9;
  node [fontname="Helvetica", fontsize=11]; edge [fontname="Helvetica", fontsize=9];
  subgraph cluster_inet { label="Trust boundary 0: Internet (untrusted)"; style="dashed,filled"; fillcolor="#f8d7da"; color="#b02a37";
    cust [label="Customers", shape=box]; part [label="Partners", shape=box]; emp [label="Remote employees", shape=box];
    att [label="Threat actors\n(S1 external attacker)", shape=box, style="filled", fillcolor="#f5b7b1"]; }
  subgraph cluster_dmz { label="Trust boundary 1: DMZ (untrusted)"; style="dashed,filled"; fillcolor="#fff3cd"; color="#997404";
    P1 [label="P1\nPublic services\n(web shop, mail, DNS,\nVPN, FTP, reverse proxy)", shape=circle, width=1.7]; }
  subgraph cluster_int { label="Trust boundary 2: internal network (declared trusted, not verified)"; style="dashed,filled"; fillcolor="#eef3f8"; color="#41566b";
    P2 [label="P2\nCorporate IT\n(endpoints, printer)", shape=circle, width=1.5];
    P3 [label="P3\nBusiness applications\n(AD, files, wiki, app server)", shape=circle, width=1.7];
    P4 [label="P4\nSoftware delivery\n(GitLab, CI, dev)", shape=circle, width=1.5];
    P5 [label="P5\nAdministration\n& monitoring", shape=circle, width=1.4];
    subgraph cluster_data { label="Trust boundary 3: data tier (db-zone)"; style="dashed,filled"; fillcolor="#e8daef"; color="#6f42c1";
      D1 [label="D1 Customer data\n(PII, payment tokens)", shape=cylinder]; D2 [label="D2 Finance data\n(ledger, payroll)", shape=cylinder]; D3 [label="D3 HR data", shape=cylinder]; } }
  cust -> P1 [label="orders (HTTPS)"]; part -> P1 [label="partner files (FTP)"]; emp -> P1 [label="VPN session"];
  att -> P1 [label="attacks", color="#b02a37", style=dashed];
  P1 -> P3 [label="order requests, directory auth"]; P1 -> D1 [label="direct DB access (rule R10)", color="#b02a37"];
  P1 -> P2 [label="VPN pool access"];
  P2 -> P3 [label="AD, files, intranet"]; P3 -> D1 [label="customer records"]; P3 -> D2 [label="invoices"];
  P3 -> D1 [label="backups (SSH)", style=dotted]; P3 -> D3 [label="backups (SSH)", style=dotted];
  P5 -> P3 [label="administration (SSH)"]; P5 -> D1 [label="administration"]; P5 -> P2 [label="administration"];
  P5 -> P4 [label="administration"]; P2 -> P5 [label="SSH to jump host"]; P3 -> P5 [label="metrics"];
  P4 -> P3 [label="source, CI"]; P4 -> P1 [label="HTTP tests"];
}
'''


def _dot(src_text, png_path, extra=("-Gdpi=110",)):
    dot_path = png_path[:-4] + ".dot"
    with open(dot_path, "w", encoding="utf-8") as fh:
        fh.write(src_text)
    subprocess.run(["dot", "-Tpng", *extra, dot_path, "-o", png_path], check=True)


def render_level0():
    _dot(LEVEL0_DOT, out_path("dfd_level0.png"))


def level1_dot(net, dfd):
    L = ['digraph L1 { rankdir=LR; compound=true; fontname="Helvetica"; newrank=true; nodesep=0.25; ranksep=1.0;',
         'node [fontname="Helvetica", fontsize=9]; edge [fontname="Helvetica", fontsize=7];']
    clusters = {}
    for e in dfd["external"]:
        clusters.setdefault("internet", []).append(
            f'"{e["id"]}" [label="{e["name"]}\\n(external entity)", shape=box, style=filled, fillcolor="#ffffff"];')
    clusters.setdefault("internet", []).append(
        f'"{INTERNET}" [label="Internet\\n(S1 attacker)", shape=box, style=filled, fillcolor="#f5b7b1"];')
    for p in dfd["processes"]:
        lab = f'{p["id"]} {p["name"]}\\nC={p["crit"]}'
        clusters.setdefault(p["zone"], []).append(f'"{p["id"]}" [label="{lab}", shape=ellipse];')
    for s in dfd["stores"]:
        lab = f'{s["id"]}\\n' + "\\n".join(s["assets"][:3])
        clusters.setdefault(s["zone"], []).append(f'"{s["id"]}" [label="{lab}", shape=cylinder, fontsize=7];')
        L.append(f'"{s["host"]}" -> "{s["id"]}" [arrowhead=none, color="#888888", len=0.3, weight=5];')
    for z in net.zones:
        clusters.setdefault(z, []).append(f'"zone:{z}" [label="", shape=point, width=0.01, style=invis];')
    for z, nodes in clusters.items():
        trusted = net.zones[z]["trusted"]
        lab = f'Trust boundary: {z} ({"declared trusted" if trusted else "untrusted"})'
        L.append(f'subgraph "cluster_{z}" {{ label="{lab}"; style="dashed,filled"; fillcolor="{ZONE_COLOR.get(z, "#ffffff")}"; '
                 f'color="#555555"; fontsize=11;')
        L.extend(nodes)
        L.append("}")
    for f in dfd["flows"]:
        src, dst = f["src"], f["dst"]
        attrs = []
        if f["kind"] == "documented":
            attrs = [f'label="{f["id"]} {f["protocol"]}\\n{f["data"]}"', 'color="#1f4e9c"', 'penwidth=1.6']
            if not f["encrypted"]:
                attrs.append('fontcolor="#b02a37"')
        elif f["kind"] == "trust":
            attrs = [f'label="{f["id"]} {f["protocol"]}"', 'color="#c0392b"', 'style=dotted', 'penwidth=1.4',
                     'fontcolor="#c0392b"']
        else:
            if f["documented"]:
                continue
            attrs = [f'label="{f["id"]}:{f["protocol"]}"', 'color="#999999"', 'style=dashed']
            if src.startswith("zone:") and f["src_zone"] != f["dst_zone"]:
                attrs.append(f'ltail="cluster_{src[5:]}"')
            if dst.startswith("zone:") and f["src_zone"] != f["dst_zone"]:
                attrs.append(f'lhead="cluster_{dst[5:]}"')
        sd = f'"{src}"'
        dd = f'"{dst}"'
        L.append(f'{sd} -> {dd} [{", ".join(attrs)}];')
    L.append("}")
    return "\n".join(L)


def render_level1(net):
    dfd = build_dfd(net)
    _dot(level1_dot(net, dfd), out_path("dfd_level1.png"), extra=("-Gdpi=130",))
    return dfd


def render_matrix_png(net):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    nodes, mat = net.reach_matrix()
    hosts = net.host_ids()
    data = np.array([[len(mat[s][d]) for d in hosts] for s in nodes])
    fig, ax = plt.subplots(figsize=(11, 9))
    im = ax.imshow(data, cmap="Reds", vmin=0, vmax=max(3, data.max()))
    ax.set_xticks(range(len(hosts)), labels=[f"{h}\n{net.hosts[h]['zone'][:4]}" for h in hosts], fontsize=6)
    ax.set_yticks(range(len(nodes)), labels=[n if n == INTERNET else f"{n} {net.hosts[n]['zone']}" for n in nodes], fontsize=6)
    ax.set_title("Reachability matrix: number of declared service ports of the destination reachable from the source")
    fig.colorbar(im, ax=ax, shrink=0.6)
    fig.tight_layout()
    fig.savefig(out_path("reachability_matrix.png"), dpi=130)
    plt.close(fig)


def render_all(net):
    render_level0()
    render_level1(net)
    render_matrix_png(net)
    print("wrote DFD Level-0, Level-1 and reachability matrix PNGs in output/")


if __name__ == "__main__":
    import loader
    render_all(loader.load(sys.argv[1]))
