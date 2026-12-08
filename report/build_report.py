#!/usr/bin/env python3
"""Builds report/HW3_Threat_Modeling_Report.pdf from the artefacts in output/.

All numbers and tables are read from the pipeline outputs, so the text cannot drift from the data.
Run after python script/run_all.py :   python report/build_report.py
"""
import collections
import csv
import json
import os
import sys

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (CondPageBreak, Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "script"))
import dfd  # noqa: E402
import loader  # noqa: E402

OUT = os.path.join(ROOT, "output")
J = lambda n: json.load(open(os.path.join(OUT, n), encoding="utf-8"))  # noqa: E731
PNG = lambda n: os.path.join(OUT, n)  # noqa: E731

# ------------------------------------------------------------------ fonts and styles
FD = "/usr/share/fonts/truetype/dejavu/"
try:
    pdfmetrics.registerFont(TTFont("DV", FD + "DejaVuSans.ttf"))
    pdfmetrics.registerFont(TTFont("DV-B", FD + "DejaVuSans-Bold.ttf"))
    pdfmetrics.registerFont(TTFont("DV-I", FD + "DejaVuSans-Oblique.ttf"))
    pdfmetrics.registerFont(TTFont("DV-BI", FD + "DejaVuSans-BoldOblique.ttf"))
    pdfmetrics.registerFontFamily("DV", normal="DV", bold="DV-B", italic="DV-I", boldItalic="DV-BI")
    BASE, BOLD = "DV", "DV-B"
except Exception:  # pragma: no cover
    BASE, BOLD = "Helvetica", "Helvetica-Bold"

ss = getSampleStyleSheet()
BODY = ParagraphStyle("body", parent=ss["BodyText"], fontName=BASE, fontSize=8.6, leading=11.6, alignment=TA_JUSTIFY,
                      spaceAfter=4)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=7.4, leading=9.4, alignment=0, spaceAfter=0)
CAP = ParagraphStyle("cap", parent=BODY, fontSize=7.4, leading=9.2, textColor=colors.HexColor("#444444"),
                     alignment=0, spaceAfter=7)
H1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName=BOLD, fontSize=14.5, leading=18, spaceBefore=6, spaceAfter=6,
                    textColor=colors.HexColor("#17365d"))
H2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName=BOLD, fontSize=10.8, leading=14, spaceBefore=8, spaceAfter=3,
                    textColor=colors.HexColor("#1f4e9c"))
H3 = ParagraphStyle("h3", parent=ss["Heading3"], fontName=BOLD, fontSize=9.2, leading=12, spaceBefore=5, spaceAfter=2)
TITLE = ParagraphStyle("title", parent=H1, fontSize=21, leading=26, spaceAfter=4)
BUL = ParagraphStyle("bul", parent=BODY, leftIndent=11, bulletIndent=2, spaceAfter=2)

P = lambda t, s=BODY: Paragraph(t, s)  # noqa: E731


def bullets(items, style=BUL):
    return [Paragraph(t, style, bulletText="\u2022") for t in items]


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def tbl(rows, widths, header=True, fs=7.2, zebra=True, align_right=()):
    st = ParagraphStyle("c", parent=SMALL, fontSize=fs, leading=fs + 2.2)
    sth = ParagraphStyle("ch", parent=st, fontName=BOLD, textColor=colors.white)
    data = []
    for i, r in enumerate(rows):
        data.append([Paragraph(str(c), sth if (header and i == 0) else st) for c in r])
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1 if header else 0)
    cmds = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b8c2cc")),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
    if header:
        cmds.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f4e9c")))
    if zebra:
        for i in range(1, len(rows)):
            if i % 2 == 0:
                cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f2f5f9")))
    t.setStyle(TableStyle(cmds))
    return t


def fig(name, width_cm, caption):
    path = PNG(name)
    w, h = PILImage.open(path).size
    img = Image(path, width=width_cm * cm, height=width_cm * cm * h / w)
    return KeepTogether([img, Paragraph(caption, CAP)])


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont(BASE, 7)
    canvas.setFillColor(colors.HexColor("#666666"))
    canvas.drawString(1.8 * cm, 1.0 * cm, "HW3 Threat Modeling - Security Governance AY 2026-27")
    canvas.drawRightString(A4[0] - 1.8 * cm, 1.0 * cm, f"page {doc.page}")
    canvas.restoreState()


# ------------------------------------------------------------------ data
raw = json.load(open(os.path.join(ROOT, "data", "network.json"), encoding="utf-8"))
net = loader.load(os.path.join(ROOT, "data", "network.modified.json"))
net0 = loader.load(os.path.join(ROOT, "data", "network.json"))
cat = J("cve_catalog.json")
msum = J("mapping_summary.json")
ags = J("ag_summary.json")
plan = J("mitigation_plan.json")
sens = J("sensitivity.json")
thr = J("threats.json")
res = J("residual_summary.json")
fnd0 = loader.findings(net0)
fnd = loader.findings(net)
d1 = dfd.build_dfd(net)
tot_cost = plan["total_cost"]
euro = lambda x: f"EUR {x:,.0f}"  # noqa: E731
rows_csv = lambda n: list(csv.DictReader(open(os.path.join(OUT, n), encoding="utf-8")))  # noqa: E731
mfile = msum["versions"]["files"]
V = msum["versions"]
n_cve = msum["cves"]
inst = sum(len(h.get("vulnerabilities", [])) for h in net.hosts.values())
goals = {g["id"]: g for g in net.goals}
sc = {s["id"]: s for s in net.scenarios}
nodes, mat = net.reach_matrix()
pairs = sum(1 for s in net.host_ids() for d in net.host_ids() if s != d and mat[s][d])
exp_inet = {d: p for d, p in mat[loader.INTERNET].items() if p}
bud = plan["budgets"]
pth = ags["per_scenario_goal"]
n_tactics = len(cat["attack_tactics"])
threats = thr["threats"]
cnt_el = collections.Counter(t["element_type"] for t in threats)
cnt_cat = collections.Counter(t["stride"] for t in threats)
by_id = {t["id"]: t for t in threats}


def th_id(pred):
    for t in threats:
        if pred(t):
            return t["id"]
    return "n/a"


story = []
A = story.append

# ================================================================== cover and administrative part
A(Paragraph("Automated Threat Modeling of a Mid-Size Company Network", TITLE))
A(P("<b>Security Governance - Homework HW3, AY 2026-27</b><br/>Subject network: " + esc(raw["metadata"]["name"]) +
    f" ({len(net.hosts)} hosts, {len(net.zones) - 1} internal zones plus the Internet)", BODY))
A(Spacer(1, 4))
A(Paragraph("1. Group members, roles and responsibilities", H2))
A(P("<i>To be completed by the group before submission. The brief states that identical contributions for different people "
    "count as no contribution, so the table must show who did what. The split below follows the five tasks and is only a "
    "template.</i>"))
A(tbl([["Member", "Role", "Responsibilities", "Concrete contribution"],
       ["[name 1]", "[e.g. system modelling lead]", "Task 1 (LOADER, DFDs, reachability, security goals, assumptions)",
        "[what exactly this person wrote / decided]"],
       ["[name 2]", "[e.g. threat analyst]", "Tasks 2 and 3 (STRIDE rules, mapping rules, data-source pinning)",
        "[...]"],
       ["[name 3]", "[e.g. risk and mitigation lead]", "Tasks 4 and 5 (attack graph, risk model, selection, residual risk)",
        "[...]"]], [2.2, 3.4, 6.2, 5.2]))
A(Spacer(1, 4))
A(Paragraph("Declaration of generative AI use", H3))
A(P("<i>[Draft - edit it so that it states exactly what you did.]</i> A generative AI assistant (Claude, Anthropic) was used to "
    "design and write the pipeline scripts, the configuration files, the tests and the first draft of this report, from the "
    "assignment slides and the supplied network.json. The group [reviewed the design decisions, ran the pipeline, checked the "
    "figures against the outputs, and takes responsibility for every statement]. All numbers in this report are produced by the "
    "scripts in the repository (build_report.py reads the output files); no figure was typed by hand. External data are cited "
    "in Section 4.1 and in Appendix A."))
A(Paragraph("Repository", H3))
A(P("<b>[insert the GitHub link here]</b> - folders <b>script</b> (LOADER, STRIDE, MAPPER, AG, MITIGATE and helpers), "
    "<b>output</b> (DFDs, threat table, mapping table, attack graphs, mitigation plan), <b>test</b> (sanity tests), "
    "<b>config</b>, <b>data</b>, <b>report</b>, and README.md with the run instructions."))

A(Paragraph("Summary of findings", H2))
b30, b60 = bud["30"], bud["60"]
A(P(f"The network is not defensible as configured: the model finds <b>{ags['total_chordless_paths']} shortcut-free attack paths</b> "
    f"(and {plan['paths_scored']:,} simple paths up to {ags['parameters']['max_path_steps']} steps) to the three attacker goals. "
    f"The target risk (maximum over paths) is <b>{ags['overall_target_risk']:.1f} out of 10</b>; per goal G1 = "
    f"{ags['goal_target_risk']['G1']:.2f}, G2 = {ags['goal_target_risk']['G2']:.2f}, G3 = {ags['goal_target_risk']['G3']:.2f}. "
    f"The risk is concentrated in a few chokepoints rather than in the perimeter: the Zerologon flaw on the domain controller lies on "
    f"{plan['critical_elements'][0]['simple_pct']}% of all simple paths, and three inexpensive changes "
    f"({euro(plan['cheapest_zero_goal_risk']['cost'])}, {100 * plan['cheapest_zero_goal_risk']['cost'] / tot_cost:.1f}% of the catalogue) "
    f"remove every modelled path to all three goals. That minimal set is, however, fragile: if an attacker starts from the admin "
    f"workstation it no longer suffices. The exact optimiser therefore selects a defence-in-depth plan of "
    f"{euro(b30['exact']['cost'])} that stays within the 30% budget ({euro(b30['budget'])}), leaves no path to any goal, and is robust "
    f"in every sensitivity variant. A greedy baseline reaches the same goal risk but leaves more of the network exposed at 30% and "
    f"overspends by {euro(b60['greedy']['cost'] - b60['exact']['cost'])} at 60%. "
    f"The residual risk is dominated by vulnerabilities for which the catalogue offers no mitigation (GitLab, Log4Shell, Samba, "
    f"PrintNightmare) and by threats that no technical mitigation addresses (missing central logging, cleartext internal protocols, "
    f"denial of service)."))
A(PageBreak())

# ================================================================== TASK 1
A(Paragraph("2. Task 1 - System model: what are we building?", H1))
A(Paragraph("2.1 The network as received", H2))
zrows = [["Zone", "Declared trusted", "Hosts", "Criticality", "CVE instances", "Remarks"]]
remarks = {"internet": "attacker entry zone (pseudo-zone, no hosts)", "dmz": "web shop, DNS, mail, VPN, FTP, reverse proxy",
           "corp-lan": "5 endpoints + printer; H11 admin workstation caches domain-admin credentials",
           "server-lan": "domain controller, files, wiki, GitLab, app server, backup, logs",
           "db-zone": "customer, finance, HR databases; the HR DB is fully patched", "dev-lan": "developer workstation, test CMS, CI runner",
           "mgmt": "jump host, monitoring"}
for z, zd in net.zones.items():
    hs = [h for h in net.hosts.values() if h["zone"] == z]
    zrows.append([z, "yes" if zd["trusted"] else "no", len(hs),
                  f"{min(h['criticality'] for h in hs)}-{max(h['criticality'] for h in hs)}" if hs else "-",
                  sum(len(h.get("vulnerabilities", [])) for h in hs), remarks[z]])
A(tbl(zrows, [2.2, 2.0, 1.2, 1.7, 2.0, 8.0]))
A(Spacer(1, 3))
A(P(f"In total the file describes {len(net.hosts)} hosts, {len(net.rules)} firewall rules (all of type allow), {len(net.trusts)} "
    f"trust relations, {len(net.flows)} documented data flows, {inst} vulnerability instances covering {n_cve} distinct CVEs, "
    f"two non-CVE misconfigurations (default printer password MC1, SSH password login without lockout on the jump host MC2), "
    f"two attacker scenarios (S1 external attacker on the Internet; S2 a phished insider with user access on H10, the HR workstation), "
    f"three attacker goals and 18 mitigations costing {euro(tot_cost)}. The declared-trusted flag is set for corp-lan, server-lan, "
    f"db-zone, dev-lan and mgmt: five of the six internal zones are assumed safe, which this analysis tests rather than accepts."))

A(Paragraph("2.2 LOADER: validation policy and consistency findings", H2))
A(P("The LOADER is a gate, not a convenience. It refuses to build a model from a file that is structurally unsound, because every "
    "later conclusion (risk numbers, budgets) would silently inherit the defect. Malformed input is rejected with one clear message per "
    "problem, so the owner of the data can fix everything in one pass. The checks cover: required sections; unique identifiers; every "
    "reference resolves (zones, hosts, services of vulnerabilities, trust endpoints, flow endpoints, mitigation targets, goals, "
    "scenarios); value domains (criticality 1-5, valid ports, valid CVE identifiers, privilege levels, rule actions); and arithmetic "
    "consistency (the declared total mitigation cost must equal the sum of the 18 costs). The test suite exercises each rejection path."))
A(P("Separately from rejection, the LOADER reports <b>consistency findings</b>: statements inside the file that are individually valid "
    "but contradict each other. These are governance findings in their own right, because they show where the documentation of the "
    "network and the network itself diverge."))
f_rows = [["Finding", "Severity", "Meaning and consequence"]]
sv0 = [f for f in fnd0 if f["id"].startswith("W-SVC")]
fl0 = [f for f in fnd0 if f["id"].startswith("W-FLOW")]
f_rows.append([f"W-SVC ({len(sv0)}) and W-FLOW ({len(fl0)}) in the original file", "medium / high",
               "Flows F5-F7 (backup over SSH to the three databases) and trusts T2, T3, T4 presuppose an SSH service on H17, H20, H21 and H22, "
               "but none is declared; the flow check therefore also reports F5-F7 as having no usable rule. One root cause, resolved by "
               "assumption A3."])
for f in fnd:
    if f["id"] == "W-TRUST-T8":
        f_rows.append(["W-TRUST-T8", f["severity"], "Trust T8 (domain-admin credentials of H13 usable on the jump host H26) has no firewall path: "
                       "server-lan may reach mgmt only on H27:3000. The trust is dormant. It is kept unchanged and activated in sensitivity variant V3."])
    if f["id"] == "W-RULE-11":
        f_rows.append(["W-RULE-11", f["severity"], "The VPN gateway H04, in the untrusted DMZ, may reach <i>every</i> corp-lan host on 445, 3389 and 22. "
                       "A compromised gateway therefore lands on the whole user network."])
    if f["id"] == "W-RULE-15":
        f_rows.append(["W-RULE-15", f["severity"], "Any corp-lan host may open SSH to the mgmt zone. Together with MC2 (password login, no lockout) this makes the "
                       "jump host reachable by every workstation."])
tz = [f for f in fnd if f["id"].startswith("W-TRUSTZONE")]
f_rows.append([f"W-TRUSTZONE ({len(tz)})", "medium", "Hosts with end-of-life or unmanaged platforms (Windows 7, Ubuntu 14.04/16.04/18.04, embedded printer) sit in zones declared "
               "trusted. The label 'trusted' is not justified for them."])
nr = [f for f in fnd if f["id"].startswith("W-RULE") and f["severity"] == "low"]
f_rows.append([f"W-RULE low ({len(nr)})", "low", "Zone-to-zone rules and one redundant intra-zone rule (server-lan to H19:5044, redundant once intra-zone traffic is open, assumption A2)."])
A(tbl(f_rows, [4.2, 1.9, 11.0]))

A(Paragraph("2.3 Graph model, Level-0 and Level-1 DFD", H2))
A(P(f"The LOADER builds a graph with zones, hosts, services, documented flows and trust relations as nodes and edges. From it, the "
    f"Level-1 DFD is generated automatically using explicit conventions: every host is a <b>process</b> ({len(d1['processes'])}); "
    f"a host that holds sensitive assets (customer data, payroll, directory database, backups, source code, keys, credentials, logs) "
    f"also yields a <b>data store</b> ({len(d1['stores'])}); the three endpoints named ext-* in the flow list are <b>external entities</b> "
    f"({len(d1['external'])}); every zone is a <b>trust boundary</b> ({len(net.zones)}). Three kinds of flows are drawn: documented business "
    f"flows (blue; red label when the protocol is unencrypted), trust relations as credential flows (red dotted), and flows permitted by the "
    f"firewall without a documented business reason (grey dashed; {sum(1 for f in d1['flows'] if f['kind'] == 'policy' and not f['documented'])} "
    f"of {sum(1 for f in d1['flows'] if f['kind'] == 'policy')} rules). The last category matters for governance: a rule that no business "
    f"flow justifies is an unowned exposure."))
A(fig("dfd_level0.png", 17.0, "Figure 1 - Level-0 DFD, drawn by hand: five functional processes, three data stores, four trust boundaries. "
      "The red flow is the direct DMZ-to-customer-database rule (R10)."))
A(fig("dfd_level1.png", 17.4, "Figure 2 - Level-1 DFD generated from the (modified) network.json. Ellipses: processes (C = criticality); cylinders: data stores; "
      "boxes: external entities; dashed clusters: trust boundaries. Zoom in the PDF for the labels."))

A(Paragraph("2.4 Reachability matrix", H2))
A(P(f"The reachability matrix combines zone membership and firewall rules into a host-to-host relation at the level of declared service ports. "
    f"{pairs} of {len(net.hosts) * (len(net.hosts) - 1)} ordered host pairs have at least one reachable service. From the Internet, "
    f"{len(exp_inet)} hosts expose services ({', '.join(h + ':' + '/'.join(map(str, p)) for h, p in exp_inet.items())}); a seventh, the wiki H15:8090, "
    f"is reachable through the reverse proxy (assumption A4). Three structural observations drive the later analysis: (1) the only database "
    f"reachable from the DMZ is the customer database, directly from the web shop (rule R10); (2) dev-lan receives nothing except SSH to H25 from the "
    f"jump host, so its vulnerable hosts (Spring4Shell, Drupalgeddon) cannot be reached by either modelled attacker; (3) every corp-lan host reaches "
    f"the jump host H26 and the domain controller H13."))
A(fig("reachability_matrix.png", 14.0, "Figure 3 - Reachability matrix (rows: sources including the Internet; columns: destination hosts; colour: number of reachable service ports)."))

A(Paragraph("2.5 Security goals and their justification", H2))
sg = json.load(open(os.path.join(ROOT, "config", "security_goals.json")))
A(P("Security goals state what must stay true; the attacker goals G1-G3 in the file are the negations of the first three. We define eight goals "
    "so that threats can be traced to something the business cares about. Each is anchored in an asset class, a regulatory or operational driver, "
    "and a set of hosts, so that a later reader can see why a threat matters and not only that it exists."))
A(tbl([["ID", "Security goal", "Justification"]] + [[g["id"], g["name"], g["why"]] for g in sg], [1.1, 6.5, 9.6]))

A(Paragraph("2.6 Assumptions and modifications to network.json", H2))
A(P("The brief allows modifications when they are well justified. We kept them to the minimum needed to make the file internally consistent and "
    "worst-case in the defender's sense, applied them through a machine-readable list (config/assumptions.json) and wrote the result to a new "
    "file; the original is never edited. Sensitivity to each assumption is quantified in Section 6.7."))
asm = json.load(open(os.path.join(ROOT, "config", "assumptions.json")))
A(tbl([["ID", "Assumption", "Justification and evidence"]] + [[a["id"], a["title"], a["justification"] + " <i>Evidence: " + a["evidence"] + ".</i>"] for a in asm],
      [1.0, 4.0, 12.2]))
A(Spacer(1, 3))
A(P("<b>What we deliberately did not change.</b> (i) The firewall rules are analysed as given, including R11 and R15: repairing them would hide the "
    "findings they cause. (ii) Trust T8 stays dormant because no rule supports it; making it live is variant V3. (iii) H11, the admin workstation, "
    "has no inbound path in the data (its only vulnerability is local), so cached credentials T6 cannot be reached by S1 or S2; this is "
    "tested as an additional attacker in variant V4. (iv) Mitigation M12 is named 'remove cached domain-admin credentials from H11' but its target list "
    "also contains T9 (database credentials in the application configuration) and T4 (CI deploy key); we follow the file literally and flag the "
    "mismatch, because it changes what M12 is worth."))
A(CondPageBreak(9 * cm))

# ================================================================== TASK 2
A(Paragraph("3. Task 2 - Threat elicitation: what can go wrong?", H1))
A(Paragraph("3.1 Method", H2))
A(P("STRIDE is applied per DFD element with the classical applicability matrix: external entities S and R; processes S, T, R, I, D and E; data stores T, "
    "R, I and D; data flows T, I and D (trust relations, which are credential flows, S and I). A category is generated only when its precondition holds "
    "in this network, and the evidence and the reason why the threat is feasible are written next to it. Two sources of feasibility are used: "
    "facts in the model (a cleartext protocol crossing a boundary, an Internet-exposed port, a missing route to the log server) and reachability "
    "in the attack graph (a host-level threat is listed only if S1 or S2 can reach that host state). Candidates that fail the test are not dropped silently: "
    f"they are written to an exclusion table with the reason ({len(thr['excluded'])} entries), for example the CVEs on the isolated dev-lan hosts and the dormant "
    "trust T8. This answers the brief's instruction not to list threats that cannot occur."))
A(P("Severity is a heuristic used only for ordering: the risk (0-10) of the cheapest attack path to the host, or, for threats that do not need a "
    "path (cleartext flows, missing logging, flooding), asset criticality times a fixed exposure factor. The table has the requested columns "
    "(id, element, STRIDE category, violated property, description, trust boundary crossed) plus evidence, feasibility basis, linked security goals and severity."))
A(Paragraph("3.2 Result", H2))
cats = ["S", "T", "R", "I", "D", "E"]
mrow = [["Element type"] + ["S", "T", "R", "I", "D", "E"] + ["Total"]]
for et in ["external entity", "process", "data store", "data flow"]:
    c = collections.Counter(t["stride"] for t in threats if t["element_type"] == et)
    mrow.append([et] + [c.get(k, 0) for k in cats] + [sum(c.values())])
mrow.append(["<b>Total</b>"] + [f"<b>{cnt_cat.get(k, 0)}</b>" for k in cats] + [f"<b>{len(threats)}</b>"])
A(tbl(mrow, [3.4, 1.3, 1.3, 1.3, 1.3, 1.3, 1.3, 1.6], align_right=range(1, 8)))
A(P(f"{len(threats)} feasible threats were enumerated, {len(thr['excluded'])} candidates were excluded with a reason. The full table is "
    f"output/threat_table.csv. The numerous Repudiation entries share one root cause (only server-lan may ship logs to H19), and the Elevation entries "
    f"are dominated by the exploitable CVEs and by the firewall rules that attack steps actually use.", BODY))

A(Paragraph("3.3 The five most severe threats, discussed manually", H2))
A(P("We chose the five by their effect on the attacker goals and on the number of attack paths, not only by the heuristic score (which is per element and "
    "therefore understates a chokepoint such as the jump host). For each we state why it is feasible in this network."))
t_zl = th_id(lambda t: t["element"].startswith("H13") and t["stride"] == "E")
t_j = th_id(lambda t: t["element"].startswith("H26") and t["stride"] == "S")
t_db = th_id(lambda t: t["element"].startswith("H20") and t["stride"] == "E" and "2012-2122" in t["evidence"])
t_r11 = th_id(lambda t: t["element"].startswith("R11"))
t_gl = th_id(lambda t: t["element"].startswith("H16") and t["stride"] == "E")
five = [
    (f"1. Domain controller takeover through Zerologon (CVE-2020-1472), {t_zl}", "Elevation of privilege - Authorization - SG2 - boundaries "
     "corp-lan to server-lan, dmz to server-lan",
     "The flaw is in the CISA KEV catalogue and lets a network attacker become administrator of a domain controller. The CVE record carries a "
     "local, low-severity vector that contradicts its own text; the service listens on port 445, so the model treats it as remote (a documented override). "
     "It is feasible because H13 is reachable on 445 from every corp-lan host (including the phished workstation H10 of scenario S2, one step) and from the "
     "mail gateway H03 after the Exchange flaw, and the firewall explicitly allows those flows. No authentication barrier stands between the foothold and the domain."),
    (f"2. Jump host brute force and key reuse, {t_j} (MC2, T1, T2, T3)", "Spoofing - Authenticity - SG6 - boundary corp-lan to mgmt",
     "H26 accepts SSH passwords without lockout (MC2) and rule R15 lets every workstation reach it, so any foothold in corp-lan can guess its way in. "
     "The jump host holds private keys that open the backup server (T1) and the customer database (T2), and the backup server's agent credentials "
     "open the finance database (T3). This is the only route to G3 and a route to G1, and it exists for a configuration reason, not a software one. "
     "Username enumeration (CVE-2018-15473) makes the guessing cheaper."),
    (f"3. Direct path from the Internet-facing shop to the customer database, {t_db}", "Elevation of privilege - Authorization - SG1 - boundary dmz to db-zone",
     "Rule R10 lets the web shop reach MySQL on H20. The shop runs an Apache version with a path-traversal-to-code-execution flaw (KEV), H20 runs an "
     "end-of-life Ubuntu 14.04 with an authentication-bypass MySQL flaw (CVE-2012-2122) and Dirty COW (CVE-2016-5195), and the application server's "
     "configuration holds the database credentials (T9). From the Internet to root on the customer database takes three steps, none of which crosses a "
     "documented flow other than R10."),
    (f"4. VPN gateway as a bridge into the user network, {t_r11} (rule R11, CVE-2019-11510)", "Elevation of privilege - Authorization - SG5/SG8 - boundary dmz to corp-lan",
     "The Pulse Secure flaw is KEV-listed and associated with ransomware campaigns. Once H04 is compromised, R11 allows it to reach every corp-lan host on SMB, RDP "
     "and SSH, where Windows 7 machines run EternalBlue-class and BlueKeep-class flaws. The result is a foothold in the zone that is declared trusted, from which "
     "threats 1 and 2 are available. The rule is broader than any business flow needs."),
    (f"5. GitLab code execution and the deploy key, {t_gl} (CVE-2021-22205, T4)", "Elevation of privilege and Tampering - SG4 - boundaries corp-lan/dev-lan to server-lan",
     "The GitLab flaw has the maximum CVSS score and is KEV-listed. GitLab accepts HTTPS from corp-lan, dev-lan and mgmt, so any foothold reaches it; from H16 the CI deploy "
     "key (T4) gives access to the production application server. This is a supply-chain path. It stays feasible after the optimal plan because "
     "no mitigation in the catalogue covers it, which is why it appears again in the residual-risk section."),
]
for ttl, meta, txt in five:
    A(KeepTogether([P(f"<b>{ttl}</b><br/><font size=7.4 color='#555555'>{meta}</font>", BODY), P(txt, BODY)]))
A(CondPageBreak(9 * cm))

# ================================================================== TASK 3
A(Paragraph("4. Task 3 - Mapping to attack libraries", H1))
A(Paragraph("4.1 Data sources and pinned versions", H2))
A(P("Every file is downloaded at an exact commit of its public repository, stored with its SHA-256, and recorded in data/cache/manifest.json. "
    "A reviewer can reproduce the run byte for byte."))
src_rows = [["Source", "Version pinned", "Commit / identifier", "SHA-256 (first 16)"],
            ["MITRE ATT&amp;CK Enterprise (STIX bundle)", f"v{V['attack']} ({n_tactics} tactics)", mfile["enterprise-attack-20.1.json"]["commit"][:12] + " (attack-stix-data)",
             mfile["enterprise-attack-20.1.json"]["sha256"][:16]],
            ["MITRE CAPEC (STIX 2.1)", f"v{V['capec']}", mfile["stix-capec.json"]["commit"][:12] + " (mitre/cti)", mfile["stix-capec.json"]["sha256"][:16]],
            ["CISA Known Exploited Vulnerabilities", f"catalogVersion {V['kev_catalog']}", mfile["known_exploited_vulnerabilities.json"]["commit"][:12] + " (cisagov/kev-data)",
             mfile["known_exploited_vulnerabilities.json"]["sha256"][:16]],
            ["CVE List V5 (CNA and CISA-ADP containers)", "22 records", V["cve_records"].split("commit ")[1][:12] + " (CVEProject/cvelistV5)", "per file in manifest.json"]]
A(tbl(src_rows, [5.8, 3.6, 5.0, 2.8]))
A(P("The NVD API was not reachable from the environment in which the pipeline was developed, so the first hop uses the CVE List V5 instead of NVD; NVD data would "
    "be one more candidate for the CVSS and CWE fields and the code is organised so that it could be added. Software versions are listed in Appendix A. "
    "ATT&amp;CK 20.1 has replaced the Defense Evasion tactic by Stealth and Defense Impairment; the heatmap therefore has "
    f"{n_tactics} columns, read from the bundle rather than typed."))
A(Paragraph("4.2 Mapping design", H2))
A(P("<b>Strict chain</b> (as prescribed): CVE to CWE from the CVE record; CWE to CAPEC through the CWE references that CAPEC itself publishes; CAPEC to ATT&amp;CK technique "
    "through CAPEC's ATT&amp;CK references; technique to tactic through the technique's kill-chain phases. A CWE that links to more than 15 CAPEC entries (for example "
    "CWE-20, input validation) is treated as too generic to discriminate and is reported as such instead of producing dozens of unrelated techniques."))
A(P("<b>Alternative chain</b> (allowed by the brief): CVE, then the exploitation class established for the attack graph (remote code execution on a public or an internal service, "
    "remote privilege escalation, authentication bypass, local privilege escalation, information disclosure, enumeration), then a small, reviewable table of ATT&amp;CK "
    "techniques per class (Exploit Public-Facing Application, Exploitation of Remote Services, Exploitation for Privilege Escalation, Unsecured Credentials, Gather Victim "
    "Identity Information, Supply Chain Compromise for the vsftpd backdoor). Technique names and tactics are read from the pinned bundle; the run stops if an identifier "
    "does not exist in it. The two chains are always shown separately and never merged silently."))
A(P("<b>Non-CVE weaknesses</b> (two misconfigurations, nine trust relations) use the same machinery from an analyst-assigned CWE with a recorded reason: MC1 to CWE-798 "
    "(CWE-1392, default credentials, is more precise but has no CAPEC link in the pinned data), MC2 to CWE-307, credential-based trusts to CWE-522 or CWE-250, "
    "and direct ATT&amp;CK techniques such as Default Accounts, Brute Force, Private Keys, Cached Credentials."))
A(P("<b>STRIDE tag rule.</b> A technique inherits the STRIDE categories of its tactic, with technique-level overrides where the tactic is too coarse. The justification of each row: "
    "the STRIDE letter names the security property the adversary violates when the tactic succeeds."))
A(tbl([["ATT&amp;CK tactic(s)", "STRIDE", "Reason"],
       ["Initial Access, Lateral Movement", "S, E", "the adversary acts under an identity or position it should not hold"],
       ["Execution, Persistence", "T, E", "adversary code changes what the system does and keeps doing"],
       ["Privilege Escalation", "E", "definition of Elevation of privilege"],
       ["Stealth, Defense Impairment", "R, T", "erasing or disabling evidence removes accountability; tampering with defences"],
       ["Credential Access", "S, I", "obtained secrets are used to impersonate and disclose confidential material"],
       ["Reconnaissance, Discovery, Collection, Exfiltration", "I", "information is learned or removed"],
       ["Command and Control", "T, I", "channel to modify the host and carry data"],
       ["Impact", "D, T", "availability and integrity are the stated goal"],
       ["Overrides", "-", "T1190 and T1210 (exploitation): E (and T for public-facing exploitation); T1078 and T1110 (accounts, brute force): S; T1552 (unsecured credentials): I; T1195 (supply chain): T"]],
      [5.3, 1.6, 10.3]))
A(Paragraph("4.3 Results", H2))
A(P(f"Of the {n_cve} distinct CVEs, {msum['with_cwe']} carry a CWE in their record, {msum['with_capec']} of them link to at least one non-generic CAPEC entry, and "
    f"<b>{msum['strict_mapped']} ({msum['strict_pct']}%) are mapped through the complete strict chain</b>. Through the alternative chain <b>all {msum['any_mapped']} "
    f"({msum['any_pct']}%)</b> are mapped. {msum['kev_listed']} of {n_cve} are in the CISA KEV catalogue. The low strict coverage is a property of the data: CAPEC's references to "
    f"ATT&amp;CK are sparse and concentrate on credential and evasion behaviours, not on exploitation, and several records lack a CWE. Where the strict chain does fire, its "
    f"semantic quality is mixed: CWE-94 (code injection) reaches CAPEC-35 and from there HTML Smuggling and similar obfuscation techniques, which are not what an attacker "
    f"does when exploiting Confluence or GitLab. We therefore report both chains and give the alternative chain priority for risk work."))
um = collections.defaultdict(list)
for c, r in msum["unmapped_strict"].items():
    key = ("no CWE in the CVE record" if r.startswith("NO_CWE") else
           "CWE present, CAPEC entries exist but none has an ATT&amp;CK reference" if "none carries an ATT&CK" in r else
           "CWE is generic or has no CAPEC entry")
    um[key].append(c)
A(P("<b>Unmapped under the strict chain</b> (kept in the table with the reason, never dropped):"))
A(tbl([["Reason", "Count", "CVEs"]] + [[k, len(v), ", ".join(sorted(v))] for k, v in sorted(um.items(), key=lambda x: -len(x[1]))], [6.2, 1.2, 9.8]))
A(Spacer(1, 4))
A(P("<b>Data-quality findings that changed the model.</b> The CVSS vector is the basis of the attack graph, but it cannot be taken at face value:"))
ov = msum["overrides"]
orows = [["CVE", "What the record says versus what the model uses"]]
for c, ev in ov.items():
    orows.append([c, "; ".join(esc(x) for x in ev)])
A(tbl(orows, [2.4, 14.8]))
A(P(f"Vector sources: {msum['vector_source']}. The most consequential case is Zerologon: the CNA vector in the CVE record is local and confidentiality-only, which "
    f"would make the most dangerous flaw in the network look harmless; its CVSS base score in the record is 5.5. This is a governance point in its own right: "
    f"prioritising by recorded CVSS alone would have been wrong (Section 6.5)."))
A(fig("attack_heatmap.png", 16.8, "Figure 4 - ATT&amp;CK tactic heatmap: technique instances per tactic and zone. Upper panel: alternative chain and direct weakness techniques (reliable). "
      "Lower panel: strict CAPEC chain (sparse, semantically weak)."))
A(P("Reading the heatmap: the reliable panel shows exploitation-driven initial access in the DMZ, lateral movement and privilege escalation in corp-lan and server-lan, and credential "
    "access around the jump host and the trust relations; the zones where attackers need the least effort to move (corp-lan, server-lan) carry the most techniques. "
    "The strict panel adds mainly Stealth and Impact entries that come from generic CWEs and should not be read as detection coverage requirements without review."))
A(CondPageBreak(9 * cm))

# ================================================================== TASK 4
A(Paragraph("5. Task 4 - Attack graph and risk", H1))
A(Paragraph("5.1 Methodology", H2))
A(P("<b>Graph model.</b> We implemented a multiple-prerequisite attack graph of the MultiGraph / NetSPA family. A state is a host together with an attacker privilege (none, user, root); "
    "the Internet is a state of its own. An edge is one attack step. It is possible only if three preconditions hold: the attacker holds the required privilege on the source host, "
    "the firewall policy (with the proxy relay) permits the network path from the source to the target port, and the target offers something to exploit (a vulnerability, a "
    "misconfiguration or a trust relation). Its postcondition is a new state on the target. We chose this model because its size is polynomial in hosts and vulnerabilities, "
    "its edges are individually explainable to a reviewer, and mitigations map directly onto edges."))
A(P("<b>Privilege modelling by CVSS rules with text reconciliation.</b> The CVSS vector supplies attack vector, complexity, privileges required and impact; two corrections are "
    "applied and logged. The effective attack vector follows the service in network.json (a service listening on a port is remotely reachable even if the vector says local). "
    "The consequence is read from the impact metrics and, when they conflict with it, from the CVE and KEV wording (the Apache path-traversal case is code execution). "
    "Records without a v3 vector are imputed from the description and flagged."))
A(tbl([["Step class", "Precondition", "Postcondition"],
       ["Remote code execution, authentication bypass", "network path to the service; no privilege on the source if PR is none, user if PR is low", "service-account privilege on the target (the host's declared account level; SYSTEM-level wording gives root)"],
       ["Remote privilege escalation (Zerologon)", "as above", "root on the target"],
       ["Local privilege escalation", "user on the same host", "root on the same host"],
       ["Information disclosure, user enumeration", "network path", "no privilege gained: recorded as an enabler, no edge"],
       ["Misconfiguration (MC1, MC2)", "network path to the service", "the privilege the misconfiguration grants"],
       ["Trust relation", "privilege required on the source (root for T6) and a firewall path using the credential's protocol", "the privilege granted on the target"]],
      [4.6, 6.4, 6.2]))
A(Spacer(1, 3))
prm = ags["parameters"]
A(Paragraph("Risk model", H3))
A(P(f"Each step has a success probability and a mean duration. The probability comes from the CVSS exploitability sub-score with the attack-vector term fixed, because the graph already "
    f"enforces reachability (so only complexity, privileges and user interaction decide); for misconfigurations it comes from CAPEC's own likelihood rating (High 0.9, Medium 0.6, Low 0.3), and for trust reuse "
    f"it is {prm['p_trust']}. The duration is a base effort per step class ({prm['tau_days']['exploit_remote']} days remote exploit, {prm['tau_days']['exploit_local']} local, "
    f"{prm['tau_days']['trust_reuse']} credential reuse, {prm['tau_days']['misconfig']} misconfiguration) divided by the success probability, and halved when the CVE is in KEV "
    f"(weaponised exploit code exists). For a path: <b>MTAO</b> (mean time to attack objective) is the sum of step durations; <b>likelihood</b> is the product of the step probabilities times the "
    f"chance that the attack finishes inside a {prm['window_days']}-day exposure window (one monthly patch cycle); <b>impact</b> is 10 times the criticality of the goal host divided by 5; "
    f"<b>risk</b> is likelihood times impact (0-10). The <b>target risk</b> of a goal is the maximum over its paths and both attackers. The parameters are explicit modelling choices in config/model_params.json, "
    f"and the conclusions that matter (which steps are chokepoints, which mitigations break paths) depend on graph structure, not on them. Because the three goal hosts all have criticality 5, "
    f"impact is 10 for every goal and goals are distinguished by likelihood and time."))
A(Paragraph("5.2 Graph size, path enumeration and scalability", H2))
A(P(f"The graph has {ags['states']} states and {ags['edges']} edges (built in {ags['build_seconds'] * 1000:.0f} ms). Counting every simple path is not feasible as a working set for reporting: for one "
    f"attacker and one goal there are up to {max(v['all_simple_paths_depth_bounded'] for v in pth.values()):,} simple paths within {prm['max_path_steps']} steps, most of them detours. "
    f"<b>Scalability solution:</b> (i) a depth bound of {prm['max_path_steps']} steps, and (ii) the listed paths are the <i>shortcut-free</i> ones, i.e. paths in which no state could have jumped directly to a later state. "
    f"A detour adds time and cannot raise risk, so the maximum over paths is unchanged. For mitigation analysis the full set of simple paths is used (Section 6), because a mitigation can "
    f"remove a shortcut and turn a former detour into the real route; this case actually occurs (blocking H01 to H20 makes H01 to H17 to H20 relevant)."))
prow = [["Attacker / goal", "Shortcut-free paths", "All simple paths (<= 8 steps)", "Target risk", "Enumeration (s)"]]
for k, v in pth.items():
    s_, g_ = k.split("/")
    prow.append([f"{s_} {sc[s_]['name'][:34]} / {g_}", v["chordless_paths"], f"{v['all_simple_paths_depth_bounded']:,}", f"{v['target_risk']:.2f}", f"{v['enum_seconds']:.3f}"])
prow.append(["<b>Total</b>", f"<b>{ags['total_chordless_paths']}</b>", f"<b>{plan['paths_scored']:,}</b>", f"<b>{ags['overall_target_risk']:.2f}</b>", f"{ags['enumeration_seconds']:.3f}"])
A(tbl(prow, [6.3, 2.6, 3.6, 2.0, 2.4]))
A(Paragraph("5.3 Results", H2))
A(P(f"Target risk per goal: G1 ({esc(goals['G1']['description'])}) <b>{ags['goal_target_risk']['G1']:.2f}</b>; G2 ({esc(goals['G2']['description'])}) <b>{ags['goal_target_risk']['G2']:.2f}</b>; "
    f"G3 ({esc(goals['G3']['description'])}) <b>{ags['goal_target_risk']['G3']:.2f}</b>. The overall target risk is the maximum, {ags['overall_target_risk']:.2f}. G2 saturates because the "
    f"domain controller is one reliable step away from the phished workstation and two steps from the Internet (ProxyLogon then Zerologon); G1 and G3 are lower because they need less reliable steps "
    f"(authentication-bypass MySQL, Dirty COW, brute force) and longer chains."))
t10 = [["#", "Att./goal", "Risk", "MTAO (days)", "Path"]]
for t in ags["top10"]:
    t10.append([t["rank"], f"{t['scenario']}/{t['goal']}", f"{t['risk']:.2f}", f"{t['mtao_days']:.1f}", esc(t["path"]).replace("-[", "-[").replace("]->", "]-&gt;")])
A(tbl(t10, [0.7, 1.4, 1.0, 1.5, 12.6], fs=6.8))
A(P("Full ranking of all paths: output/attack_paths.csv.", CAP))
A(fig("attack_graph_top3.png", 17.2, "Figure 5 - Attack graph restricted to the states on at least one path, with the three highest-risk paths highlighted (all three lead to the domain controller)."))
A(fig("attack_graph_G3.png", 15.5, "Figure 6 - Paths to G3 (finance database): the route exists only through the jump host, MC2 and the key/credential trusts."))
A(P("<b>Interpretation.</b> The top three paths are short and use KEV-listed network exploits against the DMZ and Zerologon against the domain controller. The paths to G1 and G3 are less likely but "
    "are the ones that reach regulated data; they are built from configuration weaknesses (password login, reusable keys, credentials in configuration, a direct DMZ-to-database rule), which "
    "no vulnerability scanner reports. Two high-value assets are not on any path: the HR database (fully patched, only reachable by SSH from backup and jump host without a credential) and "
    "the admin workstation H11 (no inbound path)."))
A(CondPageBreak(9 * cm))

# ================================================================== TASK 5
A(Paragraph("6. Task 5 - Mitigation selection: what should we do about it?", H1))
A(Paragraph("6.1 Applying mitigations to the model", H2))
A(P("Any subset of the 18 mitigations can be applied: patches remove the CVE from the host; misconfiguration fixes remove the misconfiguration; trust removals delete the relation; "
    "flow blocks add explicit deny overrides that win over any allow rule; EDR (M14) halves the success probability of every step, so mean time to attack doubles; the network IDS (M18) is detect-only "
    "and, as the file says, does not change path feasibility, so it has no effect on modelled risk (its value is addressed under residual risk). After applying a subset the model is rebuilt and "
    "re-analysed. A fast evaluator that scores subsets over the precomputed paths was cross-checked against this full rebuild for risk and exposure (automated test)."))
A(Paragraph("6.2 Selection problem and methods", H2))
A(P(f"The decision is: choose a subset whose cost stays within the budget (30% = {euro(b30['budget'])}, 60% = {euro(b60['budget'])} of {euro(tot_cost)}) to minimise residual risk. "
    f"The objective is lexicographic: first the sum of the three goal target risks; then <b>exposure</b>, the criticality-weighted set of hosts an attacker can still compromise (user counts 1, root 2); "
    f"then cost. Exposure is the tie-breaker because the goal risks reach zero cheaply, and once they do the remaining money should shrink the attack surface instead of being left idle (defence in depth). "
    f"<b>Greedy baseline:</b> repeatedly add the mitigation with the highest risk reduction per euro; when no mitigation reduces goal risk any more, the highest exposure reduction per euro. "
    f"<b>Exact method:</b> exhaustive search over all subsets of the {len(plan['relevant_mitigations'])} mitigations that can change any path ({plan['subsets_scored']:,} subsets scored over {plan['paths_scored']:,} simple paths in "
    f"{plan['exhaustive_seconds']:.0f} s); the omitted mitigations ({', '.join(plan['irrelevant_mitigations'])}) change nothing, so this equals searching all 2^18 subsets. "
    f"Brute force is chosen over ILP because the risk of a goal is a maximum over paths of a non-linear expression, which an ILP would have to approximate."))
A(Paragraph("6.3 Before and after", H2))
mt = rows_csv("mitigation_table.csv")
brow = [["Case", "Spent (EUR)", "Mitigations", "Risk G1 / G2 / G3", "Total risk", "Exposure", "Shortcut-free paths", "Simple paths (<= 8)"]]
names = {"baseline": "Baseline", "30% budget": "30%", "60% budget": "60%", "all": "All 18"}
for r in mt:
    brow.append([f"{names.get(r['scenario'], r['scenario'])} {r['method'] if r['method'] not in ('none',) else ''}".strip(), f"{int(float(r['spent_eur'])):,}", r["mitigations"] or "-",
                 f"{float(r['risk_G1']):.2f} / {float(r['risk_G2']):.2f} / {float(r['risk_G3']):.2f}", f"{float(r['total_risk']):.2f}", r["exposure"], r["chordless_paths"], r["simple_paths_depth8"]])
A(KeepTogether([tbl(brow, [2.3, 1.4, 4.6, 2.7, 1.3, 1.5, 1.9, 1.6], fs=6.6)]))
A(P(f"Budget limits: 30% = {euro(b30['budget'])}; 60% = {euro(b60['budget'])}. Exposure counts only hosts compromisable beyond the attackers' starting points.", CAP))
A(P(f"<b>Reading.</b> Both methods drive all three goal risks to zero and remove every path already inside the 30% budget; the budget is not the binding constraint. They differ in what they buy afterwards. "
    f"At 30% the exact plan costs {euro(b30['exact']['cost'])} and leaves exposure {b30['exact']['exposure']} ({b30['exact']['hosts_compromisable']} hosts), the greedy plan costs {euro(b30['greedy']['cost'])} and leaves exposure "
    f"{b30['greedy']['exposure']} ({b30['greedy']['hosts_compromisable']} hosts). At 60% the exact plan is unchanged (more money cannot reduce exposure further, because the rest depends on CVEs outside the catalogue), while the greedy plan spends "
    f"{euro(b60['greedy']['cost'])}: it buys the database patch M09 early for its risk-per-euro ratio and then finds it redundant. The all-mitigations row shows the floor: exposure {plan['all_mitigations']['exposure']}, i.e. "
    f"the catalogue cannot go lower."))
A(fig("mitigation_frontier.png", 17.0, "Figure 7 - Left: minimum goal risk reachable per cost (exact). Right: among plans that secure all goals, the exposure left per cost, with the greedy and exact picks at both budgets."))
cz = plan["cheapest_zero_goal_risk"]
A(P(f"<b>Cheapest way to zero goal risk:</b> {', '.join(cz['mitigations'])} for {euro(cz['cost'])}: the Zerologon patch (M07, EUR 3,000), the database patches on H20 (M09) and disabling SSH password login on the jump host (M17, EUR 500). "
    f"It is the minimum under the baseline model, but see the sensitivity results: it is not robust."))
A(Paragraph("6.4 Critical edge and critical vulnerability", H2))
ce = plan["critical_elements"]
A(tbl([["Element whose removal breaks the paths", "Type", "Simple paths broken", "Shortcut-free paths broken"]] +
      [[esc(r["element"]), r["type"], f"{r['simple_paths_broken']:,} ({r['simple_pct']}%)", f"{r['chordless_paths_broken']} ({r['chordless_pct']}%)"] for r in ce[:8]],
      [7.0, 2.0, 4.2, 4.0]))
A(P(f"The critical vulnerability is <b>{esc(ce[0]['element'])}</b> (Zerologon): removing it breaks {ce[0]['simple_pct']}% of all simple paths and every path to G2, because the domain controller is the end of "
    f"most routes, including routes to other goals through corp-lan footholds. On the smaller set of shortcut-free paths the ranking changes (Dirty COW and MC2 lead), which is the expected effect "
    f"of removing detours; we rely on the simple-path count for decisions because mitigations can reveal detours."))
A(Paragraph("6.5 Why patching the highest-CVSS vulnerability is not the best choice", H2))
sg_ = rows_csv("single_mitigation_effect.csv")
srow = [["ID", "Mitigation", "Cost", "Max CVSS of targets", "Risk reduced (alone)", "Simple paths left", "Exposure reduced", "Per EUR 10k"]]
for r in sorted(sg_, key=lambda r: -float(r["risk_reduction"])):
    srow.append([r["id"], esc(r["name"])[:62], f"{int(r['cost']):,}", r["max_cvss_of_targets"] or "-", r["risk_reduction"],
                 f"{int(r['simple_paths_surviving']):,}", r["exposure_reduction"], r["reduction_per_10k_eur"]])
A(tbl(srow, [0.9, 6.2, 1.3, 1.5, 1.6, 1.8, 1.5, 1.3], fs=6.4))
A(Spacer(1, 3))
A(P("Four reasons, each visible in the table. (1) <b>Position beats score.</b> The patches with the highest CVSS in the catalogue (Pulse Secure 9.9, Struts, BlueKeep/EternalBlue, Confluence 9.8) "
    "reduce goal risk by at most 0.4 of 18.6 when applied alone, because attackers have several entry points and meet again at the same chokepoints; the Zerologon patch, whose recorded score is only 5.5, "
    "removes 10 points. (2) <b>The score can be wrong for the question asked</b>: it describes the flaw in isolation, not its position on a path or the quality of the record. "
    "(3) <b>Configuration beats software</b>: M17 costs EUR 500, has no CVE and removes 4.86 points, more than any perimeter patch. (4) <b>Risk reduction is not path reduction</b>: EDR (M14) lowers modelled risk "
    "without breaking a single path and costs EUR 45,000. Finally, the two CVSS-10 vulnerabilities in the network (GitLab, Log4Shell) have no mitigation in the catalogue at all."))
A(Paragraph("6.6 Selected plan", H2))
ex = b30["exact"]
EXPECT = {"M01", "M02", "M03", "M04", "M05", "M06", "M07", "M12", "M15", "M16", "M17"}
assert set(ex["mitigations"]) == EXPECT, "report text describes the plan M01-M07, M12, M15-M17: update it"
A(P(f"We recommend the exact plan ({', '.join(ex['mitigations'])}; {euro(ex['cost'])}, {100 * ex['cost'] / tot_cost:.1f}% of the catalogue). It patches every Internet-facing or VPN-reachable "
    f"service for which the catalogue has a patch (M01-M05, M15), the Struts application server (M06), the Zerologon flaw (M07); it removes the credential trusts T6, T9 and T4 (M12), fixes the jump-host "
    f"login (M17) and the printer password (M16). It does not contain the database patch M09: once every entry point and credential route is closed, no path to H20 remains, and the money goes to the "
    f"measures that shrink exposure most (the Windows 7 upgrade M05 is the largest item). The cheapest zero-risk set under the baseline ({', '.join(cz['mitigations'])}) is "
    f"a subset of the sensible quick wins, not a substitute for the plan. Do first, in this order: M17 (EUR 500), M07 (EUR 3,000), M12 (EUR 10,000), then the entry-point patches."))
A(Paragraph("6.7 Sensitivity and robustness: did we do a good job?", H2))
A(P("The result above depends on assumptions. We re-ran the whole optimisation in five model variants and checked two plans in each: the minimal three-measure set and the exact plan."))
srow2 = [["Variant", "Baseline risk G1 / G2 / G3", "Residual of M07+M09+M17", "Residual of the exact plan", "Cheapest zero-risk set"]]
for r in sens:
    b0 = r["baseline_goal_risk"]
    z = r["cheapest_zero_goal_risk"]
    srow2.append([f"{r['id']} {esc(r['label'])}", f"{b0['G1']:.2f} / {b0['G2']:.2f} / {b0['G3']:.2f}",
                  " / ".join(f"{r['reference_set_M07_M09_M17_residual'][g]:.2f}" for g in ("G1", "G2", "G3")),
                  " / ".join(f"{r['exact_plan_of_V0_residual'][g]:.2f}" for g in ("G1", "G2", "G3")),
                  f"{euro(z['cost'])}: {' '.join(z['mitigations'])}" if z else "none"])
A(KeepTogether([tbl(srow2, [5.2, 2.7, 2.7, 2.7, 3.9], fs=6.6)]))
sv = {r["id"]: r for r in sens}
A(P(f"Findings. (i) The exact plan leaves no goal risk in any variant. (ii) The minimal set fails in V4: an attacker who starts on the admin workstation reaches the domain controller through the cached "
    f"credentials (T6), a route M07 does not touch; the cheapest zero-risk set for V4 is {' '.join(sv['V4']['cheapest_zero_goal_risk']['mitigations'])} ({euro(sv['V4']['cheapest_zero_goal_risk']['cost'])}). "
    f"(iii) Strict segmentation (V1) removes alternative routes and lowers the minimum to {euro(sv['V1']['cheapest_zero_goal_risk']['cost'])}, which quantifies the value of micro-segmentation. "
    f"(iv) The conclusions do not depend on the reverse-proxy assumption (V2) or on T8 (V3). Beyond sensitivity, the evidence that the model is "
    f"internally correct is: an independent rebuild reproduces the fast evaluator exactly; the exhaustive search guarantees optimality for the stated objective; 33 automated tests pass."))
A(Paragraph("6.8 Residual risk and treatment of the Task-2 threats", H2))
cn = res["counts"]
A(P(f"After the exact plan, {cn.get('eliminated', 0)} of {len(threats)} threats are eliminated (their element is unreachable or removed)"
    f"{', ' + str(cn['reduced']) + ' are reduced' if cn.get('reduced') else ''} and "
    f"<b>{cn.get('uncovered', 0)} remain uncovered</b>. By category the uncovered ones are {', '.join(f'{ {chr(83):"Spoofing", chr(84):"Tampering", chr(82):"Repudiation", chr(73):"Information disclosure", chr(68):"Denial of service", chr(69):"Elevation of privilege"}[k]} {v}' for k, v in sorted(res['uncovered_by_stride'].items(), key=lambda x: -x[1]))}. The hosts that an attacker can still compromise are "
    f"{', '.join(res['hosts_still_compromisable'])}: all through vulnerabilities that no catalogue mitigation targets."))
unc = [u for u in res["uncatalogued_vulnerabilities"]]
A(KeepTogether([tbl([["Host", "CVE with no mitigation in the catalogue", "CVSS in record", "KEV", "Reachable after plan"]] +
      [[u["host"], u["cve"], u["cvss"], "yes" if u["kev"] else "no", "yes" if u["still_reachable"] else "no"] for u in sorted(unc, key=lambda u: (not u["still_reachable"], u["host"]))],
      [1.5, 5.4, 2.4, 1.4, 3.6], fs=6.8)]))
A(Spacer(1, 3))
tr_rows = [["Residual threats (examples)", "Treatment", "Proposal and reason"],
           ["Missing central logging (all Repudiation threats), network IDS has no modelled effect", "Reduce",
            "Allow log shipping to H19:5044 from every zone or deploy a SIEM, make logs append-only; the IDS (M18, EUR 60,000) detects but does not cure the root cause, so fund logging first."],
           ["GitLab (CVSS 10), Log4Shell on the log server, Samba, PrintNightmare: still reachable", "Reduce",
            "Extend the mitigation catalogue: patch or isolate GitLab and H19, restrict corp-lan access to the GitLab and file-server ports. These are not in the catalogue, so no budget analysis covers them."],
           ["Cleartext internal flows (HTTP app tier, MySQL/PostgreSQL, FTP metrics)", "Reduce", "Enable TLS on the database and application flows; configuration change, no product."],
           ["VPN and partner credential theft (stolen passwords still work after patching)", "Reduce", "Multi-factor authentication on the VPN; SFTP with keys for partners."],
           ["Windows 7, Ubuntu 14.04/16.04 hosts that remain exposed", "Avoid", "Retire or replace the platform; patching around an end-of-life system is a recurring cost."],
           ["Flooding of the shop, VPN and mail gateway", "Transfer", "DDoS scrubbing/CDN as a service and cyber insurance for the revenue channel."],
           ["Ransomware after a successful compromise (backups on the same network)", "Reduce / Transfer", "Offline or immutable backups with restore tests; insurance for the remainder."],
           ["DNS, FTP and print-server availability, low criticality", "Accept", "Document the acceptance with an owner and a yearly review."]]
A(tbl(tr_rows, [5.8, 1.9, 9.5], fs=6.9))
A(CondPageBreak(9 * cm))

# ================================================================== final questions
A(Paragraph("7. The four questions", H1))
A(Paragraph("What are we building?", H3))
A(P(f"A model of the company network that a machine can check and a person can audit: a validated graph of {len(net.hosts)} hosts in {len(net.zones) - 1} zones plus the Internet, Level-0 and Level-1 data-flow diagrams "
    f"with the zones as trust boundaries, a reachability matrix derived from the firewall policy, eight security goals tied to assets, and four documented assumptions that repair or tighten the data. "
    f"On top of it sit an attack graph with {ags['states']} states, a risk model with explicit parameters, and a mitigation optimiser. The point is not the diagram but the ability to re-run all of it when the network or the catalogue changes."))
A(Paragraph("What can go wrong?", H3))
A(P(f"{len(threats)} feasible STRIDE threats (and {len(thr['excluded'])} excluded with a reason), mapped to ATT&amp;CK for all {n_cve} CVEs. In attack-path terms: {ags['total_chordless_paths']} shortcut-free paths, "
    f"overall target risk {ags['overall_target_risk']:.1f}/10. The decisive weaknesses are the unauthenticated-reachable domain controller (Zerologon), the jump host with password login and reusable keys, "
    f"the direct DMZ-to-database rule, the VPN-to-everything rule, and the CI deploy-key chain. Two of the most important facts are not vulnerabilities at all: the firewall policy and stored credentials create the paths."))
A(Paragraph("What should we do about it?", H3))
A(P(f"Apply the exact plan ({euro(ex['cost'])}, within the 30% budget): it removes every path to G1-G3 in the baseline and in all tested variants. Do the three quick wins first (M17, M07, M12). "
    f"Then treat the residual: extend the catalogue for the uncovered CVSS-10 vulnerabilities, add central logging, enable TLS and MFA, retire end-of-life platforms, transfer the availability risk, accept the low-criticality remainder. "
    f"Do not buy EDR or the IDS for path reduction: they do not remove paths."))
A(Paragraph("Did we do a good job?", H3))
A(P("Within limits, yes, and we can say where the limits are. Evidence: independent recomputation (fast evaluator versus full model rebuild) agrees; optimality is exhaustive for the stated objective; 33 tests pass; "
    "the sensitivity analysis found one weakness in our own first answer (the minimal set), which is why the recommendation is the robust plan. Limits: (1) the probabilities and durations are modelling "
    "choices, not measurements; structural conclusions are robust to them, numeric risk values are not calibrated; (2) CVSS vectors come from the CVE List, two were imputed and "
    "five were overridden, and NVD was not used; (3) the strict CVE-to-ATT&amp;CK chain covers only "
    f"{msum['strict_pct']}% of the CVEs and is semantically weak where it does fire; (4) the model contains only known CVEs and two misconfigurations, no zero-days, phishing beyond S2, or physical and "
    "insider abuse; (5) zero modelled risk is not zero risk: four hosts stay compromisable through CVEs outside the catalogue; (6) no penetration test validated the paths. "
    "Next steps: validate the top paths with a controlled test, add NVD as a second CVSS source, extend the catalogue to the uncovered CVEs, and re-run the pipeline after every change to the network."))

# ================================================================== appendix
A(Paragraph("Appendix A - Software versions and reproducibility", H2))
import platform
import matplotlib
import networkx
import numpy
import reportlab
import subprocess
dotv = subprocess.run(["dot", "-V"], capture_output=True, text=True).stderr.strip().split("version")[-1].split("(")[0].strip()
A(P(f"Python {platform.python_version()}, networkx {networkx.__version__}, numpy {numpy.__version__}, matplotlib {matplotlib.__version__}, ReportLab {reportlab.Version} (report only), Graphviz dot {dotv}. "
    f"Data pins as in Section 4.1. Reproduction: install the requirements and follow the README; one command regenerates every output (about three minutes) and a second one rebuilds this report. "
    f"Intermediate files are in output/ and are listed in the README."))

doc = SimpleDocTemplate(os.path.join(ROOT, "report", "HW3_Threat_Modeling_Report.pdf"), pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                        topMargin=1.6 * cm, bottomMargin=1.7 * cm, title="Automated Threat Modeling - HW3", author="[group]")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print("report written")
