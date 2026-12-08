# Automated threat modelling of the ACME Retail network (Security Governance HW3)

Pipeline that turns `network.json` into a system model (DFD with trust boundaries), a STRIDE threat table,
a CVE -> CWE -> CAPEC -> ATT&CK mapping, a multi-step attack graph with path risk, and a budget-constrained
mitigation plan that is validated against the model.

```
script/   LOADER (loader.py, dfd.py)  STRIDE (stride.py)  MAPPER (mapper.py)  AG (ag.py)  MITIGATE (mitigate.py, residual.py)
          shared: common.py, vulnmodel.py, datasources.py, run_all.py
config/   assumptions.json  model_params.json  weakness_map.json  attack_alt_rules.json  stride_tactic_map.json  security_goals.json
data/     network.json (original, untouched)  network.modified.json (generated: original + documented assumptions)
          cache/ (pinned downloads: manifest.json holds URL, commit and SHA-256 of every file)
output/   every artefact quoted in the report (DFD PNGs, tables, graphs, plans)
test/     unit and consistency tests
report/   the PDF report
```

## Requirements
Python 3.10+, `pip install -r requirements.txt` (networkx, numpy, matplotlib) and Graphviz (`dot` on PATH).
Internet access is needed once to download the pinned data (ATT&CK 20.1, CAPEC 3.9 STIX, CISA KEV, 22 CVE records);
files already in `data/cache/` are reused. If a download fails, place the file manually at the path shown in the error.

## Run everything
```
python script/run_all.py                    # ~3 minutes, includes the sensitivity analysis
python script/run_all.py --skip-sensitivity # ~1 minute
python -m unittest discover -s test -p "test_*.py"
```

## Run one stage
| stage | command | main outputs |
|---|---|---|
| LOADER | `python script/loader.py data/network.json --apply-assumptions` | `data/network.modified.json`, `output/dfd_level0.png`, `dfd_level1.png`, `reachability_matrix.csv/png`, `loader_findings.json`, `assumptions_applied.json` |
| MAPPER | `python script/mapper.py data/network.modified.json` | `mapping_table.csv`, `mapping_summary.json`, `cve_catalog.json`, `attack_heatmap.csv/png` |
| AG | `python script/ag.py data/network.modified.json` | `attack_paths.csv`, `ag_summary.json`, `attack_graph.json`, `attack_graph_top3.png`, `attack_graph_G1..G3.png` |
| STRIDE | `python script/stride.py data/network.modified.json` | `threat_table.csv`, `threats.json`, `excluded_threats.csv` |
| MITIGATE | `python script/mitigate.py data/network.modified.json` | `mitigation_plan.json`, `mitigation_table.csv`, `single_mitigation_effect.csv`, `critical_elements.csv`, `mitigation_frontier.png`, `residual_threats.csv`, `residual_summary.json` |
| sensitivity | `python script/mitigate.py data/network.modified.json --sensitivity` | `sensitivity.json` |

Order matters: MAPPER before AG/STRIDE/MITIGATE (AG reads `output/cve_catalog.json`), STRIDE before MITIGATE (residual check reads `output/threats.json`).
Useful options: `loader.py --intrazone deny` (strict segmentation), `ag.py --depth N` (path-length bound).

## Design notes
* The loader rejects malformed input with one message per problem (`NetworkModelError`) and reports consistency findings separately.
* Assumptions are data, not code: edit `config/assumptions.json` and re-run the loader; every change is listed in `output/assumptions_applied.json`.
* Risk parameters (time per step, probability sources, observation window) live in `config/model_params.json`.
* CVE data come from the CVE List V5 (CNA and CISA-ADP containers) because the NVD API is not reachable from every environment;
  records without CVSS v3 are imputed from their description and flagged `imputed-from-description`.
* Every override of a CVSS vector (for example Zerologon scored AV:L) is written to the evidence list in `output/cve_catalog.json`.

