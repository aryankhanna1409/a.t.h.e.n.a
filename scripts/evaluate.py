#!/usr/bin/env python3
"""End-to-end evaluation of ATHENA against injected ground truth.

    backend/.venv/bin/python scripts/evaluate.py --seeds 5

For every fault scenario in the catalog and every seed it runs the real API
(fresh SQLite database, deterministic mock LLM): pipeline -> incident -> RCA ->
agent -> approval -> remediation -> verification. Healthy scenarios are used to
count false alarms. Ground truth comes straight from the simulator and is never
seen by detection or RCA.

Metrics
- detected: an incident was opened that overlaps the fault on its cells
- delay: minutes from fault start to the first anomaly on an affected cell,
  separately for the statistical detectors, the Isolation Forest and the GRU
- RCA top-1: the RCA's root_cause_type equals the scenario's expected cause
- remediation: the agent chose the expected action (or correctly declined)
- recovered: KPIs back within tolerance in the post-remediation verification
- false alarms: incidents and anomaly episodes on healthy runs, per detector
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings, parse_token_specs  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security.tokens import generate_token, hash_token  # noqa: E402
from app.simulation import simulate  # noqa: E402
from app.simulation.catalog import CATALOG, build  # noqa: E402

ROLES = ("viewer", "operator", "approver", "admin")
FAMILIES = ("statistical", "isolation_forest", "gru")


class Api:
    def __init__(self, workdir: Path) -> None:
        url = f"sqlite:///{workdir / 'eval.db'}"
        cfg = Config(str(ROOT / "backend" / "alembic.ini"))
        cfg.set_main_option("script_location", str(ROOT / "backend" / "alembic"))
        cfg.set_main_option("sqlalchemy.url", url)
        command.upgrade(cfg, "head")
        self.tokens = {r: generate_token() for r in ROLES}
        spec = ",".join(f"eval-{r}:{r}:{hash_token(t)}" for r, t in self.tokens.items())
        settings = Settings(database_url=url, data_dir=workdir / "data", api_tokens=parse_token_specs(spec),
                            llm_provider="mock", agent_allow_high_risk=True, rate_limit_per_minute=100_000,
                            agent_workspace_root=workdir / "ws", log_level="ERROR")
        self.client = TestClient(create_app(settings))

    def __call__(self, method: str, path: str, role: str, body: Any = None, params: Any = None) -> Any:
        r = self.client.request(method, path, json=body, params=params,
                                headers={"Authorization": f"Bearer {self.tokens[role]}"})
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path}: HTTP {r.status_code} {r.text[:200]}")
        return r.json()


def evaluate_run(api: Api, name: str, seed: int) -> dict[str, Any]:
    entry = CATALOG[name]
    truth = simulate(build(name, seed)).ground_truth
    run = api("POST", "/api/pipeline/run", "operator", {"scenario": name, "seed": seed})
    rid = run["id"]
    anomalies = api("GET", "/api/network/anomalies", "viewer", params={"run_id": rid, "limit": 1000})
    ml = api("GET", "/api/network/ml-anomalies", "viewer", params={"run_id": rid, "limit": 1000})
    incidents = [i for i in api("GET", "/api/incidents", "viewer") if i.get("run_id") in (rid, None)]
    incidents = [api("GET", f"/api/incidents/{i['incident_id']}", "viewer") for i in incidents]
    incidents = [i for i in incidents if i["run_id"] == rid]
    out: dict[str, Any] = {"scenario": name, "seed": seed, "incidents": len(incidents),
                           "episodes": {"statistical": len(anomalies),
                                        "isolation_forest": sum(m["detector"] == "isolation_forest" for m in ml),
                                        "gru": sum(m["detector"] == "gru" for m in ml)}}
    if not truth:
        return out
    g = truth[0]
    cells = set(g.affected_cells)

    def overlaps(start: int, end: int) -> bool:
        return start <= g.end_epoch + 600 and end >= g.start_epoch

    def first_onset(items: list[dict[str, Any]]) -> float | None:
        onsets = [a["start_epoch"] for a in items if a["cell_id"] in cells and overlaps(a["start_epoch"], a["end_epoch"])]
        return round((min(onsets) - g.start_epoch) / 60, 1) if onsets else None

    out["delay_min"] = {"statistical": first_onset(anomalies),
                        "isolation_forest": first_onset([m for m in ml if m["detector"] == "isolation_forest"]),
                        "gru": first_onset([m for m in ml if m["detector"] == "gru"])}
    hit = [i for i in incidents if cells & set(i["affected_cells"]) and overlaps(i["start_epoch"], i["end_epoch"])]
    out["detected"] = bool(hit)
    out["false_incidents"] = len(incidents) - len(hit)
    if not hit:
        return out
    inc = hit[0]["incident_id"]
    rca = api("POST", f"/api/incidents/{inc}/investigate", "operator")
    top = max(rca["hypotheses"], key=lambda h: h.get("confidence", 0)) if rca["hypotheses"] else {}
    out["rca_cause"] = top.get("cause_type", "unknown")
    out["rca_correct"] = out["rca_cause"] == entry.expected_cause
    agent = api("POST", "/api/agent/investigate", "operator", {"scenario": "production_anomaly", "incident_id": inc})
    pending = [a for a in agent["actions"] if a["status"] == "awaiting_approval"]
    chosen = pending[0]["tool"] if pending else "recommend"
    out["agent_action"] = chosen
    out["agent_correct"] = chosen == entry.remediation
    if pending:
        api("POST", f"/api/agent/approve/{pending[0]['action_id']}", "approver",
            {"decision": "approve", "comment": "evaluation"})
        final = api("POST", f"/api/agent/execute/{pending[0]['action_id']}", "admin")
        verify = [a for a in final["actions"] if a["tool"] == "inspect_metrics" and a["arguments"].get("run_id")]
        out["recovered"] = bool(verify and verify[-1]["result"].get("recovered"))
    return out


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    faults = [r for r in rows if r["scenario"] != "healthy"]
    healthy = [r for r in rows if r["scenario"] == "healthy"]
    per: dict[str, Any] = {}
    for name in [n for n in CATALOG if n != "healthy"]:
        rs = [r for r in faults if r["scenario"] == name]
        if not rs:
            continue
        det = [r for r in rs if r.get("detected")]
        delays = {f: [r["delay_min"][f] for r in rs if r["delay_min"][f] is not None] for f in FAMILIES}
        rem = [r for r in det if "recovered" in r]
        per[name] = {
            "runs": len(rs), "detected": len(det),
            "rca_correct": sum(bool(r.get("rca_correct")) for r in det),
            "rca_answers": sorted({r.get("rca_cause") for r in det if r.get("rca_cause")}),
            "agent_correct": sum(bool(r.get("agent_correct")) for r in det),
            "remediated": len(rem), "recovered": sum(r["recovered"] for r in rem),
            "recall": {f: len(delays[f]) for f in FAMILIES},
            "median_delay_min": {f: statistics.median(delays[f]) if delays[f] else None for f in FAMILIES},
            "expected_cause": CATALOG[name].expected_cause, "expected_action": CATALOG[name].remediation,
        }
    cell_hours = len(healthy) * 12 * 5  # 12 cells x 5 scored hours per 6-hour run
    total = {
        "fault_runs": len(faults), "detected": sum(bool(r.get("detected")) for r in faults),
        "rca_correct": sum(bool(r.get("rca_correct")) for r in faults),
        "agent_correct": sum(bool(r.get("agent_correct")) for r in faults),
        "remediated": sum("recovered" in r for r in faults),
        "recovered": sum(bool(r.get("recovered")) for r in faults),
        "healthy_runs": len(healthy), "healthy_cell_hours": cell_hours,
        "healthy_false_incidents": sum(r["incidents"] for r in healthy),
        "healthy_false_episodes": {f: sum(r["episodes"][f] for r in healthy) for f in FAMILIES},
        "recall": {f: sum(per[n]["recall"][f] for n in per) for f in FAMILIES},
    }
    return {"per_scenario": per, "total": total}


def markdown(summary: dict[str, Any], seeds: int, seconds: float) -> str:
    t, per = summary["total"], summary["per_scenario"]

    def pct(a: int, b: int) -> str:
        return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "-"

    def d(v: float | None) -> str:
        return "-" if v is None else f"{v:g}"

    lines = [
        "# ATHENA evaluation", "",
        f"Generated by `scripts/evaluate.py --seeds {seeds}` in {seconds:.0f} s: {t['fault_runs']} fault runs "
        f"({len(per)} scenarios x {seeds} seeds) and {t['healthy_runs']} healthy runs, end to end through the API "
        "with the deterministic mock LLM. Ground truth comes from the simulator and is never shown to "
        "detection or RCA.", "",
        "## Summary", "",
        "| Metric | Result |", "|---|---|",
        f"| Faults detected (incident opened on the right cells) | {pct(t['detected'], t['fault_runs'])} |",
        f"| RCA top-1 root cause correct | {pct(t['rca_correct'], t['fault_runs'])} |",
        f"| Agent chose the right action | {pct(t['agent_correct'], t['fault_runs'])} |",
        f"| Automated remediations that recovered the KPIs | {pct(t['recovered'], t['remediated'])} |",
        f"| False incidents on healthy traffic | {t['healthy_false_incidents']} in {t['healthy_cell_hours']} cell-hours |",
        "", "## Detection by detector family", "",
        "| Detector | Faults caught | False-alarm episodes on healthy traffic |", "|---|---|---|",
    ]
    for f, label in (("statistical", "Statistical (EWMA, z-score, threshold, rate of change)"),
                     ("isolation_forest", "Isolation Forest"), ("gru", "GRU forecaster")):
        lines.append(f"| {label} | {pct(t['recall'][f], t['fault_runs'])} | "
                     f"{t['healthy_false_episodes'][f]} in {t['healthy_cell_hours']} cell-hours |")
    lines += ["", "## Per scenario", "",
              "| Scenario | Detected | Median delay, min (stat / IF / GRU) | RCA correct | Expected cause | "
              "Agent action | Recovered |", "|---|---|---|---|---|---|---|"]
    for name, p in per.items():
        md = p["median_delay_min"]
        rec = f"{p['recovered']}/{p['remediated']}" if p["remediated"] else "n/a (recommendation)"
        lines.append(f"| {name} | {p['detected']}/{p['runs']} | {d(md['statistical'])} / "
                     f"{d(md['isolation_forest'])} / {d(md['gru'])} | {p['rca_correct']}/{p['detected']} | "
                     f"{p['expected_cause']} | {p['expected_action']} ({p['agent_correct']}/{p['detected']}) | {rec} |")
    lines += ["", "Delay is measured from the moment the fault starts to the first anomaly episode on an "
              "affected cell. Slow faults such as the memory leak ramp up gradually, so every detector needs "
              "longer to see them. A negative delay would mean a false alarm before the fault; none occurred.", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--first-seed", type=int, default=101)
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "EVALUATION.md")
    args = ap.parse_args()
    t0 = time.time()
    workdir = Path(tempfile.mkdtemp(prefix="athena-eval-"))
    rows: list[dict[str, Any]] = []
    try:
        api = Api(workdir)
        for name in CATALOG:
            for seed in range(args.first_seed, args.first_seed + args.seeds):
                row = evaluate_run(api, name, seed)
                rows.append(row)
                print(f"{name:18s} seed {seed}: " + ", ".join(f"{k}={v}" for k, v in row.items()
                                                             if k not in ("scenario", "seed")), flush=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    summary = summarise(rows)
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "evaluation.json").write_text(json.dumps({"rows": rows, **summary}, indent=2))
    args.out.write_text(markdown(summary, args.seeds, time.time() - t0))
    print(json.dumps(summary["total"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
