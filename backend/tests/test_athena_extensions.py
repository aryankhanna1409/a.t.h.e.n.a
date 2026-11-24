"""ATHENA extensions: learned detectors, fault catalog, new remediations, brief, alerts, metrics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pytest

from app.analytics.sources import events_from_simulation
from app.ml import load_detector
from app.ml.gru import WINDOW, NumpyGRU, sliding_windows
from app.simulation import Scenario, simulate
from app.simulation.catalog import CATALOG, build
from tests.api_support import ApiHarness, make_harness


def _cells(result: Any) -> dict[str, Any]:
    topo = result.scenario.topology
    return {c: (topo.node_of(c), result.epochs, result.metrics[c]) for c in topo.cell_ids}


# ---- learned detectors -------------------------------------------------------------------------

def test_models_are_shipped_and_calibrated() -> None:
    det = load_detector()
    assert det is not None
    meta = det.meta
    assert meta["training"]["threshold_percentile"] == 99.9
    assert meta["iforest_threshold"] > 0 and meta["gru_threshold"] > 0
    assert len(meta["gru_error_std"]) == len(meta["features"])


def test_numpy_gru_matches_shapes() -> None:
    det = load_detector()
    assert det is not None
    x = np.random.default_rng(0).normal(size=(80, len(det.meta["features"])))
    windows = sliding_windows(x)
    assert windows.shape == (80 - WINDOW, WINDOW, x.shape[1])
    assert np.allclose(windows[0], x[:WINDOW]) and np.allclose(windows[-1], x[-WINDOW - 1:-1])
    assert isinstance(det.gru, NumpyGRU)
    assert det.gru.predict_windows(windows).shape == (80 - WINDOW, x.shape[1])


def test_learned_detectors_rarely_alarm_on_healthy_traffic() -> None:
    """Thresholds sit at the 99.9th percentile of healthy scores, so occasional marginal alarms
    are expected; on 6 healthy runs (360 cell-hours) there must be at most 2 episodes."""
    det = load_detector()
    assert det is not None
    alarms = [a for seed in range(424240, 424246)
              for a in det.detect(_cells(simulate(Scenario(name="healthy", seed=seed))))]
    assert len(alarms) <= 2, alarms
    assert all(a.anomaly_score < 0.7 for a in alarms)  # marginal, never a strong alarm


@pytest.mark.parametrize("name", ["memory_leak", "ddos_attack", "misconfiguration", "backhaul_failure"])
def test_learned_detectors_catch_faults_on_the_right_cells(name: str) -> None:
    det = load_detector()
    assert det is not None
    result = simulate(build(name, seed=31))
    truth = result.ground_truth[0]
    found = det.detect(_cells(result))
    hits = {a.detector for a in found if a.cell_id in truth.affected_cells
            and a.start_epoch >= truth.start_epoch - 120 and a.start_epoch <= truth.end_epoch}
    assert hits == {"isolation_forest", "gru"}, found
    gru = next(a for a in found if a.detector == "gru" and a.cell_id in truth.affected_cells)
    assert len(gru.top_metrics) == 3


def test_ml_disabled_by_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATHENA_ML_DETECTORS", "off")
    api = make_harness(tmp_path)
    run = api.post("/api/pipeline/run", json={"scenario": "seeded"}).json()  # type: ignore[attr-defined]
    assert api.get("/api/network/ml-anomalies", params={"run_id": run["id"]}).json() == []  # type: ignore[attr-defined]


# ---- catalog and remediation -------------------------------------------------------------------

def test_catalog_scenarios_build_and_inject_one_fault() -> None:
    for name, entry in CATALOG.items():
        scenario = build(name, seed=1)
        assert len(scenario.incidents) == (0 if entry.incident is None else 1)
        scenario.validate()


def test_duplicate_events_get_unique_ids() -> None:
    events = events_from_simulation(simulate(build("ddos_attack", seed=3)))
    ids = [e.event_id for e in events]
    assert len(ids) == len(set(ids))


@pytest.fixture
def api(tmp_path: Path) -> ApiHarness:
    return make_harness(tmp_path, agent_allow_high_risk=True)


def _remediate(api: ApiHarness, scenario: str, seed: int) -> tuple[dict[str, Any], dict[str, Any]]:
    api.post("/api/pipeline/run", json={"scenario": scenario, "seed": seed})
    incident = api.get("/api/incidents").json()[0]["incident_id"]  # type: ignore[attr-defined]
    run = api.post("/api/agent/investigate", json={"scenario": "production_anomaly",  # type: ignore[attr-defined]
                                                   "incident_id": incident}).json()
    pending = next(a for a in run["actions"] if a["status"] == "awaiting_approval")
    early = api.post(f"/api/agent/execute/{pending['action_id']}", role="admin")
    assert early.status_code == 409  # type: ignore[attr-defined]  # policy gate: not approved yet
    api.post(f"/api/agent/approve/{pending['action_id']}", role="approver", json={"decision": "approve"})
    done = api.post(f"/api/agent/execute/{pending['action_id']}", role="operator").json()  # type: ignore[attr-defined]
    return pending, done


def test_agent_blocks_ddos_sources_and_verifies_recovery(api: ApiHarness) -> None:
    pending, done = _remediate(api, "ddos_attack", 5)
    assert pending["tool"] == "block_attack_sources" and pending["risk_class"] == "REQUIRES_APPROVAL"
    assert done["status"] == "completed"
    block = next(a for a in done["actions"] if a["tool"] == "block_attack_sources")
    assert block["result"]["blocked_ips"] > 10 and block["result"]["simulated"] is True
    verify = [a for a in done["actions"] if a["tool"] == "inspect_metrics"][-1]
    assert verify["result"]["recovered"] is True
    incident = api.get("/api/incidents/INC-2026-001").json()  # type: ignore[attr-defined]
    assert incident["status"] == "resolved"
    assert "firewall_rule_applied" in {e["type"] for e in incident["events"]}


def test_agent_reverts_bad_config_change(api: ApiHarness) -> None:
    pending, done = _remediate(api, "misconfiguration", 5)
    assert pending["tool"] == "revert_config_change"
    revert = next(a for a in done["actions"] if a["tool"] == "revert_config_change")
    assert revert["result"]["change_id"].startswith("CHG-")
    assert api.get("/api/incidents/INC-2026-001").json()["status"] == "resolved"  # type: ignore[attr-defined]


def test_agent_only_recommends_for_radio_faults(api: ApiHarness) -> None:
    api.post("/api/pipeline/run", json={"scenario": "radio_degradation", "seed": 5})
    run = api.post("/api/agent/investigate", json={"scenario": "production_anomaly"}).json()  # type: ignore[attr-defined]
    assert not [a for a in run["actions"] if a["status"] == "awaiting_approval"]
    assert run["actions"][-1]["tool"] == "generate_report"


# ---- client brief, alerts, metrics -------------------------------------------------------------

def test_brief_alerts_and_metrics(api: ApiHarness) -> None:
    _remediate(api, "ddos_attack", 5)
    report = api.get("/api/reports").json()[0]  # type: ignore[attr-defined]
    assert {"brief", "brief_html"} <= set(report["formats"])
    brief = api.get(f"/api/reports/{report['report_id']}", params={"format": "brief"}).text  # type: ignore[attr-defined]
    assert "denial-of-service" in brief and "We blocked the traffic sources" in brief
    assert "Resolved" in brief
    html = api.get(f"/api/reports/{report['report_id']}", params={"format": "brief_html"})
    assert html.headers["content-type"].startswith("text/html")  # type: ignore[attr-defined]

    alerts = api.get("/api/notifications").json()  # type: ignore[attr-defined]
    kinds = {(a["kind"], a["channel"]) for a in alerts}
    assert kinds == {(k, c) for k in ("incident_opened", "approval_required", "incident_resolved")
                     for c in ("slack", "teams")}
    slack = next(a for a in alerts if a["channel"] == "slack")
    assert slack["payload"]["blocks"][0]["type"] == "header" and slack["delivered"] is False
    teams = next(a for a in alerts if a["channel"] == "teams")
    assert teams["payload"]["attachments"][0]["content"]["type"] == "AdaptiveCard"

    metrics = api.client.get("/metrics").text
    assert 'athena_incidents{severity=' in metrics
    assert 'athena_anomaly_episodes{detector="gru"}' in metrics
    assert 'athena_notifications{channel="slack",kind="incident_opened"} 1.0' in metrics
