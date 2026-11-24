"""Named fault scenarios for the pipeline, the agent and the evaluation harness.

Topology: pgw-1 serves CELL-101..104, pgw-2 CELL-105..108, pgw-3 CELL-109..112.
Each scenario injects one fault after a healthy warm-up of about two hours, so
the detectors have a clean baseline. `expected_cause` is what a correct
root-cause analysis should conclude; it is used only for evaluation.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.simulation.incidents import IncidentSpec, IncidentType
from app.simulation.scenario import Scenario


@dataclass(frozen=True)
class CatalogEntry:
    name: str
    title: str
    incident: IncidentSpec | None
    expected_cause: str | None
    remediation: str          # what the agent is expected to do


CATALOG: dict[str, CatalogEntry] = {e.name: e for e in (
    CatalogEntry("memory_leak", "packet-gateway 2.4.1 leaks memory on pgw-1",
                 IncidentSpec(IncidentType.MEMORY_LEAK, "pgw-1", 125, 235),
                 "deployment_regression", "rollback_deployment"),
    CatalogEntry("cpu_regression", "packet-gateway 3.1.0 enables per-flow inspection on pgw-2",
                 IncidentSpec(IncidentType.SOFTWARE_DEPLOYMENT_REGRESSION, "pgw-2", 130, 230, to_version="3.1.0"),
                 "deployment_regression", "rollback_deployment"),
    CatalogEntry("ddos_attack", "SYN flood against the gateway serving CELL-106",
                 IncidentSpec(IncidentType.SECURITY_ATTACK, "CELL-106", 140, 200),
                 "security_attack", "block_attack_sources"),
    CatalogEntry("misconfiguration", "bad neighbour-relation table pushed to CELL-110",
                 IncidentSpec(IncidentType.MISCONFIGURATION, "CELL-110", 135, 215),
                 "configuration_change", "revert_config_change"),
    CatalogEntry("radio_degradation", "antenna/interference problem on CELL-103",
                 IncidentSpec(IncidentType.DEGRADED_RADIO_SIGNAL, "CELL-103", 120, 150),
                 "radio_degradation", "recommend"),
    CatalogEntry("backhaul_failure", "flapping backhaul interface on CELL-108",
                 IncidentSpec(IncidentType.FAILING_NETWORK_INTERFACE, "CELL-108", 150, 90),
                 "transport_fault", "recommend"),
    CatalogEntry("cell_overload", "offered load beyond capacity on CELL-111",
                 IncidentSpec(IncidentType.OVERLOADED_BASE_STATION, "CELL-111", 120, 150),
                 "traffic_overload", "recommend"),
    CatalogEntry("traffic_spike", "sudden surge of user traffic on CELL-104",
                 IncidentSpec(IncidentType.ABNORMAL_TRAFFIC_SPIKE, "CELL-104", 160, 60),
                 "traffic_overload", "recommend"),
    CatalogEntry("packet_loss_burst", "20-minute packet-loss burst on CELL-107's transport",
                 IncidentSpec(IncidentType.PACKET_LOSS_BURST, "CELL-107", 170, 20),
                 "transport_fault", "recommend"),
    CatalogEntry("healthy", "no fault injected", None, None, "none"),
)}


def build(name: str, seed: int, minutes: int = 360, intensity: float = 1.0) -> Scenario:
    """`intensity` scales the fault (1.0 = default; 0.4 = a subtle fault that is harder to see)."""
    from dataclasses import replace

    entry = CATALOG[name]
    incidents = (replace(entry.incident, intensity=intensity),) if entry.incident else ()
    return Scenario(name=name, seed=seed, minutes=minutes, incidents=incidents)
