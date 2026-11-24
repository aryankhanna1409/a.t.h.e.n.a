import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../services/api";

/** Fault scenarios from backend/app/simulation/catalog.py. */
export const SCENARIOS: [string, string][] = [
  ["memory_leak", "Memory leak after a gateway update"],
  ["cpu_regression", "CPU regression after a gateway update"],
  ["ddos_attack", "DDoS (SYN flood) on a gateway"],
  ["misconfiguration", "Bad neighbour-table config push"],
  ["radio_degradation", "Antenna / interference problem"],
  ["backhaul_failure", "Flapping backhaul link"],
  ["cell_overload", "Cell overloaded by traffic"],
  ["traffic_spike", "Sudden traffic surge"],
  ["packet_loss_burst", "Packet-loss burst on transport"],
  ["healthy", "Healthy network (no fault)"],
];

/** Runs the whole loop live: simulate -> detect -> correlate -> AI RCA -> agent proposes a fix. */
export function ScenarioLauncher() {
  const [scenario, setScenario] = useState("ddos_attack");
  const [seed, setSeed] = useState(() => 100 + Math.floor(Math.random() * 900));
  const [step, setStep] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  async function run() {
    setError(null);
    try {
      setStep("Simulating telemetry and running detectors…");
      await api.runScenario(scenario, seed);
      const incidents = await api.incidents();
      const latest = incidents.find((i) => i.status !== "resolved");
      if (!latest) { setStep("No incident opened: the network looks healthy."); return; }
      setStep(`Incident ${latest.incident_id} opened. Running AI root-cause analysis…`);
      await api.investigate(latest.incident_id);
      setStep("Agent is investigating and proposing a remediation…");
      await api.startAgent("production_anomaly", latest.incident_id);
      setStep(null);
      navigate(`/incidents/${latest.incident_id}`);
    } catch (err) {
      setError((err as Error).message);
      setStep(null);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2 rounded border border-noc-line bg-noc-panel p-3 text-sm">
      <span className="font-semibold">Inject a fault</span>
      <select aria-label="Scenario" value={scenario} onChange={(e) => setScenario(e.target.value)}
              className="rounded border border-noc-line bg-noc-bg px-2 py-1">
        {SCENARIOS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select>
      <label className="text-noc-muted">seed
        <input aria-label="Seed" type="number" value={seed} min={0} onChange={(e) => setSeed(Number(e.target.value))}
               className="ml-1 w-20 rounded border border-noc-line bg-noc-bg px-2 py-1 text-noc-text" />
      </label>
      <button className="btn-primary" disabled={step !== null} onClick={run}>Run scenario</button>
      {step && <span className="text-noc-muted" role="status">{step}</span>}
      {error && <span role="alert" className="text-sev-critical">{error}</span>}
    </div>
  );
}
