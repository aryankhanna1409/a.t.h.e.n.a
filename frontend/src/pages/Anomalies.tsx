import { useState } from "react";
import { ErrorMessage, Loading, Panel, SeverityBadge, fmt } from "../components/common";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

function LearnedDetectors() {
  const rows = useApi(() => api.mlAnomalies());
  const models = useApi(() => api.mlModels());
  const m = models.data;
  return (
    <Panel title="Learned detectors: Isolation Forest + GRU forecaster">
      {m && (m.enabled ? (
        <p className="mb-3 text-xs text-noc-muted">
          Trained on {m.training?.cell_minutes.toLocaleString()} healthy cell-minutes ({m.training?.cell_series} cell series);
          thresholds at the 99.9th percentile of held-out healthy scores; validation false alarms:
          IF {m.validation_false_alarm_episodes?.isolation_forest ?? 0}, GRU {m.validation_false_alarm_episodes?.gru ?? 0} in {m.validation_cell_hours} cell-hours.
        </p>) : <p className="mb-3 text-xs text-noc-muted">Learned detectors disabled: {m.reason}</p>)}
      {rows.error ? <ErrorMessage error={rows.error} /> : !rows.data ? <Loading /> : (
        <table className="data">
          <thead><tr><th>Onset</th><th>Cell</th><th>Detector</th><th>Minutes</th><th>Score</th><th>Top contributing KPIs (GRU)</th></tr></thead>
          <tbody>{rows.data.map((a) => (
            <tr key={a.anomaly_id}>
              <td>{a.timestamp}</td><td>{a.cell_id}</td>
              <td>{a.detector === "gru" ? "GRU forecaster" : "Isolation Forest"}</td><td>{a.points}</td>
              <td>{a.anomaly_score.toFixed(2)}</td><td className="text-xs">{a.top_metrics.join(", ") || "-"}</td>
            </tr>))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

export function AnomaliesPage() {
  const [severity, setSeverity] = useState("");
  const rows = useApi(() => api.anomalies({ severity: severity || undefined }), [severity]);
  return (
    <div className="space-y-6">
    <Panel title="Statistical detectors (per metric)" actions={
      <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}
              className="rounded border border-noc-line bg-noc-bg px-2 py-1 text-sm">
        <option value="">all severities</option>{["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}
      </select>}>
      {rows.error ? <ErrorMessage error={rows.error} /> : !rows.data ? <Loading /> : (
        <table className="data">
          <thead><tr><th>Onset</th><th>Cell</th><th>Metric</th><th>Baseline</th><th>Worst</th><th>Severity</th><th>Score</th><th>Detectors</th><th>Related</th></tr></thead>
          <tbody>{rows.data.map((a) => (
            <tr key={a.anomaly_id}>
              <td>{a.timestamp}</td><td>{a.cell_id}</td><td>{a.metric}</td><td>{fmt(a.baseline)}</td><td>{fmt(a.value)}</td>
              <td><SeverityBadge severity={a.severity} /></td><td>{a.anomaly_score.toFixed(2)}</td>
              <td className="text-xs">{a.detectors.join(", ")}</td><td className="text-xs">{a.related_metrics.join(", ")}</td>
            </tr>))}
          </tbody>
        </table>
      )}
    </Panel>
    <LearnedDetectors />
    </div>
  );
}
