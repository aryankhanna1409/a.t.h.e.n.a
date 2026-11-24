import { useState } from "react";
import { ErrorMessage, Loading, Panel } from "../components/common";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

/** Reports are rendered in a sandboxed iframe (no scripts) from the server's escaped HTML. */
export function ReportsPage() {
  const reports = useApi(() => api.reports());
  const [html, setHtml] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [current, setCurrent] = useState<string | null>(null);
  const [brief, setBrief] = useState(false);
  async function open(id: string, asBrief = brief) {
    setError(null);
    setCurrent(id);
    try { setHtml(await api.reportHtml(id, asBrief ? "brief_html" : "html")); } catch (err) { setError((err as Error).message); }
  }
  function toggle(asBrief: boolean) {
    setBrief(asBrief);
    if (current) void open(current, asBrief);
  }
  return (
    <div className="grid gap-4 md:grid-cols-3">
      <Panel title="AI reports">
        {reports.error ? <ErrorMessage error={reports.error} /> : !reports.data ? <Loading /> : reports.data.length === 0
          ? <p className="text-sm text-noc-muted">No reports yet. Generate one from an incident.</p> : (
          <ul className="space-y-1 text-sm">{reports.data.map((r) => (
            <li key={r.report_id}><button className="text-sky-300 hover:underline" onClick={() => open(r.report_id)}>{r.report_id}</button>
              <span className="ml-2 text-xs text-noc-muted">{r.created_at} by {r.created_by}</span></li>))}
          </ul>
        )}
      </Panel>
      <div className="md:col-span-2">
        <Panel title={brief ? "Client brief (plain English)" : "Technical report"} actions={
          <div className="flex gap-1 text-xs">
            <button className={brief ? "btn-ghost" : "btn-primary"} onClick={() => toggle(false)}>Technical</button>
            <button className={brief ? "btn-primary" : "btn-ghost"} onClick={() => toggle(true)}>Client brief</button>
          </div>}>
          {error && <p role="alert" className="text-sev-critical">{error}</p>}
          {html ? <iframe title="report" sandbox="" srcDoc={html} className="h-[70vh] w-full rounded bg-noc-bg" />
                : <p className="text-sm text-noc-muted">Select a report.</p>}
        </Panel>
      </div>
    </div>
  );
}
