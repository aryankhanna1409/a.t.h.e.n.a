import { ErrorMessage, Loading, Panel } from "../components/common";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import type { Notification } from "../types/api";

const LABEL = { incident_opened: "Incident opened", approval_required: "Approval needed", incident_resolved: "Resolved" };

function facts(n: Notification): [string, string][] {
  if (n.channel === "slack") {
    const blocks = (n.payload.blocks ?? []) as { type: string; fields?: { text: string }[] }[];
    const fields = blocks.find((b) => b.type === "section" && b.fields)?.fields ?? [];
    return fields.map((f) => {
      const [k, ...v] = f.text.split("\n");
      return [k.replace(/\*/g, ""), v.join(" ")];
    });
  }
  const card = ((n.payload.attachments ?? []) as { content: { body: { type: string; facts?: { title: string; value: string }[] }[] } }[])[0];
  return (card?.content.body.find((b) => b.type === "FactSet")?.facts ?? []).map((f) => [f.title, f.value]);
}

/** Slack / Teams alerts in the outbox (posted for real when a webhook URL is configured). */
export function AlertsPage() {
  const rows = useApi(() => api.notifications());
  return (
    <Panel title="Chat-ops alerts (Slack / Microsoft Teams)">
      {rows.error ? <ErrorMessage error={rows.error} /> : !rows.data ? <Loading /> : rows.data.length === 0
        ? <p className="text-sm text-noc-muted">No alerts yet. Run a scenario from the dashboard.</p> : (
        <ul className="space-y-3">
          {rows.data.map((n) => (
            <li key={n.id} className="rounded border border-noc-line bg-noc-bg p-3 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded bg-noc-panel px-2 py-0.5 text-xs uppercase">{n.channel}</span>
                <span className="text-xs text-noc-muted">{LABEL[n.kind]}</span>
                <span className="font-semibold">{n.title}</span>
                <span className="ml-auto text-xs text-noc-muted">{n.delivery_status}</span>
              </div>
              <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs md:grid-cols-4">
                {facts(n).map(([k, v]) => <div key={k}><dt className="text-noc-muted">{k}</dt><dd>{v}</dd></div>)}
              </dl>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
