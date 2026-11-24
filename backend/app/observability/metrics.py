"""Prometheus metrics (one registry per application instance)."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests = Counter("athena_http_requests_total", "HTTP requests", ["method", "route", "status"],
                                registry=self.registry)
        self.latency = Histogram("athena_http_request_duration_seconds", "HTTP request latency",
                                 ["method", "route"], registry=self.registry,
                                 buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30))
        self.errors = Counter("athena_http_errors_total", "HTTP responses with status >= 500", ["route"],
                              registry=self.registry)
        self.rate_limited = Counter("athena_rate_limited_total", "Requests rejected by the rate limiter",
                                    registry=self.registry)
        self.agent_actions = Counter("athena_agent_actions_total", "Agent action outcomes", ["tool", "status"],
                                     registry=self.registry)
        self.rca_runs = Counter("athena_rca_runs_total", "RCA investigations", ["provider", "status"],
                                registry=self.registry)

    def render(self) -> bytes:
        return generate_latest(self.registry)


class NetworkStateCollector:
    """Domain gauges read from the database at scrape time (for the Grafana dashboard).

    athena_incidents{status,severity}          incidents by status and severity
    athena_anomaly_episodes{detector}          episodes in the latest pipeline run, per detector family
    athena_cell_kpi{cell,metric}               last value of key KPIs per cell in the latest run
    athena_notifications{kind,channel}         Slack / Teams alerts in the outbox
    """

    KPIS = ("latency_ms", "packet_loss_pct", "call_drop_rate", "cpu_utilization", "memory_utilization",
            "throughput_mbps")

    def __init__(self, session_factory: object) -> None:
        self.session_factory = session_factory

    def collect(self):  # type: ignore[no-untyped-def]
        from prometheus_client.core import GaugeMetricFamily
        from sqlalchemy import func, select

        from app.models import Anomaly, IncidentRecord, MLAnomalyRecord, NetworkMetric, PipelineRun
        from app.notify import Notification

        incidents = GaugeMetricFamily("athena_incidents", "Incidents by status and severity",
                                      labels=["status", "severity"])
        episodes = GaugeMetricFamily("athena_anomaly_episodes", "Anomaly episodes in the latest run",
                                     labels=["detector"])
        kpi = GaugeMetricFamily("athena_cell_kpi", "Last KPI value per cell in the latest run",
                                labels=["cell", "metric"])
        alerts = GaugeMetricFamily("athena_notifications", "Chat-ops alerts in the outbox", labels=["kind", "channel"])
        try:
            with self.session_factory() as session:  # type: ignore[operator]
                for status, severity, n in session.execute(select(
                        IncidentRecord.status, IncidentRecord.severity, func.count()).group_by(
                        IncidentRecord.status, IncidentRecord.severity)):
                    incidents.add_metric([status, severity], n)
                runs = [r for r in session.scalars(select(PipelineRun).order_by(PipelineRun.id.desc()).limit(20))
                        if "purpose" not in (r.params or {})]
                if runs:
                    run = runs[0]
                    episodes.add_metric(["statistical"], session.scalar(
                        select(func.count()).select_from(Anomaly).where(Anomaly.run_id == run.id)) or 0)
                    for det, n in session.execute(select(MLAnomalyRecord.detector, func.count()).where(
                            MLAnomalyRecord.run_id == run.id).group_by(MLAnomalyRecord.detector)):
                        episodes.add_metric([det], n)
                    last = session.scalar(select(func.max(NetworkMetric.epoch)).where(NetworkMetric.run_id == run.id))
                    for cell, metric, value in session.execute(select(
                            NetworkMetric.cell_id, NetworkMetric.metric, NetworkMetric.value).where(
                            NetworkMetric.run_id == run.id, NetworkMetric.epoch == last,
                            NetworkMetric.metric.in_(self.KPIS))):
                        kpi.add_metric([cell, metric], value)
                for kind, channel, n in session.execute(select(
                        Notification.kind, Notification.channel, func.count()).group_by(
                        Notification.kind, Notification.channel)):
                    alerts.add_metric([kind, channel], n)
        except Exception:  # scraping must never fail because of the database
            pass
        yield from (incidents, episodes, kpi, alerts)

    def describe(self):  # type: ignore[no-untyped-def]
        return []
