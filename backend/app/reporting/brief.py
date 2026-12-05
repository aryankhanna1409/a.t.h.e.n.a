"""One-page client brief: the incident report rewritten for a non-technical reader.

The engineer on the account hands this to the client's operations manager. It
answers five questions in plain language: what happened, who was affected, why,
what we did, and what happens next. It is built from the same stored report, so
every number matches the technical report.
"""

from __future__ import annotations

from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from app.reporting.render import _TEMPLATES

PLAIN_CAUSE = {
    "deployment_regression": "a faulty software update to the packet gateway serving these cells",
    "memory_exhaustion": "the packet gateway running out of memory",
    "security_attack": "a flood of malicious traffic (a denial-of-service attack) aimed at the network",
    "configuration_change": "an incorrect configuration change to the cells' neighbour settings",
    "traffic_overload": "more customer traffic than the cell could handle",
    "radio_degradation": "a radio problem at the cell site (antenna or interference)",
    "transport_fault": "a fault on the network link connecting the cell site",
    "unknown": "a cause that is still being investigated",
}
PLAIN_STATUS = {
    "open": "Ongoing: the team is investigating.",
    "investigating": "Ongoing: the team is investigating.",
    "mitigated": "Contained: the fix is in place and service is being monitored.",
    "resolved": "Resolved: service is back to normal and has been verified.",
}
PLAIN_ACTION = {
    "rollback_deployment": "We rolled the packet gateway back to the previous, stable software version.",
    "block_attack_sources": "We blocked the traffic sources carrying out the attack at the network edge.",
    "revert_config_change": "We reverted the configuration change to the last known-good settings.",
}
PREVENTION = {
    "deployment_regression": "Add an automatic memory and CPU check to the release pipeline so that a "
                             "faulty update is stopped before it reaches the live network.",
    "security_attack": "Keep the automatic blocklist enabled and agree attack thresholds with the security team.",
    "configuration_change": "Require a second review for neighbour-table changes and test them on one cell first.",
    "traffic_overload": "Review capacity for the affected cells and add capacity before the next busy period.",
    "radio_degradation": "Send a field engineer to inspect the antenna and check for new interference sources.",
    "transport_fault": "Ask the transport team to replace or reroute the faulty link.",
}


def build_brief(report: dict[str, Any], actions_taken: list[str]) -> dict[str, Any]:
    impact, rc = report["impact"], report["root_cause"]
    cause = rc.get("cause_type") or "unknown"
    calls, dropped, failed = (impact.get("calls_in_affected_cells"), impact.get("dropped_calls_in_affected_cells"),
                              impact.get("failed_setups_in_affected_cells"))
    customer_line = f"About {impact['estimated_affected_users']:,} customers were connected to the affected area"
    if calls:
        customer_line += (f". Of {calls:,} calls, {dropped or 0:,} were cut off and {failed or 0:,} "
                          f"could not be connected")
    did = [PLAIN_ACTION[a] for a in actions_taken if a in PLAIN_ACTION]
    if not did:
        did = ["No automatic fix applies to this kind of problem, so we have passed a recommended fix "
               "to the responsible team (see next steps)."]
    confidence = rc.get("confidence")
    return {
        "incident_id": report["incident_id"],
        "headline": f"Service degradation in {len(impact['affected_cells'])} cell(s), "
                    f"{impact['duration_minutes']} minutes",
        "status": PLAIN_STATUS.get(report["status"], report["status"]),
        "severity": report["severity"].title(),
        "window": report["window"],
        "what_happened": (f"Between {report['window'].replace(' to ', ' and ')}, customers in "
                          f"{len(impact['affected_cells'])} cell(s) ({', '.join(impact['affected_cells'])}) saw "
                          "slower data, dropped calls and calls that would not connect."),
        "who": customer_line + ".",
        "why": (f"The most likely cause is {PLAIN_CAUSE.get(cause, cause)}"
                + (f" (confidence {confidence:.0%}, based on the evidence in the technical report)."
                   if confidence else ".")),
        "what_we_did": did,
        "next_steps": [PREVENTION.get(cause, "Continue monitoring; the technical report has the details."),
                       "We will keep monitoring these cells for the next 24 hours."],
        "data_notice": report["data_notice"],
        "report_id": report["report_id"],
    }


_env = Environment(loader=FileSystemLoader(_TEMPLATES), autoescape=select_autoescape(["html", "j2"]),
                   undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_md = Environment(loader=FileSystemLoader(_TEMPLATES), autoescape=False, undefined=StrictUndefined,
                  trim_blocks=True, lstrip_blocks=True)


def render_brief_markdown(brief: dict[str, Any]) -> str:
    return _md.get_template("brief.md.j2").render(b=brief)


def render_brief_html(brief: dict[str, Any]) -> str:
    return _env.get_template("brief.html.j2").render(b=brief)
