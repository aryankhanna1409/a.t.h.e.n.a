"""Chat-ops alerts for Slack and Microsoft Teams.

Three moments notify the on-call channel: an incident is opened, the agent
needs an approval, and an incident is resolved. Each alert is rendered twice,
as a Slack Block Kit message and as a Teams Adaptive Card, and stored in the
`notifications` outbox so the dashboard can show exactly what would be posted.
If ATHENA_SLACK_WEBHOOK_URL / ATHENA_TEAMS_WEBHOOK_URL are set, the payloads are
also posted to those webhooks (best effort, 3-second timeout; failures are
recorded, never raised).
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Any

from sqlalchemy import BigInteger, Boolean, Integer, String, Text
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.models.base import Base

ICON = {"incident_opened": ":rotating_light:", "approval_required": ":raised_hand:",
        "incident_resolved": ":white_check_mark:"}
TEAMS_COLOR = {"incident_opened": "Attention", "approval_required": "Warning", "incident_resolved": "Good"}


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    epoch: Mapped[int] = mapped_column(BigInteger, index=True)
    kind: Mapped[str] = mapped_column(String(32))
    channel: Mapped[str] = mapped_column(String(16))          # slack | teams
    incident_id: Mapped[str | None] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict[str, Any]]
    delivered: Mapped[bool] = mapped_column(Boolean, default=False)
    delivery_status: Mapped[str] = mapped_column(String(160))


def _public_url(path: str) -> str:
    return os.environ.get("ATHENA_PUBLIC_URL", "http://localhost:8080").rstrip("/") + path


def slack_payload(kind: str, title: str, text: str, facts: dict[str, str], link: str, link_label: str) -> dict[str, Any]:
    return {"text": title, "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": f"{title}"[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"{ICON.get(kind, '')} {text}"}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{v}"} for k, v in facts.items()][:10]},
        {"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": link_label},
                                          "url": link, "style": "primary"}]},
    ]}


def teams_payload(kind: str, title: str, text: str, facts: dict[str, str], link: str, link_label: str) -> dict[str, Any]:
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": [
                        {"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": title,
                         "color": TEAMS_COLOR.get(kind, "Default"), "wrap": True},
                        {"type": "TextBlock", "text": text, "wrap": True},
                        {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts.items()]}],
                    "actions": [{"type": "Action.OpenUrl", "title": link_label, "url": link}]}}]}


def _post(url: str, payload: dict[str, Any]) -> tuple[bool, str]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310 - operator-configured webhook
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except Exception as exc:  # delivery is best effort
        return False, f"failed: {type(exc).__name__}"[:160]


def notify(session: Session, kind: str, incident_id: str | None, title: str, text: str,
           facts: dict[str, str], path: str, link_label: str) -> None:
    link = _public_url(path)
    now = int(time.time())
    for channel, build, env in (("slack", slack_payload, "ATHENA_SLACK_WEBHOOK_URL"),
                                ("teams", teams_payload, "ATHENA_TEAMS_WEBHOOK_URL")):
        payload = build(kind, title, text, facts, link, link_label)
        url = os.environ.get(env, "").strip()
        delivered, status = _post(url, payload) if url else (False, "simulated (no webhook configured)")
        session.add(Notification(epoch=now, kind=kind, channel=channel, incident_id=incident_id, title=title,
                                 payload=payload, delivered=delivered, delivery_status=status))
