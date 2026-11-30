"""Outgoing notifications: Slack/Discord-compatible webhooks and email."""

import logging
import uuid

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .mailer import send_mail
from .models import NotificationChannel
from .netguard import BlockedAddress, check_url
from .security import decrypt

log = logging.getLogger("jvt.notify")


def post_webhook(url: str, text: str) -> None:
    check_url(url, ("https",))
    # "text" for Slack/Mattermost, "content" for Discord
    httpx.post(url, json={"text": text, "content": text[:1900]}, timeout=10, follow_redirects=False)


def notify_org(db: Session, org_id: uuid.UUID, subject: str, text: str) -> int:
    sent = 0
    for ch in db.scalars(select(NotificationChannel).where(NotificationChannel.org_id == org_id)):
        try:
            target = decrypt(ch.target_enc)
            if ch.kind == "webhook":
                post_webhook(target, f"*{subject}*\n{text}")
            else:
                send_mail(target, subject, text)
            sent += 1
        except (httpx.HTTPError, BlockedAddress, ValueError) as e:
            log.warning("notification %s failed: %s", ch.id, e)
    return sent


def scan_summary_text(project_name: str, scan_id: uuid.UUID, stats: dict) -> str:
    urgent = stats.get("new_urgent", [])
    lines = [f"Project: {project_name}",
             f"New: {stats.get('new', 0)} · Fixed: {stats.get('fixed', 0)} · Reopened: {stats.get('reopened', 0)}"]
    for u in urgent[:10]:
        lines.append(f"  [{u['priority']}] {u['title']}")
    lines.append(f"{settings.public_url}/app/scans/{scan_id}")
    return "\n".join(lines)
