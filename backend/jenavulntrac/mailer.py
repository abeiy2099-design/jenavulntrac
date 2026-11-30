"""Transactional email only (verify, reset, alerts). Uses Resend when configured, otherwise logs."""

import logging

import httpx

from .config import settings

log = logging.getLogger("jvt.mail")


def send_mail(to: str, subject: str, text: str) -> bool:
    if not settings.resend_api_key:
        log.info("email not configured; would send to=%s subject=%s\n%s", to, subject, text)
        return False
    try:
        r = httpx.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {settings.resend_api_key}"},
            json={"from": settings.mail_from, "to": [to], "subject": subject, "text": text},
            timeout=15,
        )
        r.raise_for_status()
        return True
    except httpx.HTTPError as e:
        log.warning("email send failed: %s", e)
        return False
