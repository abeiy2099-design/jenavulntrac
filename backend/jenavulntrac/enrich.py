"""Exploit intelligence from free public feeds: CISA KEV (exploited in the wild) and FIRST EPSS
(probability of exploitation in the next 30 days)."""

import logging
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .models import VulnIntel

log = logging.getLogger("jvt.enrich")
# CISA's site blocks some hosting ranges (403 from Hetzner); cisagov/kev-data is CISA's own GitHub mirror
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
EPSS_API = "https://api.first.org/data/v1/epss"
UA = {"User-Agent": "JenaVulnTrac/1.0"}


def sync_kev(db: Session) -> int:
    vulns, last_err = None, None
    for url in KEV_URLS:
        try:
            r = httpx.get(url, headers=UA, timeout=60, follow_redirects=True)
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
            break
        except (httpx.HTTPError, ValueError) as e:
            last_err = e
            log.info("KEV source %s failed: %s", url, e)
    if vulns is None:
        raise RuntimeError(f"all KEV sources failed: {last_err}")
    ids = set()
    for v in vulns:
        cve = v.get("cveID", "").strip().upper()
        if not cve:
            continue
        ids.add(cve)
        stmt = insert(VulnIntel).values(
            vuln_id=cve, in_kev=True, kev_ransomware=v.get("knownRansomwareCampaignUse") == "Known",
            kev_date_added=v.get("dateAdded", ""), updated_at=datetime.now(UTC))
        db.execute(stmt.on_conflict_do_update(index_elements=["vuln_id"], set_={
            "in_kev": True, "kev_ransomware": stmt.excluded.kev_ransomware,
            "kev_date_added": stmt.excluded.kev_date_added, "updated_at": stmt.excluded.updated_at}))
    if ids:  # entries removed from KEV
        db.execute(update(VulnIntel).where(VulnIntel.in_kev.is_(True), VulnIntel.vuln_id.not_in(ids))
                   .values(in_kev=False))
    db.commit()
    log.info("KEV sync: %d entries", len(ids))
    return len(ids)


def fetch_epss(cves: list[str]) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), 100):
        batch = cves[i:i + 100]
        r = httpx.get(EPSS_API, params={"cve": ",".join(batch)}, headers=UA, timeout=30)
        r.raise_for_status()
        for row in r.json().get("data", []):
            out[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
    return out


def refresh_epss(db: Session, cves: list[str], max_age: timedelta = timedelta(hours=24)) -> None:
    cves = sorted({c.upper() for c in cves if c.upper().startswith("CVE-")})
    if not cves:
        return
    fresh = set(db.scalars(select(VulnIntel.vuln_id).where(
        VulnIntel.vuln_id.in_(cves), VulnIntel.epss_updated_at > datetime.now(UTC) - max_age)))
    stale = [c for c in cves if c not in fresh]
    if not stale:
        return
    try:
        scores = fetch_epss(stale)
    except httpx.HTTPError as e:
        log.warning("EPSS lookup failed: %s", e)
        return
    now = datetime.now(UTC)
    for cve in stale:
        epss, pct = scores.get(cve, (None, None))
        stmt = insert(VulnIntel).values(vuln_id=cve, epss=epss, epss_percentile=pct, epss_updated_at=now,
                                        updated_at=now)
        db.execute(stmt.on_conflict_do_update(index_elements=["vuln_id"], set_={
            "epss": stmt.excluded.epss, "epss_percentile": stmt.excluded.epss_percentile,
            "epss_updated_at": now, "updated_at": now}))
    db.commit()


def intel_for(db: Session, ids: list[str]) -> dict[str, VulnIntel]:
    ids_u = [i.upper() for i in ids if i]
    if not ids_u:
        return {}
    return {v.vuln_id: v for v in db.scalars(select(VulnIntel).where(VulnIntel.vuln_id.in_(ids_u)))}
