"""Postgres-backed job queue: FOR UPDATE SKIP LOCKED claims + LISTEN/NOTIFY wake-ups. No Redis needed."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

from .models import Job

LOCK_FOR = timedelta(minutes=20)


def enqueue(db: Session, kind: str, payload: dict, run_at: datetime | None = None, max_attempts: int = 3) -> Job:
    job = Job(kind=kind, payload=payload, run_at=run_at or datetime.now(UTC), max_attempts=max_attempts)
    db.add(job)
    db.flush()
    db.execute(text("SELECT pg_notify('jvt_jobs', :k)"), {"k": kind})
    return job


def claim(db: Session) -> Job | None:
    row = db.execute(text("""
        UPDATE jobs SET status='running', attempts=attempts+1, locked_until=:until
        WHERE id = (
          SELECT id FROM jobs
          WHERE (status='queued' AND run_at <= now())
             OR (status='running' AND locked_until < now() AND attempts < max_attempts)
          ORDER BY run_at FOR UPDATE SKIP LOCKED LIMIT 1)
        RETURNING id"""), {"until": datetime.now(UTC) + LOCK_FOR}).first()
    db.commit()
    return db.get(Job, row[0]) if row else None


def finish(db: Session, job: Job, error: str = "") -> None:
    if not error:
        job.status, job.last_error = "done", ""
    elif job.attempts < job.max_attempts:
        job.status, job.last_error = "queued", error[-2000:]
        job.run_at = datetime.now(UTC) + timedelta(seconds=30 * 2 ** job.attempts)
    else:
        job.status, job.last_error = "failed", error[-2000:]
    job.locked_until = None
    db.commit()
