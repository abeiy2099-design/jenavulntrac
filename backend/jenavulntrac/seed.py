"""Public read-only demo organization, populated by real scans of the bundled sample app and an old image."""

import json
import os
import zipfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .jobs import enqueue
from .models import Finding, Org, Project, Scan, Target
from .worker import upload_path

EXAMPLES = Path(os.environ.get("JVT_EXAMPLES_DIR", "/opt/jvt/examples/vulnerable-app"))
AI_SEED = Path(__file__).with_name("seed_ai.json")


def _zip_dir(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(src).as_posix())


def seed_demo(db: Session) -> str:
    org = db.scalar(select(Org).where(Org.is_demo.is_(True)))
    if not org:
        org = Org(name="JenaVulnTrac Demo", slug="demo", is_demo=True)
        db.add(org)
        db.flush()
    created = []
    specs = [
        ("Vulnerable Shop (sample app)", "A small intentionally vulnerable Node.js + Python shop used to show every "
         "scan type.", True, "upload", "vulnerable-app.zip"),
        ("Legacy web image", "An old public nginx image, to show container scanning.", True, "image",
         "nginx:1.21.0-alpine"),
    ]
    for name, desc, exposed, kind, ref in specs:
        pr = db.scalar(select(Project).where(Project.org_id == org.id, Project.name == name))
        if not pr:
            pr = Project(org_id=org.id, name=name, description=desc, internet_facing=exposed, criticality="high",
                         tags=["demo"])
            db.add(pr)
            db.flush()
        t = db.scalar(select(Target).where(Target.project_id == pr.id))
        if not t:
            t = Target(org_id=org.id, project_id=pr.id, kind=kind, ref=ref)
            db.add(t)
            db.flush()
        if kind == "upload":
            if not EXAMPLES.is_dir():
                raise SystemExit(f"Sample app not found at {EXAMPLES}")
            _zip_dir(EXAMPLES, upload_path(t.id))
        scan = Scan(org_id=org.id, project_id=pr.id, target_id=t.id, trigger="manual", source_label=ref)
        db.add(scan)
        db.flush()
        enqueue(db, "scan", {"scan_id": str(scan.id)})
        created.append(name)
    db.commit()
    return f"Demo org {org.id}: queued scans for {', '.join(created)}. Run `jvt-admin seed-demo-ai` after they finish."


def attach_demo_ai(db: Session) -> int:
    """Attach the pre-written AI explanations (seed_ai.json, keyed by rule id) to demo findings."""
    if not AI_SEED.exists():
        return 0
    notes = json.loads(AI_SEED.read_text(encoding="utf-8"))
    org = db.scalar(select(Org).where(Org.is_demo.is_(True)))
    if not org:
        return 0
    n = 0
    for f in db.scalars(select(Finding).where(Finding.org_id == org.id)):
        ids = {f.rule_id, f.rule_id.rsplit(".", 1)[-1], *f.vuln_ids, *(f.evidence or {}).get("also_matched", [])}
        key = next((k for k in notes if k in ids), None)
        if key:
            f.ai = notes[key]
            n += 1
    db.commit()
    return n
