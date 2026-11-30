"""End-to-end: real engines scan the bundled sample app through the worker. Needs the engine binaries and
internet access (vulnerability databases), so it runs inside the Docker image: `make test`."""

import os
import shutil
import uuid
import zipfile
from pathlib import Path

import pytest

from jenavulntrac.db import SessionLocal
from jenavulntrac.jobs import claim, finish
from jenavulntrac.models import Scan
from jenavulntrac.worker import handle, upload_path

EXAMPLES = Path(os.environ.get("JVT_EXAMPLES_DIR", "/opt/jvt/examples/vulnerable-app"))
pytestmark = pytest.mark.skipif(not (shutil.which("trivy") and EXAMPLES.is_dir()), reason="engines not installed")


def test_upload_scan_end_to_end(alice, tmp_path):
    p = alice.post(f"/api/v1/orgs/{alice.org_id}/projects", json={"name": "e2e"}).json()["id"]
    z = tmp_path / "app.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for f in EXAMPLES.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(EXAMPLES).as_posix())
    r = alice.post(f"/api/v1/projects/{p}/upload", files={"file": ("app.zip", z.read_bytes())})
    assert r.status_code == 201, r.text
    scan_id = r.json()["id"]
    db = SessionLocal()
    try:
        job = claim(db)
        assert job and job.payload["scan_id"] == scan_id
        handle(job)
        finish(db, job)
        scan = db.get(Scan, uuid.UUID(scan_id))
        db.refresh(scan)
    finally:
        db.close()
    assert scan.status == "done", scan.error
    runs = {r["engine"]: r for r in scan.scanner_runs}
    assert set(runs) == {"osv-scanner", "trivy", "trivy-config", "gitleaks", "opengrep"}
    failed = {k: v["error"] for k, v in runs.items() if v["status"] != "ok"}
    assert not failed, failed
    by_type = scan.stats["by_type"]
    assert {"sca", "iac", "secret", "sast"} <= set(by_type)
    assert scan.stats["noise_reduction"] > 0.3
    assert scan.sbom and len(scan.sbom["components"]) >= 4
    assert upload_path(uuid.UUID(r.json()["target_id"])).exists()
    findings = alice.get(f"/api/v1/projects/{p}/findings", params={"limit": 500}).json()
    assert findings["total"] == sum(by_type.values())
    secrets = [f for f in findings["items"] if f["type"] == "secret"]
    assert secrets and all(f["priority"] == "P1" for f in secrets)
