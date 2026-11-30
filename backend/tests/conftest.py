import os
import uuid

from cryptography.fernet import Fernet

# configure before the app is imported
base = os.environ.get("DATABASE_URL", "postgresql+psycopg://jvt:jvt@localhost:5432/jvt")
TEST_DB = "jvt_test"
os.environ["DATABASE_URL"] = base.rsplit("/", 1)[0] + "/" + TEST_DB
os.environ["JVT_ENCRYPTION_KEYS"] = Fernet.generate_key().decode()
os.environ["JVT_SECRET_KEY"] = "test-secret"
os.environ["JVT_COOKIE_SECURE"] = "false"
os.environ.setdefault("JVT_DATA_DIR", "/tmp/jvt-test-data")
os.environ.setdefault("JVT_WORK_DIR", "/tmp/jvt-test-work")

import psycopg  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

admin_dsn = base.replace("postgresql+psycopg://", "postgresql://")
with psycopg.connect(admin_dsn, autocommit=True) as conn:
    conn.execute(f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)")
    conn.execute(f"CREATE DATABASE {TEST_DB}")

from jenavulntrac import enrich  # noqa: E402
from jenavulntrac.db import Base, SessionLocal, engine  # noqa: E402
from jenavulntrac.deps import limiter  # noqa: E402
from jenavulntrac.main import app  # noqa: E402

Base.metadata.create_all(engine)
PASSWORD = "correct-horse-battery"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(enrich, "fetch_epss", lambda cves: {})
    limiter.reset()


@pytest.fixture
def db():
    s = SessionLocal()
    yield s
    s.close()


class Api:
    """A signed-in browser session: cookie + CSRF header handled for you."""

    def __init__(self, client: TestClient, me: dict):
        self.c = client
        self.me = me
        self.org_id = me["orgs"][0]["id"]
        self.c.headers["X-CSRF-Token"] = me["csrf"] or ""

    def __getattr__(self, name):
        return getattr(self.c, name)


def signup(email: str | None = None) -> Api:
    c = TestClient(app)
    email = email or f"user-{uuid.uuid4().hex[:8]}@example.com"
    r = c.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "name": "Test User"})
    assert r.status_code == 201, r.text
    return Api(c, r.json())


@pytest.fixture
def alice() -> Api:
    return signup()


@pytest.fixture
def bob() -> Api:
    return signup()


@pytest.fixture
def anon() -> TestClient:
    return TestClient(app)
