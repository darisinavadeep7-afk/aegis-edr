"""Pytest fixtures providing isolated per-test database and AsyncClient."""

from collections.abc import AsyncGenerator
import os
from pathlib import Path
import tempfile
import uuid

import pytest
from httpx import ASGITransport, AsyncClient

_TEST_DIR = Path(tempfile.mkdtemp(prefix="aegis_test_"))
_INIT_DB = _TEST_DIR / "init.db"
os.environ["AEGIS_ENV"] = "test"
os.environ["AEGIS_SECRET_KEY"] = "test-only-secret-key-with-at-least-32-characters"
os.environ["AEGIS_DATABASE_URL"] = f"sqlite+aiosqlite:///{_INIT_DB.as_posix()}"
os.environ["AEGIS_SYNC_DATABASE_URL"] = f"sqlite:///{_INIT_DB.as_posix()}"

from app.core.config import get_settings
from app.db.base import Base
from app.db.session import get_engine, get_session_factory, reset_engine
from app.main import create_app
from app.services.seed_service import seed_rbac_and_bootstrap


@pytest.fixture
async def client() -> AsyncGenerator[AsyncClient, None]:
    """Yield a fresh FastAPI TestClient backed by a unique per-test SQLite DB."""
    db_file = _TEST_DIR / f"test_{uuid.uuid4().hex}.db"
    os.environ["AEGIS_DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    os.environ["AEGIS_SYNC_DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

    get_settings.cache_clear()
    reset_engine()

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with get_session_factory()() as session:
        await seed_rbac_and_bootstrap(session)

    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac

    await engine.dispose()
    reset_engine()
    if db_file.exists():
        try:
            db_file.unlink()
        except OSError:
            pass


async def login_and_get_headers(
    client: AsyncClient, email: str, password: str, mfa_code: str | None = None
) -> dict[str, str]:
    payload = {"email": email, "password": password}
    if mfa_code:
        payload["mfa_code"] = mfa_code
    res = await client.post("/api/v1/auth/login", json=payload)
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
