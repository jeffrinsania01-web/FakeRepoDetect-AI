import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.db.session import engine, Base, async_session_maker


@pytest.fixture
async def client():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    transport = ASGITransport(app=app)

    async with AsyncClient(
        transport=transport,
        base_url="http://test"
    ) as c:
        yield c


@pytest.fixture
def sample_repository():
    return {
        "github_id": 123456,
        "full_name": "testuser/test-repository",
        "html_url": "https://github.com/testuser/test-repository",
        "description": "Test repository",
        "language": "Python",
        "stars": 10,
        "forks": 2,
    }