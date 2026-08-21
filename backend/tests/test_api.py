import pytest
from httpx import AsyncClient


class TestHealthEndpoint:
    async def test_health_check(self, client: AsyncClient):
        response = await client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] in ["healthy", "degraded"]
        assert "version" in data
        assert "environment" in data


class TestRepositoriesEndpoint:
    async def test_create_repository(self, client: AsyncClient, sample_repository):
        response = await client.post("/api/v1/repositories", json=sample_repository)
        assert response.status_code == 201
        data = response.json()
        assert data["full_name"] == sample_repository["full_name"]
        assert "id" in data

    async def test_create_duplicate_repository(self, client: AsyncClient, sample_repository):
        await client.post("/api/v1/repositories", json=sample_repository)
        response = await client.post("/api/v1/repositories", json=sample_repository)
        assert response.status_code == 409

    async def test_list_repositories(self, client: AsyncClient, sample_repository):
        await client.post("/api/v1/repositories", json=sample_repository)
        response = await client.get("/api/v1/repositories")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1
        assert len(data["items"]) >= 1

    async def test_get_repository(self, client: AsyncClient, sample_repository):
        create_resp = await client.post("/api/v1/repositories", json=sample_repository)
        repo_id = create_resp.json()["id"]
        response = await client.get(f"/api/v1/repositories/{repo_id}")
        assert response.status_code == 200
        data = response.json()
        assert data["id"] == repo_id

    async def test_get_nonexistent_repository(self, client: AsyncClient):
        response = await client.get("/api/v1/repositories/00000000-0000-0000-0000-000000000000")
        assert response.status_code == 404

    async def test_update_repository(self, client: AsyncClient, sample_repository):
        create_resp = await client.post("/api/v1/repositories", json=sample_repository)
        repo_id = create_resp.json()["id"]
        response = await client.patch(f"/api/v1/repositories/{repo_id}", json={"status": "cloned"})
        assert response.status_code == 200
        assert response.json()["status"] == "cloned"

    async def test_delete_repository(self, client: AsyncClient, sample_repository):
        create_resp = await client.post("/api/v1/repositories", json=sample_repository)
        repo_id = create_resp.json()["id"]
        response = await client.delete(f"/api/v1/repositories/{repo_id}")
        assert response.status_code == 204
        get_resp = await client.get(f"/api/v1/repositories/{repo_id}")
        assert get_resp.status_code == 404


class TestAnalysesEndpoint:
    async def test_trigger_analysis(self, client: AsyncClient, sample_repository):
        create_resp = await client.post("/api/v1/repositories", json=sample_repository)
        repo_id = create_resp.json()["id"]
        response = await client.post(
            f"/api/v1/repositories/{repo_id}/analyze",
            json={"repository_url": sample_repository["html_url"]}
        )
        assert response.status_code == 200
        data = response.json()
        assert "analysis_id" in data
        assert data["status"] == "pending"

    async def test_list_analyses(self, client: AsyncClient, sample_repository):
        create_resp = await client.post("/api/v1/repositories", json=sample_repository)
        repo_id = create_resp.json()["id"]
        await client.post(f"/api/v1/repositories/{repo_id}/analyze", json={"repository_url": sample_repository["html_url"]})
        response = await client.get("/api/v1/analyses")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1


class TestSearchEndpoint:
    async def test_search_repositories(self, client: AsyncClient, sample_repository):
        await client.post("/api/v1/repositories", json=sample_repository)
        response = await client.post("/api/v1/search", json={"query": "test", "page": 1, "page_size": 10})
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1
        assert "took_ms" in data


class TestStatsEndpoint:
    async def test_get_stats(self, client: AsyncClient):
        response = await client.get("/api/v1/stats")
        assert response.status_code == 200
        data = response.json()
        assert "total_repositories" in data
        assert "total_analyses" in data
        assert "analyses_by_status" in data
        assert "analyses_by_risk_level" in data