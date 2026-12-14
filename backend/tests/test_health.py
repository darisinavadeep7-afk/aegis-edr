"""Health and Prometheus metrics tests."""

from httpx import AsyncClient


async def test_liveness_and_readiness(client: AsyncClient) -> None:
    live = await client.get("/api/v1/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"

    ready = await client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ready"
    assert body["database"] == "connected"


async def test_metrics_endpoint(client: AsyncClient) -> None:
    res = await client.get("/metrics")
    assert res.status_code == 200
    assert "aegis_http_requests_total" in res.text
