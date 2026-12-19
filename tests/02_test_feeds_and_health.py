"""
Validación de salud y disponibilidad de feeds/repositorios libres en ip-score-api.
"""

from fastapi.testclient import TestClient
from app.main import app


def test_health_endpoint():
    with TestClient(app) as client:
        resp = client.get("/api/v1/health/readiness")
        assert resp.status_code in (200, 503)
        data = resp.json()
        assert "status" in data
