
from fastapi.testclient import TestClient

from tracemind.api import app


client = TestClient(app)


def test_root_endpoint():

    response = client.get("/")

    assert response.status_code == 200

    data = response.json()

    assert data["product"] == "TraceMind"
    assert data["status"] == "running"


def test_analyse_endpoint():

    response = client.get("/analyse")

    assert response.status_code == 200

    data = response.json()

    assert data["product"] == "TraceMind"
    assert data["status"] == "analysis_complete"

    assert "total_events" in data
    assert "users_analysed" in data
    assert "total_alerts" in data
    assert "alerts" in data
    assert "evaluation" in data
