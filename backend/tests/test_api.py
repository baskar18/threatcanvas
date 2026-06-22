import pytest
from fastapi.testclient import TestClient
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

os.environ["DATABASE_URL"] = "sqlite:///./test_tc.db"
os.environ["AI_PROVIDER"] = "ollama"
os.environ["AUTH_ENABLED"] = "false"

from app.main import app
from app.db.database import Base, engine

@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    # Close pooled connections before unlinking the file, otherwise the next
    # test reuses a connection pointing at a deleted file -> "readonly database".
    engine.dispose()
    if os.path.exists("test_tc.db"):
        os.remove("test_tc.db")

client = TestClient(app)

def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

def test_config():
    r = client.get("/api/config")
    assert r.status_code == 200
    data = r.json()
    assert "ai_provider" in data
    assert "auth_enabled" in data

def test_list_threat_models_empty():
    r = client.get("/api/threat-models/")
    assert r.status_code == 200
    assert r.json() == []

def test_create_threat_model():
    r = client.post("/api/threat-models/", json={
        "name": "Test Model",
        "description": "Test",
        "mode": "beginner",
        "nodes": [],
        "edges": []
    })
    assert r.status_code == 200
    data = r.json()
    assert "id" in data
    assert data["name"] == "Test Model"

def test_get_threat_model():
    create = client.post("/api/threat-models/", json={
        "name": "My App", "mode": "beginner", "nodes": [], "edges": []
    })
    model_id = create.json()["id"]
    r = client.get(f"/api/threat-models/{model_id}")
    assert r.status_code == 200
    data = r.json()
    assert data["id"] == model_id
    assert data["name"] == "My App"

def test_delete_threat_model():
    create = client.post("/api/threat-models/", json={"name": "Delete Me", "nodes": [], "edges": []})
    model_id = create.json()["id"]
    r = client.delete(f"/api/threat-models/{model_id}")
    assert r.status_code == 200
    r2 = client.get(f"/api/threat-models/{model_id}")
    assert r2.status_code == 404
