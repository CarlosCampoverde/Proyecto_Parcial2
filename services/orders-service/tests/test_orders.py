from fastapi.testclient import TestClient
from src.main import app, calculate_total

client = TestClient(app)

def test_unit_calculate_total():
    assert calculate_total(25.5, 2) == 51.0

def test_api_bola_protection_blocks_other_user():
    res = client.get("/api/v1/orders/1", headers={"x-user-id": "user2"})
    assert res.status_code == 403

def test_integration_get_own_order():
    res = client.get("/api/v1/orders/1", headers={"x-user-id": "user1"})
    assert res.status_code == 200
    assert res.json()["item"] == "Laptop Segura"
