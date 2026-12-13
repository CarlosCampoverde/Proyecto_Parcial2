import hashlib, hmac
from fastapi.testclient import TestClient
from src.main import app, hash_password, SECRET_KEY

client = TestClient(app)

def test_unit_password_hashing():
    hashed = hash_password("ClaveSegura2026!")
    assert len(hashed) == 64
    assert hashed != "ClaveSegura2026!"

def test_auth_rejects_forged_token():
    res = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer user1.firmafalsa"})
    assert res.status_code == 401

def test_auth_accepts_valid_token():
    sig = hmac.new(SECRET_KEY.encode(), b"user1", hashlib.sha256).hexdigest()
    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer user1.{sig}"})
    assert res.status_code == 200
    assert res.json()["user_id"] == "user1"
