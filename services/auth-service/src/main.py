import hashlib, hmac, os
from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="Auth Service")
SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "default-safe-dev-key")

def hash_password(raw_password: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", raw_password.encode(), b"salt-espe", 100000).hex()

def verify_token(token: str) -> dict:
    if not token or not token.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token invalido o ausente")
    raw = token.split(" ", 1)[1]
    parts = raw.split(".")
    if len(parts) != 2:
        raise HTTPException(status_code=401, detail="Formato de token incorrecto")
    user_id, sig = parts
    expected = hmac.new(SECRET_KEY.encode(), user_id.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=401, detail="Firma de token invalida")
    return {"user_id": user_id}

@app.get("/health")
def health():
    return {"service": "auth-service", "status": "ok"}

@app.get("/api/v1/auth/me")
def get_profile(authorization: str = Header(default="")):
    return verify_token(authorization)
