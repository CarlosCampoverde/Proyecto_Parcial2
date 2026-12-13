from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="Orders Service")

ORDERS_DB = {
    1: {"id": 1, "owner_id": "user1", "item": "Laptop Segura", "total": 1200.0},
    2: {"id": 2, "owner_id": "user2", "item": "Monitor 4K", "total": 450.0},
}

def calculate_total(price: float, quantity: int) -> float:
    if quantity <= 0:
        raise ValueError("Cantidad debe ser mayor a cero")
    return round(price * quantity, 2)

@app.get("/health")
def health():
    return {"service": "orders-service", "status": "ok"}

@app.get("/api/v1/orders/{order_id}")
def get_order(order_id: int, x_user_id: str = Header(default="")):
    order = ORDERS_DB.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Orden no encontrada")
    if order["owner_id"] != x_user_id:
        raise HTTPException(status_code=403, detail="Acceso denegado al recurso")
    return order
