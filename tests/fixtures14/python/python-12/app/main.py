from fastapi import FastAPI
from app.users.repo import get_user
from app.orders.repo import get_order, totals

app = FastAPI()


@app.get("/users/{user_id}")
async def user(user_id: int):
    return await get_user(None, user_id)


@app.get("/orders/{order_id}")
async def order(order_id: int):
    return await get_order(None, order_id)


@app.get("/totals")
async def t():
    return await totals(None)
