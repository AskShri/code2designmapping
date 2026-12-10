from fastapi import Depends, FastAPI

from app.db import get_conn, orders_queries, users_queries

app = FastAPI()


@app.get("/users/{user_id}")
async def read_user(user_id: int, conn=Depends(get_conn)):
    return await users_queries.get_by_id(conn, id=user_id)


@app.get("/orders/{order_id}")
async def read_order(order_id: int, conn=Depends(get_conn)):
    return await orders_queries.get_by_id(conn, id=order_id)
