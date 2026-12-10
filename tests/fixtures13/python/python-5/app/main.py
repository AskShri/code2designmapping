from fastapi import Depends, FastAPI

from app.db import get_conn, queries

app = FastAPI()


@app.get("/users/{user_id}")
async def read_user(user_id: int, conn=Depends(get_conn)):
    return await queries.users.get_user_by_id(conn, id=user_id)


@app.delete("/users/{user_id}")
async def remove_user(user_id: int, conn=Depends(get_conn)):
    await queries.users.delete_user(conn, id=user_id)


@app.get("/reports/signups")
async def signups(conn=Depends(get_conn)):
    return await queries.reports.monthly_signups(conn)
