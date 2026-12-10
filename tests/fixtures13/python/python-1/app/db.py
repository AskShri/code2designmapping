from pathlib import Path

import aiosql
import asyncpg

SQL = Path(__file__).parent / "sql"
users_queries = aiosql.from_path(SQL / "users.sql", "asyncpg")
orders_queries = aiosql.from_path(SQL / "orders.sql", "asyncpg")


async def get_conn():
    conn = await asyncpg.connect("postgresql://app@db/app")
    try:
        yield conn
    finally:
        await conn.close()
