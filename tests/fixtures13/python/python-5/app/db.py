from pathlib import Path

import aiosql
import asyncpg

queries = aiosql.from_path(Path(__file__).parent / "sql", "asyncpg")


async def get_conn():
    conn = await asyncpg.connect("postgresql://app@db/app")
    try:
        yield conn
    finally:
        await conn.close()
