from pathlib import Path
import aiosql

queries = aiosql.from_path(Path(__file__).parent / "queries.sql", "asyncpg")


async def get_order(conn, order_id):
    return await queries.get_by_id(conn, id=order_id)


async def totals(conn):
    return await queries.monthly_totals(conn)
