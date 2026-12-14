from pathlib import Path
import aiosql

queries = aiosql.from_path(Path(__file__).parent / "queries.sql", "asyncpg")


async def get_user(conn, user_id):
    return await queries.get_by_id(conn, id=user_id)
