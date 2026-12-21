"""Round 13 (python): findings of the v0.11 review, replayed on the reviewer's fixtures (tests/fixtures13/python)."""
import os
from code2design.pipeline import analyze
from code2design.detectors.common import sql_tables, sql_table, named_sql_queries

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "python")


def routes(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: (x.get("logical_name") or x.get("name")) for k in ("stores", "entities") for x in ir[k]}
    reach = {f"{e['method']} {e['path']}": sorted({names[t] for t in e.get("reaches", []) if t in names})
             for e in ir["entry_points"] if not e.get("infrastructure")}
    stores = sorted(x.get("logical_name") or x.get("name") for x in ir["stores"])
    return reach, stores


def test_python_1_named_queries_are_scoped_to_their_loader():
    """Two aiosql loaders, one per .sql file, both defining get-by-id."""
    reach, stores = routes("python-1")
    assert reach["GET /users/{user_id}"] == ["users"]
    assert reach["GET /orders/{order_id}"] == ["orders"]
    assert {"users", "orders"} <= set(stores)


def test_python_1_ambiguous_name_names_no_table(tmp_path):
    """A loader whose argument is not a literal sees every file; a name two files define differently is not guessed."""
    (tmp_path / "requirements.txt").write_text("fastapi\naiosql\nasyncpg\n")
    (tmp_path / "a.sql").write_text("-- name: get-by-id^\nSELECT * FROM orders WHERE id = :id;\n")
    (tmp_path / "b.sql").write_text("-- name: get-by-id^\nSELECT * FROM users WHERE id = :id;\n")
    (tmp_path / "main.py").write_text("import aiosql\nfrom fastapi import FastAPI\n\nSQL_DIR = get_dir()\nq = aiosql.from_path(SQL_DIR, 'asyncpg')\napp = FastAPI()\n\n\n"
                                      "@app.get('/x')\nasync def x(conn):\n    return await q.get_by_id(conn, id=1)\n")
    idx, facts, cg, ir = analyze(str(tmp_path))
    assert not [f for f in facts.by_kind("store_access") if f.get("method") == "named sql"]


def test_python_1_multiline_loader_calls_keep_their_scope():
    """Black-formatted loaders: pugsql.module(\n  os.path.join(.., "users/"),\n) and aiosql.from_path(\n  .., "r.sql"), ..\n)."""
    reach, stores = routes("python-1-multiline")
    assert reach["GET /u/{i}"] == ["users"]
    assert reach["GET /r/{i}"] == ["invoices"]
    assert reach["GET /o/{i}"] == ["orders"]
    assert {"users", "orders", "invoices"} <= set(stores)


def test_python_2_mixin_save_writes_only_the_callers_model():
    for fx in ("python-2", "python-2-abstract"):
        reach, _stores = routes(fx)
        tables = [t for t in reach["POST /comments"] if "unresolved" not in t]
        assert tables == ["comments"], fx


def test_python_3_annotated_repository_parameters():
    reach, _stores = routes("python-3")
    assert reach["GET /items"] == ["items"]           # Annotated[ItemRepository, Depends(...)]
    assert reach["POST /items"] == ["items"]          # ItemRepo = Annotated[...] imported from another module
    assert reach["GET /items-old"] == ["items"]


def test_python_4_pugsql_query_names(tmp_path):
    reach, stores = routes("python-4")
    assert reach["GET /users/{user_id}"] == ["users"]
    assert reach["DELETE /users/{user_id}"] == ["users"]
    p = tmp_path / "q.sql"
    p.write_text("-- name of this file is irrelevant\n-- :name find_user :one\nselect 1 from users\n-- name: other-q!\ndelete from users\n")
    assert sorted(named_sql_queries(str(tmp_path))) == ["find_user", "other_q"]


def test_python_5_aiosql_subdirectory_namespaces():
    reach, _stores = routes("python-5")
    assert reach["GET /users/{user_id}"] == ["users"]
    assert reach["DELETE /users/{user_id}"] == ["users"]
    assert reach["GET /reports/signups"] == ["accounts"]


def test_python_6_from_inside_sql_functions_is_no_table():
    reach, stores = routes("python-6")
    assert reach["GET /reports/signups"] == ["accounts"]
    assert "created_at" not in stores
    assert sql_tables("SELECT EXTRACT(MONTH FROM created_at) AS m FROM accounts") == [("accounts", "read")]
    assert sql_table("SELECT EXTRACT(MONTH FROM created_at) AS m FROM accounts") == "accounts"
    assert sql_tables("SELECT trim(both ' ' from name) FROM people") == [("people", "read")]
    assert sql_tables("SELECT * FROM t WHERE x IS DISTINCT FROM NULL") == [("t", "read")]
    assert sql_tables("SELECT * FROM unnest(:ids) AS i JOIN users u ON u.id = i") == [("users", "read")]
    assert sql_tables("SELECT * FROM generate_series(1, 3)") == []
    # subqueries and CTEs still name their tables
    assert sql_tables("SELECT * FROM orders o WHERE o.uid IN (SELECT id FROM users)") == [("orders", "read"), ("users", "read")]
    assert sql_tables("WITH d AS (DELETE FROM jobs RETURNING *) SELECT * FROM d") == [("jobs", "write")]


def test_python_3_typing_qualified_annotated_parameter():
    reach, _stores = routes("python-3-typing")
    assert reach["GET /gadgets"] == ["gadgets"]       # typing.Annotated[GadgetStore, Depends(...)]
    assert reach["GET /widgets"] == ["widgets"]       # multi-line Annotated[...]
    assert reach["GET /widgets2"] == ["widgets"]      # Widgets: TypeAlias = Annotated[...]
    assert reach["GET /none"] == []                   # Annotated[str, ...] is no store
