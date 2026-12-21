"""Round 14: root causes of the misses on the third hold-out round, Flask + SQLAlchemy (holdout3-flask-realworld).
Each cause is replayed on a minimal fixture (tests/fixtures14/holdout3/py-*), with a near-miss fixture that must
not trigger it."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "holdout3")


def routes(name):
    _idx, _facts, _cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": ([ctl[c]["kind"] for c in e["controls"]], sorted(names[x] for x in e["reaches"] if x.startswith("store:")))
            for e in ir["entry_points"]}, ir


def stores(ir):
    return sorted(s["name"] for s in ir["stores"])


def test_marshal_with_schema_reads_relationships_and_properties_of_the_returned_model():
    """Cause 6: @marshal_with(schema) dumps the returned Pet: Nested(owner) loads owners, a property field queries badges."""
    r, _ir = routes("py-marshal-with-dump")
    assert r["GET /pets/{pid}"][1] == ["Postgres: badges", "Postgres: owners", "Postgres: pets"]


def test_near_miss_load_only_nested_field_is_not_dumped():
    r, _ir = routes("py-near-marshal-load-only")
    assert r["GET /pets/{pid}"][1] == ["Postgres: pets"]


def test_jwt_user_loader_runs_in_guarded_views_and_current_user_views():
    """Cause 11: jwt.user_loader_callback_loader(fn): jwt_required / jwt_optional views run the loader (reads accounts)."""
    r, _ir = routes("py-jwt-user-loader")
    assert r["GET /me"] == (["authn"], ["Postgres: accounts"])
    assert r["GET /hello"][1] == ["Postgres: accounts"]
    assert r["GET /widgets"] == ([], [])


def test_near_miss_loader_registered_but_view_unguarded():
    r, _ir = routes("py-near-jwt-loader-unguarded")
    assert r["GET /widgets"][1] == ["Postgres: widgets"]


def test_core_association_table_is_a_store_and_collection_append_writes_it():
    """Cause 12: db.Table("label_link", ...) used as relationship(secondary=...): self.labels.append() writes it."""
    r, ir = routes("py-assoc-table")
    assert "Postgres: label_link" in stores(ir)
    assert r["POST /notes/{nid}/labels/{lid}"][1] == ["Postgres: label", "Postgres: label_link", "Postgres: note"]


def test_near_miss_association_table_not_navigated_by_the_route():
    r, _ir = routes("py-near-assoc-not-navigated")
    assert r["GET /notes/{nid}"][1] == ["Postgres: note"]


def test_current_user_is_typed_by_the_loader_and_its_backref_is_loaded():
    """Cause 13: current_user is the Member the loader returns; Member.card is a backref declared on Card."""
    r, _ir = routes("py-current-user-relationship")
    assert r["GET /my/card"] == (["authn"], ["Postgres: cards", "Postgres: members"])


def test_near_miss_current_user_column_loads_no_relationship():
    r, _ir = routes("py-near-current-user-column")
    assert r["GET /my/name"][1] == ["Postgres: members"]


def test_relationship_navigation_on_a_local_model_instance():
    """Cause 15: member.card (backref, lazy load) and member.notes.filter_by() (dynamic relationship)."""
    r, _ir = routes("py-relationship-nav")
    assert r["GET /members/{mid}/card"][1] == ["Postgres: cards", "Postgres: members"]
    assert r["GET /members/{mid}/notes/{nid}"][1] == ["Postgres: members", "Postgres: notes"]


def test_near_miss_column_and_plain_dict_are_not_relationships():
    r, _ir = routes("py-near-relationship-column")
    assert r["GET /members/{mid}"][1] == ["Postgres: members"]


def test_model_class_base_gives_every_model_save_and_delete():
    """Cause 19: SQLAlchemy(model_class=CRUDMixin): Pet().save() inserts pets, also chained on a constructor call."""
    r, ir = routes("py-crud-model-class")
    assert r["POST /pets"][1] == ["Postgres: pets"]
    assert r["POST /owners"][1] == ["Postgres: owners", "Postgres: pets"]
    assert r["DELETE /pets/{pid}"][1] == ["Postgres: pets"]
    assert stores(ir) == ["Postgres: owners", "Postgres: pets"]


def test_near_miss_without_model_class_the_mixin_method_is_not_inherited():
    r, _ir = routes("py-near-crud-no-model-class")
    assert r["POST /pets"][1] == []


def test_join_and_any_over_relationship_attributes_read_the_related_tables():
    """Cause 20: join(Pet.owner) reads owners; Pet.toys.any(...) reads toys and the pet_toy association table."""
    r, _ir = routes("py-join-relationship")
    assert r["GET /pets/by-owner"][1] == ["Postgres: owners", "Postgres: pets"]
    assert r["GET /pets/by-toy"][1] == ["Postgres: pet_toy", "Postgres: pets", "Postgres: toys"]


def test_near_miss_filter_on_own_columns_reads_one_table():
    r, _ir = routes("py-near-join-own-columns")
    assert r["GET /pets/recent"][1] == ["Postgres: pets"]


def test_query_held_in_a_variable_is_run_by_its_terminal_call():
    """Cause 43: res = Pet.query; res = res.filter(..); res.limit(20).all()."""
    r, _ir = routes("py-query-in-variable")
    assert r["GET /pets"][1] == ["Postgres: pets"]


def test_near_miss_query_built_but_never_run():
    r, _ir = routes("py-near-query-never-run")
    assert r["GET /pets/sql"][1] == []
    assert r["GET /owners"][1] == ["Postgres: owners"]


def test_mixin_session_add_self_does_not_invent_an_unnamed_store():
    """Cause 45: db.session.add(self) in a mixin shared by several models names no table of its own."""
    _r, ir = routes("py-mixin-self-unnamed-store")
    assert stores(ir) == ["Postgres: owners", "Postgres: pets"]


def test_near_miss_untraced_session_add_in_a_plain_function_stays_unresolved():
    r, ir = routes("py-near-session-add-untraced")
    assert any("unresolved" in s or s == "Postgres" for s in stores(ir)), stores(ir)
    assert r["GET /pets"][1] == ["Postgres: pets"]


# --- verifier variants (round 14 review) ---

def test_verify_dynamodb_table_is_not_a_sql_table():
    """Cause 12 variant: `dynamodb.Table('users')` (boto3) is not a SQLAlchemy Core table."""
    _r, ir = routes("py-v-dynamodb-table")
    assert stores(ir) == ["DynamoDB"]


def test_verify_rich_table_is_not_a_sql_table():
    """Cause 12 variant: `from rich.table import Table; Table("Report")` in a Flask-SQLAlchemy app."""
    _r, ir = routes("py-v-rich-table")
    assert stores(ir) == ["Postgres: things"]


def test_near_miss_sqlalchemy_module_table_is_still_a_core_table():
    """`sa.Table(...)` through `import sqlalchemy as sa`, used only by Core statements (no ORM models)."""
    r, ir = routes("py-near-sa-module-table")
    assert stores(ir) == ["Postgres: audit_log"]
    assert r["GET /audit"][1] == ["Postgres: audit_log"]


def test_verify_model_name_inside_a_string_filter_is_not_a_read():
    """Cause 20 variant: `filter(Item.name.ilike('%Tag%'))` names no Tag model."""
    r, _ir = routes("py-v-string-in-filter")
    assert r["GET /items"][1] == ["Postgres: items"]


def test_near_miss_joined_model_with_string_pattern_is_still_read():
    r, _ir = routes("py-near-tag-filter-on-model")
    assert r["GET /items"][1] == ["Postgres: items", "Postgres: tags"]


def test_verify_session_get_types_its_result_for_relationship_navigation():
    """Cause 15 variant: `db.session.get(Member, pk)` (SQLAlchemy 2.0 primary-key lookup) is a Member."""
    r, _ir = routes("py-v-session-get")
    for path in ("GET /a/{mid}", "GET /b/{mid}", "GET /c/{mid}"):
        assert r[path][1] == ["Postgres: cards", "Postgres: members"], path


def test_verify_core_secondary_through_session_get_and_core_delete_names_its_table():
    """Causes 12/15 variant: book.authors after session.get reads authors and book_author; a Core
    `book_author.delete()` run by session.execute writes book_author and invents no unresolved store."""
    r, ir = routes("py-v-core-table-session-get")
    assert r["GET /books/{bid}/authors"][1] == ["Postgres: authors", "Postgres: book_author", "Postgres: books"]
    assert r["DELETE /books/{bid}"][1] == ["Postgres: book_author"]
    assert stores(ir) == ["Postgres: authors", "Postgres: book_author", "Postgres: books"]


def test_verify_session_add_self_in_an_unresolved_model_class_stays_unresolved():
    """Cause 45 variant: a class on an unresolved external base that adds itself is not a known mixin; the write
    stays as an unresolved store rather than disappearing."""
    _r, ir = routes("py-v-unresolved-base-session-add")
    assert stores(ir) == ["Postgres"]
