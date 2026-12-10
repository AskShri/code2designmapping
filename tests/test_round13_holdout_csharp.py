"""Round 13, second hold-out (jasontaylordev/CleanArchitecture): ASP.NET Core, EF Core, MediatR and AutoMapper
mechanisms replayed on minimal fixtures (tests/fixtures13/holdout2/cs-*), each with a near-miss that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "holdout2")


def routes(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    return {f"{e['method']} {e['path']}": sorted(names[x] for x in e["reaches"]) for e in ir["entry_points"]}, ir


IDENTITY = ["SQLite: AspNetRoleClaims", "SQLite: AspNetRoles", "SQLite: AspNetUserClaims", "SQLite: AspNetUserRoles", "SQLite: AspNetUserTokens", "SQLite: AspNetUsers"]


def test_identity_context_emits_the_default_identity_tables_and_identity_api_routes_reach_what_they_use():
    """IdentityDbContext<TUser> + AddRoles<IdentityRole>: the EF Identity schema's tables; MapIdentityApi's login
    builds the principal (claims, roles, role claims) and reads the two-factor tokens, manage/2fa the tokens."""
    r, ir = routes("cs-identity-tables")
    assert sorted(s["name"] for s in ir["stores"]) == IDENTITY       # no AspNetUserLogins: no external login
    assert r["POST /login"] == IDENTITY
    assert r["POST /refresh"] == [s for s in IDENTITY if "Tokens" not in s]
    assert r["POST /manage/2fa"] == ["SQLite: AspNetUserTokens", "SQLite: AspNetUsers"]
    assert r["POST /register"] == r["GET /confirmEmail"] == ["SQLite: AspNetUsers"]
    assert r["POST /admin/promote/{id}"] == ["SQLite: AspNetRoles", "SQLite: AspNetUserRoles", "SQLite: AspNetUsers"]   # UserManager.AddToRoleAsync


def test_identity_user_context_without_roles_has_no_role_tables():
    r, ir = routes("cs-near-identity-user-context")
    # no role type: the per-user tables are folded into AspNetUsers
    assert sorted(s["name"] for s in ir["stores"]) == ["SQLite: AspNetUsers"]
    assert r["POST /login"] == ["SQLite: AspNetUsers"]
    assert r["GET /me/{id}"] == ["SQLite: AspNetUsers"]


def test_mediatr_open_request_preprocessor_runs_on_every_send():
    assert routes("cs-mediatr-preprocessor")[0]["GET /api/greetings"] == ["SQLite: AuditEntry"]


def test_mediatr_closed_behavior_for_another_request_unregistered_behavior_and_publish_do_not_run():
    r, _ir = routes("cs-near-mediatr-closed-behavior")
    assert r["GET /api/greetings"] == [] and r["POST /api/events"] == []


def test_dbset_chain_broken_over_several_lines_is_store_access():
    """`db` / `.Todos` / comment / `.FindAsync(...)`: the statement's head joins the call."""
    r, _ir = routes("cs-dbset-chain-break")
    assert r["PUT /api/todos/{id}"] == ["SQLite: Todo"] and r["GET /api/todos"] == ["SQLite: Todo"]


def test_broken_chain_on_an_in_memory_list_named_like_a_set_is_no_access():
    assert routes("cs-near-dbset-chain-not-context")[0]["POST /api/sort"] == []


def test_static_files_and_spa_fallback_are_a_catch_all_get():
    r, ir = routes("cs-static-spa-fallback")
    assert "GET *" in r and "GET /api/hello" in r
    assert [e.get("provided_by") for e in ir["entry_points"] if e["path"] == "*"] == ["Microsoft.AspNetCore.StaticFiles"]


def test_static_files_without_a_web_root_serve_nothing():
    assert list(routes("cs-near-static-no-webroot")[0]) == ["GET /api/hello"]


def test_automapper_project_to_reads_the_dto_navigation_collections():
    assert routes("cs-projectto-navigation")[0]["GET /api/lists"] == ["SQLite: TodoItem", "SQLite: TodoList"]


def test_automapper_project_to_scalar_dto_reads_only_the_root_table():
    r, _ir = routes("cs-near-projectto-scalar-dto")
    assert r["GET /api/lists"] == ["SQLite: TodoList"] and r["GET /api/items"] == ["SQLite: TodoItem"]


def test_ef_required_foreign_key_cascades_the_delete_to_dependents():
    assert routes("cs-required-fk-cascade")[0]["DELETE /api/lists/{id}"] == ["SQLite: TodoItem", "SQLite: TodoList"]


def test_ef_optional_foreign_key_or_restrict_does_not_cascade():
    assert routes("cs-near-optional-fk")[0]["DELETE /api/lists/{id}"] == ["SQLite: TodoList"]
    assert routes("cs-near-restrict-delete")[0]["DELETE /api/lists/{id}"] == ["SQLite: TodoList"]


# --- verifier follow-ups -------------------------------------------------------------------------------------

def test_user_only_identity_folds_the_per_user_tables_into_aspnetusers():
    """AddIdentityCore<TUser> with no role type: login, claims and login lookups all land on AspNetUsers."""
    r, ir = routes("cs-identity-user-only-folded")
    assert sorted(s["name"] for s in ir["stores"]) == ["SQLite: AspNetUsers"]
    assert r["POST /users/token/{provider}"] == r["POST /users/login"] == r["POST /users/manage/2fa"] == ["SQLite: AspNetUsers"]


def test_identity_context_with_another_two_argument_generic_base_has_no_role_tables():
    """`: IdentityDbContext<AppUser>(options), IUnitOfWork<int, AppDb>`: the second interface's comma is not a role type."""
    r, ir = routes("cs-near-identity-greedy-header")
    assert sorted(s["name"] for s in ir["stores"]) == ["SQLite: AspNetUsers"]
    assert r["POST /login"] == r["POST /refresh"] == ["SQLite: AspNetUsers"]


def test_mediatr_behavior_registered_with_two_typeof_arguments_runs_on_send():
    """services.AddTransient(typeof(IPipelineBehavior<,>), typeof(X<,>)) and cfg.AddBehavior(typeof(...), typeof(X<,>))
    register the open behaviour; the unregistered MetricsBehavior and Publish stay out."""
    for fx in ("cs-mediatr-typeof-transient", "cs-mediatr-typeof-addbehavior"):
        r = routes(fx)[0]
        assert r["GET /api/ping"] == ["SQLite: AuditEntry"], fx
        assert r["POST /api/notify"] == [], fx


def test_static_files_options_variable_with_a_literal_request_path():
    r = routes("cs-static-options-variable")[0]
    assert sorted(r) == ["GET /api/hello", "GET /static/*"]


def test_static_files_options_variable_with_a_computed_request_path_is_skipped():
    assert sorted(routes("cs-near-static-options-computed")[0]) == ["GET /api/hello"]


def test_automapper_ignored_member_is_not_joined_and_imapper_project_to_reads_its_source():
    r = routes("cs-projectto-mapper-ignore")[0]
    assert r["GET /api/orders3"] == ["SQLite: Order"]                       # ForMember(d => d.Lines, o => o.Ignore())
    assert r["GET /api/orders"] == ["SQLite: Customer", "SQLite: Order"]     # CustomerName flattened from Customer.Name
    assert r["GET /api/orders2"] == ["SQLite: Customer", "SQLite: Order"]    # mapper.ProjectTo<OrderDto>(db.Orders)
