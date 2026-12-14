"""Round 14, third hold-out (go-wtf): Go mechanisms replayed on minimal fixtures
(tests/fixtures14/holdout3/go-*), each with a near-miss that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "holdout3")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    eps = {f"{e['method']} {e['path']}": dict(controls=[(ctl[c]["kind"], bool(ctl[c].get("conditional"))) for c in e["controls"]],
                                               reaches=sorted(names[x] for x in e["reaches"]), infra=bool(e.get("infrastructure")))
           for e in ir["entry_points"]}
    return eps, sorted(s["name"] for s in ir["stores"]), sorted(e["name"] for e in ir["entities"])


# ---- cause 2: an import of the module's root package resolves through go.mod's module path
def test_import_of_module_root_package_resolves_interface_calls():
    eps, _s, _e = run("go-root-package-import")
    assert eps["GET /items"]["reaches"] == ["SQLite: items"]


def test_near_miss_stdlib_import_is_not_a_repo_dir_of_the_same_name():
    """net/http is external even though the repository has its own http/ package."""
    eps, _s, _e = run("go-near-stdlib-dir-name")
    assert eps["ANY /fail"]["reaches"] == []


# ---- cause 65: types of _test.go files never shadow production types
def test_external_test_package_type_does_not_shadow_production_type():
    eps, _s, _e = run("go-test-type-shadow")
    assert eps["GET /items"]["reaches"] == ["SQLite: items"]


def test_near_miss_production_file_with_test_in_its_name_keeps_its_types():
    eps, _s, _e = run("go-near-test-named-production")
    assert eps["GET /items"]["reaches"] == ["SQLite: items"]


# ---- an interface-typed field: the implementations the program stores in it (follow-up of cause 2)
def test_interface_field_resolves_to_the_implementation_assigned_to_it():
    eps, _s, _e = run("go-field-assigned-impl")
    assert eps["GET /items"]["reaches"] == ["SQLite: items"]          # not the HTTP client implementation


def test_near_miss_unassigned_interface_field_keeps_every_implementation():
    eps, _s, _e = run("go-near-field-unassigned")
    assert eps["GET /items"]["reaches"] == ["SQLite: items", "api.example.com"]


# ---- cause 8: a package-level function variable reassigned in another package
def test_call_through_reassigned_function_variable_reaches_assigned_function():
    eps, _s, _e = run("go-func-var-indirection")
    assert eps["GET /fail"]["reaches"] == ["errors.example.net"]


def test_near_miss_function_variable_reassigned_only_in_a_test():
    eps, _s, _e = run("go-near-func-var-test-only")
    assert eps["GET /fail"]["reaches"] == []


# ---- cause 23: a goroutine looping on a timer is a scheduled task
def test_goroutine_ticker_loop_is_a_task_entry_point():
    eps, _s, _e = run("go-goroutine-ticker-task")
    assert eps["TASK monitor"]["reaches"] == ["SQLite: users"]


def test_near_miss_channel_worker_and_unstarted_ticker_are_not_tasks():
    eps, stores, _e = run("go-near-goroutine-no-timer")
    assert not [k for k in eps if k.startswith("TASK")]
    assert "SQLite: sessions" in stores


# ---- causes 28 / 48: fixed-endpoint SDK clients, OAuth2 provider endpoints, autocert
def test_sdk_clients_oauth_provider_and_autocert_are_entities():
    eps, _s, ents = run("go-sdk-clients-unlisted")
    assert eps["GET /oauth/github/callback"]["reaches"] == ["GitHub API", "GitHub identity provider", "Rollbar API"]
    assert "Let's Encrypt (ACME)" in ents                                # a process-level dependency, no route edge


def test_near_miss_sdk_set_up_in_main_and_custom_oauth_endpoint():
    eps, _s, ents = run("go-near-sdk-unused")
    assert eps["GET /hello"]["reaches"] == [] and eps["GET /callback"]["reaches"] == []
    assert "Rollbar API" in ents and not [e for e in ents if "identity provider" in e]


# ---- causes 46 / 47: multi-line raw SQL strings; comment lines never join the next statement
def test_multiline_raw_sql_strings_are_statements():
    eps, stores, _e = run("go-sql-raw-multiline")
    assert eps["ANY /users"]["reaches"] == ["SQLite: users"]
    assert eps["ANY /values"]["reaches"] == ["SQLite: point_values"]


def test_comment_ending_in_a_period_does_not_swallow_the_statement():
    eps, stores, _e = run("go-sql-comment-period-join")
    assert eps["ANY /users/delete"]["reaches"] == ["SQLite: users"]
    assert eps["ANY /teams/delete"]["reaches"] == ["SQLite: teams"]


def test_near_miss_multiline_non_sql_string_and_commented_out_sql():
    eps, stores, _e = run("go-near-sql-raw-not-sql")
    assert stores == ["SQLite: users"]
    assert eps["ANY /menu"]["reaches"] == ["SQLite: users"]


# ---- cause 49: http.Redirect writes a Location header, it calls nothing
def test_redirect_to_https_url_is_not_an_outbound_call():
    eps, _s, ents = run("go-redirect-as-outbound")
    assert not [e for e in ents if "Unresolved" in e]


def test_near_miss_http_get_of_a_built_url_is_still_outbound():
    eps, _s, _e = run("go-near-redirect-client-get")
    assert eps["ANY /proxy"]["reaches"] == ["Unresolved https target"]


# ---- cause 50: gorilla/mux Route builder chains
def test_mux_pathprefix_handler_is_a_prefix_route():
    eps, _s, _e = run("go-mux-pathprefix-handler")
    assert "GET /assets/*" in eps and "GET /static/*" in eps and "GET /hello" in eps


def test_near_miss_subrouter_and_mounted_router_are_not_prefix_routes():
    eps, _s, _e = run("go-near-mux-subrouter")
    assert not [k for k in eps if k.endswith("*")]
    assert "GET /api/items" in eps and "GET /ping" in eps


# ---- cause 51: a Server whose Handler is assigned later does not serve the default mux
def test_pprof_not_served_when_server_handler_assigned_later():
    eps, _s, _e = run("go-pprof-handler-assigned-later")
    assert "GET /debug/pprof/*" not in eps


def test_near_miss_server_with_nil_handler_serves_pprof():
    eps, _s, _e = run("go-near-pprof-default-server")
    assert "GET /debug/pprof/*" in eps


# ---- cause 52: identity-loading middleware that never rejects is not a guard (its code still runs)
def test_pass_through_session_middleware_is_conditional_not_blocking():
    eps, _s, _e = run("go-optional-auth-middleware")
    assert eps["GET /"]["controls"] == [("authn", True)]
    assert eps["GET /"]["reaches"] == ["SQLite: users"]                 # the middleware's lookup still runs
    assert ("authn", False) in eps["GET /settings"]["controls"]


def test_near_miss_middleware_rejecting_missing_token_stays_blocking():
    eps, _s, _e = run("go-near-blocking-auth-middleware")
    assert eps["GET /"]["controls"] == [("authn", False)]


# ---- verifier follow-ups
def test_auth_middleware_rejecting_through_helper_or_body_write_stays_blocking():
    """cause 52: an `if` branch that returns without calling next rejects, whatever it writes."""
    eps, _s, _e = run("go-auth-reject-any-write")
    assert eps["GET /a"]["controls"] == [("authn", False)]
    assert eps["GET /b"]["controls"] == [("authn", False)]


def test_near_miss_auth_middleware_whose_early_return_calls_next_is_pass_through():
    eps, _s, _e = run("go-near-auth-early-next")
    assert eps["GET /home"]["controls"] == [("authn", True)]


def test_handler_set_on_another_server_of_the_same_name_keeps_pprof():
    """cause 51: `srv.Handler = mux` in main does not configure the debug server `srv` in another function."""
    eps, _s, _e = run("go-pprof-other-server-handler")
    assert "GET /debug/pprof/*" in eps and "ANY /api" in eps


def test_near_miss_handler_set_on_the_same_local_server_hides_pprof():
    eps, _s, _e = run("go-near-pprof-local-handler")
    assert "GET /debug/pprof/*" not in eps and "ANY /api" in eps


def test_sdk_value_and_option_helpers_are_not_calls_to_the_service():
    """cause 28: github.String, github.Bool and slack.MsgOptionText build values locally."""
    eps, _s, _e = run("go-sdk-value-helpers")
    assert eps["ANY /render"]["reaches"] == ["SQLite: repos"]


def test_bounded_retry_accept_backoff_and_timeout_worker_are_not_tasks():
    """cause 23: a counted retry loop, a sleep on an error branch and a time.After timeout are not periodic."""
    eps, _s, _e = run("go-goroutine-not-periodic")
    assert not [k for k in eps if k.startswith("TASK ")]


def test_near_miss_select_on_ticker_and_sleep_loop_are_tasks():
    eps, _s, _e = run("go-goroutine-periodic-forms")
    assert eps["TASK refresh"]["reaches"] == ["SQLite: sessions"]
    assert eps["TASK sweep"]["reaches"] == ["SQLite: tokens"]


def test_interface_typed_constructor_argument_does_not_narrow_field():
    """cause 2: a field filled from an interface-typed parameter may hold any implementation."""
    eps, _s, _e = run("go-field-interface-param")
    assert eps["ANY /items"]["reaches"] == ["SQLite: items", "api.example.com"]


def test_mux_route_builder_methods_after_handler_and_host_first_chain():
    """cause 50: HandlerFunc returns the *Route, so Methods may follow it; a chain may start with Host."""
    eps, _s, _e = run("go-mux-route-builder-forms")
    assert {"POST /a", "PUT /b", "ANY /c", "DELETE /d", "GET /static/*"} <= set(eps)
    assert "ANY /a" not in eps and len([k for k in eps if not k.startswith("TASK")]) == 5


def test_statement_joiner_does_not_swallow_code_after_comments(tmp_path):
    """A grouped `var (` block with comments, and a struct literal with trailing `// comments`, end where Go ends them:
    a later query keeps its own line and its route keeps its table (regression found on go-base-chi)."""
    root = tmp_path / "svc"
    (root / "store").mkdir(parents=True)
    (root / "go.mod").write_text("module example.com/svc\n\ngo 1.21\n\nrequire github.com/uptrace/bun v1.1.14\n")
    (root / "store" / "store.go").write_text(
        'package store\n\nimport (\n\t"context"\n\t"errors"\n\n\t"github.com/uptrace/bun"\n)\n\n'
        'var (\n\t// ErrNotFound is returned when nothing matches.\n\tErrNotFound = errors.New("not found")\n)\n\n'
        'type Item struct {\n\tbun.BaseModel `bun:"table:items"`\n\tID int\n}\n\n'
        'type Filter struct {\n\tLimit int\n\tOffset int\n}\n\n'
        'func NewFilter() *Filter {\n\treturn &Filter{\n\t\tLimit:  10, // default limit\n\t\tOffset: 0,  // default offset\n\t}\n}\n\n'
        'type Store struct{ db *bun.DB }\n\n'
        '// List returns the items.\nfunc (s *Store) List() ([]Item, error) {\n\tvar a []Item\n'
        '\terr := s.db.NewSelect().\n\t\tModel(&a).\n\t\tScan(context.Background())\n\treturn a, err\n}\n')
    (root / "main.go").write_text(
        'package main\n\nimport (\n\t"net/http"\n\n\t"example.com/svc/store"\n)\n\n'
        'func main() {\n\ts := &store.Store{}\n\thttp.HandleFunc("/items", func(w http.ResponseWriter, r *http.Request) {\n'
        '\t\ts.List()\n\t})\n\thttp.ListenAndServe(":8080", nil)\n}\n')
    from code2design.pipeline import analyze
    idx, facts, cg, ir = analyze(str(root))
    lines = [f["evidence"][0]["start_line"] for f in facts.by_kind("store_access") if f["file"] == "store/store.go" and f.get("operation") == "read"]
    src = (root / "store" / "store.go").read_text().splitlines()
    at = lambda needle: next(i for i, l in enumerate(src, 1) if needle in l)  # noqa: E731
    assert at("NewSelect") in lines                                    # the NewSelect at its own line
    assert at("var (") not in lines and at("Limit:  10") not in lines   # not glued onto an earlier statement
    names = {x["id"]: x.get("logical_name") or x["name"] for x in ir["stores"]}
    ep = next(e for e in ir["entry_points"] if e["path"] == "/items")
    assert any(names.get(t, "").lower().startswith("item") for t in ep["reaches"])
