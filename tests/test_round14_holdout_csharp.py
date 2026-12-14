"""Round 14, third hold-out (ardalis/CleanArchitecture): FastEndpoints, EF Core, Mediator, NSwag, health check and
mail mechanisms replayed on minimal fixtures (tests/fixtures14/holdout3/cs-*), each with a near-miss that must not
trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "holdout3")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    r = {f"{e['method']} {e['path']}": dict(controls=sorted(f"{ctl[c]['kind']}:{ctl[c]['name']}" for c in e["controls"]),
                                             reaches=sorted(names[x] for x in e["reaches"]), infra=bool(e.get("infrastructure")),
                                             conditional=bool(e.get("conditional")), provided_by=e.get("provided_by"))
         for e in ir["entry_points"]}
    return r, facts, ir


# ---- cause 3: FastEndpoints endpoints declare their routes in Configure()
def test_fastendpoints_configure_routes_are_entry_points():
    r, _f, _ir = run("cs-fastendpoints")
    # a const route on the request class, the global RoutePrefix, the {id:int} constraint dropped
    assert r["GET /api/widgets/{WidgetId}"]["reaches"] == ["SQLite: Widget"]
    assert r["GET /api/widgets/{WidgetId}"]["controls"] == []                       # AllowAnonymous()
    # no AllowAnonymous(): FastEndpoints requires an authenticated user by default
    assert r["GET /api/widgets"]["controls"] == ["authn:FastEndpoints default authorization"]
    assert r["GET /api/widgets"]["reaches"] == ["SQLite: Widget"]               # ExecuteAsync is the handler
    # $"/{nameof(Widget)}s/count"; Options(b => ...) configures the route builder and is no OPTIONS route
    assert r["GET /api/Widgets/count"]["reaches"] == ["SQLite: Widget"]
    assert not [k for k in r if k.startswith("OPTIONS")]
    # Verbs(...) x Routes(...) under the group's prefix, Roles(...) as authorization
    for verb in ("POST", "DELETE"):
        e = r[f"{verb} /api/admin/purge/{{Id}}"]
        assert e["reaches"] == ["SQLite: Widget"]
        assert "authz:Roles" in e["controls"] and "authn:FastEndpoints default authorization" in e["controls"]
    assert len(r) == 5


def test_fastendpoints_classes_without_use_fastendpoints_are_no_routes():
    r, _f, _ir = run("cs-near-fastendpoints-not-used")
    assert r == {}


def test_an_application_class_named_endpoint_is_not_fastendpoints():
    r, _f, _ir = run("cs-near-fastendpoints-own-base")
    assert r == {}


# ---- cause 10: the EF Core provider is read per context registration
def test_each_context_takes_the_provider_of_its_own_registration():
    _r, _f, ir = run("cs-ef-engine-per-context")
    assert sorted(s["name"] for s in ir["stores"]) == ["SQL Server: Product", "SQLite: Note"]


def test_a_context_registered_with_a_provider_branch_stays_generic_sql():
    _r, _f, ir = run("cs-near-ef-engine-branch")
    assert [s["name"] for s in ir["stores"]] == ["SQL database: Product"]


# ---- cause 25: FastEndpoints.Swagger UseSwaggerGen() is NSwag's UseOpenApi + UseSwaggerUi
def test_use_swagger_gen_serves_the_nswag_document_and_ui():
    r, _f, _ir = run("cs-swaggergen")
    for path, cond in (("/swagger/v1/swagger.json", False), ("/swagger", False), ("/swagger/index.html", False),
                       ("/openapi/v1.json", True), ("/docs", True), ("/docs/index.html", True)):
        e = r["GET " + path]
        assert e["infra"] and e["conditional"] == cond and e["provided_by"] == "FastEndpoints.Swagger"
    assert len(r) == 6


def test_use_swagger_gen_with_computed_paths_emits_nothing_and_swashbuckle_stays_swashbuckle():
    r, _f, _ir = run("cs-near-swaggergen-computed")
    assert {e["provided_by"] for e in r.values()} == {"Swashbuckle.AspNetCore"}
    assert not [k for k in r if "openapi" in k or k.endswith(".json")]


# ---- cause 41: MapHealthChecks with a const string path
def test_health_check_paths_resolve_through_const_members():
    r, _f, _ir = run("cs-healthchecks-const")
    assert r["ANY /ready"]["infra"] and not r["ANY /ready"]["conditional"]
    assert r["ANY /health"]["infra"] and r["ANY /health"]["conditional"]
    assert r["ANY /alive"]["infra"] and r["ANY /alive"]["conditional"]


def test_health_check_path_computed_at_run_time_is_not_guessed():
    r, _f, _ir = run("cs-near-healthchecks-computed")
    assert r == {}


# ---- cause 62: DbSet<T> is a table only as a member of a concrete entity type
def test_dbset_local_of_a_type_parameter_is_no_table():
    _r, _f, ir = run("cs-dbset-generic-local")
    assert [s["name"] for s in ir["stores"]] == ["SQLite: Widget"]


def test_dbset_fields_and_expression_bodied_members_stay_tables():
    _r, _f, ir = run("cs-near-dbset-members")
    assert sorted(s["name"] for s in ir["stores"]) == ["SQLite: Order", "SQLite: Tenant", "SQLite: Widget"]


# ---- cause 67: the source-generated Mediator's ICommandHandler / IQueryHandler contracts
def test_mediator_command_and_query_handlers_are_send_targets():
    r, _f, _ir = run("cs-mediator-sourcegen")
    assert r["GET /widgets/{id}"]["reaches"] == ["SQLite: Widget"]
    assert r["PUT /widgets/{id}"]["reaches"] == ["SQLite: Widget"]
    assert r["GET /widgets/count"]["reaches"] == ["SQLite: Widget"]


def test_mediator_handler_of_another_command_is_not_reached():
    r, _f, _ir = run("cs-near-mediator-other-command")
    assert r["POST /widgets/{id}/archive"]["reaches"] == []


# ---- cause 69: the SmtpClient call site is the route's edge to the mail relay
def test_mailkit_smtp_client_call_site_reaches_the_relay():
    r, _f, _ir = run("cs-mailkit-call-site")
    assert r["POST /invites"]["reaches"] == ["SMTP mail relay"]


def test_an_application_type_named_smtp_client_is_no_mail_relay():
    r, _f, ir = run("cs-near-smtp-own-client")
    assert r["POST /invites"]["reaches"] == []
    assert "SMTP mail relay" not in {e["name"] for e in ir["entities"]}


# ---- cause 70: domain events raised in an entity and published by a SaveChanges interceptor
def test_domain_event_registered_in_entity_reaches_its_handler_through_the_interceptor():
    r, _f, _ir = run("cs-domain-event-interceptor")
    assert r["PUT /widgets/{id}"]["reaches"] == ["SQLite: AuditEntry", "SQLite: Widget"]


def test_domain_event_without_a_registered_dispatcher_is_not_published():
    r, _f, _ir = run("cs-near-domain-event-no-dispatch")
    assert r["PUT /widgets/{id}"]["reaches"] == ["SQLite: Widget"]


# ---- verifier follow-ups (round 14)
def _controls(ir, method, path):
    ctl = {c["id"]: c for c in ir["controls"]}
    (ep,) = [e for e in ir["entry_points"] if e["method"] == method and e["path"] == path]
    return sorted((ctl[c]["kind"], ctl[c]["name"], bool(ctl[c].get("conditional"))) for c in ep["controls"]), ep


def test_fastendpoints_global_configurator_allow_anonymous_opens_every_endpoint():
    r, _f, _ir = run("cs-fe-global-anon")
    assert r["GET /api/ping"]["controls"] == []


def test_fastendpoints_global_configurator_without_allow_anonymous_adds_its_policies():
    _r, _f, ir = run("cs-near-fe-global-configurator")
    ctl, _ep = _controls(ir, "GET", "/api/ping")
    assert ctl == [("authn", "FastEndpoints default authorization", False), ("authz", "Policies(Staff)", False)]


def test_fastendpoints_branching_global_configurator_leaves_the_control_conditional():
    _r, _f, ir = run("cs-fe-global-configurator-branch")
    ctl, ep = _controls(ir, "GET", "/api/ping")
    assert ctl == [("authn", "FastEndpoints default authorization", True)]
    assert ep["exposure"] != "authenticated"


def test_fastendpoints_anonymous_verb_enforces_no_policy():
    r, _f, _ir = run("cs-fe-partial-anon")
    assert r["GET /partial/{Id}"]["controls"] == []
    assert r["PUT /partial/{Id}"]["controls"] == ["authn:FastEndpoints default authorization", "authz:Policies(Editors)"]


def test_fastendpoints_endpoint_through_a_generic_in_repo_base():
    r, _f, _ir = run("cs-fe-generic-base")
    assert "DELETE /derived2/{Id}" in r and "DELETE /derived/{Id}" in r
    assert not [k for k in r if "not-an-endpoint" in k]                  # a generic base that is no endpoint


def test_nswag_redoc_is_served_when_nswag_is_used():
    r, _f, _ir = run("cs-nswag-redoc")
    assert r["GET /redoc"]["provided_by"] == "NSwag.AspNetCore"


def test_swashbuckle_redoc_is_not_reported_as_nswag():
    r, _f, _ir = run("cs-near-swash-redoc")
    assert not [k for k, v in r.items() if v["provided_by"] == "NSwag.AspNetCore"]


def test_map_open_api_with_a_run_time_path_is_not_guessed():
    r, _f, _ir = run("cs-near-openapi-var")
    assert "GET /openapi/v1.json" not in r
    assert "ANY /readyz" in r                                              # static readonly member still resolves


def test_domain_event_added_by_application_code_on_the_entity_reaches_its_handler():
    r, _f, _ir = run("cs-domain-event-receiver")
    assert r["POST /todos"]["reaches"] == ["SQL Server: Log", "SQL Server: TodoItem"]


def test_domain_event_raised_by_a_method_of_a_new_entity_reaches_its_handler():
    r, _f, _ir = run("cs-domain-event-new-entity")
    assert r["POST /todos"]["reaches"] == ["SQL Server: Log", "SQL Server: TodoItem"]


def test_domain_event_added_on_the_entity_without_a_dispatcher_is_not_published():
    r, _f, _ir = run("cs-near-domain-event-receiver-no-dispatch")
    assert r["POST /todos"]["reaches"] == ["SQL Server: TodoItem"]
