"""Round 14, third hold-out (jhipster-sample-app): Spring mechanisms replayed on minimal fixtures
(tests/fixtures14/holdout3), each with a near-miss that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "holdout3")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    r = {f"{e['method']} {e['path']}": dict(controls=[ctl[c]["kind"] for c in e["controls"]], reaches=sorted(names[x] for x in e["reaches"]),
                                             infra=bool(e.get("infrastructure")), conditional=bool(e.get("conditional")))
         for e in ir["entry_points"]}
    return r, facts, ir


# ---- cause 1: the JwtDecoder bean of oauth2ResourceServer().jwt() runs for every authenticated request
def test_jwt_decoder_bean_code_runs_for_authenticated_routes():
    r, _f, _ir = run("jwt-decoder")
    assert r["GET /api/things"]["reaches"] == ["SQL database: member"]
    assert r["GET /api/public/ping"]["reaches"] == []          # permitAll: no authentication required


def test_jwt_decoder_bean_without_resource_server_is_not_called():
    r, _f, _ir = run("jwt-decoder-no-resource-server")
    assert r["GET /api/things"]["reaches"] == []


# ---- cause 4: a YAML block sequence is a list value (regression; fixed with the v0.12 review)
def test_yaml_block_sequence_exposes_each_listed_endpoint():
    r, _f, _ir = run("yaml-list")
    assert {"GET /management/env", "GET /management/threaddump", "GET /management/info"} <= set(r)


def test_yaml_block_sequence_under_another_key_exposes_nothing_more():
    r, _f, _ir = run("yaml-list-other-key")
    assert not [k for k in r if k.endswith(("/env", "/threaddump"))]


# ---- cause 9: Actuator @Selector read operations are routes below the endpoint
def test_actuator_selector_operations_are_routes():
    r, _f, _ir = run("actuator-selectors")
    for k in ("GET /management/env/{param}", "GET /management/configprops/{param}", "GET /management/loggers/{param}", "GET /management/caches/{param}"):
        assert k in r and r[k]["infra"] is False and r[k]["controls"] == ["authz"]


def test_actuator_selector_of_an_unexposed_endpoint_is_absent():
    r, _f, _ir = run("actuator-selectors-not-exposed")
    assert "GET /management/loggers/{param}" in r
    assert not [k for k in r if "/env" in k or "/caches" in k or "/configprops" in k]


# ---- cause 14: join fetch in JPQL and repository default methods calling fragment implementations
def test_join_fetch_and_default_method_load_the_relations():
    r, _f, _ir = run("join-fetch")
    assert r["GET /api/payments/{id}"]["reaches"] == ["SQL database: payment", "SQL database: payment_tag", "SQL database: tag", "SQL database: wallet"]
    assert "SQL database: wallet" not in r["PUT /api/payments/{id}"]["reaches"]


def test_query_without_join_loads_only_the_entity():
    r, _f, _ir = run("join-fetch-plain")
    assert r["GET /api/payments/{id}"]["reaches"] == ["SQL database: payment"]


# ---- cause 16: a repository call whose receiver ends the previous line
def test_wrapped_repository_call_is_a_store_access():
    r, _f, _ir = run("wrapped-call")
    assert r["GET /api/members/wrapped/{name}"]["reaches"] == ["SQL database: member"]


def test_wrapped_chain_of_another_receiver_is_not_a_store_access():
    r, _f, _ir = run("wrapped-call-other-receiver")
    assert r["GET /api/members/wrapped/{name}"]["reaches"] == []
    assert r["GET /api/members/same-line/{name}"]["reaches"] == []


# ---- cause 24: classpath:/config/application.yml is read (regression; fixed with the v0.12 review)
def test_config_directory_properties_are_read():
    r, _f, _ir = run("config-dir")
    assert "GET /management/env" in r and "GET /actuator" not in r


def test_other_resource_directory_is_not_read():
    r, _f, _ir = run("config-dir-other")
    assert "GET /actuator" in r and not [k for k in r if k.startswith("GET /management")]


# ---- cause 30: @Scheduled methods are entry points once scheduling is enabled
def test_scheduled_method_is_a_task_entry_point():
    r, _f, _ir = run("scheduled")
    assert r["TASK purgeMembers"]["reaches"] == ["SQL database: member"]


def test_scheduled_method_without_enable_scheduling_never_runs():
    r, _f, _ir = run("scheduled-not-enabled")
    assert "TASK purgeMembers" not in r


# ---- cause 32: AuthenticationManager.authenticate runs the UserDetailsService bean
def test_authentication_manager_reaches_the_user_details_service():
    r, _f, _ir = run("auth-manager")
    assert r["POST /api/login"]["reaches"] == ["SQL database: member"]


def test_authenticate_of_an_application_class_is_only_that_method():
    r, _f, _ir = run("auth-manager-other-type")
    assert r["POST /api/login"]["reaches"] == []


# ---- cause 33: JavaMailSender.send is a call to the SMTP server
def test_java_mail_sender_send_reaches_the_mail_relay():
    r, _f, _ir = run("mail-send")
    assert r["POST /api/signup"]["reaches"] == ["SMTP mail relay"]


def test_send_of_an_application_class_is_not_mail():
    r, _f, _ir = run("mail-send-other-type")
    assert r["POST /api/signup"]["reaches"] == []


# ---- cause 39: the Liquibase history table, read by the liquibase Actuator endpoint
def test_liquibase_history_table_is_a_store_read_by_its_endpoint():
    r, _f, ir = run("liquibase")
    assert r["GET /actuator/liquibase"]["reaches"] == ["SQL database: databasechangelog"]


def test_disabled_liquibase_has_no_history_table():
    r, _f, ir = run("liquibase-disabled")
    assert not [s for s in ir["stores"] if "databasechangelog" in s["name"]]
    assert r["GET /actuator/liquibase"]["reaches"] == []


# ---- cause 57: springdoc serves each group document as YAML too
def test_springdoc_group_yaml_document():
    r, _f, _ir = run("springdoc-yaml-group")
    assert r["GET /v3/api-docs.yaml/{group}"]["infra"] and "GET /v3/api-docs/{group}" in r


def test_springdoc_without_groups_has_no_group_documents():
    r, _f, _ir = run("springdoc-no-group")
    assert "GET /v3/api-docs.yaml" in r and not [k for k in r if "{group}" in k]


# ---- cause 59: oauth2ResourceServer().protectedResourceMetadata() answers the RFC 9728 metadata request
def test_protected_resource_metadata_endpoint():
    r, _f, _ir = run("resource-metadata")
    ep = r["GET /.well-known/oauth-protected-resource"]
    assert ep["infra"] and ep["controls"] == []
    assert r["GET /api/things"]["controls"] == ["authn"]


def test_resource_server_without_metadata_has_no_metadata_endpoint():
    r, _f, _ir = run("resource-metadata-absent")
    assert not [k for k in r if "well-known" in k]


# ---- cause 60: Boot's static resource handler (static content, a front-end build into the classpath, an SPA forward)
def test_static_resources_are_served():
    r, _f, _ir = run("static-spa")
    assert "GET /**" in r and not r["GET /**"]["infra"]
    r, _f, _ir = run("static-frontend-build")
    assert "GET /**" in r


def test_static_resources_off_or_absent():
    assert "GET /**" not in run("static-spa-mappings-off")[0]
    assert "GET /**" not in run("static-none")[0]


# ---- cause 61: repository::method references call the repository
def test_repository_method_reference_is_a_store_access():
    r, _f, _ir = run("method-reference")
    assert r["GET /api/members/reference/{name}"]["reaches"] == ["SQL database: member"]
    assert r["POST /api/members/reference"]["reaches"] == ["SQL database: member"]


def test_other_method_references_are_not_store_accesses():
    r, _f, _ir = run("method-reference-other")
    assert r["GET /api/members/reference/{name}"]["reaches"] == []
    assert r["POST /api/members/reference"]["reaches"] == []


# ---- cause 66: Maven resource filtering decides spring.profiles.active; profile groups are expanded
def test_maven_filtered_profile_and_group_enable_api_docs():
    r, _f, _ir = run("maven-profile")
    assert {"GET /v3/api-docs", "GET /v3/api-docs.yaml"} <= set(r)


def test_unfiltered_placeholder_keeps_the_profile_unknown():
    r, _f, _ir = run("maven-profile-unfiltered")
    assert "GET /v3/api-docs" not in r


# ---- verifier round: the authentication beans of a chain run only for the requests of that chain
def test_jwt_decoder_runs_only_for_the_chain_with_the_resource_server():
    r, _f, _ir = run("two-chains-jwt")
    assert r["GET /api/things"]["reaches"] == ["SQL database: member"]     # /api/** chain: oauth2ResourceServer().jwt()
    assert r["GET /web/page"]["reaches"] == []                             # /web/** chain: formLogin only


def test_user_details_service_runs_only_for_the_http_basic_chain():
    r, _f, _ir = run("two-chains-basic")
    assert r["GET /admin/stats"]["reaches"] == ["SQL database: member"]   # /admin/** chain: httpBasic()
    assert r["GET /api/things"]["reaches"] == []                           # /api/** chain: formLogin only


# ---- a @Bean factory body runs once at startup; only the code of the returned object runs per request
def test_bean_factory_body_is_not_per_request_code():
    r, _f, _ir = run("bean-body-startup")
    assert r["GET /api/things"]["reaches"] == []


def test_lambda_returned_through_a_variable_runs_per_request():
    r, _f, _ir = run("bean-returned-variable")
    assert r["GET /api/things"]["reaches"] == ["SQL database: member"]
    assert r["GET /api/public/ping"]["reaches"] == []


# ---- only beans: a class the container never creates is never called by the framework
def test_jwt_decoder_class_that_is_not_a_bean_is_not_called():
    r, _f, _ir = run("jwt-decoder-class-not-bean")
    assert r["GET /api/things"]["reaches"] == []


def test_jwt_decoder_component_with_qualified_stereotype_is_called():
    r, _f, _ir = run("jwt-decoder-class")
    assert r["GET /api/things"]["reaches"] == ["SQL database: member"]


def test_user_details_service_that_is_not_a_bean_is_not_called():
    r, _f, _ir = run("auth-manager-uds-not-bean")
    assert r["POST /api/login"]["reaches"] == []


def test_authenticate_wrapped_over_several_lines_reaches_the_user_details_service():
    r, _f, _ir = run("auth-manager-wrapped")
    assert r["POST /api/login"]["reaches"] == ["SQL database: member"]


def test_scheduled_method_of_a_class_that_is_not_a_bean_never_runs():
    r, _f, _ir = run("scheduled-not-bean")
    assert not [k for k in r if k.startswith("TASK ")]


def test_scheduled_method_of_a_bean_enabled_on_the_application_runs():
    r, _f, _ir = run("scheduled-on-app")
    assert r["TASK purgeMembers"]["reaches"] == ["SQL database: member"]
    assert not r["TASK purgeMembers"]["conditional"]


# ---- a test-scoped migration dependency does not run in the application
def test_maven_test_scoped_liquibase_has_no_history_table():
    r, _f, ir = run("liquibase-test-scope")
    assert not [s for s in ir["stores"] if "databasechangelog" in s["name"]]
    assert r["GET /actuator/liquibase"]["reaches"] == []


def test_gradle_main_flyway_has_its_history_table():
    r, _f, ir = run("flyway-main-gradle")
    assert r["GET /actuator/flyway"]["reaches"] == ["SQL database: schema_hist"]


# ---- a starter route that another Maven build (-P<id>) turns off is conditional
def test_route_another_maven_build_disables_is_conditional():
    r, _f, _ir = run("maven-profile")
    assert r["GET /v3/api-docs"]["conditional"] and r["GET /v3/api-docs.yaml"]["conditional"]


def test_route_every_maven_build_enables_is_unconditional():
    r, _f, _ir = run("maven-profile-builds-agree")
    assert not r["GET /v3/api-docs"]["conditional"]
