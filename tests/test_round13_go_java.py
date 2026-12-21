"""Round 13 (go-java): findings of the v0.11 review on the Go, Java and Twilio-webhook detectors (tests/fixtures13/go-java)."""
import os
import shutil
import pytest
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "go-java")


def run(path):
    idx, facts, cg, ir = analyze(path)
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    eps = {f"{e['method']} {e['path']}": ([(ctl[c]["kind"], ctl[c].get("name")) for c in e["controls"]], sorted(names[x] for x in e["reaches"]), e)
           for e in ir["entry_points"]}
    return eps, sorted(x["name"] for x in ir["entities"]), facts


def copy(tmp_path, name):
    dst = tmp_path / name.replace("/", "_")
    shutil.copytree(os.path.join(FX, name), dst)
    return dst


# ---- go-java-1: @PreAuthorize whose SpEL nests calls more than one level deep
def test_preauthorize_with_nested_spel_calls_guards_the_next_method():
    eps = run(os.path.join(FX, "go-java-1"))[0]
    assert eps["DELETE /api/documents/{id}"][0] == [("authz", "PreAuthorize")]
    assert eps["GET /api/documents"][0] == [("authz", "PreAuthorize")]


@pytest.mark.parametrize("spel", ['@authz.canDelete(authentication.principal.getId(), #id)',
                                  'hasRole(T(com.acme.docs.security.Roles).ADMIN) and hasAuthority(T(x.Y).of(\'w\'))'])
def test_preauthorize_spel_variants(tmp_path, spel):
    root = copy(tmp_path, "go-java-1")
    p = root / "src/main/java/com/acme/docs/web/DocumentController.java"
    p.write_text(p.read_text().replace('hasRole(T(com.acme.docs.security.Roles).ADMIN)', spel))
    eps = run(str(root))[0]
    assert eps["DELETE /api/documents/{id}"][0] == [("authz", "PreAuthorize")]


# ---- go-java-2: the dial argument is resolved through the callers of the function that holds the dial only
def test_go_dial_argument_not_resolved_through_an_unrelated_function():
    ents = run(os.path.join(FX, "go-java-2", "g4"))[1]
    assert "Unresolved grpc target" in ents            # the payments dial is kept as its own system
    assert "OTLP collector" in ents
    ents = run(os.path.join(FX, "go-java-2", "g3"))[1]
    assert "Unresolved grpc target" in ents
    assert not any("METRICS_ADDR" in n for n in ents)


def test_go_dial_argument_still_resolved_through_its_own_callers(tmp_path):
    root = copy(tmp_path, "go-java-2/g3")
    p = root / "cmd/gateway/main.go"
    p.write_text(p.read_text().replace('cfg := config{InventoryAddr: "inventory.internal:9090"}', 'cfg := config{InventoryAddr: os.Getenv("INVENTORY_ADDR")}')
                 .replace("conn := dialInventory(cfg.InventoryAddr)", 'conn := dialInventory(os.Getenv("INVENTORY_ADDR"))'))
    facts = run(str(root))[2]
    assert [o["host"] for o in facts.by_kind("outbound_call") if o.get("protocol") == "grpc"] == ["env:INVENTORY_ADDR"]


# ---- go-java-3: twilio.webhook with validate:false over several lines or through an options variable
def test_twilio_webhook_validate_false_on_another_line_or_in_a_variable():
    eps = run(os.path.join(FX, "go-java-3", "t1"))[0]
    assert eps["POST /fax"][0] == []
    assert eps["POST /sms"][0] == []
    assert eps["POST /status"][0] == [("authn", "twilio.webhook")]
    eps = run(os.path.join(FX, "go-java-3", "t2"))[0]
    assert eps["POST /voice"][0] == []


def test_twilio_webhook_enforcing_options_variable_and_token_still_count(tmp_path):
    root = copy(tmp_path, "go-java-3/t2")
    p = root / "index.js"
    p.write_text(p.read_text().replace("const twilioOpts = { validate: false };", "const twilioOpts = { validate: true, url: 'https://x.example/voice' };\nconst token = process.env.TWILIO_AUTH_TOKEN;")
                 .replace("twilio.webhook(twilioOpts)", "twilio.webhook(token, twilioOpts)"))
    eps = run(str(root))[0]
    assert eps["POST /voice"][0] == [("authn", "twilio.webhook")]


# ---- go-java-4: a getenv().getOrDefault(.., "localhost") address is a configured service, not the local machine
def test_java_grpc_address_from_getenv_get_or_default():
    facts = run(os.path.join(FX, "go-java-4"))[2]
    assert [o["host"] for o in facts.by_kind("outbound_call") if o.get("protocol") == "grpc"] == ["env:INVENTORY_HOST"]


def test_java_grpc_plain_localhost_test_client_still_dropped(tmp_path):
    root = copy(tmp_path, "go-java-4")
    p = root / "src/main/java/com/acme/shop/client/InventoryClient.java"
    p.write_text(p.read_text().replace('System.getenv().getOrDefault("INVENTORY_HOST", "localhost")', '"localhost"'))
    facts = run(str(root))[2]
    assert not [o for o in facts.by_kind("outbound_call") if o.get("protocol") == "grpc"]


# ---- go-java-5: lazy relations are not read from request bodies or new instances, and are reported once
def test_lazy_loads_skip_detached_entities_and_deduplicate():
    eps, _e, facts = run(os.path.join(FX, "go-java-5"))
    assert eps["POST /api/orders/quote"][1] == []
    lazy = [(a["evidence"][0]["start_line"], a["logical_name"]) for a in facts.by_kind("store_access") if a.get("via") == "jpa_lazy"]
    assert len(lazy) == len(set(lazy))
    assert not [x for x in lazy if x[0] in (26, 32)]


def test_lazy_loads_kept_for_a_loaded_entity(tmp_path):
    root = copy(tmp_path, "go-java-5")
    p = root / "src/main/java/com/acme/shop/web/OrderController.java"
    p.write_text(p.read_text().replace('''    @PostMapping("/quote")''', '''    @GetMapping("/{id}/count")
    public int count(@PathVariable Long id) {
        Order order = orders.findById(id).orElseThrow();
        return order.getItems().size();
    }

    @PostMapping("/quote")'''))
    eps, _e, facts = run(str(root))
    assert "Postgres: order_items" in eps["GET /api/orders/{id}/count"][1]
    assert eps["POST /api/orders/quote"][1] == []


# ---- go-java-6: each Spring Boot application of a multi-service repo has its own context path
def test_context_path_per_spring_boot_module():
    eps = run(os.path.join(FX, "go-java-6"))[0]
    assert {"GET /users/users", "GET /billing/billings", "GET /users/actuator/health", "GET /billing/actuator/health"} <= set(eps)
    assert "GET /users" not in eps


# ---- go-java-7: Actuator on a separate management port is outside the servlet context path
def test_actuator_on_management_port_ignores_context_path():
    eps = run(os.path.join(FX, "go-java-7"))[0]
    assert {"GET /actuator", "GET /actuator/health", "GET /actuator/info", "GET /actuator/prometheus", "GET /billing/billings"} == set(eps)


def test_actuator_management_base_path_and_disabled_port(tmp_path):
    root = copy(tmp_path, "go-java-7")
    p = root / "src/main/resources/application.properties"
    p.write_text(p.read_text() + "management.server.base-path=/mgmt\n")
    assert "GET /mgmt/actuator/health" in run(str(root))[0]
    p.write_text(p.read_text().replace("management.server.port=9001", "management.server.port=-1"))
    assert set(run(str(root))[0]) == {"GET /billing/billings"}
    p.write_text(p.read_text().replace("management.server.port=-1", "management.server.port=8080"))
    assert "GET /billing/actuator/health" in run(str(root))[0]      # same port: the main context, under the context path


# ---- go-java-8: no H2 console in a reactive (WebFlux) application
def test_no_h2_console_for_webflux():
    assert set(run(os.path.join(FX, "go-java-8"))[0]) == {"GET /hello"}


def test_h2_console_kept_for_servlet_stack(tmp_path):
    root = copy(tmp_path, "go-java-8")
    p = root / "pom.xml"
    p.write_text(p.read_text().replace("spring-boot-starter-webflux", "spring-boot-starter-web"))
    assert "ANY /h2-console/*" in run(str(root))[0]


# ---- verifier variants
def test_context_path_scoped_to_its_module_when_modules_share_a_service():
    """go-java-6 variant: a Gradle multi-module repo with no compose file, so both applications fall in one
    service; orders' context path must not reach catalog's routes, and a src/test application adds nothing."""
    eps = run(os.path.join(FX, "go-java-6-v6"))[0]
    assert "GET /catalog" in eps and "GET /orders-api/orders" in eps
    assert "GET /orders-api/catalog" not in eps
    assert "GET /actuator/health" in eps and "GET /orders-api/actuator/health" in eps
    fx = run(os.path.join(FX, "go-java-6-v6"))[2]
    prov = [(e["method"], e["path"], e["file"]) for e in fx.by_kind("entry_point") if e.get("provided_by") == "spring-boot-starter-actuator"]
    assert len(prov) == len(set(prov))
    assert not any("src/test/" in f for _, _, f in prov)


def test_context_path_scoped_with_compose_services(tmp_path):
    root = copy(tmp_path, "go-java-6-v6")
    (root / "docker-compose.yml").write_text("services:\n  orders:\n    build: ./services/orders\n  catalog:\n    build: ./services/catalog\n")
    eps = run(str(root))[0]
    assert "GET /catalog" in eps and "GET /orders-api/orders" in eps and "GET /orders-api/catalog" not in eps


def test_twilio_webhook_options_through_a_member_expression():
    eps = run(os.path.join(FX, "go-java-3", "v3a"))[0]
    assert eps["POST /member"][0] == []
    assert eps["POST /imported"][0] == []
    assert eps["POST /hooks/inbound"][0] == []
    for p in ("POST /strict", "POST /bare", "POST /tok"):
        assert eps[p][0] == [("authn", "twilio.webhook")], p


def test_twilio_webhook_member_expression_enforcing_and_unresolved(tmp_path):
    root = copy(tmp_path, "go-java-3/v3a")
    p = root / "src/server.js"
    t = p.read_text().replace("{ twilio: { validate: false } }", "{ twilio: { validate: true }, authToken: process.env.T }")
    t += "\napp.post('/cfgtok', twilio.webhook(config.authToken), (req, res) => res.send('ok'));\n"
    t += "app.post('/unknown', twilio.webhook(settings.hooks), (req, res) => res.send('ok'));\n"
    p.write_text(t)
    eps = run(str(root))[0]
    assert eps["POST /member"][0] == [("authn", "twilio.webhook")]
    assert eps["POST /cfgtok"][0] == [("authn", "twilio.webhook")]
    # round 14 (javascript-diff-3): options that cannot be resolved keep the control, marked conditional (it was dropped)
    assert eps["POST /unknown"][0] == [("authn", "twilio.webhook")]
    idx, facts, cg, ir = analyze(str(root))
    unknown = next(e for e in ir["entry_points"] if e["path"] == "/unknown")
    assert all(c.get("conditional") for c in ir["controls"] if c["id"] in unknown["controls"])


def test_go_dial_argument_not_resolved_through_an_unrelated_functions_local():
    fx = run(os.path.join(FX, "go-java-2", "v2d"))[2]
    hosts = [o.get("host") for o in fx.by_kind("outbound_call") if o.get("protocol") == "grpc"]
    assert hosts == ["variable:addr"]


def test_go_dial_argument_local_in_its_own_function_still_resolved(tmp_path):
    root = copy(tmp_path, "go-java-2/v2d")
    p = root / "cmd/api/main.go"
    p.write_text(p.read_text().replace("func connect(addr string) *grpc.ClientConn {\n",
                                       "func connect(x string) *grpc.ClientConn {\n\taddr := os.Getenv(\"SHIPPING_ADDR\")\n"))
    fx = run(str(root))[2]
    hosts = [o.get("host") for o in fx.by_kind("outbound_call") if o.get("protocol") == "grpc"]
    assert hosts == ["env:SHIPPING_ADDR"]
