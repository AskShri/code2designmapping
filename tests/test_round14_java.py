"""Round 14: Java findings of the v0.12 review (java-1 .. java-17), replayed on minimal copies of the reviewer's
fixtures (tests/fixtures14/java/<finding-id>)."""
import os
import time
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "java")
AUTHN = ("authn", "Spring Security authenticated(/**)")


def run(name):
    idx, facts, cg, ir = analyze(name if os.path.isabs(name) else os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    r = {f"{e['method']} {e['path']}": ([(ctl[c]["kind"], ctl[c]["name"], bool(ctl[c].get("conditional"))) for c in e["controls"]],
                                        sorted(names[x] for x in e["reaches"]), e)
         for e in ir["entry_points"]}
    return r, facts, ir


def kinds(entry):
    return sorted(k for k, _n, _c in entry[0])


# ---- java-1: a placeholder profile is not a known profile set
def test_java_1_placeholder_profiles_keep_the_profile_guarded_chain_as_conditional():
    for fx in ("env", "env-default", "maven-filter"):
        r, _f, _ir = run(f"java-1/{fx}")
        assert (*AUTHN, True) in r["GET /greeting"][0], fx
        assert (*AUTHN, True) in r["GET /admin"][0], fx
        assert "authz" in kinds(r["GET /admin"]), fx           # @EnableMethodSecurity is kept: @PreAuthorize applies


# ---- java-2: a library module's configuration is conditioned on the application's properties
def test_java_2_library_security_config_uses_the_application_properties():
    r, _f, _ir = run("java-2")
    assert (*AUTHN, False) in r["GET /greeting"][0]
    assert (*AUTHN, False) in r["GET /admin"][0] and "authz" in kinds(r["GET /admin"])


# ---- java-3: classpath:/config/application.yml is read; a property no file sets is undecided, not false
def test_java_3_config_directory_is_read():
    r, _f, _ir = run("java-3")
    assert (*AUTHN, False) in r["GET /greeting"][0]
    assert "authz" in kinds(r["GET /admin"])
    off, _f, _ir = run("java-3-off")                           # config/application.yml sets it to false
    assert off["GET /greeting"][0] == [] and off["GET /admin"][0] == []


# ---- java-4: profiles and properties the deployment files give the JVM
def test_java_4_deployment_profile_and_env_keep_the_chain():
    for fx in ("override", "literal-dev", "env-property"):
        r, _f, _ir = run(f"java-4/{fx}")
        assert ("authn", "Spring Security authenticated(/**)") in [(k, n) for k, n, _c in r["GET /greeting"][0]], fx
        assert "authz" in kinds(r["GET /admin"]), fx
    # literal-dev: the file activates dev (permitAll chain), the Dockerfile runs prod: the !dev chain is conditional
    r, _f, _ir = run("java-4/literal-dev")
    assert (*AUTHN, True) in r["GET /greeting"][0]


# ---- java-5: conditions on the @Bean method of each SecurityFilterChain
def test_java_5_bean_method_conditions_select_the_registered_chain():
    r, _f, _ir = run("java-5")
    assert "authn" not in kinds(r["GET /greeting"])
    assert "authn" not in kinds(r["GET /admin"])


# ---- java-6: each SecurityFilterChain has its own securityMatcher scope and rule list
def test_java_6_chains_are_scoped_by_their_security_matcher():
    r, _f, _ir = run("java-6")
    assert "authn" in kinds(r["GET /api/orders"])
    for k in ("GET /pages/home", "GET /greeting", "GET /admin"):
        assert "authn" not in kinds(r[k]), k


def test_java_6_matchers_inside_the_rules_are_not_the_chain_scope():
    r, _f, _ir = run("java-6-rule")                    # requestMatchers(AntPathRequestMatcher.antMatcher(..)).permitAll()
    for k in ("GET /greeting", "GET /admin", "GET /api/orders"):
        assert (*AUTHN, False) in r[k][0], k
    assert "authn" not in kinds(r["GET /pages/home"])


# ---- java-7: openapi-generator GenerateTask registrations in Gradle
def test_java_7_every_gradle_generate_task_is_read():
    for fx in ("kts", "groovy"):
        r, _f, _ir = run(f"java-7/{fx}")
        assert {"GET /pets", "POST /pets", "GET /owners", "POST /owners"} <= set(r), fx
        assert r["GET /pets"][1] == ["SQL database: pets"] and r["GET /owners"][1] == ["SQL database: owners"], fx
    r, _f, _ir = run("java-7/import")                  # `import ...GenerateTask` above the block is not the block
    assert {"GET /pets", "POST /pets"} <= set(r)


# ---- java-8: class-level method security on the delegate implementation
def test_java_8_delegate_class_security_guards_every_operation():
    r, _f, _ir = run("java-8")
    assert "authz" in kinds(r["GET /v1/pets"])
    assert "authz" in kinds(r["POST /v1/pets"])


# ---- java-9: a generic domain interface extended by several Spring Data repositories
def test_java_9_generic_port_is_resolved_by_its_type_argument():
    r, _f, _ir = run("java-9")
    assert "SQL database: owners" not in r["GET /pets"][1]
    assert r["GET /pets"][1] in (["SQL database: pets"], [])


# ---- java-10: the OpenAPI line lookup is linear in the document
def _big_spec(root, n):
    java = root / "src/main/java/com/example/demo"
    java.mkdir(parents=True)
    (java / "DemoApplication.java").write_text("package com.example.demo;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n"
                                               "@SpringBootApplication\npublic class DemoApplication { }\n")
    (java / "ThingsController.java").write_text("package com.example.demo;\nimport com.example.demo.api.ThingsApi;\n"
                                                "import org.springframework.web.bind.annotation.*;\n@RestController\n"
                                                "public class ThingsController implements ThingsApi {\n}\n")
    (root / "pom.xml").write_text(open(os.path.join(FX, "java-10", "pom.xml")).read())
    res = root / "src/main/resources"
    res.mkdir(parents=True)
    out = ["openapi: 3.0.1", "info: {title: Big, version: '1'}", "paths:"]
    for k in range(n):
        out += [f"  /things/r{k}/{{id}}:", "    get:", "      tags: [things]", f"      operationId: getR{k}",
                "      parameters:", "        - {name: id, in: path, required: true, schema: {type: integer}}"] + \
               ["      responses:", "        '200':", "          description: ok"] + [f"      x-pad{j}: {j}" for j in range(12)]
    (res / "api.yml").write_text("\n".join(out) + "\n")


def test_java_10_openapi_line_lookup_scales_linearly(tmp_path):
    times = {}
    for n in (150, 600):
        root = tmp_path / f"s{n}"
        _big_spec(root, n)
        t = time.time()
        r, _f, _ir = run(str(root))
        times[n] = time.time() - t
        assert len([k for k in r if k.startswith("GET /things/")]) == n
        ev = r[f"GET /things/r{n - 1}/{{id}}"][2]["evidence"][0]
        assert ev["path"].endswith("api.yml") and ev["start_line"] == 4 + (n - 1) * 21
    assert times[600] < 30
    assert times[600] / max(times[150], 0.05) < 9           # 4x the paths: about 4x the time, not 16x


# ---- java-11: @Profile naming a constant
def test_java_11_profile_constant_is_resolved_or_conditional():
    r, _f, _ir = run("java-11")                          # spring.profiles.active=dev, @Profile(AppProfiles.PROD)
    assert (*AUTHN, False) not in r["GET /greeting"][0]
    assert (*AUTHN, False) not in r["GET /admin"][0]


# ---- java-12: H2 console with Spring MVC brought by another starter
def test_java_12_h2_console_with_data_rest_and_webflux():
    r, _f, _ir = run("java-12")
    assert "ANY /h2-console/*" in r


# ---- java-13: gRPC target from an unrelated env var
def test_java_13_grpc_target_is_not_an_unrelated_env_var():
    _r, facts, _ir = run("java-13")
    hosts = {f["host"] for f in facts.by_kind("outbound_call") if f.get("protocol") == "grpc"}
    assert hosts == {"variable:target"}


# ---- java-14: lazy loads on a DTO variable sharing a name with an entity variable
def test_java_14_dto_variable_does_not_lazy_load():
    r, _f, _ir = run("java-14")
    assert r["POST /owners/validate"][1] == []
    assert "SQL database: owners" in r["GET /owners/{id}/exists"][1]


# ---- java-15: a fragment method only the custom implementation defines
def test_java_15_fragment_method_reaches_only_what_it_runs():
    r, _f, _ir = run("java-15")
    assert r["GET /stats"][1] == ["SQL database: visits"]


# ---- java-16: a controller whose @Profile is false under the files' profile
def test_java_16_inactive_controller_routes_are_conditional():
    r, _f, _ir = run("java-16")
    assert r["GET /debug/dump"][2].get("conditional") is True
    assert not r["GET /greeting"][2].get("conditional")


# ---- java-17: a property placeholder in @RequestMapping
def test_java_17_mapping_placeholder_takes_its_default():
    r, _f, _ir = run("java-17")
    assert "GET /v2/pets" in r
    assert not [k for k in r if "${" in k]


# ---- verifier variants (round 14, second pass)
def test_java_6_chains_in_different_files_are_ordered_together():
    r, _f, _ir = run("java-6-crossfile")        # @Order(1) /pages/** permitAll in one file, @Order(2) anyRequest().authenticated() in another
    assert "authn" not in kinds(r["GET /pages/home"])
    for k in ("GET /greeting", "GET /admin", "GET /api/orders"):
        assert (*AUTHN, False) in r[k][0], k


def test_java_6_same_order_chains_in_different_files_are_conditional():
    r, _f, _ir = run("java-6-crossfile-tie")    # no @Order: the bean registration order decides, the sources do not
    for k in ("GET /pages/home", "GET /greeting"):
        assert (*AUTHN, True) in r[k][0], k


def test_java_6_request_matchers_lambda_is_the_chain_scope():
    r, _f, _ir = run("java-6-reqmatchers-lambda")   # http.requestMatchers(m -> m.antMatchers("/api/**"))
    assert "authn" in kinds(r["GET /api/orders"])
    for k in ("GET /pages/home", "GET /greeting", "GET /admin"):
        assert "authn" not in kinds(r[k]), k


def test_java_1_profile_groups_are_expanded():
    r, _f, _ir = run("java-1-profile-group")    # active=prod, group.prod=secure,metrics; @Profile("secure")
    assert (*AUTHN, False) in r["GET /greeting"][0]
    assert "authz" in kinds(r["GET /admin"])


def test_java_1_profiles_added_in_code_keep_the_configuration():
    r, _f, _ir = run("java-1-additional-profiles")   # active=dev in the file, setAdditionalProfiles("prod") in main
    assert (*AUTHN, True) in r["GET /greeting"][0]
    assert ("authz", "PreAuthorize", True) in r["GET /admin"][0]   # enabled only by the conditional configuration


def test_java_2_library_properties_are_shadowed_by_the_application():
    r, _f, _ir = run("java-2-lib-own-props")     # the library's application.properties sets the property false
    assert "authn" in kinds(r["GET /greeting"])
    assert "authn" in kinds(r["GET /admin"]) and "authz" in kinds(r["GET /admin"])


def test_java_7_generate_task_registered_over_several_lines():
    r, _f, _ir = run("java-7-multiline")
    assert {"GET /pets", "POST /pets", "GET /owners", "POST /owners"} <= set(r)


def test_java_13_bound_parameter_is_not_an_unrelated_env_var():
    _r, _f, ir = run("java-13-value-field")      # Worker(@Value("${billing.target}") String target), REDIS_HOST elsewhere
    assert not any("REDIS_HOST" in e["name"] for e in ir["entities"])


def test_java_9_single_repository_with_another_type_argument_is_not_used():
    r, _f, _ir = run("java-9-single")            # Store<Pet> is hand-written; only Store<Owner> is Spring Data
    assert r["GET /pets"][1] == ["SQL database: pet_rows"]


def test_java_15_fragment_method_declared_over_two_lines():
    r, _f, _ir = run("java-15-multiline")
    assert r["GET /stats"][1] == ["SQL database: visits"]
