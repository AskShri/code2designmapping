"""Round 14, third hold-out (nestjs-boilerplate): a global prefix read from @nestjs/config and its `exclude` option,
the routes @nestjs/swagger registers for its UI, URLs built with `new URL(`${this.field}/...`)`, identity-token SDKs,
multer disk storage as a filesystem store, and persistence / uploader modules chosen by configuration values.
Replayed on minimal fixtures (tests/fixtures14/holdout3/nest-*), each with a near-miss that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "holdout3")


def ir_of(name):
    return analyze(os.path.join(FX, name))[3]


def eps(ir):
    return sorted(f"{e['method']} {e['path']}" for e in ir["entry_points"])


def stores(ir):
    return sorted(s["name"] for s in ir["stores"])


def entities(ir):
    return sorted(e["name"] for e in ir["entities"] if e["name"] != "HTTP client")


def reached(ir, route):
    """Store and entity names a route's handler reaches through the flows (a read, store -> process, followed backwards)."""
    names = {x["id"]: x["name"] for k in ("entities", "processes", "stores") for x in ir[k]}
    start = next(p["id"] for p in ir["processes"] if p["name"] == f"{route} handler")
    adj = {}
    for f in ir["flows"]:
        a, b = f["source"], f["target"]
        if a.startswith("store:"):
            a, b = b, a
        adj.setdefault(a, set()).add(b)
    seen, todo = set(), [start]
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo += sorted(adj.get(n, ()))
    return sorted(names[n] for n in seen if n.startswith(("store:", "ext:")) and names.get(n) != "HTTP client")


def gaps(ir):
    return [g["detail"] for g in ir["gaps"]]


# ---- cause 0: setGlobalPrefix(configService.getOrThrow('app.apiPrefix')) resolved through registerAs; exclude honoured
def test_global_prefix_from_config_service_and_exclude():
    assert eps(ir_of("nest-prefix-config")) == ["GET /", "GET /api/v1/items"]


def test_near_miss_unresolvable_prefix_is_a_gap_and_method_scoped_exclude():
    ir = ir_of("nest-near-prefix-unresolved")
    assert eps(ir) == ["GET /health"]
    assert any("global prefix" in g and "not statically resolvable" in g for g in gaps(ir))
    assert eps(ir_of("nest-near-prefix-exclude-method")) == ["GET /api/health"]      # exclude names POST only


# ---- cause 26: SwaggerModule.setup registers the UI page, index.html and both swagger-ui-init.js scripts
def test_swagger_module_ui_routes():
    ir = ir_of("nest-swagger-ui")
    docs = {f"{e['method']} {e['path']}": e.get("infrastructure") for e in ir["entry_points"] if "docs" in e["path"]}
    assert docs == {p: True for p in ("GET /docs", "GET /docs/index.html", "GET /docs/swagger-ui-init.js", "GET /docs/docs/swagger-ui-init.js",
                                     "GET /docs-json", "GET /docs-yaml")}


def test_near_miss_swagger_ui_disabled_and_raw_json_only():
    assert eps(ir_of("nest-near-swagger-options")) == ["GET /items", "GET /openapi.json"]


# ---- cause 17: fetch(new URL(`${this.baseUrl}/...`).toString()) with a class field initialiser
def test_fetch_url_from_class_field():
    ir = ir_of("nest-fetch-class-field")
    assert entities(ir) == ["graph.facebook.com"]
    assert reached(ir, "POST /profile") == ["graph.facebook.com"]


def test_near_miss_reassigned_field_stays_unresolved():
    assert entities(ir_of("nest-near-fetch-field-reassigned")) == ["Unresolved HTTP target"]


# ---- cause 18: identity-token verification SDKs (a class field client, a default-import object)
def test_token_verification_sdks_are_outbound_dependencies():
    ir = ir_of("nest-token-verifiers")
    assert entities(ir) == ["Apple Sign In", "Google Identity (OAuth2)"]
    assert reached(ir, "POST /auth/google/login") == ["Google Identity (OAuth2)"]
    assert reached(ir, "POST /auth/apple/login") == ["Apple Sign In"]


def test_near_miss_project_class_named_like_the_sdk_client():
    assert entities(ir_of("nest-near-token-local-class")) == []


# ---- cause 27: multer disk storage registered for the module is a filesystem store; sendFile of the same root reads it
def test_multer_disk_storage_is_a_filesystem_store():
    ir = ir_of("nest-multer-disk")
    assert stores(ir) == ["Filesystem: files"]
    assert reached(ir, "POST /files/upload") == ["Filesystem: files"]
    assert reached(ir, "GET /files/{path}") == ["Filesystem: files"]


def test_near_miss_memory_storage_and_static_send_file():
    assert stores(ir_of("nest-near-multer-memory")) == []


# ---- causes 5 and 42: modules chosen by a configuration value; only the selected one is described
def test_config_selected_persistence_and_uploader_modules():
    ir = ir_of("nest-config-modules")
    assert stores(ir) == ["SQL database: note"]
    assert reached(ir, "GET /notes") == ["SQL database: note"]
    g = gaps(ir)
    assert any(x.startswith("DocumentNotesModule is the alternative") for x in g)
    assert any(x.startswith("S3UploadModule is the alternative") for x in g)


def test_committed_env_selects_the_other_branch():
    ir = ir_of("nest-config-env-selects")
    assert stores(ir) == ["MongoDB: noteschemaclasses"]          # Mongoose's collection name for the model
    assert any(x.startswith("RelationalNotesModule is the alternative") for x in gaps(ir))


def test_near_miss_undecidable_choice_keeps_both_alternatives():
    ir = ir_of("nest-near-config-undecided")
    assert stores(ir) == ["MongoDB: noteschemaclasses", "SQL database: note"]
    assert any("depends on configuration the repository does not fix" in x for x in gaps(ir))


def test_sdk_client_used_only_in_a_branch_the_configuration_does_not_take():
    ir = ir_of("nest-config-dead-branch")
    assert stores(ir) == []
    assert any("@aws-sdk/client-s3 client" in x and "does not take" in x for x in gaps(ir))


def test_near_miss_sdk_client_also_used_outside_the_branch():
    assert stores(ir_of("nest-near-dead-branch-used-outside")) == ["S3"]


# ---- verifier round: cause 5, a `?? ''` fallback does not decide a choice the repository leaves to deployment
def test_env_file_a_dockerfile_puts_in_place_decides_the_choice():
    ir = ir_of("nest-config-dockerfile-env")          # Dockerfile: cp env-example-relational .env (DATABASE_TYPE=postgres)
    assert stores(ir) == ["SQL database: note"]
    assert any(g.startswith("DocumentNotesModule is the alternative") for g in gaps(ir))


def test_near_miss_documented_env_or_two_dockerfiles_keep_both_alternatives():
    for fx in ("nest-near-config-documented-only", "nest-near-config-two-dockerfiles"):
        ir = ir_of(fx)
        assert stores(ir) == ["MongoDB: noteschemaclasses", "SQL database: note"], fx
        assert any("depends on configuration the repository does not fix" in g for g in gaps(ir)), fx


# ---- verifier round: cause 5, Mongoose collections are named from the model name (@InjectModel), not the type alias
def test_mongoose_collection_from_inject_model_name():
    ir = ir_of("nest-mongoose-model-names")
    # Model<CatDocument> injected as Cat.name -> 'cats'; Person -> 'people' (Mongoose's pluralize);
    # near-miss: @InjectModel('Kitten') registered with a schema whose @Schema sets collection 'felines'
    assert stores(ir) == ["MongoDB: cats", "MongoDB: felines", "MongoDB: people"]


# ---- verifier round: cause 27, an interceptor's own storage replaces the module's multer options
def test_interceptor_storage_overrides_module_disk_storage():
    ir = ir_of("nest-multer-local-storage")
    assert reached(ir, "POST /docs/disk") == ["Filesystem: upload"]
    assert reached(ir, "POST /docs/mem") == []
    assert reached(ir, "POST /docs/custom") == []
    assert any("upload storage of DocsController.custom" in g and "not statically known" in g for g in gaps(ir))


def test_near_miss_interceptor_options_without_storage_keep_module_storage():
    assert reached(ir_of("nest-multer-local-storage"), "POST /docs/limited") == ["Filesystem: upload"]


# ---- verifier round: cause 0, `exclude` is matched without the URI version segment; app.get<ConfigService>(...)
def test_prefix_exclude_matches_versioned_routes():
    assert eps(ir_of("nest-prefix-exclude-versioned")) == ["GET /v-api/v1/cats", "GET /v-api/v1/dogs", "GET /v1/cats/{id}", "GET /v1/health", "POST /v-api/v1/health"]


def test_config_service_receiver_with_type_argument():
    ir = ir_of("nest-prefix-config-typed-get")
    assert eps(ir) == ["GET /cats/{id}", "GET /health", "GET /v-api/cats", "GET /v-api/dogs", "POST /v-api/health"]
    assert not any("global prefix" in g for g in gaps(ir))


# ---- verifier round: cause 18, offline SDK methods (generateAuthUrl) are not calls to the provider
def test_offline_sdk_method_is_not_an_outbound_call():
    ir = ir_of("nest-google-offline-only")
    assert entities(ir) == []


def test_near_miss_network_method_or_client_passed_on_keeps_the_provider():
    ir = ir_of("nest-near-google-verify")
    assert reached(ir, "POST /g/login") == ["Google Identity (OAuth2)"]
    assert reached(ir, "GET /g/url") == []
    assert entities(ir_of("nest-near-google-client-passed-on")) == ["Google Identity (OAuth2)"]


# ---- verifier round: cause 17, new URL(input, base) with a non-static input may be absolute: target unknown
def test_url_with_variable_input_is_unresolved():
    ir = ir_of("nest-url-variable-input")          # new URL(p, 'https://example.org/base/') with p a parameter
    assert "Unresolved HTTP target" in entities(ir)
    assert "example.org" not in entities(ir)


def test_near_miss_static_relative_input_still_resolves_against_base():
    # new URL('/user', this.baseUrl) and new URL('repos', 'https://api.gitlab.com/v4/')
    assert entities(ir_of("nest-url-variable-input")) == ["Unresolved HTTP target", "api.github.com", "api.gitlab.com"]
