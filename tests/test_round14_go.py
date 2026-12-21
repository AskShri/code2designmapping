"""Round 14 (go): findings of the v0.12 review on the Go detector and synth.infra_path (tests/fixtures14/go)."""
import os
import shutil
import time
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "go")


def run(path):
    idx, facts, cg, ir = analyze(path if os.path.isabs(str(path)) else os.path.join(FX, path))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    eps = {f"{e['method']} {e['path']}": dict(controls=[(ctl[c]["kind"], ctl[c].get("name"), bool(ctl[c].get("conditional"))) for c in e["controls"]],
                                               reaches=sorted(names[x] for x in e["reaches"]), infra=bool(e.get("infrastructure")))
           for e in ir["entry_points"]}
    return eps, sorted(s["name"] for s in ir["stores"]), facts


def copy(tmp_path, name):
    dst = tmp_path / name.replace("/", "_")
    shutil.copytree(os.path.join(FX, name), dst)
    return dst


# ---- go-1: info.FullMethod compared with a constant (generated <Svc>_<Method>_FullMethodName, a package const)
def test_full_method_compared_with_generated_constant_makes_that_service_conditional():
    eps, _s, _f = run("go-1/pb-const")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)]


def test_full_method_compared_with_local_constant_makes_that_service_conditional():
    eps, _s, _f = run("go-1/local-const")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)]


def test_full_method_compared_with_unresolved_value_is_conditional_everywhere():
    eps, _s, _f = run("go-1/unresolved")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


# ---- go-2: comments are not code
def test_commented_out_interceptor_is_no_control():
    eps, _s, _f = run("go-2")
    assert eps["grpc AuthService"]["controls"] == [] and eps["grpc TaskService"]["controls"] == []


def test_comment_mentioning_new_server_does_not_drop_the_real_interceptor(tmp_path):
    d = copy(tmp_path, "go-3/helper")
    with open(d / "main.go", "a") as fh:
        fh.write("\n// an older version called grpc.NewServer(grpc.Creds(c)) here\n")
    eps, _s, _f = run(str(d))
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)]


# ---- go-3: only options that reach the NewServer call count; one added under an if is conditional
def test_interceptor_appended_under_env_toggle_is_conditional():
    eps, _s, _f = run("go-3/g3")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


def test_interceptor_in_uncalled_helper_is_no_control():
    eps, _s, _f = run("go-3/g5")
    assert eps["grpc AuthService"]["controls"] == [] and eps["grpc TaskService"]["controls"] == []


def test_interceptor_from_called_helper_through_options_variable_is_enforced():
    eps, _s, _f = run("go-3/helper")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", False)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)]


# ---- go-4: a unary interceptor guards unary RPCs, a stream interceptor streaming ones
def test_stream_only_interceptor_does_not_guard_unary_services():
    eps, _s, _f = run("go-4/stream-only")
    assert eps["grpc AuthService"]["controls"] == [] and eps["grpc TaskService"]["controls"] == []


def test_unary_only_interceptor_on_service_with_streaming_rpc_is_conditional():
    eps, _s, _f = run("go-4/unary-only")
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


def test_unary_and_stream_auth_interceptors_together_guard_a_mixed_service():
    eps, _s, _f = run("go-4/both")
    assert sorted(eps["grpc TaskService"]["controls"]) == [("authn", "AuthInterceptor", False), ("authn", "AuthStreamInterceptor", False)]


def test_unknown_rpc_kinds_make_a_unary_interceptor_conditional(tmp_path):
    d = copy(tmp_path, "go-1/pb-const")
    os.remove(d / "proto" / "svc_grpc.pb.go")      # no generated code, no implementation methods: kinds unknown
    eps, _s, _f = run(str(d))
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


# ---- go-5: a token check inside an if of the handler does not run for every message
def test_optional_token_check_in_consumer_handler_is_conditional():
    eps, _s, _f = run("go-5")
    assert eps["CONSUME rabbitmq/orders_rpc orders.create"]["controls"] == [("authn", "userFrom", True)]


def test_unconditional_token_check_in_consumer_handler_stays_enforced():
    eps, _s, _f = run("go-11/c6")
    assert eps["CONSUME rabbitmq/orders_rpc orders.create"]["controls"] == [("authn", "userFrom", False)]


# ---- go-6: a same-named method of another type is not a caller
def test_same_named_method_of_another_type_does_not_invent_a_queue():
    eps, stores, _f = run("go-6")
    assert [k for k in eps if k.startswith("CONSUME")] == ["CONSUME rabbitmq/orders.created"]
    assert "RabbitMQ: :8080" not in stores


# ---- go-7: another struct's same-named field is another value
def test_same_named_field_of_another_struct_does_not_invent_a_queue():
    eps, stores, _f = run("go-7")
    assert [k for k in eps if k.startswith("CONSUME")] == ["CONSUME rabbitmq/orders.in"]
    assert "RabbitMQ: emails.out" not in stores


# ---- go-8: a consumer started through an interface
def test_consumer_started_through_interface_is_an_entry_point():
    eps, _s, _f = run("go-8")
    assert eps["CONSUME rabbitmq/orders.created"]["reaches"] == ["Postgres: orders", "RabbitMQ: orders.created"]


def test_consumer_started_through_untraceable_call_keeps_a_placeholder(tmp_path):
    d = copy(tmp_path, "go-8")
    p = d / "app" / "app.go"
    p.write_text(p.read_text().replace('return a.Sub.Listen("orders.created")', 'listen := a.Sub.Listen\n\treturn listen("orders.created")'))
    eps, _s, _f = run(str(d))
    assert "Postgres: orders" in eps["CONSUME rabbitmq/{queue}"]["reaches"]


# ---- go-9: JetStream Subscribe(subj, cb, opts...) / QueueSubscribe(subj, queue, cb, opts...)
def test_jetstream_subscribe_with_options_keeps_its_handler():
    eps, _s, _f = run("go-9")
    assert "Postgres: orders" in eps["CONSUME nats/ORDERS.created"]["reaches"]
    assert "Postgres: invoices" in eps["CONSUME nats/ORDERS.paid"]["reaches"]


# ---- go-10: jetstream Consumer.Consume and amqp091 ConsumeWithContext
def test_jetstream_consumer_and_consume_with_context_are_consumers():
    eps, stores, _f = run("go-10")
    assert "Postgres: orders" in eps["CONSUME nats/ORDERS.created"]["reaches"]
    assert "Postgres: invoices" in eps["CONSUME rabbitmq/invoices"]["reaches"]
    assert "RabbitMQ: invoices" in stores and "NATS: ORDERS.created" in stores


# ---- go-11: dispatch tables in the handler type's own package; one table per constructor call
def test_same_package_dispatch_table_is_split_per_key():
    eps, _s, _f = run("go-11/c6")
    assert sorted(k for k in eps if k.startswith("CONSUME")) == ["CONSUME rabbitmq/orders_rpc orders.create", "CONSUME rabbitmq/orders_rpc orders.ping"]
    assert eps["CONSUME rabbitmq/orders_rpc orders.create"]["reaches"] == ["Postgres: orders"]


def test_two_servers_of_one_package_serve_only_their_own_keys():
    eps, _s, _f = run("go-11/c7")
    assert sorted(k for k in eps if k.startswith("CONSUME")) == ["CONSUME rabbitmq/billing_rpc invoices.issue",
                                                                  "CONSUME rabbitmq/orders_rpc orders.create", "CONSUME rabbitmq/orders_rpc orders.ping"]


def test_dispatch_table_passed_through_a_local_variable(tmp_path):
    d = copy(tmp_path, "go-11/c7")
    p = d / "main.go"
    p.write_text(p.read_text().replace('billing, _ := server.New(cfg.AMQP.URL, "billing_rpc", handlers.BillingRoutes(db))',
                                       'routes := handlers.BillingRoutes(db)\n\tbilling, _ := server.New(cfg.AMQP.URL, "billing_rpc", routes)'))
    eps, _s, _f = run(str(d))
    assert sorted(k for k in eps if k.startswith("CONSUME rabbitmq/billing_rpc")) == ["CONSUME rabbitmq/billing_rpc invoices.issue"]


# ---- go-12: grpc-gateway's Register<X>HandlerServer is not a service
def test_grpc_gateway_handler_server_is_not_a_second_service():
    eps, _s, _f = run("go-12")
    assert sorted(k for k in eps if k.startswith("grpc")) == ["grpc TaskService"]


# ---- go-13: a comparison is not an assignment; getEnv(key, default) helpers
def test_getenv_followed_by_emptiness_check_and_env_helper():
    eps, _s, _f = run("go-13")
    assert "CONSUME rabbitmq/{ORDERS_QUEUE}" in eps
    assert "CONSUME nats/{EVENTS_SUBJECT}" in eps or "CONSUME nats/events.all" in eps


# ---- go-14: builder table constants; a subquery's From is a read
def test_builder_table_constant_and_insert_select_read():
    eps, stores, facts = run("go-14")
    assert eps["GET /users/{id}"]["reaches"] == ["Postgres: users"]
    acc = {(s["logical_name"], s["operation"]) for s in facts.by_kind("store_access") if s.get("method") == "query builder"}
    assert ("tasks", "read") in acc and ("tasks_archive", "write") in acc and ("tasks", "write") not in acc


# ---- go-15: importing squirrel must not make analysis quadratic in package size
def _gen(root, nfiles, builder):
    os.makedirs(root, exist_ok=True)
    open(os.path.join(root, "go.mod"), "w").write("module example.com/big\n\ngo 1.22\n")
    d = os.path.join(root, "internal", "pkg0")
    os.makedirs(d, exist_ok=True)
    for i in range(nfiles):
        body = ["package pkg0\n", 'import (\n\t"context"\n\t"fmt"\n)\n', f"type Svc{i} struct {{\n\trepo  *Repo{i}\n\tcache map[string]string\n}}\n",
                f"type Repo{i} struct{{ items []string }}\n", f"func (r *Repo{i}) Get(ctx context.Context, id string) (string, error) {{ return id, nil }}\n"]
        for j in range(30):
            body.append(f"func (s *Svc{i}) Handle{j}(ctx context.Context, id string) (string, error) {{\n\tv, err := s.repo.Get(ctx, id)\n"
                        f"\tif err != nil {{\n\t\treturn \"\", fmt.Errorf(\"get %s: %w\", id, err)\n\t}}\n\ts.cache[id] = v\n"
                        f"\tout := fmt.Sprintf(\"%s-%d\", v, {j})\n\ts.repo.items = append(s.repo.items, out)\n\treturn out, nil\n}}\n")
        open(os.path.join(d, f"svc{i}.go"), "w").write("\n".join(body))
    os.makedirs(os.path.join(root, "internal", "db"), exist_ok=True)
    imp = '\tsq "github.com/Masterminds/squirrel"\n' if builder else ""
    q = 'var psql = sq.StatementBuilder.PlaceholderFormat(sq.Dollar)\n\nfunc Q() (string, []any, error) { return psql.Select("id").From("users").ToSql() }\n' if builder else ""
    open(os.path.join(root, "internal", "db", "db.go"), "w").write(f'package db\n\nimport (\n\t"database/sql"\n{imp})\n\nvar DB *sql.DB\n\n{q}')


def test_builder_import_does_not_slow_down_unrelated_packages(tmp_path):
    times = []
    for b in (False, True):
        root = str(tmp_path / f"b{int(b)}")
        _gen(root, 30, b)
        t = time.time()
        analyze(root)
        times.append(time.time() - t)
    assert times[1] < 1.6 * times[0] + 1.0, times


# ---- go-16: library metrics routes: RegisterAt's handlers, ginprom p.Use(r), go-gin-prometheus
def test_register_at_handlers_guard_the_metrics_route():
    eps, _s, _f = run("go-16/m1")
    assert eps["GET /internal/metrics"]["infra"]
    assert [(k, c) for k, _n, c in eps["GET /internal/metrics"]["controls"]] == [("authn", False)]


def test_ginprom_use_and_go_gin_prometheus_register_metrics_routes():
    eps, _s, _f = run("go-16/m2")
    assert eps["GET /internal/metrics"]["infra"] and eps["GET /metrics"]["infra"]


# ---- go-17: an unambiguous probe name below a tenant parameter is still infrastructure
def test_health_probe_below_tenant_parameter_is_infrastructure():
    eps, _s, _f = run("go-17")
    assert eps["GET /{tenant}/health"]["infra"]
    assert not eps["GET /jobs/{id}/status"]["infra"] and not eps["POST /jobs/status"]["infra"]


# ---- verifier variants (round 14, second pass)
# go-1: a literal exemption next to a FullMethod use that cannot be resolved (a table, a prefix test) leaves no
# service guarded for sure; a prefix that names one service exempts that service; logging FullMethod exempts nothing
def test_literal_exemption_with_table_lookup_is_conditional_everywhere():
    eps, _s, _f = run("go-1/mixedmap")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


def test_literal_exemption_with_service_prefix_constant_is_conditional_on_both():
    eps, _s, _f = run("go-1/litprefix")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


def test_full_method_only_logged_exempts_nothing():
    eps, _s, _f = run("go-1/logonly")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", False)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)]


# go-3: an unrelated option appended under an if does not make the earlier interceptor conditional; a package-level
# options variable is followed (its initialiser, and assignments in functions that may not run)
def test_option_appended_under_toggle_keeps_earlier_interceptor_enforced():
    eps, _s, _f = run("go-3/debugtoggle")
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", False)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)]


def test_package_level_server_options_are_followed():
    for fx in ("go-3/pkgvar", "go-3/pkgvar-broken"):
        eps, _s, _f = run(fx)
        assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", False)], fx


def test_interceptor_appended_to_package_options_in_a_setup_function_is_conditional():
    eps, _s, _f = run("go-3/pkgvar-setup")
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]


# go-6/go-8: a call through an interface field reaches only the implementations code stores in that field
def test_interface_field_holding_another_implementation_does_not_invent_a_queue():
    eps, stores, _f = run("verify/go-6-two-impls")
    cons = sorted(k for k in eps if k.startswith("CONSUME"))
    assert cons == ["CONSUME rabbitmq/invoices", "CONSUME rabbitmq/orders.created"]
    assert "RabbitMQ: pool-1" not in stores


# go-10: a JetStream consumer made on a stream value (js.CreateStream / js.Stream)
def test_jetstream_consumer_made_on_a_stream_is_a_consumer():
    for fx in ("verify/go-10-stream-consume", "verify/go-10-stream-messages"):
        eps, _s, _f = run(fx)
        assert eps["CONSUME nats/ORDERS.paid"]["reaches"] == ["NATS: ORDERS.paid", "Postgres: payments"], fx


def test_jetstream_consumer_without_filter_is_named_after_its_stream():
    eps, _s, _f = run("verify/go-10-stream-lookup")
    assert "Postgres: payments" in eps["CONSUME nats/ORDERS"]["reaches"]


# go-16: zsais/go-gin-prometheus p.UseWithAuth(r, accounts) registers /metrics behind basic auth
def test_go_gin_prometheus_use_with_auth_registers_a_guarded_metrics_route():
    eps, _s, _f = run("go-16/use-with-auth")
    assert eps["GET /metrics"]["infra"]
    assert eps["GET /metrics"]["controls"] == [("authn", "gin.BasicAuth", False)]


# go-17: a probe name below an item of a collection reads that item's data: not infrastructure
def test_probe_name_below_an_item_parameter_is_a_business_route():
    eps, _s, _f = run("verify/go-17-item-subresource")
    assert not eps["GET /campaigns/{id}/metrics"]["infra"]
    assert not eps["GET /devices/{id}/health"]["infra"]
    assert eps["GET /{tenant}/healthz"]["infra"]


def test_full_method_table_that_code_adds_to_is_conditional_everywhere(tmp_path):
    d = copy(tmp_path, "go-1/mixedmap")
    src = (d / "main.go").read_text().replace('info.FullMethod == "/api.v1.AuthService/Login" || ', "")
    src += '\nfunc init() { publicMethods[os.Getenv("PUBLIC_METHOD")] = true }\n'
    (d / "main.go").write_text(src)
    eps, _s, _f = run(str(d))
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", True)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]
    (d / "main.go").write_text(src.replace('\nfunc init() { publicMethods[os.Getenv("PUBLIC_METHOD")] = true }\n', ""))
    eps, _s, _f = run(str(d))                  # only the literal keys: TaskService is exempted, AuthService guarded
    assert eps["grpc AuthService"]["controls"] == [("authn", "AuthInterceptor", False)]
    assert eps["grpc TaskService"]["controls"] == [("authn", "AuthInterceptor", True)]
