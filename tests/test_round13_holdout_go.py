"""Round 13, second hold-out (go-clean-template): Go mechanisms replayed on minimal fixtures
(tests/fixtures13/holdout2/go-*), each with a near-miss that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "holdout2")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    eps = {f"{e['method']} {e['path']}": dict(controls=[(ctl[c]["kind"], bool(ctl[c].get("conditional"))) for c in e["controls"]],
                                               reaches=sorted(names[x] for x in e["reaches"]), infra=bool(e.get("infrastructure")))
           for e in ir["entry_points"]}
    return eps, sorted(s["name"] for s in ir["stores"])


# ---- cause 3: RabbitMQ Channel.Consume and NATS Conn.Subscribe are entry points; dispatch maps split them per key
def test_amqp_consume_and_nats_subscribe_are_consumer_entry_points():
    eps, stores = run("go-mq-consumers")
    assert eps["CONSUME rabbitmq/rpc_server"]["reaches"] == ["Postgres: users"]       # the loop over the deliveries
    assert "Postgres: users" in eps["CONSUME nats/rpc_server"]["reaches"]              # the Subscribe callback
    assert "RabbitMQ: rpc_server" in stores and "NATS: rpc_server" in stores
    assert "RabbitMQ" not in stores                                                     # no unnamed import-only broker


def test_dispatch_map_keys_are_entry_points_named_through_config_and_compose():
    """server.New(cfg.AMQP.URL, cfg.AMQP.Exchange, routes): the exchange comes from an env-tagged config field whose
    value is in compose; the server indexes routes[d.Type], so each literal key is its own entry point."""
    eps, stores = run("go-mq-dispatch")
    assert eps["CONSUME rabbitmq/orders_rpc orders.create"]["reaches"] == ["Postgres: orders"]
    assert eps["CONSUME rabbitmq/orders_rpc orders.create"]["controls"] == [("authn", False)]    # jwt.Parse in userFrom, returns on error
    assert eps["CONSUME rabbitmq/orders_rpc orders.ping"] == dict(controls=[], reaches=[], infra=False)
    assert "RabbitMQ: orders_rpc" in stores


def test_near_miss_uncalled_consumer_and_redis_subscribe_are_not_entry_points():
    eps, _stores = run("go-near-mq-redis-subscribe")
    assert not [k for k in eps if k.startswith("CONSUME")]


# ---- cause 7: squirrel / goqu builders name the table
def test_squirrel_builder_tables_are_stores():
    eps, stores = run("go-squirrel-builder")
    assert eps["GET /users/{id}"]["reaches"] == ["Postgres: users"]
    assert eps["POST /tasks"]["reaches"] == ["Postgres: tasks"]
    assert stores == ["Postgres: tasks", "Postgres: users"]


def test_near_miss_delete_with_a_literal_is_not_a_table_without_a_builder_library():
    eps, stores = run("go-near-builder-absent")
    assert eps["DELETE /cache"]["reaches"] == [] and "Postgres: tasks" not in stores


# ---- cause 15: a status sub-resource with a path parameter and a write verb is a business route
def test_patch_status_of_a_resource_is_not_infrastructure():
    eps, _s = run("go-status-path-infra")
    assert eps["PATCH /v1/tasks/{id}/status"]["infra"] is False
    assert eps["GET /healthz"]["infra"] is True


def test_near_miss_get_status_and_version_probes_stay_infrastructure():
    eps, _s = run("go-near-status-probe")
    assert eps["GET /api/status"]["infra"] and eps["GET /api/version"]["infra"]


# ---- cause 16: Register<X>Server names the proto service X as is; its implementation type serves it
def test_grpc_service_name_is_the_proto_service_name():
    eps, _s = run("go-grpc-service-name")
    assert "grpc Translation" in eps and "grpc TranslationService" not in eps


def test_near_miss_each_grpc_service_reaches_only_its_implementation_types_stores():
    eps, _s = run("go-near-grpc-two-services")
    assert eps["grpc AuthService"]["reaches"] == ["Postgres: users"]
    assert eps["grpc TaskService"]["reaches"] == ["Postgres: tasks"]


# ---- cause 21: gRPC server interceptors are controls
def test_grpc_unary_auth_interceptor_guards_the_services():
    eps, _s = run("go-grpc-interceptor-auth")
    assert eps["grpc TaskService"]["controls"] == [("authn", False)]


def test_near_miss_interceptor_skipping_methods_and_logging_interceptor():
    eps, _s = run("go-near-grpc-interceptor-skips")
    assert eps["grpc TaskService"]["controls"] == [("authn", False)]
    assert eps["grpc AuthService"]["controls"] == [("authn", True)]      # Login is let through: only partly guarded


# ---- cause 22: endpoints the libraries register themselves
def test_prometheus_middleware_and_grpc_reflection_are_infrastructure_endpoints():
    eps, _s = run("go-library-infra-endpoints")
    assert eps["GET /metrics"]["infra"] and eps["grpc ServerReflection"]["infra"]
    assert not eps["GET /hello"]["infra"]


def test_near_miss_local_reflection_package_and_unregistered_metrics():
    eps, _s = run("go-near-library-infra-local")
    assert sorted(eps) == ["GET /hello"]


# ---- verifier round: consumers need a broker-library receiver; callback-less subscriptions; dispatch maps of handlers
def test_chan_and_sync_subscriptions_are_handled_by_their_receive_loop_only():
    """ChanSubscribe(subj, c) is served by the loop receiving from c; SubscribeSync without a NextMsg loop has no
    handler. Neither reaches the other consumers' brokers through the enclosing function."""
    eps, _stores = run("go-mq-chan-sync")
    assert eps["CONSUME nats/events.audit"]["reaches"] == ["Postgres: audit_events"]
    assert eps["CONSUME nats/updates"]["reaches"] == []
    assert eps["CONSUME rabbitmq/hello"]["reaches"] == ["RabbitMQ: hello"]
    assert eps["CONSUME rabbitmq/logs"]["reaches"] == ["RabbitMQ: logs"]
    assert eps["CONSUME nats/ORDERS.*"]["reaches"] == ["NATS: ORDERS.*"]        # js, _ := nc.JetStream(); js.Subscribe


def test_near_miss_subscribe_and_consume_on_other_libraries_values():
    """nats.go and amqp091 are imported (publish only); EventBus, go-redis and sarama Subscribe/Consume are not consumers."""
    eps, stores = run("go-near-mq-untyped-receivers")
    assert not [k for k in eps if k.startswith("CONSUME")]
    assert not [s for s in stores if s.startswith(("NATS:", "RabbitMQ:"))]


def test_near_miss_map_of_non_message_funcs_does_not_split_the_consumer():
    eps, _stores = run("go-near-mq-admin-map")
    assert [k for k in eps if k.startswith("CONSUME")] == ["CONSUME rabbitmq/jobs"]


# ---- verifier round: builder statements are those rooted at the builder library or one of its values
def test_goqu_database_split_squirrel_chain_and_embedded_builder_field():
    eps, _stores = run("go-builder-forms")
    assert eps["GET /invoices"]["reaches"] == ["Postgres: invoices"]          # var gdb *goqu.Database; gdb.From(..)
    assert eps["GET /audit"]["reaches"] == ["Postgres: audit_log"]           # q := sq.Select(..); q = q.From(..)
    assert eps["GET /archived"]["reaches"] == ["Postgres: archived_tasks"]   # r.Builder from an embedded wrapper package
    assert eps["GET /users"]["reaches"] == ["Postgres: profiles", "Postgres: users"]


def test_near_miss_non_sql_builder_from_and_join():
    eps, stores = run("go-near-builder-named")
    assert eps["GET /x"]["reaches"] == [] and stores == ["Postgres"]


# ---- verifier round: interceptors nested in go-grpc-middleware chains and method-value interceptors
def test_chain_unary_server_auth_interceptor_guards_the_services():
    eps, _s = run("go-grpc-chain-server")
    assert eps["grpc Greeter"]["controls"] == [("authn", False)]
    assert eps["grpc LaptopService"]["controls"] == [("authn", False)]


def test_method_value_auth_interceptor_is_a_conditional_control():
    """ai.Unary() on an AuthInterceptor that looks info.FullMethod up in a table built elsewhere: authn, conditional."""
    eps, _s = run("go-grpc-method-interceptor")
    assert eps["grpc Greeter"]["controls"] == [("authn", True)]
    assert eps["grpc LaptopService"]["controls"] == [("authn", True)]
    assert eps["grpc LaptopService"]["reaches"] == ["Postgres: laptops"]     # RegisterXServer(s, svc.NewXServer(db))


def test_near_miss_non_auth_chain_and_method_interceptors():
    eps, _s = run("go-near-grpc-chain-noauth")
    assert eps["grpc Greeter"]["controls"] == [] and eps["grpc LaptopService"]["controls"] == []
    eps, _s = run("go-near-grpc-method-metrics")
    assert eps["grpc Greeter"]["controls"] == [] and eps["grpc LaptopService"]["controls"] == []
