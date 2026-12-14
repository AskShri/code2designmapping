# Fact vocabulary and the routing model

Detectors never build diagram elements. They emit flat **facts**, each with an evidence span, into a
`FactStore` that checks every fact against a registry (`code2design/model.py`, `FACT_KINDS`): an
unknown kind, a missing required field or a fact without evidence raises at once. Synthesis is the
only consumer. This keeps every language and framework on one vocabulary, so a Flask blueprint, an
Express router, a gin group, a Spring controller and a Nest controller all reach the model through
the same few facts and the same code path.

## Kinds

| Kind | Required fields | Optional fields | Meaning |
|---|---|---|---|
| `module` | path, name | | A package manifest (`package.json`, `pyproject.toml`, `pom.xml`, `go.mod`); the root one names the model |
| `dependencies` | file, ecosystem, packages | | Declared third-party packages, for the attack-surface count |
| `app` | file | framework | A framework bootstrap |
| `listener` | file, port, tls | | A server listen call; `tls` when the listener itself terminates TLS |
| `router` | file, local, own_prefix, root | no_global_prefix, mvc_controller, class_route, root_unless_mounted | A router object: an app, Express `Router`, Flask `Blueprint`, FastAPI `APIRouter`, gin group, controller class. `root` marks objects that serve without being mounted; `root_unless_mounted` makes a root non-root when a `router_mount` points at it (a typed `app: Express` parameter that a caller may pass a sub-app to); `mvc_controller` marks an ASP.NET Core controller whose template takes an MVC convention prefix, `class_route` whether it has a class-level [Route] |
| `router_mount` | file, parent, prefix, child_file, child_local | conditional, order | `parent --prefix--> child`. `child_local` null means "the router(s) that file exports" |
| `global_prefix` | file, prefix | scope, module_dir, unrouted, exclude | A prefix applied to every route of the service (Nest `app.setGlobalPrefix`, its `exclude` option as [(method, path pattern)] routes it does not apply to); with `scope` "mvc_controllers" only to routers marked `mvc_controller` (an ASP.NET Core application-model route convention; `unrouted` false when it leaves controllers without a class route alone); with `module_dir` only to routes defined under that directory (one Spring Boot application's context path when a service holds several) |
| `entry_point` | file, protocol, method, path, router | handler_span, handler_file, handler_symbol, handler_line, handler_ref, handler_scope, handler_class, route_controls, payload_types, anonymous, router_file, order, api_style, resolvers, no_rate_limit, provided_by, infrastructure, handler_files, conditional, generated_from, library_mapped, version_segment | A route, RPC service, consumer or task. Exactly one way of naming the handler is set. A route whose mapping openapi-generator writes at build time names the OpenAPI document in `generated_from`. A route a library maps from a decorated class (koa-swagger-decorator `router.map`/`mapDir`) has `library_mapped`; it is dropped when the app registers the same route itself with no more controls. A provided route (a route the framework or a library registers because the app enabled it) has `handler_scope="provided"`, the package in `provided_by`, and `infrastructure` set when it only serves docs, health or metadata. `version_segment` is the URI version segment (Nest `v1`) folded into the path; the global prefix `exclude` is matched without it |
| `control` | file, control_kind, name, scope | router, router_file, ordered, path_prefix, conditional, routes, router_names, handler_file, handler_symbol, detail, syntax, pos, except_routes, skip_methods, skip_except_paths, unless_paths, unless_relative, passthrough | A security control and where it is registered (see scopes below) |
| `call_edge` | file, line, target_file, target_symbol | | A call the call graph cannot see syntactically: FastAPI `Depends`, Spring `@ModelAttribute` |
| `store_access` | file, technology, operation | logical_name, method, package, encryption_at_rest, iac, host, public, via, entry_fact, unselected | `read`, `write`, `unknown`, or the non-usage kinds `client_init`, `model_definition`, `service_definition`. `unselected` (the reason) marks an access in code the checked-in configuration does not run (a Nest module or branch chosen by a configuration value); synthesis leaves it out. `entry_fact` names the entry point whose library code makes the access (a provided route such as a Django admin page, or a task's result backend write) |
| `store_relation` | file, source, target, load | | An ORM mapping that makes one table follow another: `eager` (TypeORM `eager: true`; a read of `source` reads `target`) or `cascade_delete` (SQLModel `cascade_delete=True`, SQLAlchemy `cascade="all, delete"`; a delete of `source` deletes from `target`), or `cascade_save` (EF Core: an entity that owns a collection of another entity; a write of `source` writes `target`, and an `Include` of the collection also emits `eager`). Expanded into `store_access` facts marked `via` before synthesis |
| `outbound_call` | file, protocol, operation | host, sdk_service, entity_kind, service_hint, insecure, package, unselected, offline_only | A call to something outside the process (`unselected` as for `store_access`; `offline_only` on an `sdk_import` whose client the file uses only through in-process methods such as building an authorization URL, so it does not stand in for an unresolved call). `host` may be `env:NAME`, `svc:Name` or `variable:expr` until synthesis resolves it |
| `schema` | file, name, fields, schema_kind | class_name | `validation`, `request`, `model` or `sql`; fields carry names and types, data classes are assigned in synthesis |
| `config_value` | file, name, data_class | | A configuration value; `secret` ones become credential assets |
| `weakness` | file, weakness_kind, name | | A provable negative finding; kinds and their CWE, severity and STRIDE categories are in `model.WEAKNESSES` |
| `boundary_hint` | name, boundary_kind, source | context, host, exposed, holds_store, technology, infra, env_hosts, ports, image, members | A deployment unit from compose, Kubernetes, Dockerfile or Terraform |
| `service_host` | host, file | selector | A hostname a deployment descriptor defines |
| `declared_link` | file, source_service, target_host | via | An environment variable of one service naming another service's host |
| `auth_strategy` | file, strategy, provider | verify_span, token_host | A login strategy (passport.use) and the identity provider it trusts; the verify callback runs during login, so it joins that route's reach |
| `route_hook` | file, ref, scope | fn_file, fn_span, router, path_prefix, param, span, authenticated_only, skip_flag | Code that runs for a set of routes without being a control: non-control middleware (`app.use(loadUser)`), a `router.param` loader, a servlet filter or interceptor, a DRF authentication class, a Go `r.Use(...)` in a function or closure (`scope`: use, param, block, graphql). A GraphQL resolver is a hook of the one `POST /graphql` endpoint; `authenticated_only` limits a hook to guarded routes (ASP.NET `IClaimsTransformation`); `skip_flag` names the entry point flag that opts a route out (Fastify `rateLimit: false`). What it reaches joins those routes' reach |
| `unresolved` | file, detail | | Something a detector saw but could not resolve; becomes a gap |

Control names use one notation in every language: the bare identifier (`PreAuthorize`, `Authorize`, `require_auth`). `FactStore.add` rewrites the source forms `@X`, `[X]`, `[X(args)]`, `Depends(x)`, `before_request:x` and `DEFAULT_PERMISSION_CLASSES:X` and keeps the original in `syntax`. A policy argument (`hasRole('ADMIN')`, `Roles = "Admin"`) goes to `detail`, which is part of the control's identity, so different policies are different controls.

Optional fields not read by synthesis today: `app.framework`, `router_mount.conditional` (a mount registered
inside a condition; routing does not yet carry it to the entry point), `service_host.selector`,
`store_access.public`. `entry_point.router_file` is the file of the router object when it is not the
route's own file; `control.except_routes` lists `(method, pattern)` pairs an earlier rule already decided.
A test checks that every keyword a detector passes to `facts.add` is listed in this table.

## The routing model (`code2design/routing.py`)

For each `entry_point`, the router chain is walked upward through `router_mount` facts until a root
router: prefixes are joined (with the service's `global_prefix`) and normalized to `{param}` syntax
without a trailing slash. A router mounted by name in the same file is preferred over a wildcard
"whatever that file exports" mount.

Controls are collected along the same chain, which is what makes control attribution the same for
every framework:

| Scope | Registered on | Applies to |
|---|---|---|
| `router` | a router object (`app.use(x)`, `router.use(x)`, `@UseGuards` on a controller, `[Authorize]` on a controller, gin `group.Use(x)`) | routes of that router and its mounted children; when `ordered`, only routes and mounts registered after it (by line, and on one line by the optional `pos` byte offset that `router_mount`, `control` and `entry_point` facts may carry); when `path_prefix` is set, only routes under it |
| `route` | the route registration itself (middleware arguments, decorators, `[Authorize]` on an action) | that entry point |
| `service` | the whole service (Spring Security filter chain, `APP_GUARD`, `useGlobalGuards`, Nest `consumer.apply().forRoutes()`) | every entry point of the service, or the ones selected by `routes` (method and path pattern, relative to the global prefix) and `router_names` (controller classes) |
| `handler` | inside the handler (`Depends` parameters, `Schema.parse(req.body)`, Django view decorators) | the entry points whose handler function contains it |

An entry point with `anonymous` (ASP.NET `[AllowAnonymous]`) drops inherited authn and authz controls.
The resulting list keeps registration order, which is execution order for middleware, and is what the
sequence diagrams draw.

## Handlers, the call graph and `reaches`

Synthesis turns the handler naming into a call-graph key: an inline span is matched to the function
node it covers, a symbol is looked up in its file, a reference (`userController.create`) is resolved
through imports and re-exports, and gRPC services use a scope (`class`, `file` or `package`, where Go
starts from receiver methods only). Every store access, outbound call and schema is owned by the
function that contains it. An entry point's `reaches` is the set of stores, external entities and other
services whose backing facts are owned by functions reachable from its handler (calls through
interfaces fan out to their implementations). Callers of the handler are never counted.

Go calls `x.M()` are resolved by the declared type of `x`: the method receiver, a parameter, `var x T`, `x := T{}`, `&pkg.T{}`, `new(T)`, a type assertion, or the declared result type of `x := pkg.NewT()`. Struct fields are read from the syntax tree, so `h.repo.All()` follows the field's type across packages. A Go interface fans out to the types of the caller's Go module whose method sets cover it. When the type is unknown, a same-package method of that name is used only if at most three exist; a call on a type declared outside the repository has no callee.
