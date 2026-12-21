# Review findings and their resolution (v0.5 to v0.6)

An independent review of the v0.4 prototype (commit `24d7ae3`) ran the tool against the 23 sample repositories and small purpose-built fixtures, under three `PYTHONHASHSEED` values. It reported 40 findings, most confirmed by a reproducing input. This file records each one and what v0.5 did about it. "Test" names the regression test or evaluation check that now covers it.

Status values: **fixed** (the defect is gone and covered), **redesigned** (the code that had the defect was replaced by a different mechanism), **documented** (a limitation kept on purpose and stated in the docs).

| # | Finding | Status | What changed | Test |
|---|---|---|---|---|
| 1 | Crash on a lower-case env var in a template URL | fixed | Env-host extraction is one guarded helper (`_env_host`) that never dereferences a failed match; it also stops treating API keys in query strings as hosts | evaluation (hackathon-starter) |
| 2 | Router-scope controls applied to every route in the file | redesigned | One routing model (`routing.py`): controls are attached to router objects, with registration order and optional path prefix | `test_nest_global_prefix_and_for_routes_middleware`, ground truth `authenticated` |
| 3 | Routers with an unresolved mount inherited app controls from every app file | redesigned | Controls flow only along resolved mount chains; an unmounted router gets no inherited controls and a gap says so | ground truth `authenticated` |
| 4 | Model schemas never reached store data classes | fixed | `_data_classes` maps ORM model schemas (SQLAlchemy, SQLModel, TypeORM, JPA, mongoose, EF) onto the stores of the same table | `test_flask_blueprint_prefix_methods_and_auth` |
| 5 | Schema ID collision | fixed | Request schemas are identified per enclosing function (`request fields (fn)`); named schemas by file and name | schema validation, determinism |
| 6 | Every validation schema in a file attached to every route | fixed | A validation schema is attached only when the route registration or the handler body names it (directly, by import, or as `module.member`) | ground truth on node-express-boilerplate |
| 7 | Byte offsets used to slice a `str` | redesigned | All spans are line based (`handler_span=(start_line, end_line)`), resolved through the call graph | `verify` re-checks every span on the example in CI |
| 8 | Matrix verdict depended on hash-ID order | fixed | The matrix computes the path with the fewest blocking controls (Dijkstra, ties by length and ID), counts only authn/authz as blocking, lists other controls separately, and ignores conditional registrations | determinism across hash seeds |
| 9 | Nondeterminism from iterating the `app_files` set | redesigned | Every collection in synthesis is iterated sorted; output is byte-identical across seeds | `test_byte_identical_across_hash_seeds`, evaluation (3 processes per sample) |
| 10 | Nondeterminism from iterating `cg.calls` sets | fixed | Call-graph neighbours are iterated sorted in `reach` and in synthesis | as above |
| 11 | `suppress` left dangling references; render crashed | fixed | Suppression removes the element and every reference (flows, entry-point controls and reaches, boundary members, assets, agents, weakness targets, children); lint checks every reference field | `test_suppress_removes_every_reference`, `test_lint_reports_dangling_references` |
| 12 | `set_data_class` on a flow without a payload raised | fixed | The payload is created first, then extended | `test_set_data_class_on_a_flow_without_payload` |
| 13 | L1 process ID collided with the root | fixed | Process identities carry their level (`process, L0/L1/module/handler, ...`); lint checks level order | `level-order` lint rule |
| 14 | Control misclassification by substring | fixed | Classification uses the callee name only, with plumbing (body parsers, sessions, `passport.initialize`) and optional auth (`auth.optional`, `AuthMiddleware(false)`) excluded; `security_headers` is its own kind | `test_classify_control_names`, ground truth `authenticated` |
| 15 | Common Express mount/app idioms missed | fixed | Inline `require` mounts, `{ path, route }` mount tables, `routes(app)` functions, Fastify `register`, chained anonymous routers | ground truth on Express samples |
| 16 | Middleware in an array ignored | fixed | Arrays are flattened for both `use` and per-route middleware | node-express-boilerplate |
| 17 | Inline handler wrapped in a call not treated as the handler | fixed | Wrappers (`catchAsync(fn)`, `asyncHandler(fn)`) are unwrapped | node-express-boilerplate edges |
| 18 | Alias pass tainted results of client/store calls | fixed | Aliases come only from constructors and factories; query results, responses and TypeORM query builders are not clients | nestjs-realworld stores |
| 19 | Chained calls created extra flows and stores | fixed | `.exec()/.then()/.lean()` chains are skipped; SQL statement builders (`select`, `func.count`) are not accesses | fastapi-full-stack, flask-microblog |
| 20 | `from pkg import submodule` resolved to `pkg/__init__.py` | fixed | `resolve_symbol` resolves a submodule import to the submodule file | flask-microblog, fastapi-full-stack |
| 21 | Stacked route decorators overwrote each other | fixed | Each decorator yields its own route; one entry point per method | flask-microblog entry points |
| 22 | `@limiter.limit` also emitted as an app-scope control | fixed | Decorators produce route- or handler-scope controls only | ground truth |
| 23 | `members` split inside call arguments | fixed | `_chain()` parses dotted chains with arguments removed | evaluation |
| 24 | f-string URLs never resolved | fixed | f-strings and env-variable tracing in the Python outbound recognizer | flask-microblog entities |
| 25 | Two kinds of stores never appeared | fixed | `client_init`-only stores (boto3 S3/DynamoDB/SQS, imported clients) become stores with an inferred flow and confidence | evaluation |
| 26 | Spring route detection | redesigned | New Java detector: class-level `@RequestMapping` prefixes, multi-path and bare mappings, repositories resolved to `@Table` names, `@ModelAttribute` pre-handlers as call edges | `test_spring_repository_to_table`, spring-petclinic ground truth |
| 27 | Name-only call resolution | fixed | Class-aware call graph (typed fields, DI constructors, interfaces to implementations, re-exports); Go member calls resolve to receiver methods only | ground truth edges on all samples |
| 28 | Go store regex fired on any `.Get(`/`.Set(` | fixed | Redis calls are gated on the receiver's declared client type; SQL needs a SQL statement (literal or held in a variable) | golang-gin-realworld, microservices-demo |
| 29 | Dead second Go route branch; Go 1.22 patterns | fixed | One route recognizer; `"GET /items/{id}"` ServeMux patterns and `{name...}` wildcards | `test_go_122_servemux_patterns` |
| 30 | Weakness identity was `file:line` | fixed | Identity is (kind, file, name, ordinal); line numbers never enter an ID | `test_ids_survive_whitespace_edits_and_directory_moves` |
| 31 | Compose service misclassification | fixed | Images classified by repository name with admin tools excluded; `infra` services (proxies) kept out of service boundaries | compose samples |
| 32 | Compose line lookup by substring from line 0 | fixed | Service lines anchored to the `services:` block indentation | evidence verification |
| 33 | Duplicate boundaries and a phantom Mermaid node | fixed | Boundaries with identical membership are emitted once; `style` lines only for subgraphs that were drawn | Mermaid render check (all diagrams) |
| 34 | Labels not neutralised for `<...>`; truncation produced duplicates | fixed | `<`/`>` replaced with guillemets, truncation with an ellipsis, duplicate labels disambiguated by ID suffix | `test_mermaid_labels_are_safe_and_unique` |
| 35 | Table cells not escaped for `|` | fixed | Every Markdown cell goes through `cell()` | `test_mermaid_labels_are_safe_and_unique` |
| 36 | Sequence diagrams misrepresented order and scope | fixed | Sequences use the entry point's ordered controls, its `call_chain`, and only flows to elements in its `reaches` | evaluation diagrams |
| 37 | Store technology promoted but flow protocol not | fixed | Flow protocol is taken from the store's final technology | schema validation |
| 38 | `classify_field` substring and ordering errors | fixed | Tokenised matching on word boundaries; financial before credential (`card_token`); configuration names (`*_EXPIRATION_MINUTES`) are internal | `test_classify_field_tokens` |
| 39 | Environment-dependent output (elapsed time, directory name) | fixed | No timing in outputs; the model name comes from the root manifest, else the repository's own git remote, else the directory; the recorded commit is the last one touching the analyzed tree. Override expiry still uses today's date by design | `test_byte_identical_across_hash_seeds`, `test_ids_survive_whitespace_edits_and_directory_moves` |
| 40a | `rename` on a process changed only `display_name` | fixed | `rename` changes `name` and keeps `code_name` | `test_rename_changes_the_displayed_name_and_keeps_the_code_name` |
| 40b | `add_boundary` did not recompute crossings | fixed | Crossings are recomputed after boundary additions and suppressions | `test_add_boundary_recomputes_crossings` |
| 40c | Only the first 40 entry points by hash order got flow diagrams | fixed | Diagram priority: public and unauthenticated first, then by number of stores and services reached | evaluation |
| 40d | Dockerfile without `EXPOSE` gave a misleading gap and a boundary named `container: .` | fixed | Dockerfiles always yield a hint named after the directory or project; the "no descriptors" gap appears only when there are none | evaluation |
| 40e | `_go_env_for` recursion | fixed | Depth-limited | `test_go_env_for_terminates_on_cycles` |
| 40f | Same-named tables of different services merge | documented | Store identity is technology plus table; services sharing a database is common, separate databases with the same table name are merged. See "Known limitations" in `evaluation.md` | none |
| 40g | An Ingress hint overwrote a same-named Deployment in host resolution | fixed | Only container hints resolve hosts | evaluation (microservices-demo) |
| 40h | Dead statements | fixed | The modules containing them were rewritten | none |
| - | Fact kinds and fields emitted but never read | redesigned | `FactStore.add` validates every fact against a registry of kinds and required fields (`model.FACT_KINDS`); synthesis reads each kind it registers; documented in `docs/facts.md` | `FactStore` raises on unknown kinds or missing fields |

## Round 2 (v0.5.1)

A second review (eight reviewers by area, findings reproduced on fixtures and new repositories) was stopped early to limit cost. The highest-impact reproduced findings were fixed; the rest are listed as open.

| Finding | Status | Test |
|---|---|---|
| Express middleware passed in the same `app.use('/p', auth, router)` call as a mount was dropped | fixed (`routing.py`) | `test_express_middleware_in_mount_call_guards_the_router` |
| A middleware file containing `req.get('...')` was read as a router, so `app.use(auth)` lost its control | fixed (stricter router-file test) | same |
| gin/echo/fiber `Group(prefix, mw...)` middleware ignored | fixed | `test_gin_group_middleware` |
| `@csrf_exempt` modelled as a CSRF control | fixed | `test_flask_before_request_guard_and_csrf_exempt` |
| Flask `before_request` / `before_app_request` auth guards not modelled | fixed | same |
| FastAPI `include_router(..., dependencies=[...])` controls did not reach the included routes | fixed | ground truth |
| Nest `@UseGuards` with nested or multi-line arguments lost guards; `@Public()` ignored | fixed | ground truth |
| `@FeignClient` interfaces became entry points | fixed | none yet |
| `analyze` deleted hand-written `.mmd` files in the output directory | fixed (only tool-named files) | none yet |
| Malformed override entries crashed `analyze` | fixed (reported as gaps) | `test_malformed_overrides_do_not_crash` |

## Round 3 (v0.5.2): open items from round 2

| Finding | Status | Test |
|---|---|---|
| Django REST Framework ViewSets, routers, `@action`, class-based views per method, `permission_classes`, `DEFAULT_PERMISSION_CLASSES` | fixed | `test_drf_viewsets_views_and_permissions` |
| Django nested `urls.py` treated as root, dropping `include()` prefixes | fixed (root from `ROOT_URLCONF`) | same |
| Next.js `pages/api/**` and App Router `route.ts` files | fixed (route groups and dynamic segments handled) | `test_nextjs_file_system_routes` |
| Fastify plugin modules, `register(require(...), {prefix})`, `addHook`, route `preHandler` | fixed | `test_fastify_plugin_routes_and_prehandler` |
| Imported HTTP clients named `api`/`server` read as routers | fixed (an imported object is a router only if its file builds one) | `test_imported_http_client_named_api_is_not_a_router` |
| chi `r.Route`/`r.Group` closures and `r.With(...)` | fixed (closure scopes; middleware no longer leaks) | `test_chi_route_group_closures_and_with` |
| Go wrapper middleware `requireAuth(http.HandlerFunc(h))` | fixed | `test_go_wrapper_middleware` |
| Go calls through struct fields (`h.users.Get()`) | fixed (receiver struct field types) | `test_go_calls_through_struct_fields` |
| Spring Security `requestMatchers(...).permitAll()/hasRole()/anyRequest().authenticated()` | fixed (per-rule controls, first match wins) | `test_spring_security_rules_first_match_wins` |
| ASP.NET `MapGroup` authorization on a following line or statement; inherited `[Authorize]` | fixed | `test_minimal_api_group_authorization_across_statements` |
| Same route in two apps of one repository merged | fixed (split by package) | none |
| `compose.override.yml` ignored | fixed | none |
| OTM placed every unbounded element in the Internet zone | fixed (a "deployment" zone; only external entities on the Internet) | none |
| `lint`/`diff`/`export` accepted IRs of another version | fixed (version check) | none |
| Schema-valid IRs could crash consumers | fixed (asset and threat-agent fields required) | schema validation |

Still open: Koa routers; Flask-RESTful resources; JavaScript model instances tracked per file rather than per function; compose services that share one build context with different Dockerfiles.

## Round 4 (v0.6.0): 121 findings re-triaged, threat-model alignment

An independent review produced 121 findings across the detectors, the core and the outputs. Each was reproduced against v0.5.2 before fixing; fixes landed by area, each with fixture-based tests in `tests/test_round4_*.py`. In parallel, the threat-model outputs were aligned with the Black Duck approach (`threat-modeling-alignment.md`, tests in `tests/test_blackduck.py`).

| Area | Main fixes |
|---|---|
| JavaScript and TypeScript | Same-line middleware order; per-block scope index (a 1,600-route file no longer times out); Koa, Fastify and Next.js gaps |
| Python | DRF and Flask-RESTful details; class-body ownership; `@action` excluded from class-scope reach |
| Go | chi, echo and gin middleware scoping; Go 1.22 patterns |
| JVM and .NET | `[Authorize(Policy)]`, `@PreAuthorize(...)` and similar controls normalised with the policy kept in `detail` |
| Configuration | Compose networks as nested zones; IaC transport weaknesses attached to their store |
| Core | Conditionally registered controls never credited as authentication (CWE-306 note instead); signed webhooks skip CWE-306; consumers are internal; WebSocket counted; test files excluded from L1; exposure "unknown" when unresolved |
| Outputs | Node and edge budgets with an omitted-flows note; legend lists only used notations; manifest and atomic writes; `--force`, `--sarif-review`, `--source-root`; closed schema |

Still open: AWS resource naming; Hapi; the Next.js `middleware.ts` matcher; multi-line GORM chains in gin; `.bind` handlers; Java and C# halves of one Go/Java/C# finding; base-class field merge for Nest, Java and Go; Stripe `construct_event` as webhook verification; render, lint and diff not yet fully on `blocking_controls`; the schema not shipped in the wheel (lint reports it); functional-route `nest()` prefixes; JAX-RS sub-resources; ASP.NET conventional routes.

## Round 5: reach beyond the handler

Scoring the nine new ground-truth samples showed that routes were found but most route-to-store links were missed. The causes were systematic, not per-framework: code that runs for a route without being its handler (guards, loaders, filters), handler references through nested objects, joined and associated tables, and two ORMs that were not modelled. `evaluation.md` lists each cause, its fix and the measured effect; tests are in `tests/test_round5_reach.py`. Re-running the tool on fresh clones also found two authentication misreadings (pass-through JWT middleware, a role-name validator), fixed with `test_passthrough_jwt_and_role_value_checks_are_not_auth`.

Still open from this round: Fastify decorated objects and undici base URLs; Sequelize association accessors; next-auth adapters and Prisma `@@map`; GraphQL endpoints; OAuth providers from the ASP.NET authentication builder.

## Round 6 (v0.7.0): second-reader audit and the remaining reach gaps

Fourteen single-reader ground-truth files were re-read by an independent reader with `file:line` citations. Seven were corrected, and the corrections exposed gaps the first reader and the tool shared. All were fixed with tests in `tests/test_round6_reach.py`.

| Finding | Status |
|---|---|
| JPA eager fetch and cascade relations, join tables | fixed |
| TypeORM `eager: true` relations (not applied to query builders) | fixed (`store_relation`) |
| SQLModel / SQLAlchemy cascading deletes | fixed (`store_relation`) |
| Nest middleware and guard classes resolved to the module | fixed |
| passport strategy built in one module, registered in another; guards calling `passport.authenticate` | fixed |
| Sequelize association accessors and `through` tables | fixed |
| Fastify `decorate`d clients, constants and functions; undici base URL; custom rate-limit store | fixed |
| GraphQL (DGS, Spring for GraphQL) as one entry point reaching every resolver | fixed |
| next-auth callbacks, Prisma adapter, providers; Prisma `@@map` | fixed |
| ASP.NET external providers, `IClaimsTransformation`, `app.Map`, raw ADO.NET SQL | fixed |
| `emails`, `aiosmtplib`, `fastapi_mail` as SMTP relays | fixed |

Still open: routes added by plugins and frameworks (Actuator, Swagger UI, GraphiQL, Fastify OAuth and static routes); JavaScript GraphQL servers; unused Prisma models shown as stores.


## Round 7 (v0.8 provided routes)

A code review of the v0.8 change and a second reader working from the pinned library sources checked every provided route.

* Code review, 12 confirmed findings, all fixed: unused-Prisma check dropped models read through an unresolved client; Actuator `*` listed only health, info and metrics, ignored `exclude`, nested YAML, spaced lists, quotes, comments and module subfolders; provided rules matched comments and test files, lost `MapGroup` prefixes and ignored environment conditions; Django admin matched comments and nested includes; the DRF include matched the wrong module by suffix; Fastify static with `serve: false` produced a route; webhook `authn` was given for the test-header helper, swallowed failures and Octokit `verify`.
* Library sources: Actuator in Boot 4.2.0 does not expose `heapdump` or `shutdown` with `*` (access defaults to NONE) and adds `sbom`; DGS `/schema.json` answers every method; ASP.NET `MapHealthChecks` maps every method and here only in Development; `@fastify/swagger-ui` 1.2.0 also serves `uiConfig` and `initOAuth`; `@nestjs/swagger` 4.4.0 serves `/docs-json` and no YAML document. Ground truth updated for these.
* Kept as designed: HEAD twins and the DRF/Django trailing slash (`/api/`, `/admin/login/`) are not separate entries, because the vocabulary ignores trailing slashes and lists one entry per GET route.

## Round 8 (v0.9)

A code review of the v0.9 change confirmed nine issues, each with a repro; all are fixed and covered by tests.

* The unused-model rule dropped stores reached in ways no access fact shows (Mongoose statics and `populate`, Django related managers, SQLAlchemy relationship appends, JPA `persist` and cascades, EF Core `Set<T>()`). A model is now dropped only when its name appears nowhere else in the code; a Prisma model only when no `client.model.operation(` call names it.
* Webhook checks: a Go error that is discarded or only logged, a second `catch` that carries on, and reject words inside log strings no longer count as authentication; the "conditional" flag needs the call to sit inside the `if` on the secret.
* GraphQL: mounts are matched within their own call, `yoga.graphqlEndpoint` resolves, a route the JS detector already lists is not repeated, and the resolver file is taken from the server's own package (Apollo Client `typePolicies` are ignored).
* EF Core: a `Remove` is not a save, and a child that code also accesses directly is not an owned row.
* Action: a new branch or manual run compares with the previous commit, a branch name works as `base-ref`, fork pull requests skip the comment, a failed comment is a warning, stale worktrees are pruned, the artifact name is an input.

## Round 9 (v0.10): ground-truth leftovers

Reviewed in Round 10. Found by comparing the tool with the ground truth sample by sample.

| # | Finding | Fix |
|---|---|---|
| 1 | A Go query chain split over lines after a trailing dot was not seen as one GORM call | Continuation lines are joined without a space after a dot |
| 2 | `Preload("Comments.User")` reached only the first relation | The dotted path is walked through the related models |
| 3 | Mail sent from Go was not an outbound call | `smtp.SendMail` and `DialAndSend` are an SMTP relay |
| 4 | An echo JWT Skipper with `c.Path() != "/x"` made that path's guard conditional | The excepted paths keep the guard |
| 5 | A knex query held in a variable and extended later lost its joins | Query variables are followed; only the joins are added |
| 6 | Django signal receivers were not connected to the save that fires them | A write of the sender carries the receiver's store accesses |
| 7 | `serializer.save()` did not reach the serializer's `create`/`update` | A call edge from the view to those methods |
| 8 | `objects.create_user()` was a read | `create_*` manager methods are writes |
| 9 | `self.get_queryset()` inherited from a framework base resolved to a sibling subclass | Python `self.` calls resolve to the class or its repository bases only |

## Round 10: review of v0.10

Two independent passes. A code review reproduced each finding with a fixture on the old and new tree. A second reader checked the new framework facts against the libraries' sources (FastAPI 0.166, Flask 3.1, Go 1.25, gin-contrib/pprof 1.5, chi 5.5, springdoc 2.8, Spring Boot 3.5, the Twilio, Slack, Shopify, svix and Octokit SDKs). The second reader confirmed both ground-truth edits (FastAPI docs routes, Flask static route). Fixtures are in `tests/fixtures10`, tests in `tests/test_round10_review.py`.

| # | Finding | Fix |
|---|---|---|
| 1 | A write through a knex query variable (`q.del()`) was dropped | Only read-only extensions are folded; a write keeps the variable's table |
| 2 | A Skipper path exception applied to every skipped method; `:param` paths never matched | Exceptions are per method; parameter names are ignored when comparing |
| 3 | Any `.verify(`, `.validate(` or `.is_valid(` in a file importing an SDK counted as a signature check | The call must be on a value the SDK's constructor built, or on a name imported from the SDK |
| 4 | The "signature nearby" test for hand-written HMAC was satisfied by the comparison call itself | The call and the HMAC constructor no longer count; CSRF and password comparisons are not webhook checks |
| 5 | `if valid {..} else {..}` took any later `else` and any later `return` as a rejection | Only the `else` of that `if` counts |
| 6 | Signal kinds were matched against the whole call chain | Delete signals follow `delete()` including queryset deletes; save signals follow `save`/`create`, not `update` or bulk calls |
| 7 | `async def` receivers and signatures over several lines were mis-spanned | The receiver body is located from the end of its signature |
| 8 | `serializer.save()` used the view's `serializer_class` whatever the variable held | The class the variable was built from; `create` or `update` by whether an instance was passed |
| 9 | Flask static: nested call arguments, several apps in a file, computed folders, blueprints | Balanced argument parsing; computed values are left out; blueprint static folders with their own prefix |
| 10 | Go pprof: repo-wide default-mux test, `http.Server` without a Handler, gin prefix argument, chi Profiler inside `Route` | Per program; a missing Handler is the default mux; prefix and enclosing routes are read; pprof and expvar are GET |
| 11 | Documented verifier idioms were not seen as enforced (destructured `valid`, `!(await verify())`, `valid = ...; if valid: else: abort`, conditional expressions) | Recognised; Shopify `validate` is an object with `.valid`, Octokit `verify` needs `await` |
| 12 | GraphQL reach included resolver-looking files the server never imports | Only files the server file imports |
| 13 | FastAPI: a constant defined in two files was guessed, sub-applications lost their mount prefix, `**kwargs`, the OAuth redirect path | Ambiguous or computed values are left out; mount prefix applied; the redirect is its own argument |
| 14 | springdoc and H2: case-sensitive booleans, commented-out dependencies, build plugins, test-scope H2 | Fixed; the YAML document, `swagger-config` and relocated UI resources added |
| 15 | Two schema classes with one name made the Python detector loop forever (older bug) | First file wins |
| 16 | Node `timingSafeEqual` throws on a length mismatch | A surrounding catch that swallows the error makes it signing only |

Left as is at the time (closed in Round 11): `twilio.webhook()` middleware, the devtools default for the H2 console, a gin group prefix before `pprof.Register`, springdoc group documents, a servlet context path before springdoc and H2 routes. FastAPI docs routes also answer HEAD; HEAD twins are not listed by convention.

## Round 11: the open points of Round 10, and the hold-out applications

The five points Round 10 left open are closed: `twilio.webhook()` is authentication unless `validate: false`; the H2 console that spring-boot-devtools enables is reported as a conditional route; a gin group prefix in front of `pprof.Register` is applied; springdoc group documents are listed; `server.servlet.context-path` prefixes springdoc, H2 and application routes.

Five applications the tool had never seen were then scored against ground truth written beforehand by independent readers (`evaluation/holdout/`). What that found:

| # | Finding | Fix |
|---|---|---|
| 1 | A route prefix from a settings field, a config object or an MVC convention was dropped, so every route of the application was wrong | Each form is resolved to its literal |
| 2 | `Depends(factory())` stopped at the factory | The functions the factory returns are reached; `required=False` variants are optional |
| 3 | SQL in named query files (aiosql, PugSQL) and in Go variables was not seen | Read, with the table of each statement |
| 4 | MediatR requests named `Query` or `Command` in several feature classes all went to every handler | The qualifier at the call, then the caller's namespace, pick one |
| 5 | Two controller methods with one name: both routes used the first | The overload declared at the route's line |
| 6 | A `DbSet<T>` parameter of an extension method was taken for a table and its class for a context | Only member declarations count |
| 7 | "Eager" EF Core relations were inferred from any `Include` of a same-named property anywhere in the repository | Each `Include` chain is read where it is written |
| 8 | A Go type with the same method names as an interface it holds in a field was taken for its implementation | The holder's own type is left out when another candidate exists |
| 9 | A nested-block variable with the receiver's name hid the receiver in closures | The receiver keeps its type |
| 10 | A count query pulled in eagerly fetched relations | Count and existence queries fetch nothing else |
| 11 | Lazy JPA relations were never read | Read at the getter call on a variable declared as the entity |

Still open: routes of third-party UIs mounted in Express, and DI lookups by string key (both in bulletproof-nodejs).

## Round 12: review of v0.11

Five reviewers, one per area, each paired with a skeptical verifier who replayed every finding on its fixture. 42 findings, all 42 confirmed; 32 were new in v0.11, 10 older. Each is fixed, and each fixture is a test in `tests/test_round13_*.py` (fixtures in `tests/fixtures13/`). A second verifier then wrote its own variants of each fix (other spellings, near misses that must not trigger); the 10 variants that exposed a problem were fixed and are tests too.

| Area | Finding | Fix |
|---|---|---|
| C# | The MVC route-prefix convention was applied to every route of the service | Only attribute-routed controllers that are not absolute get it |
| C# | A configuration key (`GetValue<string>("RoutePrefix")`) was taken as the prefix | Only a literal, `new RouteAttribute("...")` or a `?? "literal"` default |
| C# | Swagger after a closed `if (IsDevelopment)` block was marked dev-only, and the second statement inside one was not | The block structure decides |
| C# | Ardalis.Specification `Query.Include` chains and expression-bodied navigations were lost | Both read again |
| C# | A convention that filters controllers applied to all; `UseCentralRoutePrefix` was missed | Filtering conventions are skipped; the extension's call sites give the prefix |
| C# | Query extension methods matched by name across entities; a chain split after the set lost its root table | Matched by element type; split chains joined, with the receiver checked to be a context |
| C# | Nested MediatR requests ignored the caller's class; the enclosing-class map was quadratic | Caller's class first; map built per file |
| Diff action | A new unauthenticated route got no question without deployment files | Asked unless known internal |
| Diff action | Questions in one rank were ordered by ID, cutting severe weaknesses | Ordered by rank, category, then name |
| Diff action | "Now public" fired for every route when descriptors first appeared; encryption compared with a value the IR never uses; duplicate and overflow questions; a boundary question per handler for the app's own database; "no validation" for pydantic bodies | Each fixed |
| Diff action | The docs said a shallow checkout fails | Corrected: the action fetches the base itself |
| Go/Java | `@PreAuthorize` with nested calls in SpEL was dropped | Balanced-parenthesis scan |
| Go/Java | A Go dial address resolved through an unrelated function with a same-named parameter | Only the enclosing function and its callers |
| Go/Java | `twilio.webhook` counted as authentication when `validate: false` was on another line | The whole call is read |
| Go/Java | A Java gRPC address from `getenv().getOrDefault(..., "localhost")` was dropped | The variable's own assignment is resolved first |
| Go/Java | Lazy-load reads on objects that never came from the database; context path for one Spring app only, and on a separate management port; an H2 console for WebFlux | Each fixed |
| JavaScript | A localhost default replaced the env var, and the call was dropped | The env var is kept, unless every value the deployment files give it is loopback too |
| JavaScript | An HTTP helper's callers in other files were ignored | Importing files are searched |
| JavaScript | A sub-app passed to a function typed `Application` became a root router and lost its auth | Root only when not mounted |
| JavaScript | `app.use(prefix, factory())` mounted the factory's whole file; middleware factories became routers; `authRoutes()` was never mounted | The called function's own body decides |
| JavaScript | DI model aliases always meant MongoDB | The defining file's ODM decides |
| Python | aiosql/PugSQL query names matched across the repository; PugSQL names and subdirectory namespaces were missed | Matched per loader; both forms read |
| Python | `save()` on a model wrote every model sharing a mixin | A shared base stays unresolved |
| Python | FastAPI `Annotated[Repo, Depends()]` parameters were not resolved | Resolved |
| Python | `FROM` inside SQL functions was read as a table | Skipped |

## Round 13: the second hold-out round

Five more applications the tool had not seen, scored at the frozen v0.11.0 commit against ground truth that two independent readers wrote beforehand (`evaluation/holdout2/`). First contact: entry points 0.47/0.11, edges 0.14/0.00 (precision/recall). One diagnostic agent per application traced every miss to a cause in the tool: 39 causes, 33 of them general. The general ones were fixed, largest first, each with a fixture and a near miss that must not trigger, and checked by an independent verifier:

| # | Cause | Items | Fix |
|---|---|---|---|
| 1 | The Django admin was two coarse routes | 1199 | The URL set `AdminSite.get_urls()` and `ModelAdmin.get_urls()` build at the pinned Django version, with the tables each view uses |
| 2 | Spring controllers implementing OpenAPI-generated interfaces (`interfaceOnly`) had no routes | 138 | The build's openapi-generator configuration names the interfaces; their routes come from the OpenAPI document it reads |
| 3 | Django `include()` of an inline list, tuple or list variable lost its prefix | 69 | Mounted as a nested router |
| 4 | Go RabbitMQ and NATS consumers were not modelled | 61 | `CONSUME` entry points with their handlers |
| 5 | koa-swagger-decorator routers were not routers | 18 | Recognised, with the swagger pages |
| 6 | Masterminds/squirrel queries had no table | 16 | Table from `From`/`Insert`/`Update`/`Delete` |
| 7 | ASP.NET Identity was one table | 15 | Identity's default tables |
| 8 | MediatR pre-processors and open behaviours were not on the request path | 9 | Added |
| 9 | Django debug toolbar, static/media and WhiteNoise routes; Celery's default queue and `django-db` results; DB sessions; class-constant URLs; `get_object_or_404`; app labels of models in subpackages; annotated `permission_classes` | 2 to 7 each | Each fixed |
| 10 | Go: a route ending `/status` taken for health; gRPC names with `Service` appended; gRPC interceptors and Fiber metrics not seen | 2 to 4 each | Each fixed |
| 11 | .NET: LINQ chains split after the set; static files and SPA fallback; `ProjectTo` navigations; cascade deletes | 1 to 4 each | Each fixed |
| 12 | Spring: security on a profile-guarded configuration; unresolved EntityManager tables; repository implementations picked wrongly | 1 each | Each fixed |

Not fixed, as specific to one application: a `MapGroup` prefix computed from a type name and handler-first wrapper extensions (dotnet-clean-arch, 70 items, which is why that application still scores low), `dotnet new` template `#if` branches, a Celery task made by an in-house decorator factory, and the go-googletrans client. Judgement calls left as they are: models only tests use are still stores; integrations behind a non-default setting are still drawn.

Two findings of the fixes changed the ground truth of the tuned samples, under conventions now written in `evaluation/ground-truth/README.md`: the Django admin of `django-realworld` is listed as its URL set, and `microservices-demo` lists the gRPC reflection service its shipping service registers. Round 1 of the hold-out shows 3 extra edges on `aspnetcore-realworld`: EF Core cascade deletes, which the round-2 reader listed and the round-1 reader explicitly left out. The hold-out files are left as their readers wrote them.

## Round 14: review of v0.12

Five reviewers, one per area, each finding replayed on its fixture by a skeptical verifier who tried to refute it. 89 findings, all 89 confirmed: 37 important, 52 minor; 47 new in v0.12, 40 older. Each fixture is a test in `tests/test_round14_*.py` (fixtures in `tests/fixtures14/`). A second verifier wrote its own variants of each fix; the variants that exposed a problem were fixed and are tests too.

The most serious class was a security control reported wrongly, and the rule the fixes follow is the same everywhere: when the tool cannot decide whether a control applies (a profile, property or option it cannot resolve, a condition it cannot evaluate), the control is kept and marked conditional, or a gap is reported. It is never dropped and never reported as unconditional.

| Area | Finding | Fix |
|---|---|---|
| Java | `@Profile` / `@ConditionalOnProperty` evaluation dropped real filter chains and method security: placeholder profiles, a library module's own properties, `config/application.yml`, profiles set by Dockerfiles, compose or `-D` arguments | Every configuration the repository shows is considered; a condition is false only when all agree (below) |
| Java | Several `SecurityFilterChain` beans were read as one rule list; conditions on a `@Bean` method were ignored | Each chain has its own scope, order and condition |
| Java | Gradle openapi-generator tasks after the first, and the Kotlin `import` line, were misread; the delegate pattern lost class-level `@PreAuthorize` | Fixed |
| Java | A generic port extended by several repositories resolved to the first; OpenAPI line lookup was quadratic; and seven smaller ones | Fixed |
| Go | gRPC interceptors reported as enforced when commented out, added under an `if`, stream-only for unary services, or exempting methods by `FullMethod` | Each case is read; uncertain ones are conditional |
| Go | An optional token check in a consumer handler counted as authentication | Only a check that rejects counts |
| Go | Consumer queue names traced through unrelated methods and fields; consumers started through an interface, JetStream `Subscribe`/`Consume` and `ConsumeWithContext` lost | Fixed |
| Go | grpc-gateway `Register<X>HandlerServer` became a second service; one squirrel import made analysis quadratic; probes under a path parameter stopped being infrastructure | Fixed |
| C# | Static files served before `UseAuthorization` reported as guarded by the fallback policy; `RequireAuthenticatedUser()` in a named policy taken for the fallback | Middleware order and policy names are read |
| C# | A MediatR behaviour registered in one service applied to every service; open behaviours ignored their generic constraints; `Send(variable)` took a type from another method | Fixed |
| C# | `OnDelete` matched by navigation name only; model-wide `DeleteBehavior.Restrict` loops ignored; cascade detection re-read every file per relationship | Fixed, and linear |
| C# | Typed `IQueryable<Dto>` locals invented stores; and twelve smaller ones (Identity tables, conventions, ProjectTo counts) | Fixed |
| JavaScript | A typed `app` parameter given a sub-app made the root app's routes inherit the sub-app's authentication | Decided per function and per caller |
| JavaScript | koa-jwt `unless` matched against the route template; twilio `validate` from config, spread or a variable reported as enforced | Paths matched as the library does; unresolved values are conditional |
| JavaScript | koa-swagger-decorator `map`/`mapDir` routes, router factories with arguments, and Express sub-app mount paths were lost | Read |
| JavaScript | `.env.example` and dev compose files decided a service address; env lookups were variables × files | Only deployment files count; read once |
| Diff action | Per-route questions flooded the list and cut the severe ones; a shallow checkout with no base reported everything as new | Grouped; the action fetches the parent or says there is no base |
| Python | Re-registering the auth `User` admin dropped its routes; a custom `AdminSite` was one bare route with no staff control | Registrations are read in order and per site |
| Python | aiosql loaders with the same name in different packages lost every table; and sixteen smaller ones (Celery routing by bare name, `ignore_result`, version gating, managers in `get_object_or_404`) | Fixed |

Two were fixed only in part: an H2 console is not invented for a pure WebFlux application (Spring does not serve one there), and a mixin `save()` whose model cannot be resolved stays unresolved rather than guessed.

### Java: one rule for conditionally registered Spring beans

A `@Profile` / `@ConditionalOnProperty` condition is evaluated against every configuration the repository shows the
application may run under: `application.*` at the classpath root and in `config/`, the `application-{profile}` files,
the profiles and properties the deployment files hand to the JVM (Dockerfile `ENV`, `-D` / `--` arguments, compose and
Kubernetes `environment`, relaxed binding of `UPPER_SNAKE` names), and, for a bean in a library module, the
configuration of the Spring Boot application modules that load it. A condition is false only when every one of those
configurations makes it false; a placeholder profile (`${SPRING_PROFILES_ACTIVE}`, a Maven `@token@`), a property no
file sets, a profile named through an unresolved constant or configurations that disagree make it undecided. The same
verdict is applied to every kind of bean: a false filter chain (per `SecurityFilterChain` @Bean method, each with its
own `securityMatcher` scope and `@Order`) or interface implementation is left out; an undecided one is kept and its
controls are marked conditional; a controller whose condition is false or undecided keeps its routes, marked
conditional, because over-reporting a route is the safe direction.

The configurations also include profile groups (`spring.profiles.group.<name>`, expanded as Spring Boot does) and the
profiles the main sources add in code (`setAdditionalProfiles`, `SpringApplicationBuilder.profiles`,
`addActiveProfile`, `System.setProperty("spring.profiles.active", ..)`), which are added as further configurations,
since such a call may not run on every start. A library module's own `application.*` file is shadowed by the
application's classpath resource of the same name; a file only the library has makes both configurations count.
Method-security annotations whose `@Enable*MethodSecurity` sits only on a conditionally registered configuration are
conditional controls. Filter chains are ordered across the whole repository: by `@Order`, and by declaration within
one file. Chains in different files with the same order have no order the sources fix, so neither takes routes away
from the other, and a chain whose scope overlaps such a chain is conditional.

## Round 15: the third hold-out round

Five more applications the tool had not seen (Flask with SQLAlchemy and Flask-JWT-Extended, a NestJS boilerplate, a Go net/http application, a JHipster Spring Boot application, and an ASP.NET Core repository with three FastEndpoints applications), named in a commit before any scoring, with ground truth from two independent readers, scored at the frozen v0.12.0 commit (`evaluation/holdout3/`). First contact: entry points 0.69/0.49, edges 0.67/0.07. Better than the first two rounds on routes and authentication, as poor on edges.

One diagnostic agent per application traced every miss and extra to a cause: 71 causes, none left unexplained. 52 general causes were fixed, largest first, each with a fixture and a near miss as tests, and checked by an independent verifier:

| # | Cause | Items | Fix |
|---|---|---|---|
| 1 | A NestJS global prefix read from `ConfigService` was dropped | 220 | `ConfigService.get` resolved through `registerAs` factories and env defaults; `exclude` honoured |
| 2 | Table reads made while a bearer token is authenticated (a `JwtDecoder` bean loading the user) were not on the routes | 81 | The application's `JwtDecoder`, `UserDetailsService` and similar beans run for every authenticated route of the chain that uses them |
| 3 | A Go import of the module's root package was treated as external, so calls through its interfaces dead-ended | 67 | Resolved inside the module |
| 4 | FastEndpoints endpoints were not recognised | 53 | Endpoint classes found through their bases; routes from the `Configure()` verb calls, with route constants resolved |
| 5 | YAML block lists were dropped by the properties reader, so the exposed Actuator endpoints were missed | 51 | Read |
| 6 | Both persistence implementations were described when configuration selects one | 35 | Configuration-selected modules are evaluated; undecidable choices keep both, with a gap |
| 7 | Marshmallow response schemas were not followed into the relationships and properties they read | 27 | `@marshal_with` and `Schema.dump` follow each dumped field |
| 8 | A package-level function variable reassigned by another package, Actuator selector sub-paths, a single EF Core engine for a repository of several applications | 16 to 21 each | Each fixed |
| 9 | Flask-JWT-Extended user loaders, SQLAlchemy association tables, relationship navigation on locals, `@Scheduled` and `go` ticker loops as tasks, multer upload directories, Spring `config/` files, multi-line SQL and repository calls, and more | 1 to 12 each | Each fixed |
| 10 | A session-loading middleware was classified by its name as blocking authentication | 1 | Only a middleware that rejects counts |

Not fixed: label forms where the tool and the readers write the same thing differently (`ANY` against `GET` for a route with no method restriction, `mssql:` against `sqlserver:`, `/*` against `/**`), judgement calls (a framework's own bookkeeping table, Flask's default static route, ORM unit-of-work side effects of a delete), ground-truth and scoring limits (authentication and edges on infrastructure routes are not scored), and three causes specific to one application. Two general causes stay partly open because the two rounds' readers disagree: Scalar's asset routes (listed in round 3, folded into one route in round 2) and Actuator's `health/**` (written `/health/*` in round 2); emitting either form lowers the other round.

The fixes changed four tuned samples, each checked against its source before its ground truth was revised under a convention now written in `evaluation/ground-truth/README.md`: `spring-petclinic` exposes every Actuator endpoint, so the `@Selector` routes exist; `flask-microblog` has a `followers` association table; `spring-boot-realworld` has Flyway's history table; `go-base-chi` runs an hourly ticker that purges expired tokens, a background task. One regression the fixes caused was found the same way and fixed: the Go statement joiner, changed to follow multi-line SQL, glued a `var (` block and lines after a trailing `// comment` into one statement, which cost `go-base-chi` an edge.

## Round 16: saying where reach is incomplete

Three hold-out rounds showed the same pattern: routes and authentication on an unseen application improve with each round's fixes, edges do not (first-contact edge recall 0.12, 0.00, 0.07), because each application reaches its data through a mechanism of its own. Fixing those one application at a time does not carry over, and each fix round introduced new defects (47 of the 89 findings of the v0.12 review were new in v0.12). For a threat model a missed edge is dangerous when nothing says it may be missing. So instead of another framework, this round adds a pass that marks the entry points whose path the tool could not follow, and a measure of how many missed edges it marks (`scripts/gap_coverage.py`).

The first version flagged 42% of the complete entry points of the tuned samples. The noise came from library calls and data classes: constructors of in-repository models, a library object a module exports (`db.session.commit()`), fields of library types, Go's builtin `error`, Lombok getters, request and response objects, generated protobuf modules, type-only database imports. Narrowing the signs to the ones that point into the application's own code (an interface it declares and nothing implements, a name an in-repository module does not define, a call that resolves only to mocks, database code with no recognised access) brought false alarms to 8% while 40% of the missed edges stay covered. A regression the pass itself had (a request's `r.URL.Query()` counted as a database call) was caught by its near-miss test.

## Round 17: saying where routes may be missing

Round 4 showed that a route the tool does not find carries no reach flag: one application's routes went unrecognised and nothing said so. The model now marks three signs of missing or mis-pathed routes, and `scripts/route_coverage.py` measures them at each round's first contact. The first version reused the tool's own "router not mounted" gap; it marked 37 correct routes for 4 real catches, and only its precise form stayed (a mount with a prefix points at the file, but the router there could not be connected, and the paths lack the prefix). A prefix the tool did resolve (a loop over mounts it read, a settings field) is no sign. Over the four rounds the signs cover 26% of the missed routes, 45% leaving out a library-provided Django admin with no route code to point at.

