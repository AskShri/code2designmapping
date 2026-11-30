# Evaluation on 23 sample applications

**Date:** 2026-11-30
**Tool:** code2design 0.6.0 (IR 0.3)
**Reproduce:** `python3 scripts/evaluate.py evaluation/samples.json && python3 scripts/write_evaluation_doc.py`
(the sample repositories are public GitHub repositories, shallow-cloned at the paths in `evaluation/samples.json`; each sample's `report.md` records the commit analyzed).

## What is checked

Each sample is analyzed twice, in separate processes with different `PYTHONHASHSEED` values, and:

| Check | Meaning |
|---|---|
| Deterministic | Every output file (IR, OTM, SARIF, diagrams, tables, report, lint) is byte-identical across the two processes. |
| Schema | `model.ir.json` validates against `schema/dfd-ir.schema.json` (JSON Schema 2020-12). |
| OTM | `model.otm.json` validates against the official Open Threat Model 0.2.0 schema. |
| SARIF | `findings.sarif` is SARIF 2.1.0 with a rule and a location for every result. |
| Lint errors | Structural rules: unevidenced elements, dangling references of any kind, store-to-store or entity-to-entity flows, level-order violations, inferred elements without confidence. |
| Diagrams | Every generated Mermaid diagram (L0, L1, one L2 per L1 process, one sequence diagram per entry point) parses and renders in headless Chromium. |
| Expectations | Named elements expected from reading each repository (entities, stores, controls, a minimum entry-point count). |
| Ground truth | For 10 samples, hand-written lists of entry points, infrastructure endpoints, authenticated entry points, stores, external entities and route-to-target reachability edges (`evaluation/ground-truth/`), scored for precision and recall. |

The samples cover Express (JavaScript and TypeScript, Prisma, mongoose), NestJS with TypeORM, Flask with Flask-SQLAlchemy, FastAPI with SQLModel, Django, Spring MVC with Spring Data JPA, Gin with GORM, ASP.NET Core (MVC, Razor Pages, minimal APIs, EF Core), a polyglot Stripe sample, Google's Online Boutique microservices (Go, C#, Java, Python, Node, Kubernetes), and the docker/awesome-compose stacks.

## Results

Totals: 23 samples, 382 entry points, 901 flows, 69 external entities, 57 data stores, 222 weaknesses, 434 diagrams rendered with 0 failures, 0 lint errors, 0 expectation misses. Deterministic: 23/23. Schema-valid: 23/23. OTM-valid: 23/23. SARIF-valid: 23/23.

| Sample | Processes | Entities | Stores | Boundaries | Flows | Entry points | Controls | Weaknesses | Assets | Agents | Gaps | Deterministic | Schema | OTM | SARIF | Lint errors | Diagrams | Expectations | Time (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| [orders-service-example](../evaluation/orders-service-example/report.md) | 9 | 2 | 2 | 4 | 10 | 2 | 3 | 0 | 3 | 5 | 5 | yes | ok | ok | ok | 0 | 7 ok / 0 fail | 6/6 | 0.13 |
| [node-express-boilerplate](../evaluation/node-express-boilerplate/report.md) | 32 | 2 | 2 | 4 | 43 | 15 | 11 | 9 | 2 | 5 | 8 | yes | ok | ok | ok | 0 | 21 ok / 0 fail | 6/6 | 0.31 |
| [node-express-realworld](../evaluation/node-express-realworld/report.md) | 31 | 1 | 4 | 1 | 48 | 20 | 4 | 9 | 3 | 3 | 6 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 3/3 | 0.3 |
| [node-express-mongodb](../evaluation/node-express-mongodb/report.md) | 14 | 1 | 1 | 1 | 14 | 8 | 1 | 8 | 0 | 2 | 3 | yes | ok | ok | ok | 0 | 13 ok / 0 fail | 2/2 | 0.19 |
| [hackathon-starter](../evaluation/hackathon-starter/report.md) | 117 | 32 | 3 | 1 | 217 | 101 | 12 | 63 | 26 | 4 | 40 | yes | ok | ok | ok | 0 | 47 ok / 0 fail | 10/10 | 1.13 |
| [stripe-checkout-sample](../evaluation/stripe-checkout-sample/report.md) | 32 | 2 | 0 | 1 | 34 | 23 | 2 | 22 | 2 | 3 | 7 | yes | ok | ok | ok | 0 | 31 ok / 0 fail | 2/2 | 0.18 |
| [microservices-demo](../evaluation/microservices-demo/report.md) | 60 | 9 | 2 | 15 | 67 | 33 | 0 | 19 | 1 | 17 | 12 | yes | ok | ok | ok | 0 | 47 ok / 0 fail | 2/2 | 1.15 |
| [compose-react-express-mongodb](../evaluation/compose-react-express-mongodb/report.md) | 5 | 1 | 1 | 6 | 3 | 2 | 1 | 1 | 0 | 5 | 2 | yes | ok | ok | ok | 0 | 6 ok / 0 fail | 2/2 | 0.13 |
| [compose-react-express-mysql](../evaluation/compose-react-express-mysql/report.md) | 6 | 2 | 1 | 7 | 4 | 2 | 1 | 3 | 1 | 6 | 4 | yes | ok | ok | ok | 0 | 6 ok / 0 fail | 2/2 | 0.16 |
| [compose-nginx-nodejs-redis](../evaluation/compose-nginx-nodejs-redis/report.md) | 3 | 1 | 1 | 3 | 3 | 1 | 0 | 1 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.11 |
| [compose-flask](../evaluation/compose-flask/report.md) | 3 | 1 | 0 | 3 | 1 | 1 | 0 | 1 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 1/1 | 0.13 |
| [compose-flask-redis](../evaluation/compose-flask-redis/report.md) | 3 | 1 | 1 | 2 | 3 | 1 | 0 | 2 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.11 |
| [compose-nginx-flask-mongo](../evaluation/compose-nginx-flask-mongo/report.md) | 4 | 1 | 1 | 4 | 2 | 1 | 0 | 2 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.13 |
| [compose-nginx-flask-mysql](../evaluation/compose-nginx-flask-mysql/report.md) | 4 | 1 | 1 | 6 | 4 | 1 | 0 | 2 | 0 | 4 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.15 |
| [compose-fastapi](../evaluation/compose-fastapi/report.md) | 3 | 1 | 0 | 2 | 1 | 1 | 0 | 1 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 1/1 | 0.14 |
| [compose-django](../evaluation/compose-django/report.md) | 3 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | yes | ok | ok | ok | 0 | 3 ok / 0 fail | 1/1 | 0.16 |
| [compose-nginx-wsgi-flask](../evaluation/compose-nginx-wsgi-flask/report.md) | 6 | 1 | 0 | 3 | 4 | 4 | 0 | 4 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 8 ok / 0 fail | 1/1 | 0.13 |
| [spring-petclinic](../evaluation/spring-petclinic/report.md) | 25 | 1 | 6 | 1 | 41 | 17 | 3 | 20 | 1 | 2 | 9 | yes | ok | ok | ok | 0 | 21 ok / 0 fail | 1/1 | 0.22 |
| [golang-gin-realworld](../evaluation/golang-gin-realworld/report.md) | 28 | 1 | 8 | 1 | 56 | 20 | 1 | 7 | 2 | 3 | 12 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 2/2 | 0.34 |
| [nestjs-realworld](../evaluation/nestjs-realworld/report.md) | 32 | 1 | 5 | 1 | 54 | 21 | 3 | 9 | 2 | 3 | 8 | yes | ok | ok | ok | 0 | 29 ok / 0 fail | 2/2 | 0.27 |
| [fastapi-full-stack](../evaluation/fastapi-full-stack/report.md) | 33 | 2 | 2 | 5 | 73 | 23 | 7 | 9 | 7 | 6 | 5 | yes | ok | ok | ok | 0 | 27 ok / 0 fail | 2/2 | 1.1 |
| [flask-microblog](../evaluation/flask-microblog/report.md) | 40 | 3 | 8 | 1 | 84 | 35 | 4 | 10 | 4 | 4 | 13 | yes | ok | ok | ok | 0 | 40 ok / 0 fail | 2/2 | 0.29 |
| [eshoponweb](../evaluation/eshoponweb/report.md) | 75 | 2 | 8 | 5 | 135 | 50 | 10 | 20 | 9 | 6 | 15 | yes | ok | ok | ok | 0 | 48 ok / 0 fail | 1/1 | 0.52 |

## Precision and recall against ground truth

P / R (predicted/true). Edges are reachability edges: the handler of an entry point reaches a store, an external entity or another service through its own call graph, which is the question a threat model asks ("does this route reach the users table?"). `authenticated` scores the entry points the tool credits with an unconditional authentication or authorization control.

| Sample | Entry points | Infrastructure | Authenticated | Stores | Entities | Reachability edges | Remaining differences |
|---|---|---|---|---|---|---|---|
| orders-service-example | 1.0 / 1.0 (2/2) | n/a | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (5/5) | - |
| node-express-boilerplate | 1.0 / 1.0 (13/13) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (6/6) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (21/21) | - |
| microservices-demo | 1.0 / 1.0 (21/21) | 1.0 / 1.0 (3/3) | n/a | 1.0 / 1.0 (2/2) | 0.83 / 1.0 (6/4) | 1.0 / 1.0 (36/36) | extra entities: Unresolved grpc target |
| compose-react-express-mongodb | 1.0 / 1.0 (2/2) | n/a | n/a | 1.0 / 1.0 (1/1) | n/a | 1.0 / 1.0 (2/2) | - |
| compose-flask-redis | 1.0 / 1.0 (1/1) | n/a | n/a | 1.0 / 1.0 (1/1) | n/a | 1.0 / 1.0 (1/1) | - |
| spring-petclinic | 1.0 / 1.0 (17/17) | n/a | n/a | 1.0 / 1.0 (6/6) | n/a | 1.0 / 1.0 (17/17) | - |
| golang-gin-realworld | 1.0 / 1.0 (19/19) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (12/12) | 1.0 / 1.0 (8/1) | n/a | 1.0 / 1.0 (34/18) | - |
| nestjs-realworld | 1.0 / 1.0 (21/21) | n/a | 1.0 / 1.0 (12/12) | 1.0 / 1.0 (5/5) | n/a | 1.0 / 1.0 (30/30) | - |
| fastapi-full-stack | 1.0 / 1.0 (22/22) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (17/17) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (28/28) | - |
| flask-microblog | 1.0 / 1.0 (35/35) | n/a | 1.0 / 1.0 (25/25) | 0.88 / 1.0 (8/7) | 1.0 / 1.0 (2/2) | n/a | extra stores: postgres:* |

### Before and after

Recall per collection for the v0.4 code (commit `24d7ae3`, run from git on the same clones and scored by the same scorer; `evaluation/v0.4-baseline-scores.json`) against v0.5.

| Sample | Entry points | Authenticated | Stores | Reachability edges |
|---|---|---|---|---|
| orders-service-example | 1.0 | 1.0 | 1.0 | 1.0 |
| node-express-boilerplate | 1.0 | 1.0 | 1.0 | 1.0 |
| microservices-demo | 1.0 | n/a | 1.0 | 1.0 |
| compose-react-express-mongodb | 1.0 | n/a | 1.0 | 1.0 |
| compose-flask-redis | 1.0 | n/a | 1.0 | 1.0 |
| spring-petclinic | 0.94 -> 1.0 | n/a | 0.67 -> 1.0 | 0.0 -> 1.0 |
| golang-gin-realworld | 0.0 -> 1.0 | 0.0 -> 1.0 | 0.0 -> 1.0 | 0.0 -> 1.0 |
| nestjs-realworld | 0.0 -> 1.0 | 0.0 -> 1.0 | 0.0 -> 1.0 | 0.0 -> 1.0 |
| fastapi-full-stack | 0.0 -> 1.0 | 0.0 -> 1.0 | 0.0 -> 1.0 | 0.0 -> 1.0 |
| flask-microblog | 0.29 -> 1.0 | 0.4 -> 1.0 | 0.86 -> 1.0 | n/a |

Per-sample outputs are committed under `evaluation/<sample>/` (model, OTM, SARIF, report, STRIDE table, traceability matrix, L0/L1/L2 diagrams and the first five sequence diagrams by priority).

### The remaining differences

* **microservices-demo, extra entity "Unresolved grpc target".** The product catalog service dials its tracing collector through a helper that receives the address as a parameter (`mustConnGRPC(ctx, &conn, addr)`), and the Java ad service ships a standalone client. Both are real outbound connections whose target is not knowable from the call site, so the tool reports them as unresolved targets with a gap rather than guessing. The ground truth lists only the application's own services.
* **flask-microblog, extra store "Postgres (table unresolved)".** `PaginatedAPIMixin.to_collection_dict` runs `db.paginate(query)` on a query passed in by its callers. The access is real; its table depends on the caller, which the tool does not trace across call boundaries. It is shown as a separate store with a gap.

## What changed in v0.6

v0.6 aligns the threat-model outputs with the Black Duck (formerly Synopsys/Cigital) threat modeling approach where it fits a code-derived model (`threat-modeling-alignment.md`), and fixes the findings of a fourth review round (`review-findings.md`, Round 4).

| Area | v0.5 | v0.6 |
|---|---|---|
| Traceability matrix | Paths in any direction | Paths follow flow direction from each threat agent to each asset; stores are terminal; a third party enters on the response side |
| Control status | Present or missing | MISSING, WEAK (only with evidence), UNVERIFIED, PRESENT, INSIDE HOLDER; stable row IDs and path fingerprints |
| Matrix formats | Markdown | Markdown, JSON and CSV with Black Duck's core columns; attack, impact and likelihood left for the analyst |
| Analyst input | Element overrides | Also `add_control`, `assess` (marked stale when the path changes) and `mark_out_of_scope` |
| Diagrams | L0/L1/L2 and sequences | Also a threat-model diagram with T#/A#/C#/Z# keys, nested zones and an Internet zone |
| Pull requests | Design delta | Also revisit triggers and `diff --fail-on-revisit` |
| IR | 0.2 | 0.3, closed schema; 0.2 still readable |

Ground-truth scores are unchanged from v0.5. Element IDs changed once, because they are now content-addressed without line numbers or display names.

## What changed in v0.5, and why

The six samples added in this round (Spring PetClinic, Gin RealWorld, NestJS RealWorld, the FastAPI full-stack template, Flask Microblog, eShopOnWeb) and an independent review of v0.4 (40 findings, `review-findings.md`) showed that framework-specific patches were not converging. v0.5 restructured the pipeline instead:

| Area | Before | v0.5 |
|---|---|---|
| Detector output | Ad hoc dictionaries per detector | 19 registered fact kinds with required fields, validated on every `add` (`facts.md`) |
| Routes and controls | Per-framework prefix and control logic in synthesis | One routing model: routers, mounts, global prefixes; controls scoped to route, router (ordered, path-scoped), service (with Nest `forRoutes` selection) or handler |
| Call graph | Name-based, JavaScript and Python | Class-aware for six languages: typed fields, DI constructors, generics, interface implementations, re-exports, Go import paths, extra edges for `Depends` and `@ModelAttribute` |
| Stores | Driver-level (`Postgres`) | Table-level through ORMs: SQLAlchemy, SQLModel, Django, mongoose, Prisma, TypeORM, Spring Data, GORM, EF Core; engine from code, configuration or manifest drivers; `candidate_engines` when a profile selects it |
| Handlers | One process per entry point | One process per handler function, so multi-method routes share it and cannot leak reach into each other |
| Weaknesses | Kind and name | Kind, CWE, severity and STRIDE; identity without line numbers; exported as OTM threats and SARIF results |
| Traceability matrix | Shortest path, any control counted | Path with the fewest blocking controls; authentication-only paths flagged for authorization review; conditional controls not counted |
| Determinism check | Same process twice | Separate processes with different hash seeds; elapsed time removed from the report; model name independent of the checkout directory |

The "Before and after" table above shows the effect: the samples v0.4 already handled keep their scores (microservices-demo edge precision rises from 0.95 to 1.0), and the five new ground-truth samples, on which v0.4 found few or none of the routes, now score 1.0 recall on entry points, authentication, stores and edges.

## Known limitations

* **Per-call-site table resolution.** A query built in one function and executed in another (a pagination helper, a repository base class with a generic `T`) is attributed to an unresolved table.
* **Same-named tables in different services merge.** Store identity is technology plus table name. Services that share a database are modelled correctly; separate databases that both have a `users` table become one store.
* **gRPC service scope.** A gRPC service implemented by a class is scoped to that class; one registered from a Go package starts from that package's receiver methods; Node and Python servers are scoped to the registering file.
* **Conditional middleware** is shown and flagged but its condition is not evaluated; it does not count as blocking in the matrix.
* **Unanalyzed languages.** Ruby, PHP, Kotlin and Rust files are listed as gaps.
* **Ground truth is small and single-author.** Ten samples, written by reading the code; the microservices edges cover the services whose code is analyzable.
