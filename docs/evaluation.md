# Evaluation on 32 sample applications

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
| Ground truth | For 19 samples, hand-written lists of entry points, infrastructure endpoints, authenticated entry points, stores, external entities and route-to-target reachability edges (`evaluation/ground-truth/`), scored for precision and recall. |

The samples cover Express (JavaScript and TypeScript, Prisma, mongoose), NestJS with TypeORM, Flask with Flask-SQLAlchemy, FastAPI with SQLModel, Django, Spring MVC with Spring Data JPA, Gin with GORM, ASP.NET Core (MVC, Razor Pages, minimal APIs, EF Core), a polyglot Stripe sample, Google's Online Boutique microservices (Go, C#, Java, Python, Node, Kubernetes), and the docker/awesome-compose stacks.

## Results

Totals: 32 samples, 514 entry points, 1220 flows, 84 external entities, 94 data stores, 276 weaknesses, 620 diagrams rendered with 0 failures, 0 lint errors, 0 expectation misses. Deterministic: 32/32. Schema-valid: 32/32. OTM-valid: 32/32. SARIF-valid: 32/32.

| Sample | Processes | Entities | Stores | Boundaries | Flows | Entry points | Controls | Weaknesses | Assets | Agents | Gaps | Deterministic | Schema | OTM | SARIF | Lint errors | Diagrams | Expectations | Time (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| [orders-service-example](../evaluation/orders-service-example/report.md) | 9 | 2 | 2 | 4 | 10 | 2 | 3 | 0 | 3 | 5 | 5 | yes | ok | ok | ok | 0 | 7 ok / 0 fail | 6/6 | 0.14 |
| [node-express-boilerplate](../evaluation/node-express-boilerplate/report.md) | 32 | 2 | 2 | 4 | 43 | 15 | 11 | 9 | 2 | 5 | 8 | yes | ok | ok | ok | 0 | 21 ok / 0 fail | 6/6 | 0.27 |
| [node-express-realworld](../evaluation/node-express-realworld/report.md) | 31 | 1 | 4 | 1 | 48 | 20 | 4 | 9 | 3 | 3 | 6 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 3/3 | 0.2 |
| [node-express-mongodb](../evaluation/node-express-mongodb/report.md) | 14 | 1 | 1 | 1 | 14 | 8 | 1 | 8 | 0 | 2 | 3 | yes | ok | ok | ok | 0 | 13 ok / 0 fail | 2/2 | 0.12 |
| [hackathon-starter](../evaluation/hackathon-starter/report.md) | 117 | 32 | 3 | 1 | 217 | 101 | 12 | 63 | 26 | 4 | 40 | yes | ok | ok | ok | 0 | 47 ok / 0 fail | 10/10 | 1.07 |
| [stripe-checkout-sample](../evaluation/stripe-checkout-sample/report.md) | 32 | 2 | 0 | 1 | 34 | 23 | 2 | 22 | 2 | 3 | 7 | yes | ok | ok | ok | 0 | 31 ok / 0 fail | 2/2 | 0.2 |
| [microservices-demo](../evaluation/microservices-demo/report.md) | 60 | 9 | 2 | 15 | 67 | 33 | 0 | 19 | 1 | 17 | 12 | yes | ok | ok | ok | 0 | 47 ok / 0 fail | 2/2 | 0.96 |
| [compose-react-express-mongodb](../evaluation/compose-react-express-mongodb/report.md) | 5 | 1 | 1 | 6 | 3 | 2 | 1 | 1 | 0 | 5 | 2 | yes | ok | ok | ok | 0 | 6 ok / 0 fail | 2/2 | 0.14 |
| [compose-react-express-mysql](../evaluation/compose-react-express-mysql/report.md) | 6 | 2 | 1 | 7 | 4 | 2 | 1 | 3 | 1 | 6 | 4 | yes | ok | ok | ok | 0 | 6 ok / 0 fail | 2/2 | 0.13 |
| [compose-nginx-nodejs-redis](../evaluation/compose-nginx-nodejs-redis/report.md) | 3 | 1 | 1 | 3 | 3 | 1 | 0 | 1 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.13 |
| [compose-flask](../evaluation/compose-flask/report.md) | 3 | 1 | 0 | 3 | 1 | 1 | 0 | 1 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 1/1 | 0.11 |
| [compose-flask-redis](../evaluation/compose-flask-redis/report.md) | 3 | 1 | 1 | 2 | 3 | 1 | 0 | 2 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.16 |
| [compose-nginx-flask-mongo](../evaluation/compose-nginx-flask-mongo/report.md) | 4 | 1 | 1 | 4 | 2 | 1 | 0 | 2 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.12 |
| [compose-nginx-flask-mysql](../evaluation/compose-nginx-flask-mysql/report.md) | 4 | 1 | 1 | 6 | 4 | 1 | 0 | 2 | 0 | 4 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.12 |
| [compose-fastapi](../evaluation/compose-fastapi/report.md) | 3 | 1 | 0 | 2 | 1 | 1 | 0 | 1 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 1/1 | 0.1 |
| [compose-django](../evaluation/compose-django/report.md) | 3 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | yes | ok | ok | ok | 0 | 3 ok / 0 fail | 1/1 | 0.13 |
| [compose-nginx-wsgi-flask](../evaluation/compose-nginx-wsgi-flask/report.md) | 6 | 1 | 0 | 3 | 4 | 4 | 0 | 4 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 8 ok / 0 fail | 1/1 | 0.11 |
| [spring-petclinic](../evaluation/spring-petclinic/report.md) | 25 | 1 | 6 | 1 | 41 | 17 | 3 | 20 | 1 | 2 | 9 | yes | ok | ok | ok | 0 | 21 ok / 0 fail | 1/1 | 0.22 |
| [golang-gin-realworld](../evaluation/golang-gin-realworld/report.md) | 28 | 1 | 8 | 1 | 56 | 20 | 1 | 7 | 2 | 3 | 12 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 2/2 | 0.35 |
| [nestjs-realworld](../evaluation/nestjs-realworld/report.md) | 32 | 1 | 5 | 1 | 54 | 21 | 3 | 9 | 2 | 3 | 8 | yes | ok | ok | ok | 0 | 29 ok / 0 fail | 2/2 | 0.21 |
| [fastapi-full-stack](../evaluation/fastapi-full-stack/report.md) | 33 | 2 | 2 | 5 | 73 | 23 | 7 | 9 | 7 | 6 | 5 | yes | ok | ok | ok | 0 | 27 ok / 0 fail | 2/2 | 0.76 |
| [flask-microblog](../evaluation/flask-microblog/report.md) | 40 | 3 | 8 | 1 | 84 | 35 | 4 | 10 | 4 | 4 | 13 | yes | ok | ok | ok | 0 | 40 ok / 0 fail | 2/2 | 0.32 |
| [eshoponweb](../evaluation/eshoponweb/report.md) | 75 | 2 | 8 | 5 | 135 | 50 | 10 | 20 | 9 | 6 | 15 | yes | ok | ok | ok | 0 | 48 ok / 0 fail | 1/1 | 0.52 |
| [django-realworld](../evaluation/django-realworld/report.md) | 26 | 1 | 5 | 1 | 32 | 19 | 4 | 8 | 1 | 3 | 9 | yes | ok | ok | ok | 0 | 23 ok / 0 fail | 1/1 | 0.21 |
| [koa-knex-realworld](../evaluation/koa-knex-realworld/report.md) | 30 | 1 | 7 | 1 | 52 | 19 | 6 | 1 | 0 | 3 | 17 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 1/1 | 0.22 |
| [spring-boot-realworld](../evaluation/spring-boot-realworld/report.md) | 31 | 1 | 8 | 1 | 76 | 19 | 7 | 7 | 1 | 3 | 23 | yes | ok | ok | ok | 0 | 23 ok / 0 fail | 1/1 | 0.34 |
| [nextjs-taxonomy](../evaluation/nextjs-taxonomy/report.md) | 34 | 5 | 5 | 1 | 35 | 9 | 4 | 4 | 9 | 4 | 16 | yes | ok | ok | ok | 0 | 21 ok / 0 fail | 1/1 | 0.49 |
| [golang-echo-realworld](../evaluation/golang-echo-realworld/report.md) | 33 | 1 | 6 | 1 | 55 | 20 | 3 | 15 | 2 | 3 | 10 | yes | ok | ok | ok | 0 | 26 ok / 0 fail | 1/1 | 0.3 |
| [go-base-chi](../evaluation/go-base-chi/report.md) | 27 | 1 | 1 | 3 | 20 | 19 | 3 | 4 | 1 | 3 | 2 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 1/1 | 0.27 |
| [node-jwt-auth-sequelize](../evaluation/node-jwt-auth-sequelize/report.md) | 17 | 1 | 2 | 1 | 13 | 7 | 5 | 5 | 4 | 3 | 5 | yes | ok | ok | ok | 0 | 13 ok / 0 fail | 1/1 | 0.16 |
| [aspnet-todoapi](../evaluation/aspnet-todoapi/report.md) | 20 | 2 | 2 | 1 | 24 | 11 | 2 | 6 | 4 | 4 | 6 | yes | ok | ok | ok | 0 | 16 ok / 0 fail | 1/1 | 0.2 |
| [fastify-example](../evaluation/fastify-example/report.md) | 19 | 2 | 1 | 2 | 12 | 9 | 3 | 4 | 1 | 5 | 8 | yes | ok | ok | ok | 0 | 14 ok / 0 fail | 1/1 | 0.2 |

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
| django-realworld | 1.0 / 0.86 (19/22) | n/a / 0.0 (0/1) | 1.0 / 0.92 (12/13) | 1.0 / 1.0 (5/5) | n/a | 0.92 / 0.21 (13/58) | missed entry_points: ANY /admin; missed entry_points: ANY /admin/login; missed entry_points: GET /api; missed infrastructure: OPTIONS *; missed authenticated: ANY /admin; missed edges: ('ANY /admin', 'sqlite:authentication_user'); missed edges: ('ANY /admin/login', 'sqlite:authentication_user'); missed edges: ('DELETE /api/articles/:param/comments/:param', 'sqlite:authentication_user'); extra edges: ('GET /api/tags', 'sqlite:articles_article') |
| koa-knex-realworld | 1.0 / 1.0 (19/19) | n/a | 0.63 / 1.0 (19/12) | 1.0 / 1.0 (7/7) | n/a | 1.0 / 0.23 (18/79) | extra authenticated: GET /api/articles; extra authenticated: GET /api/articles/:param; extra authenticated: GET /api/articles/:param/comments; missed edges: ('DELETE /api/articles/:param', '*:followers'); missed edges: ('DELETE /api/articles/:param', '*:tags'); missed edges: ('DELETE /api/articles/:param', '*:users') |
| spring-boot-realworld | 0.89 / 0.85 (19/20) | n/a / 0.0 (0/2) | 0.86 / 1.0 (14/12) | 0.88 / 1.0 (8/7) | n/a | 0.72 / 0.41 (47/82) | missed entry_points: POST /graphql; missed entry_points: POST /users; missed entry_points: POST /users/login; extra entry_points: ANY /users; extra entry_points: ANY /users/login; missed infrastructure: GET /graphiql; missed infrastructure: GET /schema.json; extra authenticated: ANY /users; extra authenticated: ANY /users/login; extra stores: sqlite:*; missed edges: ('DELETE /articles/:param', 'sqlite:article_tags'); missed edges: ('DELETE /articles/:param', 'sqlite:tags'); missed edges: ('DELETE /articles/:param', 'sqlite:users'); extra edges: ('ANY /users', 'sqlite:users'); extra edges: ('ANY /users/login', 'sqlite:users'); extra edges: ('DELETE /articles/:param', 'sqlite:*') |
| nextjs-taxonomy | 1.0 / 1.0 (9/9) | n/a / 0.0 (0/1) | 1.0 / 0.8 (4/5) | 0.6 / 0.75 (5/4) | 0.75 / 1.0 (4/3) | 1.0 / 0.56 (10/18) | missed infrastructure: GET /robots.txt; missed authenticated: POST /api/webhooks/stripe; missed stores: mysql:verification_tokens; extra stores: mysql:session; extra stores: mysql:verificationtoken; extra entities: Unresolved HTTP target; missed edges: ('ANY /api/auth/:param', 'github'); missed edges: ('ANY /api/auth/:param', 'mysql:accounts'); missed edges: ('ANY /api/auth/:param', 'mysql:users') |
| golang-echo-realworld | 0.95 / 1.0 (20/19) | n/a / 0.0 (0/1) | 1.0 / 0.38 (5/13) | 0.83 / 0.71 (6/7) | n/a | 0.94 / 0.54 (34/59) | extra entry_points: GET /swagger/*; missed infrastructure: GET /swagger/*; missed authenticated: DELETE /api/articles/:param; missed authenticated: DELETE /api/articles/:param/comments/:param; missed authenticated: DELETE /api/articles/:param/favorite; missed stores: sqlite:article_tags; missed stores: sqlite:favorites; extra stores: sqlite:*; missed edges: ('DELETE /api/articles/:param/favorite', 'sqlite:article_tags'); missed edges: ('DELETE /api/articles/:param/favorite', 'sqlite:favorites'); missed edges: ('DELETE /api/articles/:param/favorite', 'sqlite:tags'); extra edges: ('GET /api/articles', 'sqlite:*'); extra edges: ('GET /api/articles/feed', 'sqlite:*') |
| go-base-chi | 0.94 / 0.94 (18/18) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (15/15) | 0.0 / 0.0 (1/3) | n/a / 0.0 (0/1) | n/a / 0.0 (0/28) | missed entry_points: GET /*; extra entry_points: GET *; missed stores: postgres:accounts; missed stores: postgres:profiles; missed stores: postgres:tokens; extra stores: postgres:*; missed entities: smtp; missed edges: ('DELETE /admin/accounts/:param', 'postgres:accounts'); missed edges: ('DELETE /admin/accounts/:param', 'postgres:profiles'); missed edges: ('DELETE /admin/accounts/:param', 'postgres:tokens') |
| node-jwt-auth-sequelize | 1.0 / 1.0 (7/7) | n/a | 0.75 / 1.0 (4/3) | 1.0 / 0.67 (2/3) | n/a | 1.0 / 0.25 (3/12) | extra authenticated: POST /api/auth/signup; missed stores: mysql:user_roles; missed edges: ('GET /api/test/admin', 'mysql:roles'); missed edges: ('GET /api/test/admin', 'mysql:user_roles'); missed edges: ('GET /api/test/admin', 'mysql:users') |
| aspnet-todoapi | 1.0 / 0.48 (11/23) | n/a / 0.0 (0/5) | 1.0 / 0.6 (6/10) | 1.0 / 1.0 (2/2) | 0.0 / 0.0 (1/5) | 0.67 / 0.18 (9/33) | missed entry_points: ANY /; missed entry_points: ANY /todos/:param; missed entry_points: GET /users/confirmEmail; missed infrastructure: GET /alive; missed infrastructure: GET /health; missed infrastructure: GET /openapi/v1.json; missed authenticated: ANY /todos/:param; missed authenticated: GET /users/manage/info; missed authenticated: POST /users/manage/2fa; missed entities: auth0; missed entities: github; missed entities: google; extra entities: Unresolved HTTP target; missed edges: ('ANY /todos/:param', 'todoapi'); missed edges: ('DELETE /todos/:param', 'sqlite:aspnetusers'); missed edges: ('GET /auth/login/:param', 'auth0'); extra edges: ('GET /auth/signin/:param', 'Unresolved HTTP target'); extra edges: ('POST /auth/login', 'Unresolved HTTP target'); extra edges: ('POST /auth/register', 'Unresolved HTTP target') |
| fastify-example | 0.88 / 0.64 (8/11) | 0.0 / 0.0 (1/4) | 1.0 / 1.0 (5/5) | 0.0 / 0.0 (1/2) | 0.0 / 0.0 (1/1) | n/a / 0.0 (0/18) | missed entry_points: GET /*; missed entry_points: GET /_app/login/github; missed entry_points: GET /_app/public/*; extra entry_points: GET *; missed infrastructure: GET /documentation; missed infrastructure: GET /documentation/*; missed infrastructure: GET /documentation/json; extra infrastructure: GET /_app/status; missed stores: elasticsearch:fastify-app-rate-limit; missed stores: elasticsearch:fastify-app-shortened-url; extra stores: elasticsearch:*; missed entities: github; extra entities: Unresolved HTTP target; missed edges: ('DELETE /_app/redirect', 'elasticsearch:fastify-app-shortened-url'); missed edges: ('DELETE /_app/redirect', 'github'); missed edges: ('GET /*', 'elasticsearch:fastify-app-rate-limit') |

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

On the ten earlier ground-truth samples, scores are unchanged from v0.5.

### Nine new ground-truth samples

v0.6 adds ground truth for nine more real repositories: Django REST Framework, Koa with knex, Spring Boot with MyBatis, Next.js App Router, Go echo, Go chi, Express with Sequelize, ASP.NET Core minimal APIs, and Fastify with autoload. Five files were written by one reader and corrected by a second; four by a single reader. None was tuned to the tool: they were written from the source before scoring, and the only later change renamed Django stores to the table names Django actually creates. They show where the tool is weaker than on the original ten:

* **Reachability edges** are the main gap, at 0.18 to 0.56 recall on most new samples. The ground truth counts edges through authentication middleware that loads the user, and through helpers the call graph does not follow yet (knex query builders passed between functions, MyBatis XML mappers, go-pg models).
* **Stores without a resolvable table**: go-pg in go-base and the Elasticsearch indexes in the Fastify sample are reported at engine level, so they do not match table-level ground truth.
* **ASP.NET Core**: routes added by extension methods such as `MapIdentityApi` and the BFF's proxy routes are not detected, which halves entry-point recall on the todo API.
* Entry points elsewhere are at 0.85 to 1.0 recall; the one fix made from this round (Fastify autoload `autoPrefix` and `dirNameRoutePrefix`) raised the Fastify sample from 0 to 0.64. Element IDs changed once, because they are now content-addressed without line numbers or display names.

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
* **Ground truth is small.** Nineteen samples, written by reading the code; four of the new nine and the original ten have a single author. The microservices edges cover the services whose code is analyzable.
