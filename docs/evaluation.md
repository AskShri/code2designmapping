# Evaluation on 32 sample applications

**Date:** 2026-12-21
**Tool:** code2design 0.15.0 (IR 0.4)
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

Totals: 32 samples, 643 entry points, 1871 flows, 87 external entities, 123 data stores, 320 weaknesses, 742 diagrams rendered with 0 failures, 0 lint errors, 0 expectation misses. Deterministic: 32/32. Schema-valid: 32/32. OTM-valid: 32/32. SARIF-valid: 32/32.

| Sample | Processes | Entities | Stores | Boundaries | Flows | Entry points | Controls | Weaknesses | Assets | Agents | Gaps | Deterministic | Schema | OTM | SARIF | Lint errors | Diagrams | Expectations | Time (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| [orders-service-example](../evaluation/orders-service-example/report.md) | 9 | 2 | 2 | 4 | 10 | 2 | 3 | 0 | 3 | 5 | 5 | yes | ok | ok | ok | 0 | 7 ok / 0 fail | 6/6 | 0.15 |
| [node-express-boilerplate](../evaluation/node-express-boilerplate/report.md) | 32 | 2 | 2 | 4 | 43 | 15 | 11 | 9 | 2 | 5 | 8 | yes | ok | ok | ok | 0 | 21 ok / 0 fail | 6/6 | 0.35 |
| [node-express-realworld](../evaluation/node-express-realworld/report.md) | 31 | 1 | 4 | 1 | 48 | 20 | 4 | 9 | 3 | 3 | 6 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 3/3 | 0.59 |
| [node-express-mongodb](../evaluation/node-express-mongodb/report.md) | 14 | 1 | 1 | 1 | 14 | 8 | 1 | 8 | 0 | 2 | 3 | yes | ok | ok | ok | 0 | 13 ok / 0 fail | 2/2 | 0.14 |
| [hackathon-starter](../evaluation/hackathon-starter/report.md) | 118 | 29 | 3 | 1 | 223 | 102 | 12 | 70 | 24 | 4 | 47 | yes | ok | ok | ok | 0 | 47 ok / 0 fail | 10/10 | 1.6 |
| [stripe-checkout-sample](../evaluation/stripe-checkout-sample/report.md) | 33 | 2 | 0 | 1 | 39 | 23 | 10 | 19 | 2 | 4 | 7 | yes | ok | ok | ok | 0 | 31 ok / 0 fail | 2/2 | 0.29 |
| [microservices-demo](../evaluation/microservices-demo/report.md) | 61 | 8 | 3 | 15 | 70 | 34 | 0 | 18 | 1 | 17 | 12 | yes | ok | ok | ok | 0 | 48 ok / 0 fail | 2/2 | 1.46 |
| [compose-react-express-mongodb](../evaluation/compose-react-express-mongodb/report.md) | 5 | 1 | 1 | 6 | 3 | 2 | 1 | 1 | 0 | 5 | 2 | yes | ok | ok | ok | 0 | 6 ok / 0 fail | 2/2 | 0.14 |
| [compose-react-express-mysql](../evaluation/compose-react-express-mysql/report.md) | 6 | 2 | 1 | 7 | 4 | 2 | 1 | 3 | 1 | 6 | 4 | yes | ok | ok | ok | 0 | 6 ok / 0 fail | 2/2 | 0.14 |
| [compose-nginx-nodejs-redis](../evaluation/compose-nginx-nodejs-redis/report.md) | 3 | 1 | 1 | 4 | 3 | 1 | 0 | 1 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.11 |
| [compose-flask](../evaluation/compose-flask/report.md) | 3 | 1 | 0 | 3 | 1 | 1 | 0 | 1 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 1/1 | 0.13 |
| [compose-flask-redis](../evaluation/compose-flask-redis/report.md) | 3 | 1 | 1 | 3 | 3 | 1 | 0 | 2 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.13 |
| [compose-nginx-flask-mongo](../evaluation/compose-nginx-flask-mongo/report.md) | 4 | 1 | 1 | 4 | 2 | 1 | 0 | 2 | 0 | 2 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.12 |
| [compose-nginx-flask-mysql](../evaluation/compose-nginx-flask-mysql/report.md) | 4 | 1 | 1 | 6 | 4 | 1 | 0 | 2 | 0 | 4 | 2 | yes | ok | ok | ok | 0 | 5 ok / 0 fail | 2/2 | 0.13 |
| [compose-fastapi](../evaluation/compose-fastapi/report.md) | 7 | 1 | 0 | 2 | 5 | 5 | 0 | 1 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 9 ok / 0 fail | 1/1 | 0.13 |
| [compose-django](../evaluation/compose-django/report.md) | 36 | 1 | 9 | 3 | 227 | 33 | 1 | 2 | 1 | 3 | 10 | yes | ok | ok | ok | 0 | 37 ok / 0 fail | 1/1 | 0.19 |
| [compose-nginx-wsgi-flask](../evaluation/compose-nginx-wsgi-flask/report.md) | 6 | 1 | 0 | 3 | 4 | 4 | 0 | 4 | 0 | 2 | 1 | yes | ok | ok | ok | 0 | 8 ok / 0 fail | 1/1 | 0.11 |
| [spring-petclinic](../evaluation/spring-petclinic/report.md) | 49 | 1 | 7 | 1 | 90 | 41 | 3 | 39 | 1 | 2 | 10 | yes | ok | ok | ok | 0 | 44 ok / 0 fail | 1/1 | 0.29 |
| [golang-gin-realworld](../evaluation/golang-gin-realworld/report.md) | 28 | 1 | 9 | 1 | 58 | 20 | 1 | 7 | 2 | 3 | 13 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 2/2 | 0.45 |
| [nestjs-realworld](../evaluation/nestjs-realworld/report.md) | 34 | 1 | 5 | 1 | 56 | 23 | 3 | 9 | 2 | 3 | 8 | yes | ok | ok | ok | 0 | 31 ok / 0 fail | 2/2 | 0.27 |
| [fastapi-full-stack](../evaluation/fastapi-full-stack/report.md) | 38 | 3 | 2 | 5 | 82 | 27 | 16 | 9 | 7 | 6 | 6 | yes | ok | ok | ok | 0 | 31 ok / 0 fail | 2/2 | 1.05 |
| [flask-microblog](../evaluation/flask-microblog/report.md) | 41 | 3 | 8 | 1 | 105 | 36 | 4 | 11 | 4 | 4 | 12 | yes | ok | ok | ok | 0 | 41 ok / 0 fail | 2/2 | 0.48 |
| [eshoponweb](../evaluation/eshoponweb/report.md) | 91 | 2 | 14 | 5 | 205 | 57 | 10 | 21 | 9 | 6 | 23 | yes | ok | ok | ok | 0 | 48 ok / 0 fail | 1/1 | 1.0 |
| [django-realworld](../evaluation/django-realworld/report.md) | 50 | 1 | 12 | 1 | 159 | 41 | 5 | 11 | 1 | 3 | 16 | yes | ok | ok | ok | 0 | 44 ok / 0 fail | 1/1 | 0.38 |
| [koa-knex-realworld](../evaluation/koa-knex-realworld/report.md) | 30 | 1 | 7 | 1 | 67 | 19 | 5 | 8 | 0 | 3 | 10 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 1/1 | 0.3 |
| [spring-boot-realworld](../evaluation/spring-boot-realworld/report.md) | 35 | 1 | 8 | 1 | 85 | 22 | 7 | 10 | 1 | 3 | 10 | yes | ok | ok | ok | 0 | 26 ok / 0 fail | 1/1 | 0.48 |
| [nextjs-taxonomy](../evaluation/nextjs-taxonomy/report.md) | 36 | 5 | 4 | 1 | 49 | 10 | 5 | 4 | 9 | 4 | 14 | yes | ok | ok | ok | 0 | 23 ok / 0 fail | 1/1 | 0.6 |
| [golang-echo-realworld](../evaluation/golang-echo-realworld/report.md) | 33 | 1 | 7 | 1 | 58 | 20 | 4 | 6 | 2 | 3 | 10 | yes | ok | ok | ok | 0 | 25 ok / 0 fail | 1/1 | 0.46 |
| [go-base-chi](../evaluation/go-base-chi/report.md) | 33 | 2 | 3 | 3 | 51 | 20 | 3 | 4 | 3 | 4 | 7 | yes | ok | ok | ok | 0 | 28 ok / 0 fail | 1/1 | 0.45 |
| [node-jwt-auth-sequelize](../evaluation/node-jwt-auth-sequelize/report.md) | 17 | 1 | 3 | 1 | 18 | 7 | 5 | 6 | 3 | 3 | 7 | yes | ok | ok | ok | 0 | 13 ok / 0 fail | 1/1 | 0.15 |
| [aspnet-todoapi](../evaluation/aspnet-todoapi/report.md) | 36 | 6 | 2 | 1 | 56 | 28 | 4 | 17 | 4 | 4 | 9 | yes | ok | ok | ok | 0 | 33 ok / 0 fail | 1/1 | 0.29 |
| [fastify-example](../evaluation/fastify-example/report.md) | 28 | 2 | 2 | 2 | 29 | 17 | 4 | 6 | 1 | 5 | 10 | yes | ok | ok | ok | 0 | 22 ok / 0 fail | 1/1 | 0.22 |

## Precision and recall against ground truth

P / R (predicted/true). Edges are reachability edges: the handler of an entry point reaches a store, an external entity or another service through its own call graph, which is the question a threat model asks ("does this route reach the users table?"). `authenticated` scores the entry points the tool credits with an unconditional authentication or authorization control.

| Sample | Entry points | Infrastructure | Authenticated | Stores | Entities | Reachability edges | Remaining differences |
|---|---|---|---|---|---|---|---|
| orders-service-example | 1.0 / 1.0 (2/2) | n/a | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (5/5) | - |
| node-express-boilerplate | 1.0 / 1.0 (13/13) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (6/6) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (22/22) | - |
| microservices-demo | 1.0 / 1.0 (21/21) | 1.0 / 1.0 (4/4) | n/a | 1.0 / 1.0 (3/3) | 1.0 / 1.0 (5/4) | 1.0 / 1.0 (38/38) | - |
| compose-react-express-mongodb | 1.0 / 1.0 (2/2) | n/a | n/a | 1.0 / 1.0 (1/1) | n/a | 1.0 / 1.0 (2/2) | - |
| compose-flask-redis | 1.0 / 1.0 (1/1) | n/a | n/a | 1.0 / 1.0 (1/1) | n/a | 1.0 / 1.0 (1/1) | - |
| spring-petclinic | 1.0 / 1.0 (36/36) | 1.0 / 1.0 (5/5) | n/a | 1.0 / 1.0 (7/7) | n/a | 1.0 / 1.0 (49/49) | - |
| golang-gin-realworld | 1.0 / 1.0 (19/19) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (12/12) | 1.0 / 1.0 (9/1) | n/a | 1.0 / 1.0 (71/19) | - |
| nestjs-realworld | 1.0 / 1.0 (21/21) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (12/12) | 1.0 / 1.0 (5/5) | n/a | 1.0 / 1.0 (40/40) | - |
| fastapi-full-stack | 1.0 / 1.0 (22/22) | 1.0 / 1.0 (5/5) | 1.0 / 1.0 (17/17) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (32/32) | - |
| flask-microblog | 1.0 / 1.0 (36/36) | n/a | 1.0 / 1.0 (25/25) | 1.0 / 1.0 (8/8) | 1.0 / 1.0 (2/2) | n/a | - |
| django-realworld | 1.0 / 1.0 (41/41) | n/a | 1.0 / 1.0 (31/31) | 1.0 / 1.0 (12/12) | n/a | 1.0 / 1.0 (148/148) | - |
| koa-knex-realworld | 1.0 / 1.0 (19/19) | n/a | 1.0 / 1.0 (12/12) | 1.0 / 1.0 (7/7) | n/a | 1.0 / 1.0 (79/79) | - |
| spring-boot-realworld | 1.0 / 1.0 (20/20) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (12/12) | 1.0 / 1.0 (8/8) | n/a | 1.0 / 1.0 (82/82) | - |
| nextjs-taxonomy | 1.0 / 1.0 (9/9) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (5/5) | 1.0 / 1.0 (4/4) | 1.0 / 1.0 (4/3) | 1.0 / 1.0 (18/18) | - |
| golang-echo-realworld | 1.0 / 1.0 (19/19) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (13/13) | 1.0 / 1.0 (7/7) | n/a | 1.0 / 1.0 (59/59) | - |
| go-base-chi | 1.0 / 1.0 (19/19) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (15/15) | 1.0 / 1.0 (3/3) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (29/29) | - |
| node-jwt-auth-sequelize | 1.0 / 1.0 (7/7) | n/a | 1.0 / 1.0 (3/3) | 1.0 / 1.0 (3/3) | n/a | 1.0 / 1.0 (12/12) | - |
| aspnet-todoapi | 1.0 / 1.0 (23/23) | 1.0 / 1.0 (5/5) | 1.0 / 1.0 (10/10) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (5/5) | 1.0 / 1.0 (29/29) | - |
| fastify-example | 1.0 / 1.0 (10/10) | 1.0 / 1.0 (7/7) | 1.0 / 1.0 (5/5) | 1.0 / 1.0 (2/2) | 1.0 / 1.0 (1/1) | 1.0 / 1.0 (17/17) | - |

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

None on the ground-truth samples. The two that v0.10 listed are resolved in v0.11: tables used inside a model's own methods are named, and the outbound calls that showed as unresolved targets are read from where their address is configured.

## Hold-out evaluation

The ground-truth samples above were used while the tool was built, so their scores say how well it fits them. To estimate how it does on code it has not seen, five further open-source applications were scored at the frozen v0.10 commit, each against ground truth written by an independent reader before the tool ran (`evaluation/holdout/`).

| | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| First contact, v0.10 (mean precision/recall) | 0.40/0.40 | 1.00/0.33 | 0.25/0.25 | 0.60/0.50 | 0.48/0.12 |
| After the fixes, v0.11 (no longer hold-out) | 1.00/0.89 | 1.00/1.00 | 1.00/0.82 | 1.00/0.90 | 1.00/0.85 |

The first row is the honest estimate for an unseen application: far below the tuned samples. Most of the gap had one cause. In three of the five applications the route prefix is a settings field, a config object key or an MVC convention, not a literal, and a wrong prefix makes every route of the application a miss. The second row shows the fixes work on these five; it is not a prediction. What is still missed is listed in `evaluation/holdout/README.md`. The 0.99 edge precision in the second row is three EF Core cascade deletes that the round-1 reader left out and the round-2 convention lists.

A second round followed: five more applications the tool had not seen (Django REST Framework with Celery and the admin, Koa in TypeScript, Go with gRPC, RabbitMQ and NATS, a Spring API built on generated OpenAPI interfaces, and .NET minimal-API groups with MediatR), with ground truth by two independent readers, scored at the frozen v0.11.0 commit (`evaluation/holdout2/`).

| | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| First contact, v0.11 (mean precision/recall) | 0.47/0.11 | 0.69/0.42 | 0.25/0.07 | 0.46/0.46 | 0.14/0.00 |
| After the fixes, v0.12 (no longer hold-out) | 0.81/0.80 | 0.85/0.80 | 0.75/0.75 | 0.75/0.80 | 0.79/0.77 |

First contact was worse than in the first round. Each application used a mechanism the tool did not model: the Django admin's URL set, controllers that implement generated interfaces, Go message consumers, a Koa router subclass, endpoint groups with a computed prefix. Every miss was traced to a cause, and the 33 general causes were fixed (`docs/review-findings.md`, Round 13). The .NET application still scores low, because its routes come from a prefix computed from a type name, a pattern specific to it and left unfixed. Taken together, the two rounds say what to expect on a new application: the mechanisms the tool knows are read accurately, and a framework mechanism it does not know costs everything behind it, so the gaps report (`gaps` in the IR) matters as much as the diagram.

A third round followed on five more applications (Flask with SQLAlchemy, a NestJS boilerplate, a Go net/http application, a JHipster Spring Boot application, and three ASP.NET Core FastEndpoints applications), named in a commit before scoring, with ground truth by two independent readers, scored at the frozen v0.12.0 commit (`evaluation/holdout3/`).

| | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| First contact, v0.12 (mean precision/recall) | 0.69/0.49 | 0.62/0.27 | 0.72/0.64 | 0.65/0.61 | 0.67/0.07 |
| After the fixes, v0.13 (no longer hold-out) | 0.95/0.96 | 0.74/0.57 | 0.98/0.96 | 0.77/0.87 | 0.86/0.87 |

Across the three rounds, first-contact entry-point recall went 0.40, 0.11, 0.49 and edge recall 0.12, 0.00, 0.07. Routes and authentication on an unseen application are now usually found; what they reach is not, because each application reaches its stores through a mechanism of its own (a response schema, a token decoder bean, an interface in the module's root package). Those are the numbers to expect on a new application, not the tuned ones above.

## Where reach is incomplete

Since routes are found well and edges poorly on a new application, each entry point also says where the tool could not follow its path (`reach_gaps`). `scripts/gap_coverage.py` measures how well: of the edges the readers list from an entry point the tool found but which the tool does not draw, the share on an entry point carrying such a sign; and of the entry points whose edges are all drawn, the share carrying one anyway (a false alarm). The hold-out rounds are measured at each round's first contact, with today's pass run on top of the frozen release; the tuned samples with today's tool.

| | Missed edges | On a flagged entry point (firm signs) | With the weak signs too |
|---|---|---|---|
| Round 1, first contact (v0.10) | 29 | 7 (0.24) | 7 (0.24) |
| Round 2, first contact (v0.11) | 20 | 11 (0.55) | 18 (0.90) |
| Round 3, first contact (v0.12) | 257 | 104 (0.40) | 130 (0.51) |
| **All three** | **306** | **122 (0.40)** | **155 (0.51)** |
| False alarms on the tuned samples | | 26 of 340 complete entry points (0.08) | 50 of 340 (0.15) |

Firm signs: a handler that was not found, a call into the application's own code that resolves to nothing or only to test doubles, reached code that uses a database client but in which no access was recognised, an access to a table the tool could not name. Weak signs, only for an entry point that reaches nothing: a call the tool could not type, or nothing at all although the application has stores. Most of the firm false alarms are true: a query the tool did not recognise, in a function whose table the entry point reaches through other code anyway. What stays uncovered has no sign in the code the tool reads: an ORM loading related rows (eager or lazy relations, response serializers) and framework hooks that run around the handler (a token decoder or user loader reading the user). The rules were worked out on these three rounds, so these are in-sample numbers. A fourth round on five fresh applications, scored at the frozen v0.14.0 before any change, measured them out of sample: first-contact entry points 0.80/0.54 and edge recall 0.00, and 52 of the 82 missed edges (0.63) on a flagged entry point, 63 (0.77) with the weak signs (`evaluation/holdout4/`).

## Where routes may be missing

A route the tool does not find carries no reach flag, so the model also says where routes may be missing or shown under the wrong path: route-like code that produced no entry point (an HTTP-verb decorator or annotation, a verb call with a path literal), a controller class with no route found, and a route prefix set from a value the tool did not resolve (`path_gap` on the entry points under it). `scripts/route_coverage.py` measures it, at each round's first contact with today's pass run on top of the frozen release.

| | Missed routes | Covered by a sign | Route-like flags (matching a missed route) | Entry points with a path_gap (actually correct) |
|---|---|---|---|---|
| Round 1 (v0.10) | 55 | 38 (0.69) | 0 | 40 (2) |
| Round 2 (v0.11) | 296 | 42 (0.14) | 15 (6) | 0 |
| Round 3 (v0.12) | 85 | 24 (0.28) | 4 (4) | 24 (1) |
| Round 4 (v0.14) | 39 | 19 (0.49) | 13 (11) | 8 (0) |
| **All four** | **475** | **123 (0.26)** | **32 (21)** | **72 (3)** |
| Tuned samples | 0 | | 0 | 13 (13) |

201 of round 2's misses are the URL set of a Django admin, which the library provides with no route code in the application to point at; without them the signs cover 123 of 274 (0.45). Also uncovered: library-provided routes in general (Actuator endpoints listed in YAML, static files) and handler-first registrations with no path literal. The 13 flagged tuned routes sit under a `PathPrefix(baseUrl + ...)` whose `baseUrl` comes from the environment: an honest flag. These signs were shaped while looking at all four rounds, so the numbers are in-sample. On a fifth round of fresh applications (`evaluation/holdout5/`, scored at frozen v0.15.0) they flagged none of the 19 missed routes and raised 7 false flags; the reach gaps flagged 50 of 129 missed edges (0.39) with no false alarm. First-contact edge recall there was 0.24, the highest of the five rounds.

## What changed in v0.15

* **Where routes may be missing**: route-like code that produced no entry point and controllers with no route are `unrecognised_route` gaps; entry points under a prefix the tool could not resolve carry `path_gap`. The report lists both and the PR comment asks about new ones.

## What changed in v0.14

* **Where reach is incomplete**: every entry point lists the places on its path the tool could not follow (`reach_gaps`), the report has a section for them and the PR comment asks about new ones. On the three hold-out rounds, 40% of the edges missed at first contact are on an entry point flagged this way.

## What changed in v0.13

* **Review of v0.12**: 89 findings from five reviewers, all confirmed and fixed (two in part), each with its fixture as a test. The most serious: Spring profile and property evaluation could drop real security configuration, and Go gRPC interceptors, koa-jwt `unless` and twilio `validate` could be reported as enforced when they are not. Where the tool cannot decide whether a control applies, it now keeps it as conditional.
* **Third hold-out round**: NestJS global prefixes from configuration and configuration-selected modules; FastEndpoints; Spring token decoders and user-details beans on authenticated routes, Actuator selectors, `@Scheduled` tasks; Go module-root imports, reassigned function variables and ticker loops; marshmallow response schemas, Flask-JWT-Extended user loaders and SQLAlchemy association tables.

## What changed in v0.12

* **Review of v0.11**: 42 findings from five reviewers, all confirmed and fixed, each with its fixture as a test. The most important: the C# route-prefix convention reaches only controller routes, a localhost default no longer hides a configured service address, Java `@PreAuthorize` with nested SpEL calls is kept, aiosql query names are matched per loader, and the PR comment asks about every new unauthenticated route and orders questions by severity.
* **Second hold-out round**: the Django admin as its real URL set and tables; Django `include()` of lists; Spring routes from OpenAPI-generated interfaces; Go RabbitMQ and NATS consumers, squirrel queries, gRPC interceptors and metrics routes; koa-swagger-decorator routers; ASP.NET Identity tables and MediatR pre-processors; Celery queues and result backends; profile-specific Spring properties and conditional security configuration.
* **Ground truth**: the Django admin and gRPC reflection conventions are written down, and `django-realworld` and `microservices-demo` follow them.

## What changed in v0.11

* **Route prefixes that are not literals**: a pydantic settings field, a key of an imported config object, an ASP.NET Core `IApplicationModelConvention` that combines a prefix into every controller, `server.servlet.context-path`.
* **Dependency injection**: FastAPI dependency factories (`Depends(make_dep())`) run the function the factory returns, and `required=False` variants are optional; parameters annotated with a repository class resolve its methods; typedi, tsyringe, inversify and awilix lookups by class; MediatR requests nested in feature classes go to the handler of their own feature; controller overloads resolve by line.
* **SQL**: aiosql and PugSQL named query files, SQL held in Go variables, EF Core `Include`/`ThenInclude` chains, query extension methods and navigation properties in LINQ filters, JPA lazy relations at the getter, count queries no longer pulling eager relations, SQLAlchemy `session.add(self)`, `select(cls)` in mixins and `self.<relationship>.select()`.
* **Outbound targets from configuration**: a URL passed to a shared request helper by its callers, an env var with a literal default, a gRPC address passed through a helper, Blazor WebAssembly's own origin; `fetch(new URL(..., import.meta.url))` is a bundled file, not a call.
* **Provided routes**: Swashbuckle (`UseSwagger`, `UseSwaggerUI`), springdoc group documents, gin pprof under a group, the H2 console that spring-boot-devtools enables (marked conditional).
* **Go**: an interface held in a field no longer resolves to the caller's own type, closures see the receiver, generated mocks are ignored when a real implementation exists.
* **Pull request comment**: a "Questions for the threat model" section names what each change asks of the threat model, most pressing first, each with its file and line (`docs/action.md`).
* **The five points the v0.10 review left open are closed**, including `twilio.webhook()` as authentication.

What remains: routes served by third-party UIs mounted in Express (Agendash, bull-board), and values fetched from a DI container by a string key.

## What changed in v0.10

* **More provided routes**: Go `net/http/pprof` and `expvar` on the default mux, gin-contrib and chi profilers, the H2 console, springdoc, FastAPI's `/docs`, `/redoc` and OpenAPI document, Flask's `/static/*`.
* **More webhook verifiers**: Twilio, Slack, Shopify, svix and Octokit in JavaScript, Twilio, Slack and svix in Python, and hand-written HMAC comparisons in every language. A boolean verifier counts as authentication only when a false result rejects the request.
* **GraphQL resolvers in several files** all count toward the entry point's reach.
* **Ground-truth leftovers closed**: Go query chains written over several lines, nested `Preload("Comments.User")`, SMTP mail sent from Go, an echo JWT Skipper with a path exception, knex query variables extended with joins later, Django signal receivers (`post_save` and friends), `serializer.save()` running the serializer's `create`/`update`, and `self.method()` in Python no longer resolving to a sibling subclass.
* **The pull request action runs with commenting on** in this repository's CI.

A code review and a second reader working from the library sources checked the v0.10 additions (`review-findings.md`, Round 10); every confirmed finding is fixed with the reviewer's fixture as a test.

## What changed in v0.9

* **IR 0.4.** Entry points carry `provided_by` (the package whose code handles a provided route); the report shows it. IR 0.2 and 0.3 files are still read.
* **Unused models, every ORM.** A model no code reads or writes is a gap, not a store, when another model from the same detector is reached (proof that accesses are visible). EF Core aggregates are followed: saving an entity saves the child rows it owns, and an `Include` reads them.
* **Signed webhooks in Python, Go, Java and C#** (Stripe and go-github verifiers). A verification whose failure is ignored is only `signing`; one that runs only when a secret is configured is a conditional `authn`, as in the Stripe sample servers.
* **JavaScript GraphQL servers**: Apollo Server, GraphQL Yoga, express-graphql, graphql-http and mercurius are one entry point whose code is the resolver map.
* **Pull request action** (`action.yml`): design delta in the job summary and an updated PR comment.
* **Ground truth**: a status route is a health route (infrastructure); a CORS preflight answered by middleware is not listed.

## What changed in v0.8

* **Provided routes.** Routes a framework or plugin registers because the application enabled it are entry points with `provided_by` set and no application handler: Spring Actuator (as `management.endpoints.web.exposure.include` exposes it) and DGS GraphiQL and schema; Fastify Swagger UI, static files and OAuth start; ASP.NET health checks, OpenAPI and Scalar; the Nest Swagger page (not under the global prefix); the Django admin site (its index requires a staff session, its login page does not) and the DRF API root; Next.js `app/robots.ts`. Documentation, health and metadata routes are infrastructure; admin sites, OAuth start, static files and API roots are regular entry points and get the authentication check.
* **Unused Prisma models.** A Prisma model no code reads or writes is reported as a gap, not drawn as a store.
* **Signed webhooks.** A signature verification that throws on a bad signature (Stripe `constructEvent`, svix, Octokit webhooks) adds an `authn` control next to the `signing` control.

A code review and a second reader working from the pinned library sources then checked every provided route (`review-findings.md`, Round 7).

## What changed in v0.7

v0.7 has two parts: a second reader for every ground-truth file that had only one, and the reachability gaps left open by v0.6.

### Second-reader audit of the ground truth

Fourteen ground-truth files had been written by a single reader. Each was re-read against the source by an independent second reader, who had to cite `file:line` for every change. Seven files needed no change. Seven were corrected:

| Sample | Correction |
|---|---|
| spring-petclinic | 30 edges added: JPA eager and cascading relations (`Owner.pets`, `Pet.visits`, `Pet.type`, `Vet.specialties`) and the `vet_specialties` join table; Actuator endpoints listed as infrastructure |
| nestjs-realworld | 10 edges added: `AuthMiddleware` loads the user for guarded routes; `Article.comments` is an eager relation; `GET /docs` listed as infrastructure |
| node-express-boilerplate | Stores renamed to the collections Mongoose creates (`users`, `tokens`); 1 edge added (the passport JWT verify callback reads `users`) |
| fastapi-full-stack | SMTP entity and 3 edges added; 1 edge added for a cascading delete |
| microservices-demo | Spanner cart table and the AlloyDB cart store of the cart service added |
| compose-react-express-mongodb | Store renamed to the collection Mongoose creates (`todos`) |
| aspnet-todoapi | 4 edges removed: the sign-in callback never contacts the identity providers |

Three proposed changes were not taken. `HEAD` twins of `GET` routes are one entry point in this model. Edges are direct, so a route does not inherit what a downstream service reaches (that service's own entry point carries those edges). A CORS preflight route the reader could not verify in the plugin source was left out.

The corrections lowered the scores first (PetClinic edge recall 1.0 to 0.36, NestJS 1.0 to 0.75), which is the point of the audit: the first reader and the tool had the same blind spots.

### Reachability fixes

Each fix has a regression test in `tests/test_round6_reach.py`.

| Cause | Fix | Effect on edge recall |
|---|---|---|
| ORM relations that load or delete related rows | JPA eager fetch and cascades with join tables; TypeORM `eager: true`; SQLModel and SQLAlchemy cascading deletes (`store_relation` facts) | PetClinic 0.36 to 1.0, NestJS 0.75 to 1.0 |
| Middleware and guard classes resolved to their module, not their method | A Nest middleware's `use`, a guard's `canActivate`; a guard that calls `passport.authenticate('jwt')` reaches the strategy's verify callback, also when the strategy is built in another module | NestJS, node-express-boilerplate 0.95 to 1.0 |
| Sequelize association accessors | `user.getRoles()` reads the associated table and the `through` table | node-jwt-auth 0.42 to 1.0 |
| Fastify decorated instances | A client or constant object set with `fastify.decorate` is resolved where it is destructured; decorated functions are call targets and guards; undici `Client` base URLs; a custom rate-limit store runs for every route that does not opt out | Fastify 0 to 0.83; stores and entities 0 to 1.0 |
| GraphQL had no entry point | Netflix DGS and Spring for GraphQL: one `POST /graphql` entry point whose reach is every resolver | Spring Boot 0.91 to 1.0; entry points 0.95 to 1.0 |
| next-auth | `NextAuth(options)` reaches the callbacks, the Prisma adapter's tables and the OAuth providers; `getServerSession(options)` reaches the jwt and session callbacks; Prisma `@@map` table names | Next.js 0.56 to 1.0 |
| ASP.NET | External login providers registered on the authentication builder are entities of the challenge route; an `IClaimsTransformation` runs for guarded routes; `app.Map("/")`; raw ADO.NET SQL (Npgsql, Spanner, SqlClient) | todo API 0.69 to 1.0; microservices-demo 0.82 to 1.0 |
| Python mail libraries | `emails`, `aiosmtplib`, `fastapi_mail` are SMTP relays | FastAPI 0.88 to 1.0 |

What remained after v0.7 is addressed in v0.8 below.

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

A first scoring showed reachability edges as the main gap (0 to 0.56 recall). A follow-up round fixed the systematic causes, each with a regression test (`tests/test_round5_reach.py`):

| Cause | Fix | Effect on edge recall |
|---|---|---|
| Code that runs for a route without being its handler was ignored | Guards and middleware, `router.param` loaders, servlet filters, DRF authentication classes and Go `r.Use` blocks now add what they reach to the routes they cover (`route_hook` facts) | Koa 0.23 to 0.99, Django 0.21 to 0.93 |
| Handlers named through nested objects or re-exported modules (`ctrl.feed.get`) did not resolve | Resolved through the call graph | Koa |
| Joined and associated tables were missed | knex joins, GORM `Preload`/`Association` with many2many join tables, MyBatis `<include>` fragments and joins | Echo 0.54 to 0.93, Spring Boot 0.41 to 0.91 |
| bun ORM not modelled; Go interfaces matched by method names only | bun models and queries; interface implementations also matched on result types | go-base 0 to 0.96 |
| DRF serializers and class-level querysets | A view's `serializer_class` and `queryset` count for the methods that use them | Django |
| ASP.NET `MapIdentityApi`, YARP `MapForwarder`, typed `HttpClient` base addresses | Modelled | todo API entry points 0.48 to 0.96, edges 0.18 to 0.61 |

Two authentication misreadings were fixed in the same round: a JWT middleware in pass-through mode and a role-name validator were counted as blocking controls, and an echo `Skipper` that only exempts GET now leaves the other methods guarded.

What remained after that round was closed in v0.7 (see above).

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
* **Ground truth is small.** Nineteen samples, written by reading the code; four of the new nine and the original ten have a single author. Two corrections were made after scoring, both with a code citation: Django's real table names, and one edge the gin ground truth had missed. The microservices edges cover the services whose code is analyzable.
