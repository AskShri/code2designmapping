# code2design report: node-express-mongodb

Commit `30851145f343`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 5 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 14 processes, 1 data stores, 1 external entities, 1 trust boundaries, 14 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 2 threat-agent groups, 0 assets, 8 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `node-express-mongodb` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 5 | app/controllers/tutorial.controller.js, app/models/index.js, app/models/tutorial.model.js, app/routes/turorial.routes.js ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 1 | app/config/db.config.js |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 6 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, js@0.5, synth@0.15.0

Facts: app 1, control 1, dependencies 1, entry_point 8, listener 1, module 1, router 3, router_mount 2, schema 5, store_access 8

## Model

| Collection | Count |
|---|---|
| processes | 14 |
| entities | 1 |
| stores | 1 |
| boundaries | 1 |
| flows | 14 |
| entry_points | 8 |
| controls | 1 |
| weaknesses | 8 |
| schemas | 2 |
| assets | 0 |
| threat_agents | 2 |
| gaps | 3 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 8 entry points, 8 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: server.js port PORT
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 3 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 8 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| cors | ^2.8.5 | npm | package.json | - |
| express | ^4.18.2 | npm | package.json | - |
| mongoose | ^6.11.1 | npm | package.json | data store client (mongodb) |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| PUT /api/tutorials/{id} | unknown | cors | MongoDB: tutorial |
| GET / | unknown | cors | - (may be incomplete, see below) |
| DELETE /api/tutorials/{id} | unknown | cors | - (may be incomplete, see below) |
| POST /api/tutorials | unknown | cors | MongoDB: tutorial |
| GET /api/tutorials | unknown | cors | MongoDB: tutorial |
| GET /api/tutorials/published | unknown | cors | MongoDB: tutorial |
| GET /api/tutorials/{id} | unknown | cors | MongoDB: tutorial |
| DELETE /api/tutorials | unknown | cors | MongoDB: tutorial |

### Where reach may be incomplete

2 of 8 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| app/routes/turorial.routes.js:22 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | DELETE /api/tutorials/{id} |
| server.js:33 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET / | server.js:33 |
| info | CWE-306 | no authentication control detected on POST /api/tutorials | app/routes/turorial.routes.js:7 |
| info | CWE-306 | no authentication control detected on GET /api/tutorials | app/routes/turorial.routes.js:10 |
| info | CWE-306 | no authentication control detected on DELETE /api/tutorials | app/routes/turorial.routes.js:25 |
| info | CWE-306 | no authentication control detected on GET /api/tutorials/published | app/routes/turorial.routes.js:13 |
| info | CWE-306 | no authentication control detected on GET /api/tutorials/{id} | app/routes/turorial.routes.js:16 |
| info | CWE-306 | no authentication control detected on DELETE /api/tutorials/{id} | app/routes/turorial.routes.js:22 |
| info | CWE-306 | no authentication control detected on PUT /api/tutorials/{id} | app/routes/turorial.routes.js:19 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MongoDB: tutorial | mongodb | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 8 of 8 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> DELETE /api/tutorials handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tutorials/{id} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/tutorials handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tutorials handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tutorials/published handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> DELETE /api/tutorials/{id} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> PUT /api/tutorials/{id} handler
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/tutorials/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/tutorials handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/tutorials/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/tutorials/published handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` POST /api/tutorials handler -> MongoDB: tutorial: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: tutorial -> GET /api/tutorials handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /api/tutorials/{id} handler -> MongoDB: tutorial: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: tutorial -> GET /api/tutorials/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: tutorial -> GET /api/tutorials/published handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/tutorials handler -> MongoDB: tutorial: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: node-express-mongodb (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 8 entry points are reachable from outside, 8 of them without a detected authentication control
- Insider with access to repository: node-express-mongodb (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` server.js: Question: is TLS terminated in front of the HTTP listener of node-express-mongodb? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` app/controllers/tutorial.controller.js:20: Question: what is the authentication and encryption of the link to MongoDB: tutorial?
