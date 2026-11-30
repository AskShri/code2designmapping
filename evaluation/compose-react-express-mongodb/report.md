# code2design report: compose-react-express-mongodb

Commit `30f4b7f6a6c3`, code2design 0.6.0, IR 0.3.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 4 source files, 3 deployment descriptors and 2 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 5 processes, 1 data stores, 1 external entities, 6 trust boundaries, 3 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 0 assets, 2 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-react-express-mongodb` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 4 | backend/db/index.js, backend/models/todos/todo.js, backend/routes/index.js, backend/server.js |
| Deployment descriptors (deployment view) | 3 | backend/Dockerfile, compose.yaml, frontend/Dockerfile |
| Dependency manifests | 2 | backend/package.json, frontend/package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 8 | backend/config/config.js, backend/config/messages.js, backend/utils/helpers/logger.js, backend/utils/helpers/responses.js ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 14 |
| (test files, not modelled) | 2 |

Detectors: config@0.5, js@0.5, synth@0.6.0

Facts: app 1, boundary_hint 7, control 1, dependencies 2, entry_point 2, listener 1, module 2, router 3, router_mount 2, schema 1, store_access 6, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 5 |
| entities | 1 |
| stores | 1 |
| boundaries | 6 |
| flows | 3 |
| entry_points | 2 |
| controls | 1 |
| weaknesses | 1 |
| schemas | 1 |
| assets | 0 |
| threat_agents | 5 |
| gaps | 2 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 2 entry points, 2 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: backend/server.js port 3000
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 15 declared in backend/package.json, frontend/package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 medium (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| bcryptjs | ^2.4.3 | npm | backend/package.json | - |
| body-parser | ^1.18.2 | npm | backend/package.json | - |
| cookie-parser | ^1.4.4 | npm | backend/package.json | - |
| cors | ^2.8.4 | npm | backend/package.json | - |
| express | ^4.17.1 | npm | backend/package.json | - |
| lodash | ^4.17.13 | npm | backend/package.json | - |
| mongodb | ^3.0.7 | npm | backend/package.json | - |
| mongoose | ^6.0.9 | npm | backend/package.json | data store client (mongodb) |
| simple-node-logger | ^18.12.23 | npm | backend/package.json | - |
| validator | ^13.7.0 | npm | backend/package.json | - |
| axios | ^0.24.0 | npm | frontend/package.json | - |
| bootstrap | ^5.1.3 | npm | frontend/package.json | - |
| react | ^17.0.2 | npm | frontend/package.json | - |
| react-dom | ^17.0.2 | npm | frontend/package.json | - |
| sass | ^1.43.4 | npm | frontend/package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api | internal | cors | MongoDB: Todo |
| POST /api/todos | internal | cors | MongoDB: Todo |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| medium | CWE-942 | cors() with default or wildcard origin | backend/server.js:18 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Internal HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MongoDB: Todo | mongodb | - | unknown | network: express-mongo, container: mongo |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 2 of 2 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal HTTP client -> POST /api/todos handler
- **warning** `weakness-permissive-cors` CWE-942 cors() with default or wildcard origin (backend/server.js:18)
- **info** `black-hole-or-miracle` process GET /api handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` POST /api/todos handler -> MongoDB: Todo: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: Todo -> GET /api handler: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: compose-react-express-mongodb (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Insider with access to container: backend (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Insider with access to network: express-mongo (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Insider with access to network: react-express (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Workload inside the deployment calling HTTP client endpoints (confidence 0.7): these entry points are not published outside the deployment; a caller must already be inside it
- Insider with access to container: frontend (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic

## Gaps and questions

- `unknown_attribute` backend/server.js: Question: is TLS terminated in front of the HTTP listener of backend? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` backend/routes/index.js:14: Question: what is the authentication and encryption of the link to MongoDB: Todo?
