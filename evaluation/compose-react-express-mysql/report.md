# code2design report: compose-react-express-mysql

Commit `2fee7d3e736c`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 5 source files, 3 deployment descriptors and 2 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 6 processes, 1 data stores, 2 external entities, 7 trust boundaries, 4 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 1 assets, 1 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-react-express-mysql` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 5 | backend/healthcheck.js, backend/src/config.js, backend/src/database.js, backend/src/server.js ... |
| Deployment descriptors (deployment view) | 3 | backend/Dockerfile, compose.yaml, frontend/Dockerfile |
| Dependency manifests | 2 | backend/package.json, frontend/package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 3 | backend/src/index.js, frontend/src/App.js, frontend/src/index.js |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 12 |
| (test files, not modelled) | 4 |

Detectors: config@0.5, js@0.5, synth@0.15.0

Facts: app 1, boundary_hint 7, config_value 1, control 1, declared_link 1, dependencies 2, entry_point 2, module 2, outbound_call 1, router 2, store_access 3, weakness 2

## Model

| Collection | Count |
|---|---|
| processes | 6 |
| entities | 2 |
| stores | 1 |
| boundaries | 7 |
| flows | 4 |
| entry_points | 2 |
| controls | 1 |
| weaknesses | 3 |
| schemas | 0 |
| assets | 1 |
| threat_agents | 6 |
| gaps | 4 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 1 entry points, 1 without a detected authentication control (1 of them published outside the deployment); 1 infrastructure entry points (health, preflight, docs) not counted
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 6 declared in backend/package.json, frontend/package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 2 high, 1 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| express | ^4.22.3 | npm | backend/package.json | - |
| knex | ^3.3.0 | npm | backend/package.json | data store client (sql) |
| morgan | ^1.10.0 | npm | backend/package.json | - |
| mysql2 | ^3.24.6 | npm | backend/package.json | - |
| react | ^17.0.2 | npm | frontend/package.json | - |
| react-dom | ^17.0.2 | npm | frontend/package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /healthz (infrastructure) | public | morgan | - |
| GET / | public | morgan | MySQL (may be incomplete, see below) |

### Where reach may be incomplete

1 of 2 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| backend/src/server.js:23 | - | reaches MySQL, whose table or collection the tool could not name | GET / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | MYSQL_ROOT_PASSWORD_FILE set in compose service 'db' | compose.yaml:47 |
| high | CWE-798 | DATABASE_PASSWORD set in compose service 'backend' | compose.yaml:12 |
| info | CWE-306 | no authentication control detected on GET / | backend/src/server.js:22 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Unresolved HTTP target | system | - |
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MySQL | mysql | - | unknown | container: db, network: private |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 2 of 2 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /healthz handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `weakness-plaintext-credentials` CWE-798 MYSQL_ROOT_PASSWORD_FILE set in compose service 'db' (compose.yaml:47)
- **warning** `weakness-plaintext-credentials` CWE-798 DATABASE_PASSWORD set in compose service 'backend' (compose.yaml:12)
- **info** `black-hole-or-miracle` process GET /healthz handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process healthcheck has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` MySQL -> GET / handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` healthcheck -> Unresolved HTTP target: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 2 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: compose-react-express-mysql (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Compromised external service (confidence 0.7): each of the 1 outbound dependencies is a potentially hostile responder
- Insider with access to container: backend (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Insider with access to network: private (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Anonymous HTTP caller (confidence 0.9): 1 entry points are reachable from outside, 1 of them without a detected authentication control
- Insider with access to network: public (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Insider with access to container: frontend (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic

## Gaps and questions

- `unresolved` backend/healthcheck.js:10: the target of an outbound call is built from a variable; the host is not resolvable statically
- `unknown_attribute` backend/src/server.js: Question: is TLS terminated in front of the HTTP listener of backend? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` backend/src/server.js:23: Question: what is the authentication and encryption of the link to MySQL?
- `unknown_attribute` backend/healthcheck.js:10: Question: what is the authentication and encryption of the link to Unresolved HTTP target?
