# code2design report: compose-nginx-nodejs-redis

Commit `2fee7d3e736c`, code2design 0.10.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 1 source files, 3 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 3 processes, 1 data stores, 1 external entities, 4 trust boundaries, 3 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 2 threat-agent groups, 0 assets, 1 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-nginx-nodejs-redis` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 1 | web/server.js |
| Deployment descriptors (deployment view) | 3 | compose.yaml, nginx/Dockerfile, web/Dockerfile |
| Dependency manifests | 1 | web/package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 0 | - |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 1 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, js@0.5, synth@0.10.0

Facts: app 1, boundary_hint 6, declared_link 2, dependencies 1, entry_point 1, listener 1, module 1, router 1, store_access 4

## Model

| Collection | Count |
|---|---|
| processes | 3 |
| entities | 1 |
| stores | 1 |
| boundaries | 4 |
| flows | 3 |
| entry_points | 1 |
| controls | 0 |
| weaknesses | 1 |
| schemas | 0 |
| assets | 0 |
| threat_agents | 2 |
| gaps | 2 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 1 entry points, 1 without a detected authentication control (1 of them published outside the deployment)
- **listeners**: web/server.js port 5000
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 2 declared in web/package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| express | ^4.22.3 | npm | web/package.json | - |
| redis | 3.1.2 | npm | web/package.json | data store client (redis) |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET / | public | none | Redis |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET / | web/server.js:10 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Redis | redis | - | unknown | container: redis |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 1 of 1 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **info** `unknown-link-attributes` GET / handler -> Redis: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Redis -> GET / handler: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 1 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: compose-nginx-nodejs-redis (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 1 entry points are reachable from outside, 1 of them without a detected authentication control
- Insider with access to container: web1 (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)

## Gaps and questions

- `unknown_attribute` web/server.js: Question: is TLS terminated in front of the HTTP listener of web1? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` web/server.js:18: Question: what is the authentication and encryption of the link to Redis?
