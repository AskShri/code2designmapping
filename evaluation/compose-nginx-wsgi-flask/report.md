# code2design report: compose-nginx-wsgi-flask

Commit `2fee7d3e736c`, code2design 0.12.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 1 source files, 3 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 6 processes, 0 data stores, 1 external entities, 3 trust boundaries, 4 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 2 threat-agent groups, 0 assets, 4 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-nginx-wsgi-flask` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 1 | flask/app.py |
| Deployment descriptors (deployment view) | 3 | compose.yaml, flask/Dockerfile, nginx/Dockerfile |
| Dependency manifests | 1 | flask/requirements.txt |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 1 | flask/wsgi.py |

## Coverage

| Language | Files parsed |
|---|---|
| python | 2 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, py@0.5, synth@0.12.0

Facts: app 1, boundary_hint 4, declared_link 1, dependencies 1, entry_point 4, router 1

## Model

| Collection | Count |
|---|---|
| processes | 6 |
| entities | 1 |
| stores | 0 |
| boundaries | 3 |
| flows | 4 |
| entry_points | 4 |
| controls | 0 |
| weaknesses | 4 |
| schemas | 0 |
| assets | 0 |
| threat_agents | 2 |
| gaps | 1 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 4 entry points, 4 without a detected authentication control (4 of them published outside the deployment)
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 2 declared in flask/requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 4 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| Flask==3.1.3 | - | pypi | flask/requirements.txt | - |
| gunicorn==27.0.1 | - | pypi | flask/requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /flask-health-check | public | none | - |
| GET /info | public | none | - |
| GET / | public | none | - |
| GET /cache-me | public | none | - |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET /flask-health-check | flask/app.py:25 |
| info | CWE-306 | no authentication control detected on GET /info | flask/app.py:13 |
| info | CWE-306 | no authentication control detected on GET /cache-me | flask/app.py:9 |
| info | CWE-306 | no authentication control detected on GET / | flask/app.py:5 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 4 of 4 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /flask-health-check handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /info handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /cache-me handler
- **info** `black-hole-or-miracle` process GET /info handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /cache-me handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /flask-health-check handler has only inputs; a detector may be missing

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 4 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: compose-nginx-wsgi-flask (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Insider with access to container: flask-app (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Anonymous HTTP caller (confidence 0.9): 4 entry points are reachable from outside, 4 of them without a detected authentication control

## Gaps and questions

- `unknown_attribute` flask/app.py: Question: is TLS terminated in front of the HTTP listener of flask-app? Inbound flows are marked encryption=unknown until answered.
