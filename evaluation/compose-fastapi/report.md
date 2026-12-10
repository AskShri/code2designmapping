# code2design report: compose-fastapi

Commit `2fee7d3e736c`, code2design 0.12.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 1 source files, 2 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 7 processes, 0 data stores, 1 external entities, 2 trust boundaries, 5 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 2 threat-agent groups, 0 assets, 1 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-fastapi` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 1 | app/main.py |
| Deployment descriptors (deployment view) | 2 | Dockerfile, compose.yaml |
| Dependency manifests | 1 | requirements.txt |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 1 | app/__init__.py |

## Coverage

| Language | Files parsed |
|---|---|
| python | 2 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, provided, py@0.5, synth@0.12.0

Facts: app 1, boundary_hint 2, dependencies 1, entry_point 5, router 2

## Model

| Collection | Count |
|---|---|
| processes | 7 |
| entities | 1 |
| stores | 0 |
| boundaries | 2 |
| flows | 5 |
| entry_points | 5 |
| controls | 0 |
| weaknesses | 1 |
| schemas | 0 |
| assets | 0 |
| threat_agents | 2 |
| gaps | 1 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 1 entry points, 1 without a detected authentication control (1 of them published outside the deployment); 4 infrastructure entry points (health, preflight, docs) not counted
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 2 declared in requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| fastapi==0.165.0 | - | pypi | requirements.txt | - |
| uvicorn==0.54.0 | - | pypi | requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /openapi.json (infrastructure) (provided by fastapi) | public | none | - |
| GET /redoc (infrastructure) (provided by fastapi) | public | none | - |
| GET /docs/oauth2-redirect (infrastructure) (provided by fastapi) | public | none | - |
| GET / | public | none | - |
| GET /docs (infrastructure) (provided by fastapi) | public | none | - |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET / | app/main.py:6 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 5 of 5 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /redoc handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /docs/oauth2-redirect handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /docs handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /openapi.json handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **info** `black-hole-or-miracle` process GET /docs/oauth2-redirect handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /openapi.json handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /redoc handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /docs handler has only inputs; a detector may be missing

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 5 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- Anonymous HTTP caller (confidence 0.9): 1 entry points are reachable from outside, 1 of them without a detected authentication control
- Insider with access to container: api (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic

## Gaps and questions

- `unknown_attribute` app/main.py: Question: is TLS terminated in front of the HTTP listener of api? Inbound flows are marked encryption=unknown until answered.
