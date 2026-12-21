# code2design report: compose-nginx-flask-mongo

Commit `2fee7d3e736c`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 1 source files, 2 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 4 processes, 1 data stores, 1 external entities, 4 trust boundaries, 2 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 2 threat-agent groups, 0 assets, 1 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-nginx-flask-mongo` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 1 | flask/server.py |
| Deployment descriptors (deployment view) | 2 | compose.yaml, flask/Dockerfile |
| Dependency manifests | 1 | flask/requirements.txt |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 0 | - |

## Coverage

| Language | Files parsed |
|---|---|
| python | 1 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, py@0.5, synth@0.14.0

Facts: app 1, boundary_hint 4, declared_link 1, dependencies 1, entry_point 1, listener 1, router 1, store_access 2, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 4 |
| entities | 1 |
| stores | 1 |
| boundaries | 4 |
| flows | 2 |
| entry_points | 1 |
| controls | 0 |
| weaknesses | 2 |
| schemas | 0 |
| assets | 0 |
| threat_agents | 2 |
| gaps | 2 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 1 entry points, 1 without a detected authentication control (1 of them published outside the deployment)
- **listeners**: flask/server.py port os.environ.get("FLASK_SERVER_PORT", 9090
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 2 declared in flask/requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 medium, 1 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| Flask==3.1.3 | - | pypi | flask/requirements.txt | - |
| pymongo==4.20.1 | - | pypi | flask/requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET / | public | none | - (may be incomplete, see below) |

### Where reach may be incomplete

1 of 1 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| flask/server.py:11 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| medium | CWE-489 | debug=True on the application server | flask/server.py:21 |
| info | CWE-306 | no authentication control detected on GET / | flask/server.py:11 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MongoDB | mongodb | - | unknown | container: mongo |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 1 of 1 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `weakness-debug-mode-enabled` CWE-489 debug=True on the application server (flask/server.py:21)
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process flask has only outputs; a detector may be missing
- **info** `unknown-link-attributes` flask -> MongoDB: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 1 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: compose-nginx-flask-mongo (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- flask -> MongoDB (confidence 0.6): the mongodb client library is imported in flask/server.py but no call site could be resolved
- Insider with access to container: backend (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Anonymous HTTP caller (confidence 0.9): 1 entry points are reachable from outside, 1 of them without a detected authentication control

## Gaps and questions

- `unknown_attribute` flask/server.py: Question: is TLS terminated in front of the HTTP listener of backend? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` flask/server.py:5: Question: what is the authentication and encryption of the link to MongoDB?
