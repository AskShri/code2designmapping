# code2design report: compose-django

Commit `2fee7d3e736c`, code2design 0.10.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 2 source files, 2 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 5 processes, 0 data stores, 1 external entities, 3 trust boundaries, 2 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 1 assets, 2 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `compose-django` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 2 | app/example/settings.py, app/example/urls.py |
| Deployment descriptors (deployment view) | 2 | app/Dockerfile, compose.yaml |
| Dependency manifests | 1 | app/requirements.txt |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 3 | app/example/__init__.py, app/example/wsgi.py, app/manage.py |

## Coverage

| Language | Files parsed |
|---|---|
| python | 5 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, provided, py@0.5, synth@0.10.0

Facts: boundary_hint 2, config_value 1, control 1, dependencies 1, entry_point 2, router 2

## Model

| Collection | Count |
|---|---|
| processes | 5 |
| entities | 1 |
| stores | 0 |
| boundaries | 3 |
| flows | 2 |
| entry_points | 2 |
| controls | 1 |
| weaknesses | 1 |
| schemas | 0 |
| assets | 1 |
| threat_agents | 3 |
| gaps | 1 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 2 entry points, 1 without a detected authentication control (1 of them published outside the deployment)
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 2 declared in app/requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| Django==5.2.19 | - | pypi | app/requirements.txt | - |
| environs==15.2.0 | - | pypi | app/requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| ANY /admin/login (provided by django.contrib.admin) | public | none | - |
| ANY /admin (provided by django.contrib.admin) | public | django admin staff session | - |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on ANY /admin/login | app/example/urls.py:20 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 2 of 2 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /admin/login handler
- **info** `black-hole-or-miracle` process ANY /admin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /admin/login handler has only inputs; a detector may be missing

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 2 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: compose-django (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Insider with access to container: web (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 0 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Anonymous HTTP caller (confidence 0.9): 2 entry points are reachable from outside, 1 of them without a detected authentication control
- Authenticated HTTP caller (confidence 0.9): 1 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unknown_attribute` app/example/urls.py: Question: is TLS terminated in front of the HTTP listener of web? Inbound flows are marked encryption=unknown until answered.
