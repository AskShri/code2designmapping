# code2design report: compose-django

Commit `2fee7d3e736c`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 2 source files, 2 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 36 processes, 9 data stores, 1 external entities, 3 trust boundaries, 227 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 1 assets, 33 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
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

Detectors: config@0.5, py@0.5, synth@0.15.0

Facts: boundary_hint 2, config_value 1, control 1, dependencies 1, entry_point 33, router 2, router_mount 1, store_access 194

## Model

| Collection | Count |
|---|---|
| processes | 36 |
| entities | 1 |
| stores | 9 |
| boundaries | 3 |
| flows | 227 |
| entry_points | 33 |
| controls | 1 |
| weaknesses | 2 |
| schemas | 0 |
| assets | 1 |
| threat_agents | 3 |
| gaps | 10 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 33 entry points, 2 without a detected authentication control (2 of them published outside the deployment)
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 2 declared in app/requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 2 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| Django==5.2.19 | - | pypi | app/requirements.txt | - |
| environs==15.2.0 | - | pypi | app/requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /admin/auth/group/{object_id}/delete (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission (+3) |
| POST /admin/auth/group (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission (+3) |
| POST /admin/logout (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| GET /admin/auth/user/{object_id} (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+3) |
| GET /admin/auth/group/add (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: auth_group_permissions (+1) |
| POST /admin/auth/user/{object_id}/change (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+4) |
| GET /admin (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_admin_log |
| GET /admin/r/{content_type_id}/{object_id} (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type |
| POST /admin/password_change (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| GET /admin/auth/user/{object_id}/change (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+3) |
| GET /admin/auth/user/add (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+3) |
| POST /admin/auth/group/{object_id}/change (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: django_admin_log (+2) |
| POST /admin/auth/user (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+4) |
| POST /admin/auth/user/{object_id}/delete (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+4) |
| GET /admin/auth/group/{object_id}/history (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: django_admin_log (+2) |
| GET /admin/auth/user (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+3) |
| GET /admin/auth/user/{object_id}/history (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+4) |
| GET /admin/auth/user/{object_id}/password (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+3) |
| GET /admin/auth/group/{object_id}/delete (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission (+2) |
| GET /admin/password_change (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| GET /admin/auth/user/{object_id}/delete (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+3) |
| GET /admin/password_change/done (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| GET /admin/jsi18n (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| POST /admin/auth/group/add (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: django_admin_log (+2) |
| GET /admin/login (provided by django.contrib.admin) | public | none | SQLite: auth_user, SQLite: django_session |
| GET /admin/auth/group (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: auth_group_permissions (+1) |
| POST /admin/auth/user/{object_id}/password (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+4) |
| GET /admin/auth (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| POST /admin/login (provided by django.contrib.admin) | public | none | SQLite: auth_user, SQLite: django_session |
| GET /admin/auth/group/{object_id} (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: auth_group_permissions (+1) |
| POST /admin/auth/user/add (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user_groups, SQLite: auth_user, SQLite: auth_user_user_permissions, SQLite: django_session, SQLite: django_content_type (+4) |
| GET /admin/autocomplete (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session |
| GET /admin/auth/group/{object_id}/change (provided by django.contrib.admin) | public | django admin staff session | SQLite: auth_user, SQLite: django_session, SQLite: django_content_type, SQLite: auth_permission, SQLite: auth_group_permissions (+1) |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET /admin/login | app/example/urls.py:20 |
| info | CWE-306 | no authentication control detected on POST /admin/login | app/example/urls.py:20 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQLite: auth_user_groups | sqlite | - | unknown | - |
| SQLite: auth_user | sqlite | - | unknown | - |
| SQLite: auth_user_user_permissions | sqlite | - | unknown | - |
| SQLite: django_session | sqlite | - | unknown | - |
| SQLite: django_content_type | sqlite | - | unknown | - |
| SQLite: auth_permission | sqlite | - | unknown | - |
| SQLite: django_admin_log | sqlite | - | unknown | - |
| SQLite: auth_group_permissions | sqlite | - | unknown | - |
| SQLite: auth_group | sqlite | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 33 of 33 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /admin/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /admin/login handler
- **info** `black-hole-or-miracle` process GET /admin/r/{content_type_id}/{object_id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user/{object_id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/password_change handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/jsi18n handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user/{object_id}/delete handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/group/{object_id}/delete handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user/{object_id}/change handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/group/{object_id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user/{object_id}/password handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/login handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/group/add handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/group/{object_id}/history handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/group/{object_id}/change handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/password_change/done handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user/{object_id}/history handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/group handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/autocomplete handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/auth/user/add handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> GET /admin/auth/user/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_content_type -> POST /admin/auth/group/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/r/{content_type_id}/{object_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> GET /admin/auth/user/{object_id}/password handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user_user_permissions -> GET /admin/auth/user/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> POST /admin/auth/group/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> POST /admin/auth/user/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group -> GET /admin/auth/user/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user_groups -> GET /admin/auth/user/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user_groups -> POST /admin/auth/user/{object_id}/change handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/group/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/jsi18n handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> POST /admin/auth/group/{object_id}/change handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/group/{object_id}/change handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> POST /admin/auth/group/{object_id}/change handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group -> POST /admin/auth/user/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /admin/auth/group/{object_id}/delete handler -> SQLite: django_admin_log: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/autocomplete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/group/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> POST /admin/auth/group handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user_groups -> GET /admin/auth/user/{object_id}/history handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> POST /admin/auth/group/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/user/{object_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> POST /admin/auth/user/{object_id}/password handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> GET /admin/auth/user/{object_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/auth handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user_groups -> GET /admin/auth/group/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group -> GET /admin/auth/group/{object_id}/history handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> GET /admin/auth/user/{object_id}/history handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/group handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_admin_log -> GET /admin/auth/group/{object_id}/history handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> GET /admin/auth/user handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> GET /admin/auth/group/add handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/login handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /admin/auth/group handler -> SQLite: django_admin_log: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> POST /admin/logout handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> POST /admin/auth/group/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user_user_permissions -> POST /admin/auth/user/{object_id}/password handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/group/{object_id}/history handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> GET /admin/auth/user/{object_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /admin/auth/group handler -> SQLite: auth_group: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> GET /admin/auth/group handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> POST /admin/auth/group/{object_id}/change handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/auth/group handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_content_type -> POST /admin/auth/group/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_content_type -> GET /admin/auth/group/{object_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /admin/auth/user/add handler -> SQLite: django_admin_log: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_user -> GET /admin/password_change/done handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_permission -> POST /admin/auth/user/{object_id}/delete handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_content_type -> GET /admin/auth/group handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /admin/auth/group/add handler -> SQLite: django_admin_log: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> POST /admin/auth/user/{object_id}/password handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> POST /admin/auth/group/{object_id}/change handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: auth_group_permissions -> GET /admin/auth/user handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: django_session -> GET /admin/auth/user/add handler: authentication=unknown, encryption=unknown
- ... 137 more

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 33 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: compose-django (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Insider with access to container: web (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 9 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Anonymous HTTP caller (confidence 0.9): 33 entry points are reachable from outside, 2 of them without a detected authentication control
- Authenticated HTTP caller (confidence 0.9): 31 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unknown_attribute` app/example/urls.py: Question: is TLS terminated in front of the HTTP listener of web? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: auth_group_permissions?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: django_content_type?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: auth_user?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: auth_permission?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: auth_user_user_permissions?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: django_session?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: auth_group?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: auth_user_groups?
- `unknown_attribute` app/example/urls.py:20: Question: what is the authentication and encryption of the link to SQLite: django_admin_log?
