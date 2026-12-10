# code2design report: fastapi-full-stack

Commit `a79cf1cd4c4b`, code2design 0.12.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 23 source files, 5 deployment descriptors and 4 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 38 processes, 2 data stores, 3 external entities, 5 trust boundaries, 82 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 5 threat-agent groups, 7 assets, 22 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 15 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `fastapi-full-stack` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 23 | backend/app/api/deps.py, backend/app/api/main.py, backend/app/api/routes/items.py, backend/app/api/routes/login.py ... |
| Deployment descriptors (deployment view) | 5 | backend/Dockerfile, compose.deploy.yml, compose.override.yml, compose.yml ... |
| Dependency manifests | 4 | backend/pyproject.toml, frontend/package.json, package.json, packages/react-email/package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 101 | backend/app/__init__.py, backend/app/alembic/env.py, backend/app/alembic/versions/1a31ce608336_add_cascade_delete_relationships.py, backend/app/alembic/versions/9c0a54914c78_add_max_length_for_string_varchar_.py ... |

## Coverage

| Language | Files parsed |
|---|---|
| python | 43 |
| tsx | 70 |
| typescript | 38 |
| (test files, not modelled) | 27 |

Detectors: config@0.5, js@0.5, provided, py@0.5, synth@0.12.0

Facts: app 1, boundary_hint 16, call_edge 40, config_value 4, control 34, declared_link 4, dependencies 2, entry_point 27, module 4, outbound_call 5, router 8, router_mount 6, schema 32, store_access 33, store_relation 1, weakness 4

## Model

| Collection | Count |
|---|---|
| processes | 38 |
| entities | 3 |
| stores | 2 |
| boundaries | 5 |
| flows | 82 |
| entry_points | 27 |
| controls | 16 |
| weaknesses | 9 |
| schemas | 32 |
| assets | 7 |
| threat_agents | 6 |
| gaps | 6 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 22 entry points, 5 without a detected authentication control (5 of them published outside the deployment); 5 infrastructure entry points (health, preflight, docs) not counted
- **exit points carrying sensitive data**: SMTP mail relay
- **third-party dependencies**: 37 declared in frontend/package.json, packages/react-email/package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 4 high, 5 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @hookform/resolvers | ^7.0.9 | npm | frontend/package.json | - |
| @radix-ui/react-avatar | ^1.3.1 | npm | frontend/package.json | - |
| @radix-ui/react-checkbox | ^1.4.1 | npm | frontend/package.json | - |
| @radix-ui/react-dialog | ^1.3.1 | npm | frontend/package.json | - |
| @radix-ui/react-dropdown-menu | ^2.2.1 | npm | frontend/package.json | - |
| @radix-ui/react-label | ^2.1.17 | npm | frontend/package.json | - |
| @radix-ui/react-radio-group | ^1.5.1 | npm | frontend/package.json | - |
| @radix-ui/react-scroll-area | ^1.4.0 | npm | frontend/package.json | - |
| @radix-ui/react-select | ^2.4.1 | npm | frontend/package.json | - |
| @radix-ui/react-separator | ^1.2.0 | npm | frontend/package.json | - |
| @radix-ui/react-slot | ^1.2.4 | npm | frontend/package.json | - |
| @radix-ui/react-tabs | ^1.2.1 | npm | frontend/package.json | - |
| @radix-ui/react-tooltip | ^1.4.1 | npm | frontend/package.json | - |
| @tailwindcss/vite | ^4.3.5 | npm | frontend/package.json | - |
| @tanstack/react-query | ^5.108.4 | npm | frontend/package.json | - |
| @tanstack/react-query-devtools | ^5.108.4 | npm | frontend/package.json | - |
| @tanstack/react-router | ^1.170.46 | npm | frontend/package.json | - |
| @tanstack/react-router-devtools | ^1.167.4 | npm | frontend/package.json | - |
| @tanstack/react-table | ^9.3.1 | npm | frontend/package.json | - |
| axios | 1.20.0 | npm | frontend/package.json | - |
| class-variance-authority | ^0.7.1 | npm | frontend/package.json | - |
| clsx | ^2.1.1 | npm | frontend/package.json | - |
| form-data | 4.0.6 | npm | frontend/package.json | - |
| lucide-react | ^1.81.0 | npm | frontend/package.json | - |
| react | ^19.3.1 | npm | frontend/package.json | - |
| react-dom | ^19.3.1 | npm | frontend/package.json | - |
| react-error-boundary | ^6.1.6 | npm | frontend/package.json | - |
| react-hook-form | ^7.92.0 | npm | frontend/package.json | - |
| react-icons | ^5.7.0 | npm | frontend/package.json | - |
| sonner | ^2.0.8 | npm | frontend/package.json | - |
| tailwind-merge | ^3.7.1 | npm | frontend/package.json | - |
| tailwindcss | ^4.2.1 | npm | frontend/package.json | - |
| zod | ^4.6.7 | npm | frontend/package.json | - |
| @react-email/components | 1.0.12 | npm | packages/react-email/package.json | - |
| react | ^19.3.1 | npm | packages/react-email/package.json | - |
| react-dom | ^19.3.1 | npm | packages/react-email/package.json | - |
| react-email | 6.11.16 | npm | packages/react-email/package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/v1/utils/health-check (infrastructure) | public | CORSMiddleware | - |
| POST /api/v1/utils/test-email | public | CORSMiddleware, get_current_active_superuser | SMTP mail relay, Postgres: user |
| GET /docs (infrastructure) (provided by fastapi) | public | none | - |
| PUT /api/v1/items/{id} | public | CORSMiddleware, ItemUpdate (request schema), get_current_user | Postgres: item, Postgres: user |
| DELETE /api/v1/items/{id} | public | CORSMiddleware, get_current_user | Postgres: item, Postgres: user |
| POST /api/v1/login/test-token | public | CORSMiddleware, get_current_user | Postgres: user |
| GET /api/v1/users/{user_id} | public | CORSMiddleware, get_current_user | Postgres: user |
| GET /api/v1/items/{id} | public | CORSMiddleware, get_current_user | Postgres: item, Postgres: user |
| GET /api/v1/items | public | CORSMiddleware, get_current_user | Postgres: item, Postgres: user |
| DELETE /api/v1/users/me | public | CORSMiddleware, get_current_user | Postgres: item, Postgres: user |
| POST /api/v1/private/users | public | CORSMiddleware, PrivateUserCreate (request schema) | Postgres: user |
| GET /api/v1/users/me | public | CORSMiddleware, get_current_user | Postgres: user |
| GET /docs/oauth2-redirect (infrastructure) (provided by fastapi) | public | none | - |
| GET /api/v1/users | public | CORSMiddleware, get_current_active_superuser | Postgres: user |
| POST /api/v1/items | public | CORSMiddleware, ItemCreate (request schema), get_current_user | Postgres: item, Postgres: user |
| GET /api/v1/openapi.json (infrastructure) (provided by fastapi) | public | none | - |
| DELETE /api/v1/users/{user_id} | public | CORSMiddleware, get_current_active_superuser, get_current_user | Postgres: item, Postgres: user |
| PATCH /api/v1/users/{user_id} | public | CORSMiddleware, get_current_active_superuser, UserUpdate (request schema) | Postgres: user |
| PATCH /api/v1/users/me/password | public | CORSMiddleware, UpdatePassword (request schema), get_current_user | Postgres: user |
| POST /api/v1/users/signup | public | CORSMiddleware, UserRegister (request schema) | Postgres: user |
| POST /api/v1/reset-password | public | CORSMiddleware, NewPassword (request schema) | Postgres: user |
| POST /api/v1/password-recovery-html-content/{email} | public | CORSMiddleware, get_current_active_superuser | Postgres: user |
| PATCH /api/v1/users/me | public | CORSMiddleware, UserUpdateMe (request schema), get_current_user | Postgres: user |
| GET /redoc (infrastructure) (provided by fastapi) | public | none | - |
| POST /api/v1/users | public | CORSMiddleware, get_current_active_superuser, UserCreate (request schema) | SMTP mail relay, Postgres: user |
| POST /api/v1/login/access-token | public | CORSMiddleware | Postgres: user |
| POST /api/v1/password-recovery/{email} | public | CORSMiddleware | SMTP mail relay, Postgres: user |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | POSTGRES_PASSWORD committed in .env | .env:17 |
| high | CWE-798 | SECRET_KEY committed in .env | .env:6 |
| high | CWE-798 | hard-coded token_type | backend/app/models.py:116 |
| high | CWE-798 | FIRST_SUPERUSER_PASSWORD committed in .env | .env:8 |
| info | CWE-306 | no authentication control detected on POST /api/v1/password-recovery/{email} | backend/app/api/routes/login.py:53 |
| info | CWE-306 | no authentication control detected on POST /api/v1/reset-password | backend/app/api/routes/login.py:77 |
| info | CWE-306 | no authentication control detected on POST /api/v1/private/users | backend/app/api/routes/private.py:23 |
| info | CWE-306 | no authentication control detected on POST /api/v1/users/signup | backend/app/api/routes/users.py:146 |
| info | CWE-306 | no authentication control detected on POST /api/v1/login/access-token | backend/app/api/routes/login.py:23 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| SMTP mail relay | system | - |
| Sentry | system | - |
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres: item | postgres | - | unknown | container: db |
| Postgres: user | postgres | credential, pii | unknown | container: db |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 27 of 27 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Functions guarded by get_current_active_superuser in backend with no control that stops it (row trace:myztijz2ae)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Functions guarded by get_current_active_superuser in backend with no control that stops it (row trace:dsdga6eh6f)
- **warning** `asset-without-control` Compromised external service reaches Functions guarded by get_current_active_superuser in backend with no control that stops it (row trace:jzlrvbn66b)
- **warning** `asset-without-control` Insider with access to container: playwright reaches Secret FIRST_SUPERUSER_PASSWORD with no control that stops it (row trace:yew3asydi4)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Compromised external service reaches Personal data (PII) with no control that stops it (row trace:4f7aofhhmu)
- **warning** `asset-without-control` Insider with access to container: backend reaches Personal data (PII) with no control that stops it (row trace:m3o5t5i3or)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Compromised external service reaches User credentials with no control that stops it (row trace:g7ldx56zby)
- **warning** `asset-without-control` Insider with access to container: backend reaches User credentials with no control that stops it (row trace:wegyo5itrw)
- **warning** `asset-without-control` Insider with access to container: playwright reaches Secret SENTRY_DSN with no control that stops it (row trace:mc6jr7653p)
- **warning** `asset-without-control` Insider with access to container: playwright reaches Secret SMTP_PASSWORD with no control that stops it (row trace:k5je2cp2qh)
- **warning** `asset-without-control` Insider with access to container: playwright reaches Secret SECRET_KEY with no control that stops it (row trace:vn7tit7shj)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /docs handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/v1/private/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /docs/oauth2-redirect handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /redoc handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/v1/utils/health-check handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/v1/login/access-token handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/v1/openapi.json handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/v1/users/signup handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/v1/reset-password handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/v1/password-recovery/{email} handler
- **warning** `weakness-plaintext-credentials` CWE-798 POSTGRES_PASSWORD committed in .env (.env:17)
- **warning** `weakness-plaintext-credentials` CWE-798 SECRET_KEY committed in .env (.env:6)
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded token_type (backend/app/models.py:116)
- **warning** `weakness-plaintext-credentials` CWE-798 FIRST_SUPERUSER_PASSWORD committed in .env (.env:8)
- **info** `black-hole-or-miracle` process GET /docs/oauth2-redirect handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/v1/utils/health-check handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process app has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /redoc handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /docs handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process deps has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/v1/openapi.json handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` PATCH /api/v1/users/me/password handler -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> db: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /api/v1/users/{user_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: item -> GET /api/v1/items/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/v1/private/users handler -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> PATCH /api/v1/users/{user_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: item -> GET /api/v1/items handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/v1/users/me handler -> Postgres: item: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/v1/items/{id} handler -> Postgres: item: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` utils -> SMTP mail relay: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: item -> DELETE /api/v1/items/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` playwright -> backend: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/v1/items handler -> Postgres: item: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/v1/users/{user_id} handler -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> crud: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` crud -> Postgres: item: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> deps: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /api/v1/items/{id} handler -> Postgres: item: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /api/v1/users handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> DELETE /api/v1/users/{user_id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/v1/users/{user_id} handler -> Postgres: item: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: item -> PUT /api/v1/items/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` app -> Sentry: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` PATCH /api/v1/users/me handler -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` crud -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/v1/users/me handler -> Postgres: user: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 27 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: fastapi-full-stack (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- playwright -> backend (confidence 0.7): PLAYWRIGHT_BASE_URL of service 'playwright' names host 'backend' in compose.override.yml; no call site was resolved in code
- Compromised external service (confidence 0.7): each of the 2 outbound dependencies is a potentially hostile responder
- Insider with access to container: backend (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 4 secret(s) and processes 2 data asset(s)
- Anonymous HTTP caller (confidence 0.9): 22 entry points are reachable from outside, 5 of them without a detected authentication control
- Insider with access to repository: fastapi-full-stack (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Authenticated HTTP caller (confidence 0.9): 17 entry points require authentication; a holder of valid credentials is a distinct agent
- Insider with access to container: playwright (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic

## Gaps and questions

- `unknown_attribute` backend/app/api/routes/utils.py: Question: is TLS terminated in front of the HTTP listener of backend? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` backend/app/api/routes/users.py:119: Question: what is the authentication and encryption of the link to Postgres: user?
- `unknown_attribute` backend/app/api/routes/items.py:53: Question: what is the authentication and encryption of the link to Postgres: item?
- `unknown_attribute` backend/app/utils.py:42: Question: what is the authentication and encryption of the link to SMTP mail relay?
- `unknown_attribute` backend/app/main.py:19: Question: what is the authentication of the link to Sentry?
- `unknown_attribute` backend/app/models.py:51: Question: is Postgres: user encrypted at rest? It holds credential, pii.
