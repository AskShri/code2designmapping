# code2design report: django-realworld

Commit `29c9d42831fa`, code2design 0.9.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 17 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 30 processes, 5 data stores, 1 external entities, 1 trust boundaries, 38 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 1 assets, 22 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 2 MISSING, 0 WEAK, 1 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `django-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 17 | conduit/apps/articles/models.py, conduit/apps/articles/relations.py, conduit/apps/articles/serializers.py, conduit/apps/articles/urls.py ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | requirements.txt |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 17 | conduit/__init__.py, conduit/apps/__init__.py, conduit/apps/articles/__init__.py, conduit/apps/articles/renderers.py ... |

## Coverage

| Language | Files parsed |
|---|---|
| python | 34 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, provided, py@0.5, synth@0.9.0

Facts: control 8, dependencies 1, entry_point 22, route_hook 1, router 5, router_mount 3, schema 17, store_access 50, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 30 |
| entities | 1 |
| stores | 5 |
| boundaries | 1 |
| flows | 38 |
| entry_points | 22 |
| controls | 5 |
| weaknesses | 10 |
| schemas | 17 |
| assets | 1 |
| threat_agents | 3 |
| gaps | 9 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 22 entry points, 9 without a detected authentication control (0 of them published outside the deployment)
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 6 declared in requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 high, 9 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| Django==1.10.5 | - | pypi | requirements.txt | - |
| PyJWT==1.4.2 | - | pypi | requirements.txt | - |
| django-cors-middleware==1.3.1 | - | pypi | requirements.txt | - |
| django-extensions==1.7.1 | - | pypi | requirements.txt | - |
| djangorestframework==3.4.4 | - | pypi | requirements.txt | - |
| six==1.10.0 | - | pypi | requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/tags | unknown | none | SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| GET /api (provided by djangorestframework DefaultRouter) | unknown | none | SQLite: authentication_user |
| GET /api/articles | unknown | none | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| GET /api/user | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: authentication_user |
| POST /api/users/login | unknown | none | SQLite: authentication_user |
| ANY /admin/login (provided by django.contrib.admin) | unknown | none | SQLite: authentication_user |
| DELETE /api/articles/{article_slug}/favorite | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| POST /api/articles/{article_slug}/favorite | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| POST /api/profiles/{username}/follow | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: authentication_user |
| POST /api/articles/{article_slug}/comments | unknown | IsAuthenticatedOrReadOnly | SQLite: articles_comment, SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user |
| GET /api/articles/{pk} | unknown | none | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| PATCH /api/user | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: authentication_user |
| GET /api/profiles/{username} | unknown | none | SQLite: profiles_profile, SQLite: authentication_user |
| GET /api/articles/{article_slug}/comments | unknown | none | SQLite: articles_comment, SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user |
| ANY /admin (provided by django.contrib.admin) | unknown | django admin staff session | SQLite: authentication_user |
| PUT /api/user | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: authentication_user |
| DELETE /api/articles/{article_slug}/comments/{comment_pk} | unknown | IsAuthenticatedOrReadOnly | SQLite: articles_comment, SQLite: authentication_user |
| PUT /api/articles/{pk} | unknown | IsAuthenticatedOrReadOnly | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| POST /api/articles | unknown | IsAuthenticatedOrReadOnly | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |
| DELETE /api/profiles/{username}/follow | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: authentication_user |
| POST /api/users | unknown | none | SQLite: authentication_user |
| GET /api/articles/feed | unknown | IsAuthenticated | SQLite: profiles_profile, SQLite: articles_article, SQLite: authentication_user, SQLite: articles_tag |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded SECRET_KEY | conduit/settings.py:23 |
| info | CWE-306 | no authentication control detected on GET /api/articles | conduit/apps/articles/urls.py:14 |
| info | CWE-306 | no authentication control detected on POST /api/users/login | conduit/apps/authentication/urls.py:10 |
| info | CWE-306 | no authentication control detected on GET /api/tags | conduit/apps/articles/urls.py:27 |
| info | CWE-306 | no authentication control detected on POST /api/users | conduit/apps/authentication/urls.py:9 |
| info | CWE-306 | no authentication control detected on GET /api/profiles/{username} | conduit/apps/profiles/urls.py:6 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{article_slug}/comments | conduit/apps/articles/urls.py:21 |
| info | CWE-306 | no authentication control detected on ANY /admin/login | conduit/urls.py:20 |
| info | CWE-306 | no authentication control detected on GET /api | conduit/urls.py:22 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{pk} | conduit/apps/articles/urls.py:14 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQLite: articles_comment | sqlite | - | unknown | - |
| SQLite: profiles_profile | sqlite | pii | unknown | - |
| SQLite: articles_article | sqlite | - | unknown | - |
| SQLite: authentication_user | sqlite | pii | unknown | - |
| SQLite: articles_tag | sqlite | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 22 of 22 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to repository: django-realworld reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{pk} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tags handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /admin/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/profiles/{username} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles handler
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded SECRET_KEY (conduit/settings.py:23)
- **info** `black-hole-or-miracle` process GET|PATCH|PUT /api/user handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /admin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles/{pk} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process signals has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/profiles/{username} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/articles handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/profiles/{username}/follow handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process views (apps/authentication) has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /admin/login handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/profiles/{username}/follow handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process views (apps/articles) has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/articles/{article_slug}/comments/{comment_pk} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/users handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/users/login handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process serializers (apps/articles) has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/tags handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process serializers (apps/authentication) has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PUT /api/articles/{pk} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process backends has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process views (apps/profiles) has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles/feed handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/articles/{article_slug}/favorite handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/articles/{article_slug}/favorite handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET|POST /api/articles/{article_slug}/comments handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` relations -> SQLite: articles_tag: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: profiles_profile -> views (apps/authentication): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: profiles_profile -> views (apps/profiles): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` signals -> SQLite: profiles_profile: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles_article -> POST /api/articles/{article_slug}/favorite handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: authentication_user -> backends: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles_comment -> views (apps/articles): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` serializers (apps/articles) -> SQLite: articles_comment: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: profiles_profile -> views (apps/articles): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: profiles_profile -> DELETE /api/profiles/{username}/follow handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles_article -> DELETE /api/articles/{article_slug}/favorite handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: profiles_profile -> POST /api/profiles/{username}/follow handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: authentication_user -> views (apps/authentication): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles_article -> views (apps/articles): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` serializers (apps/articles) -> SQLite: articles_article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles_tag -> relations: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: authentication_user -> serializers (apps/authentication): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles_tag -> views (apps/articles): authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: django-realworld (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 22 entry points are reachable from outside, 9 of them without a detected authentication control
- Insider with access to repository: django-realworld (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 5 data store(s), holds 0 secret(s) and processes 1 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 13 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` conduit/apps/articles/urls.py: Question: is TLS terminated in front of the HTTP listener of django-realworld? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` conduit/apps/articles/relations.py:11: Question: what is the authentication and encryption of the link to SQLite: articles_tag?
- `unknown_attribute` conduit/apps/authentication/views.py:53: Question: what is the authentication and encryption of the link to SQLite: profiles_profile?
- `unknown_attribute` conduit/apps/articles/views.py:185: Question: what is the authentication and encryption of the link to SQLite: articles_article?
- `unknown_attribute` conduit/apps/authentication/backends.py:84: Question: what is the authentication and encryption of the link to SQLite: authentication_user?
- `unknown_attribute` conduit/apps/articles/views.py:118: Question: what is the authentication and encryption of the link to SQLite: articles_comment?
- `unknown_attribute` conduit/apps/profiles/models.py:6: Question: is SQLite: profiles_profile encrypted at rest? It holds pii.
- `unknown_attribute` conduit/apps/authentication/models.py:56: Question: is SQLite: authentication_user encrypted at rest? It holds pii.
