# code2design report: flask-microblog

Commit `a975ef648643`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 20 source files, 1 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 41 processes, 8 data stores, 3 external entities, 1 trust boundaries, 105 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 4 assets, 36 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 8 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `flask-microblog` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 20 | app/__init__.py, app/api/__init__.py, app/api/auth.py, app/api/tokens.py ... |
| Deployment descriptors (deployment view) | 1 | Dockerfile |
| Dependency manifests | 1 | requirements.txt |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 4 | app/api/errors.py, app/auth/email.py, app/errors/handlers.py, microblog.py |

## Coverage

| Language | Files parsed |
|---|---|
| python | 24 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, provided, py@0.5, synth@0.15.0

Facts: app 1, boundary_hint 1, call_edge 62, config_value 2, control 24, dependencies 1, entry_point 36, outbound_call 7, router 7, router_mount 5, schema 27, store_access 101

## Model

| Collection | Count |
|---|---|
| processes | 41 |
| entities | 3 |
| stores | 8 |
| boundaries | 1 |
| flows | 105 |
| entry_points | 36 |
| controls | 4 |
| weaknesses | 11 |
| schemas | 24 |
| assets | 4 |
| threat_agents | 4 |
| gaps | 12 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 36 entry points, 11 without a detected authentication control (0 of them published outside the deployment)
- **exit points carrying sensitive data**: SMTP mail relay
- **third-party dependencies**: 54 declared in requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 11 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| Babel==2.13.1 | - | pypi | requirements.txt | - |
| Flask-HTTPAuth==4.8.0 | - | pypi | requirements.txt | - |
| Flask-Login==0.6.3 | - | pypi | requirements.txt | - |
| Flask-Mail==0.9.1 | - | pypi | requirements.txt | - |
| Flask-Migrate==4.0.5 | - | pypi | requirements.txt | - |
| Flask-Moment==1.0.5 | - | pypi | requirements.txt | - |
| Flask-SQLAlchemy==3.1.1 | - | pypi | requirements.txt | - |
| Flask-WTF==1.2.1 | - | pypi | requirements.txt | - |
| Flask==3.0.0 | - | pypi | requirements.txt | - |
| Jinja2==3.1.2 | - | pypi | requirements.txt | - |
| Mako==1.3.0 | - | pypi | requirements.txt | - |
| MarkupSafe==2.1.3 | - | pypi | requirements.txt | - |
| PyJWT==2.8.0 | - | pypi | requirements.txt | - |
| PySocks==1.7.1 | - | pypi | requirements.txt | - |
| Pygments==2.17.1 | - | pypi | requirements.txt | - |
| SQLAlchemy==2.0.23 | - | pypi | requirements.txt | - |
| WTForms==3.1.1 | - | pypi | requirements.txt | - |
| Werkzeug==3.0.1 | - | pypi | requirements.txt | - |
| aiosmtpd==1.4.4.post2 | - | pypi | requirements.txt | - |
| alembic==1.12.1 | - | pypi | requirements.txt | - |
| atpublic==4.0 | - | pypi | requirements.txt | - |
| attrs==23.1.0 | - | pypi | requirements.txt | - |
| blinker==1.7.0 | - | pypi | requirements.txt | - |
| certifi==2023.11.17 | - | pypi | requirements.txt | - |
| charset-normalizer==3.3.2 | - | pypi | requirements.txt | - |
| click==8.1.7 | - | pypi | requirements.txt | - |
| defusedxml==0.7.1 | - | pypi | requirements.txt | - |
| dnspython==2.4.2 | - | pypi | requirements.txt | - |
| elastic-transport==8.10.0 | - | pypi | requirements.txt | - |
| elasticsearch==8.11.0 | - | pypi | requirements.txt | - |
| email-validator==2.1.0.post1 | - | pypi | requirements.txt | - |
| flask-babel==4.0.0 | - | pypi | requirements.txt | - |
| greenlet==3.0.1 | - | pypi | requirements.txt | - |
| gunicorn==21.2.0 | - | pypi | requirements.txt | - |
| httpie==3.2.2 | - | pypi | requirements.txt | - |
| idna==3.4 | - | pypi | requirements.txt | - |
| itsdangerous==2.1.2 | - | pypi | requirements.txt | - |
| langdetect==1.0.9 | - | pypi | requirements.txt | - |
| markdown-it-py==3.0.0 | - | pypi | requirements.txt | - |
| mdurl==0.1.2 | - | pypi | requirements.txt | - |
| multidict==6.0.4 | - | pypi | requirements.txt | - |
| packaging==23.2 | - | pypi | requirements.txt | - |
| psycopg2-binary==2.9.9 | - | pypi | requirements.txt | - |
| python-dotenv==1.0.0 | - | pypi | requirements.txt | - |
| pytz==2023.3.post1 | - | pypi | requirements.txt | - |
| redis==5.0.1 | - | pypi | requirements.txt | - |
| requests-toolbelt==1.0.0 | - | pypi | requirements.txt | - |
| requests==2.31.0 | - | pypi | requirements.txt | - |
| rich==13.7.0 | - | pypi | requirements.txt | - |
| rq==1.15.1 | - | pypi | requirements.txt | - |
| setuptools==68.2.2 | - | pypi | requirements.txt | - |
| six==1.16.0 | - | pypi | requirements.txt | - |
| typing_extensions==4.8.0 | - | pypi | requirements.txt | - |
| urllib3==2.1.0 | - | pypi | requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /auth/login | unknown | none | Postgres: user |
| POST /auth/register | unknown | none | Postgres: user |
| DELETE /api/tokens | unknown | token_auth.login_required | - (may be incomplete, see below) |
| GET /index | unknown | login_required | Postgres: post, Postgres: user |
| PUT /api/users/{id} | unknown | token_auth.login_required | Postgres: user |
| POST /auth/login | unknown | none | Postgres: user |
| GET /api/users/{id}/following | unknown | token_auth.login_required | Postgres: user |
| POST /api/tokens | unknown | basic_auth.login_required | - (may be incomplete, see below) |
| GET /send_message/{recipient} | unknown | login_required | Postgres: user, Postgres: message |
| GET /api/users/{id} | unknown | token_auth.login_required | Postgres: user |
| GET /messages | unknown | login_required | Postgres: notification, Postgres: user, Postgres: message |
| POST /translate | unknown | login_required | api.cognitive.microsofttranslator.com, Postgres: user |
| GET /user/{username} | unknown | login_required | Postgres: user |
| GET /api/users | unknown | token_auth.login_required | - (may be incomplete, see below) |
| GET / | unknown | login_required | Postgres: post, Postgres: user |
| GET /explore | unknown | login_required | Postgres: user (may be incomplete, see below) |
| GET /search | unknown | login_required | Postgres: post, Elasticsearch, Postgres: user |
| GET /export_posts | unknown | login_required | Postgres: task, Redis: rq:*, Postgres: user (may be incomplete, see below) |
| POST /unfollow/{username} | unknown | login_required | Postgres: followers, Postgres: user |
| GET /user/{username}/popup | unknown | login_required | Postgres: user |
| POST /index | unknown | login_required | Postgres: post, Postgres: user |
| GET /auth/logout | unknown | none | - (may be incomplete, see below) |
| POST /follow/{username} | unknown | login_required | Postgres: followers, Postgres: user |
| GET /static/* (provided by flask static folder) | unknown | none | - |
| POST / | unknown | login_required | Postgres: post, Postgres: user |
| POST /send_message/{recipient} | unknown | login_required | Postgres: user, Postgres: message |
| GET /edit_profile | unknown | login_required | Postgres: user (may be incomplete, see below) |
| POST /auth/reset_password_request | unknown | none | SMTP mail relay, Postgres: user |
| GET /auth/reset_password_request | unknown | none | SMTP mail relay, Postgres: user |
| POST /api/users | unknown | none | Postgres: post, Postgres: followers, Postgres: user |
| GET /auth/reset_password/{token} | unknown | none | Postgres: user (may be incomplete, see below) |
| POST /edit_profile | unknown | login_required | Postgres: user (may be incomplete, see below) |
| POST /auth/reset_password/{token} | unknown | none | Postgres: user (may be incomplete, see below) |
| GET /auth/register | unknown | none | Postgres: user |
| GET /notifications | unknown | login_required | Postgres: notification, Postgres: user |
| GET /api/users/{id}/followers | unknown | token_auth.login_required | Postgres: user |

### Where reach may be incomplete

10 of 36 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| app/auth/routes.py:73 | reset_password() | reset_password() uses sqlalchemy, but no table or collection access in it was recognised | GET /auth/reset_password/{token}, POST /auth/reset_password/{token} |
| app/main/routes.py:99 | edit_profile() | edit_profile() uses sqlalchemy, but no table or collection access in it was recognised | GET /edit_profile, POST /edit_profile |
| app/api/tokens.py:6 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /api/tokens |
| app/api/tokens.py:14 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | DELETE /api/tokens |
| app/api/users.py:18 | get_users() | get_users() uses sqlalchemy, but no table or collection access in it was recognised | GET /api/users |
| app/auth/routes.py:33 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /auth/logout |
| app/main/routes.py:56 | explore() | explore() uses sqlalchemy, but no table or collection access in it was recognised | GET /explore |
| app/main/routes.py:221 | export_posts() | export_posts() uses sqlalchemy, but no table or collection access in it was recognised | GET /export_posts |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET /auth/reset_password/{token} | app/auth/routes.py:72 |
| info | CWE-306 | no authentication control detected on POST /api/users | app/api/users.py:45 |
| info | CWE-306 | no authentication control detected on GET /auth/reset_password_request | app/auth/routes.py:55 |
| info | CWE-306 | no authentication control detected on POST /auth/reset_password_request | app/auth/routes.py:55 |
| info | CWE-306 | no authentication control detected on GET /auth/logout | app/auth/routes.py:33 |
| info | CWE-306 | no authentication control detected on POST /auth/login | app/auth/routes.py:14 |
| info | CWE-306 | no authentication control detected on GET /auth/login | app/auth/routes.py:14 |
| info | CWE-306 | no authentication control detected on POST /auth/reset_password/{token} | app/auth/routes.py:72 |
| info | CWE-306 | no authentication control detected on GET /static/* | app/__init__.py:32 |
| info | CWE-306 | no authentication control detected on POST /auth/register | app/auth/routes.py:39 |
| info | CWE-306 | no authentication control detected on GET /auth/register | app/auth/routes.py:39 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| api.cognitive.microsofttranslator.com | system | api.cognitive.microsofttranslator.com |
| SMTP mail relay | system | - |
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres: task | postgres | - | unknown | - |
| Postgres: post | postgres | - | unknown | - |
| Redis: rq:* | redis | - | unknown | - |
| Elasticsearch | elasticsearch | - | unknown | - |
| Postgres: notification | postgres | - | unknown | - |
| Postgres: followers | postgres | - | unknown | - |
| Postgres: user | postgres | credential, pii | unknown | - |
| Postgres: message | postgres | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 36 of 36 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Compromised external service reaches Personal data (PII) with no control that stops it (row trace:4f7aofhhmu)
- **warning** `asset-without-control` Insider with access to container: app reaches Personal data (PII) with no control that stops it (row trace:qaupbvqd5f)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Compromised external service reaches User credentials with no control that stops it (row trace:g7ldx56zby)
- **warning** `asset-without-control` Insider with access to container: app reaches User credentials with no control that stops it (row trace:ij2nl2etwo)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /static/* handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /auth/logout handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET|POST /auth/reset_password/{token} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET|POST /auth/register handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET|POST /auth/reset_password_request handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET|POST /auth/login handler
- **info** `black-hole-or-miracle` process GET /api/users/{id}/following handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /auth/logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/tokens handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PUT /api/users/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/users/{id}/followers handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /static/* handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/users handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/users/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/tokens handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` app -> SMTP mail relay: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> POST /api/users handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> Postgres: notification: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> PUT /api/users/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: notification -> GET /notifications handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET|POST /send_message/{recipient} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /api/users/{id}/following handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` email -> SMTP mail relay: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` tests -> Postgres: post: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /user/{username} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /user/{username}/popup handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> Redis: rq:*: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` translate -> api.cognitive.microsofttranslator.com: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` Postgres: user -> forms: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> tasks: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: notification -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/users handler -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Elasticsearch -> search: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: followers -> tests: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET|POST /auth/reset_password_request handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: post -> tasks: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> POST /unfollow/{username} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: message -> GET /messages handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: post -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: task -> tasks: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> forms: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: message -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: post -> GET /search handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> tests: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` tests -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET / handler (+1 route) -> Postgres: post: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /api/users/{id}/followers handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> POST /follow/{username} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET|POST /auth/login handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` search -> Elasticsearch: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET|POST /send_message/{recipient} handler -> Postgres: message: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> Postgres: followers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: task -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET|POST /auth/register handler -> Postgres: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> auth: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> Postgres: task: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: followers -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: user -> GET /api/users/{id} handler: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Compromised external service (confidence 0.7): each of the 2 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 36 entry points are reachable from outside, 11 of them without a detected authentication control
- Authenticated HTTP caller (confidence 0.9): 25 entry points require authentication; a holder of valid credentials is a distinct agent
- Insider with access to container: app (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 8 data store(s), holds 2 secret(s) and processes 2 data asset(s)

## Gaps and questions

- `unknown_attribute` app/auth/routes.py: Question: is TLS terminated in front of the HTTP listener of app? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` app/__init__.py:38: Question: what is the authentication and encryption of the link to SMTP mail relay?
- `unknown_attribute` app/api/users.py:50: Question: what is the authentication and encryption of the link to Postgres: user?
- `unknown_attribute` app/models.py:203: Question: what is the authentication and encryption of the link to Postgres: notification?
- `unknown_attribute` tests.py:84: Question: what is the authentication and encryption of the link to Postgres: post?
- `unknown_attribute` app/models.py:210: Question: what is the authentication and encryption of the link to Redis: rq:*?
- `unknown_attribute` app/translate.py:14: Question: what is the authentication of the link to api.cognitive.microsofttranslator.com?
- `unknown_attribute` app/search.py:22: Question: what is the authentication and encryption of the link to Elasticsearch?
- `unknown_attribute` tests.py:45: Question: what is the authentication and encryption of the link to Postgres: followers?
- `unknown_attribute` app/main/routes.py:206: Question: what is the authentication and encryption of the link to Postgres: message?
- `unknown_attribute` app/tasks.py:20: Question: what is the authentication and encryption of the link to Postgres: task?
- `unknown_attribute` app/models.py:98: Question: is Postgres: user encrypted at rest? It holds credential, pii.
