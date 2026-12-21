# code2design report: aspnet-todoapi

Commit `307a1eadbbd7`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 12 source files, 0 deployment descriptors and 0 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 36 processes, 2 data stores, 6 external entities, 1 trust boundaries, 56 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 4 assets, 23 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 6 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `aspnet-todoapi` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 12 | Todo.Api/Authorization/CurrentUserExtensions.cs, Todo.Api/Program.cs, Todo.Api/TodoDbContext.cs, Todo.Api/Todos/Todo.cs ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 0 | - |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 15 | Todo.Api/Authorization/CheckCurrentUserAuthHandler.cs, Todo.Api/Authorization/CurrentUser.cs, Todo.Api/Extensions/OpenApiOptionsExtensions.cs, Todo.Api/Extensions/RateLimitExtensions.cs ... |

## Coverage

| Language | Files parsed |
|---|---|
| c_sharp | 33 |
| (test files, not modelled) | 6 |

Detectors: csharp@0.5, provided, synth@0.14.0

Facts: app 2, config_value 1, control 6, entry_point 28, listener 2, outbound_call 8, route_hook 1, router 7, router_mount 4, schema 2, store_access 26, weakness 4

## Model

| Collection | Count |
|---|---|
| processes | 36 |
| entities | 6 |
| stores | 2 |
| boundaries | 1 |
| flows | 56 |
| entry_points | 28 |
| controls | 4 |
| weaknesses | 17 |
| schemas | 2 |
| assets | 4 |
| threat_agents | 4 |
| gaps | 9 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 23 entry points, 13 without a detected authentication control (0 of them published outside the deployment); 5 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: Todo.Api/Program.cs port ?, Todo.Web/Server/Program.cs port ? (TLS)
- **exit points carrying sensitive data**: none detected
- **weaknesses**: 1 high, 3 medium, 13 info (see stride-table.md and findings.sarif)

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /todos | unknown | RequireAuthorization | SQLite: Todo, SQLite: AspNetUsers |
| GET /scalar/{documentName} (infrastructure) (provided by Scalar.AspNetCore) | unknown | none | - |
| ANY /health (infrastructure) (provided by Microsoft.AspNetCore.Diagnostics.HealthChecks) | unknown | none | - |
| POST /auth/register | unknown | none | todoapi |
| POST /users/token/{provider} | unknown | none | SQLite: AspNetUsers |
| GET /users/confirmEmail (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| POST /auth/login | unknown | none | todoapi |
| ANY /alive (infrastructure) (provided by Microsoft.AspNetCore.Diagnostics.HealthChecks) | unknown | none | - |
| GET /todos | unknown | RequireAuthorization | SQLite: Todo, SQLite: AspNetUsers |
| DELETE /todos/{id} | unknown | RequireAuthorization | SQLite: Todo, SQLite: AspNetUsers |
| POST /users/manage/info (provided by Microsoft.AspNetCore.Identity) | unknown | MapIdentityApi.RequireAuthorization | SQLite: AspNetUsers |
| POST /users/forgotPassword (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| POST /auth/logout | unknown | RequireAuthorization | - (may be incomplete, see below) |
| GET /todos/{id} | unknown | RequireAuthorization | SQLite: Todo, SQLite: AspNetUsers |
| POST /users/resendConfirmationEmail (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| POST /users/login (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| ANY /todos/{path} | unknown | RequireAuthorization | todoapi |
| GET /auth/login/{provider} | unknown | none | Auth0, Google, Microsoft identity platform, GitHub |
| POST /users/manage/2fa (provided by Microsoft.AspNetCore.Identity) | unknown | MapIdentityApi.RequireAuthorization | SQLite: AspNetUsers |
| POST /users/refresh (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| GET /users/manage/info (provided by Microsoft.AspNetCore.Identity) | unknown | MapIdentityApi.RequireAuthorization | SQLite: AspNetUsers |
| GET /openapi/v1.json (infrastructure) (provided by Microsoft.AspNetCore.OpenApi) | unknown | none | - |
| GET /auth/signin/{provider} | unknown | none | todoapi |
| POST /users/resetPassword (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| GET /scalar (infrastructure) (provided by Scalar.AspNetCore) | unknown | none | - |
| POST /users/register (provided by Microsoft.AspNetCore.Identity) | unknown | none | SQLite: AspNetUsers |
| ANY / | unknown | none | - (may be incomplete, see below) |
| PUT /todos/{id} | unknown | RequireAuthorization | SQLite: Todo, SQLite: AspNetUsers |

### Where reach may be incomplete

2 of 28 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| Todo.Api/Program.cs:62 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | ANY / |
| Todo.Web/Server/AuthApi.cs:40 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /auth/logout |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded AccessToken | Todo.Web/Server/Authentication/TokenNames.cs:5 |
| medium | CWE-319 | plain http:// to todoapi | Todo.Web/Server/AuthClient.cs:7 |
| medium | CWE-319 | plain http:// to todoapi | Todo.Web/Server/AuthClient.cs:33 |
| medium | CWE-319 | plain http:// to todoapi | Todo.Web/Server/AuthClient.cs:21 |
| info | CWE-306 | no authentication control detected on POST /users/refresh | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on POST /users/token/{provider} | Todo.Api/Users/UsersApi.cs:24 |
| info | CWE-306 | no authentication control detected on GET /auth/login/{provider} | Todo.Web/Server/AuthApi.cs:55 |
| info | CWE-306 | no authentication control detected on GET /auth/signin/{provider} | Todo.Web/Server/AuthApi.cs:64 |
| info | CWE-306 | no authentication control detected on POST /users/resendConfirmationEmail | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on POST /users/resetPassword | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on ANY / | Todo.Api/Program.cs:62 |
| info | CWE-306 | no authentication control detected on POST /users/forgotPassword | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on GET /users/confirmEmail | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on POST /users/login | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on POST /auth/login | Todo.Web/Server/AuthApi.cs:27 |
| info | CWE-306 | no authentication control detected on POST /users/register | Todo.Api/Users/UsersApi.cs:20 |
| info | CWE-306 | no authentication control detected on POST /auth/register | Todo.Web/Server/AuthApi.cs:14 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Auth0 | system | - |
| HTTP client | system | - |
| Google | system | accounts.google.com |
| Microsoft identity platform | system | login.microsoftonline.com |
| todoapi | system | todoapi |
| GitHub | system | github.com |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQLite: Todo | sqlite | - | unknown | - |
| SQLite: AspNetUsers | sqlite | credential, pii | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 28 of 28 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to repository: aspnet-todoapi reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to repository: aspnet-todoapi reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /scalar handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /auth/signin/{provider} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/forgotPassword handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /auth/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/token/{provider} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /openapi/v1.json handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /alive handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/resendConfirmationEmail handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/register handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /auth/register handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/refresh handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /users/confirmEmail handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/resetPassword handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /users/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /auth/login/{provider} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /scalar/{documentName} handler
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded AccessToken (Todo.Web/Server/Authentication/TokenNames.cs:5)
- **warning** `weakness-unencrypted-transport` CWE-319 plain http:// to todoapi (Todo.Web/Server/AuthClient.cs:7)
- **warning** `weakness-unencrypted-transport` CWE-319 plain http:// to todoapi (Todo.Web/Server/AuthClient.cs:33)
- **warning** `weakness-unencrypted-transport` CWE-319 plain http:// to todoapi (Todo.Web/Server/AuthClient.cs:21)
- **info** `black-hole-or-miracle` process GET /todos/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PUT /todos/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /scalar handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /openapi/v1.json handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /scalar/{documentName} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /alive handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /todos handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /auth/logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /users/resendConfirmationEmail handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /todos/{id} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /users/manage/info handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /users/refresh handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /users/forgotPassword handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CurrentUserExtensions has only inputs; a detector may be missing
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> POST /users/login handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /users/manage/2fa handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /users/login handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> POST /users/token/{provider} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /users/register handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> CurrentUserExtensions: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET /auth/login/{provider} handler -> Google: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` GET /auth/login/{provider} handler -> GitHub: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` SQLite: Todo -> PUT /todos/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> POST /users/refresh handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> GET /users/manage/info handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` ANY /todos/{path} handler -> todoapi: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` SQLite: Todo -> GET /todos handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /users/token/{provider} handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> POST /users/resendConfirmationEmail handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: AspNetUsers -> POST /users/forgotPassword handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET /auth/login/{provider} handler -> Microsoft identity platform: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` GET /users/confirmEmail handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: Todo -> GET /todos/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` AuthClient -> todoapi: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` SQLite: Todo -> DELETE /todos/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /todos handler -> SQLite: Todo: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /users/resetPassword handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET /auth/login/{provider} handler -> Auth0: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` POST /users/manage/info handler -> SQLite: AspNetUsers: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: aspnet-todoapi (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Compromised external service (confidence 0.7): each of the 5 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 23 entry points are reachable from outside, 13 of them without a detected authentication control
- Insider with access to repository: aspnet-todoapi (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 1 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 10 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` Todo.Api/Users/UsersApi.cs:20: Question: what is the authentication and encryption of the link to SQLite: AspNetUsers?
- `unknown_attribute` Todo.Web/Server/AuthApi.cs:59: Question: what is the authentication of the link to Google?
- `unknown_attribute` Todo.Web/Server/AuthApi.cs:59: Question: what is the authentication of the link to GitHub?
- `unknown_attribute` Todo.Api/Todos/TodoApi.cs:59: Question: what is the authentication and encryption of the link to SQLite: Todo?
- `unknown_attribute` Todo.Web/Server/TodoApi.cs:18: Question: what is the authentication of the link to todoapi?
- `unknown_attribute` Todo.Web/Server/AuthApi.cs:59: Question: what is the authentication of the link to Microsoft identity platform?
- `unknown_attribute` Todo.Web/Server/AuthApi.cs:59: Question: what is the authentication of the link to Auth0?
- `unknown_attribute` Todo.Api/TodoDbContext.cs:6: Question: is SQLite: AspNetUsers encrypted at rest? It holds credential, pii.
