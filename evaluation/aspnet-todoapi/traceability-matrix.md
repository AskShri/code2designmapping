# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 16 agent and asset pairs evaluated, shown as 9 rows for 4 agent groups; 7 group and asset pairs have no modelled path. 6 MISSING, 2 PRESENT, 1 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T2xA1 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /users/resetPassword (http, unknown); also via 7 more entry points with no control that stops this agent | HTTP client -> POST /users/resetPassword handler -> SQLite: AspNetUsers | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T2xA2 | Anonymous HTTP caller | unauthorized_external | User credentials | POST /users/resetPassword (http, unknown); also via 7 more entry points with no control that stops this agent | HTTP client -> POST /users/resetPassword handler -> SQLite: AspNetUsers | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA1 | Insider with access to repository: aspnet-todoapi | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | POST /users/manage/info handler -> SQLite: AspNetUsers | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA2 | Insider with access to repository: aspnet-todoapi | authorized_internal | User credentials | inside the boundary (process or container access) | POST /users/manage/info handler -> SQLite: AspNetUsers | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA1 | Authenticated HTTP caller | authorized_external | Personal data (PII) | POST /users/manage/info (http, unknown); also via 10 more entry points with no control that stops this agent | HTTP client -> POST /users/manage/info handler -> SQLite: AspNetUsers | MISSING (authorization not detected) | - | C3 MapIdentityApi.RequireAuthorization | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T4xA2 | Authenticated HTTP caller | authorized_external | User credentials | POST /users/manage/info (http, unknown); also via 10 more entry points with no control that stops this agent | HTTP client -> POST /users/manage/info handler -> SQLite: AspNetUsers | MISSING (authorization not detected) | - | C3 MapIdentityApi.RequireAuthorization | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T2xA4 | Anonymous HTTP caller | unauthorized_external | Functions guarded by RequireAuthorization in Todo.Api | GET /todos/{id} (http, unknown) | HTTP client -> GET /todos/{id} handler | PRESENT | C2 RequireAuthorization | - | - | - | a blocking control is on the path; whether it stops this agent is the team's call |
| T4xA4 | Authenticated HTTP caller | authorized_external | Functions guarded by RequireAuthorization in Todo.Api | GET /todos/{id} (http, unknown) | HTTP client -> GET /todos/{id} handler | PRESENT | C2 RequireAuthorization | - | - | - | a blocking control is on the path; whether it stops this agent is the team's call |
| T3xA4 | Insider with access to repository: aspnet-todoapi | authorized_internal | Functions guarded by RequireAuthorization in Todo.Api | inside the boundary (process or container access) | GET /todos/{id} handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Compromised external service: A1 Personal data (PII), A2 User credentials, A3 Secret Todos, A4 Functions guarded by RequireAuthorization in Todo.Api
- T2 Anonymous HTTP caller: A3 Secret Todos
- T3 Insider with access to repository: aspnet-todoapi: A3 Secret Todos
- T4 Authenticated HTTP caller: A3 Secret Todos

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A1 Personal data (PII) | GET /users/confirmEmail, POST /users/forgotPassword, POST /users/login, POST /users/refresh, POST /users/register, POST /users/resendConfirmationEmail, POST /users/resetPassword, POST /users/token/{provider} |
| A2 User credentials | GET /users/confirmEmail, POST /users/forgotPassword, POST /users/login, POST /users/refresh, POST /users/register, POST /users/resendConfirmationEmail, POST /users/resetPassword, POST /users/token/{provider} |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T3 | Insider with access to repository: aspnet-todoapi | authorized_internal | insider | repository: aspnet-todoapi | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T4 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Personal data (PII) | data | pii | SQLite: AspNetUsers | POST /users/manage/info handler, POST /users/resetPassword handler, POST /users/register handler, POST /users/resendConfirmationEmail handler, POST /users/token/{provider} handler, GET /users/manage/info handler, POST /users/manage/2fa handler, POST /users/login handler (+4) |
| A2 | User credentials | data | credential | SQLite: AspNetUsers | POST /users/manage/info handler, POST /users/resetPassword handler, POST /users/register handler, POST /users/resendConfirmationEmail handler, POST /users/token/{provider} handler, GET /users/manage/info handler, POST /users/manage/2fa handler, POST /users/login handler (+4) |
| A3 | Secret Todos | credential | secret | Todo.Api | Todo.Api |
| A4 | Functions guarded by RequireAuthorization in Todo.Api | privileged_function | internal | GET /todos/{id} handler, POST /todos handler, PUT /todos/{id} handler, GET /todos handler, DELETE /todos/{id} handler | GET /todos/{id} handler, POST /todos handler, PUT /todos/{id} handler, GET /todos handler, DELETE /todos/{id} handler |
