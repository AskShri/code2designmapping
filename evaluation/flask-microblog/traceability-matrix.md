# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 16 agent and asset pairs evaluated, shown as 8 rows for 4 agent groups; 8 group and asset pairs have no modelled path. 8 MISSING.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA2 | Compromised external service | third_party_dependency | Personal data (PII) | response to an outbound smtp call | SMTP mail relay -> app (ntsz) -> models -> Postgres: user | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA3 | Compromised external service | third_party_dependency | User credentials | response to an outbound smtp call | SMTP mail relay -> app (ntsz) -> models -> Postgres: user | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T2xA2 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /api/users (http, unknown); also via 8 more entry points with no control that stops this agent | HTTP client -> POST /api/users handler -> Postgres: user | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T2xA3 | Anonymous HTTP caller | unauthorized_external | User credentials | POST /api/users (http, unknown); also via 8 more entry points with no control that stops this agent | HTTP client -> POST /api/users handler -> Postgres: user | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA2 | Authenticated HTTP caller | authorized_external | Personal data (PII) | POST /follow/{username} (http, unknown); also via 18 more entry points with no control that stops this agent | HTTP client -> POST /follow/{username} handler -> Postgres: user | MISSING (authorization not detected) | - | C3 login_required | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T3xA3 | Authenticated HTTP caller | authorized_external | User credentials | POST /follow/{username} (http, unknown); also via 18 more entry points with no control that stops this agent | HTTP client -> POST /follow/{username} handler -> Postgres: user | MISSING (authorization not detected) | - | C3 login_required | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T4xA2 | Insider with access to container: app | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | POST /follow/{username} handler -> Postgres: user | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA3 | Insider with access to container: app | authorized_internal | User credentials | inside the boundary (process or container access) | POST /follow/{username} handler -> Postgres: user | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Compromised external service: A1 Secret MAIL_PASSWORD, A4 Secret SECRET_KEY
- T2 Anonymous HTTP caller: A1 Secret MAIL_PASSWORD, A4 Secret SECRET_KEY
- T3 Authenticated HTTP caller: A1 Secret MAIL_PASSWORD, A4 Secret SECRET_KEY
- T4 Insider with access to container: app: A1 Secret MAIL_PASSWORD, A4 Secret SECRET_KEY

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A2 Personal data (PII) | GET /auth/login, GET /auth/register, GET /auth/reset_password/{token}, GET /auth/reset_password_request, POST /api/users, POST /auth/login, POST /auth/register, POST /auth/reset_password/{token}, POST /auth/reset_password_request |
| A3 User credentials | GET /auth/login, GET /auth/register, GET /auth/reset_password/{token}, GET /auth/reset_password_request, POST /api/users, POST /auth/login, POST /auth/register, POST /auth/reset_password/{token}, POST /auth/reset_password_request |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T3 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |
| T4 | Insider with access to container: app | authorized_internal | insider | container: app | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret MAIL_PASSWORD | credential | secret | app (qfrm) | app (qfrm) |
| A2 | Personal data (PII) | data | pii | Postgres: user | POST /follow/{username} handler, GET /api/users/{id}/following handler, POST /api/users handler, tasks, forms (d3aj), POST /unfollow/{username} handler, GET /user/{username} handler, PUT /api/users/{id} handler (+13) |
| A3 | User credentials | data | credential | Postgres: user | GET/POST /auth/reset_password/{token} handler, POST /follow/{username} handler, GET /api/users/{id}/following handler, POST /api/users handler, tasks, forms (d3aj), POST /unfollow/{username} handler, GET /user/{username} handler (+12) |
| A4 | Secret SECRET_KEY | credential | secret | app (qfrm) | app (qfrm) |
