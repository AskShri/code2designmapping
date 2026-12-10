# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 42 agent and asset pairs evaluated, shown as 16 rows for 5 agent groups; 19 group and asset pairs have no modelled path. 15 MISSING, 1 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA1 | Compromised external service | third_party_dependency | Functions guarded by get_current_active_superuser in backend | response to an outbound smtp call | SMTP mail relay -> utils -> POST /api/v1/utils/test-email handler | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA3 | Compromised external service | third_party_dependency | Personal data (PII) | response to an outbound smtp call | SMTP mail relay -> utils | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA4 | Compromised external service | third_party_dependency | User credentials | response to an outbound smtp call | SMTP mail relay -> utils | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T2xA3 | Insider with access to container: backend | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | PATCH /api/v1/users/{user_id} handler -> Postgres: user | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T2xA4 | Insider with access to container: backend | authorized_internal | User credentials | inside the boundary (process or container access) | PATCH /api/v1/users/{user_id} handler -> Postgres: user | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA1 | Anonymous HTTP caller | unauthorized_external | Functions guarded by get_current_active_superuser in backend | POST /api/v1/users/signup (http, public) | HTTP client -> POST /api/v1/users/signup handler -> crud -> PATCH /api/v1/users/{user_id} handler | MISSING | - | - | C15 CORSMiddleware, C8 UserRegister (request schema) | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA3 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /api/v1/private/users (http, public); also via 4 more entry points with no control that stops this agent | HTTP client -> POST /api/v1/private/users handler -> Postgres: user | MISSING | - | - | C15 CORSMiddleware, C5 PrivateUserCreate (request schema) | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA4 | Anonymous HTTP caller | unauthorized_external | User credentials | POST /api/v1/private/users (http, public); also via 4 more entry points with no control that stops this agent | HTTP client -> POST /api/v1/private/users handler -> Postgres: user | MISSING | - | - | C15 CORSMiddleware, C5 PrivateUserCreate (request schema) | CWE-306 | no blocking control on the weakest path: potential attack path |
| T4xA2 | Insider with access to container: playwright (x2) | authorized_internal | Secret FIRST_SUPERUSER_PASSWORD | inside the boundary (process or container access) | playwright -> backend | MISSING | - | - | - | CWE-798 | no blocking control on the weakest path: potential attack path |
| T4xA5 | Insider with access to container: playwright (x2) | authorized_internal | Secret SENTRY_DSN | inside the boundary (process or container access) | playwright -> backend | MISSING | - | - | - | CWE-798 | no blocking control on the weakest path: potential attack path |
| T4xA6 | Insider with access to container: playwright (x2) | authorized_internal | Secret SMTP_PASSWORD | inside the boundary (process or container access) | playwright -> backend | MISSING | - | - | - | CWE-798 | no blocking control on the weakest path: potential attack path |
| T4xA7 | Insider with access to container: playwright (x2) | authorized_internal | Secret SECRET_KEY | inside the boundary (process or container access) | playwright -> backend | MISSING | - | - | - | CWE-798 | no blocking control on the weakest path: potential attack path |
| T5xA1 | Authenticated HTTP caller | authorized_external | Functions guarded by get_current_active_superuser in backend | GET /api/v1/items/{id} (http, public) | HTTP client -> GET /api/v1/items/{id} handler -> deps -> PATCH /api/v1/users/{user_id} handler | MISSING (authorization not detected) | - | C14 get_current_user | C15 CORSMiddleware | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T5xA3 | Authenticated HTTP caller | authorized_external | Personal data (PII) | DELETE /api/v1/users/me (http, public); also via 15 more entry points with no control that stops this agent | HTTP client -> DELETE /api/v1/users/me handler -> Postgres: user | MISSING (authorization not detected) | - | C4 get_current_user | C15 CORSMiddleware | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T5xA4 | Authenticated HTTP caller | authorized_external | User credentials | DELETE /api/v1/users/me (http, public); also via 15 more entry points with no control that stops this agent | HTTP client -> DELETE /api/v1/users/me handler -> Postgres: user | MISSING (authorization not detected) | - | C4 get_current_user | C15 CORSMiddleware | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T2xA1 | Insider with access to container: backend | authorized_internal | Functions guarded by get_current_active_superuser in backend | inside the boundary (process or container access) | PATCH /api/v1/users/{user_id} handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Compromised external service: A2 Secret FIRST_SUPERUSER_PASSWORD, A5 Secret SENTRY_DSN, A6 Secret SMTP_PASSWORD, A7 Secret SECRET_KEY
- T2 Insider with access to container: backend: A2 Secret FIRST_SUPERUSER_PASSWORD, A5 Secret SENTRY_DSN, A6 Secret SMTP_PASSWORD, A7 Secret SECRET_KEY
- T3 Anonymous HTTP caller: A2 Secret FIRST_SUPERUSER_PASSWORD, A5 Secret SENTRY_DSN, A6 Secret SMTP_PASSWORD, A7 Secret SECRET_KEY
- T4 Insider with access to repository: fastapi-full-stack: A1 Functions guarded by get_current_active_superuser in backend, A3 Personal data (PII), A4 User credentials
- T5 Authenticated HTTP caller: A2 Secret FIRST_SUPERUSER_PASSWORD, A5 Secret SENTRY_DSN, A6 Secret SMTP_PASSWORD, A7 Secret SECRET_KEY

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A3 Personal data (PII) | POST /api/v1/login/access-token, POST /api/v1/password-recovery/{email}, POST /api/v1/private/users, POST /api/v1/reset-password, POST /api/v1/users/signup |
| A4 User credentials | POST /api/v1/login/access-token, POST /api/v1/password-recovery/{email}, POST /api/v1/private/users, POST /api/v1/reset-password, POST /api/v1/users/signup |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Insider with access to container: backend | authorized_internal | insider | container: backend | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T3 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T4 | Insider with access to repository: fastapi-full-stack (x2) | authorized_internal | insider | repository: fastapi-full-stack, container: playwright | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | tamper with the workload's processing | - | - | inferred |
| T5 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Functions guarded by get_current_active_superuser in backend | privileged_function | internal | PATCH /api/v1/users/{user_id} handler, POST /api/v1/utils/test-email handler, GET /api/v1/users handler, POST /api/v1/users handler, DELETE /api/v1/users/{user_id} handler, POST /api/v1/password-recovery-html-content/{email} handler | PATCH /api/v1/users/{user_id} handler, POST /api/v1/utils/test-email handler, GET /api/v1/users handler, POST /api/v1/users handler, DELETE /api/v1/users/{user_id} handler, POST /api/v1/password-recovery-html-content/{email} handler |
| A2 | Secret FIRST_SUPERUSER_PASSWORD | credential | secret | backend | backend |
| A3 | Personal data (PII) | data | pii | Postgres: user | PATCH /api/v1/users/{user_id} handler, DELETE /api/v1/users/me handler, utils, POST /api/v1/users/signup handler, GET /api/v1/users handler, PATCH /api/v1/users/me handler, POST /api/v1/login/test-token handler, POST /api/v1/users handler (+8) |
| A4 | User credentials | data | credential | Postgres: user | PATCH /api/v1/users/{user_id} handler, DELETE /api/v1/users/me handler, utils, POST /api/v1/users/signup handler, GET /api/v1/users handler, POST /api/v1/login/access-token handler, PATCH /api/v1/users/me/password handler, POST /api/v1/users handler (+7) |
| A5 | Secret SENTRY_DSN | credential | secret | backend | backend |
| A6 | Secret SMTP_PASSWORD | credential | secret | backend | backend |
| A7 | Secret SECRET_KEY | credential | secret | backend | backend |
