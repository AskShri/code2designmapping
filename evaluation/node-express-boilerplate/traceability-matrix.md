# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 10 agent and asset pairs evaluated, shown as 7 rows for 4 agent groups; 1 group and asset pairs have no modelled path. 7 MISSING.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA1 | Compromised external service | third_party_dependency | Personal data (PII) | response to an outbound smtp call | SMTP mail relay -> email.service | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T2xA1 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /v1/auth/register (http, public); also via 5 more entry points with no control that stops this agent | HTTP client -> POST /v1/auth/register handler -> user.service -> MongoDB: User | MISSING | - | - | C9 morgan.successHandler, C4 morgan.errorHandler, C11 helmet, C7 xss, C3 mongoSanitize, C5 cors, C6 authLimiter, C8 validate | CWE-306 | no blocking control on the weakest path: potential attack path |
| T2xA2 | Anonymous HTTP caller | unauthorized_external | User credentials | POST /v1/auth/reset-password (http, public); also via 6 more entry points with no control that stops this agent | HTTP client -> POST /v1/auth/reset-password handler -> auth.service -> MongoDB: Token | MISSING | - | - | C9 morgan.successHandler, C4 morgan.errorHandler, C11 helmet, C7 xss, C3 mongoSanitize, C5 cors, C6 authLimiter, C8 validate | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA1 | Insider with access to container: node-app (x2) | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | passport -> MongoDB: User | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA2 | Insider with access to container: node-app (x2) | authorized_internal | User credentials | inside the boundary (process or container access) | auth.service -> MongoDB: Token | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA1 | Authenticated HTTP caller | authorized_external | Personal data (PII) | POST /v1/users (http, public); also via 11 more entry points with no control that stops this agent | HTTP client -> POST /v1/users handler -> user.service -> MongoDB: User | MISSING (authorization not detected) | - | C1 auth | C9 morgan.successHandler, C4 morgan.errorHandler, C11 helmet, C7 xss, C3 mongoSanitize, C5 cors, C10 validate | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T4xA2 | Authenticated HTTP caller | authorized_external | User credentials | POST /v1/auth/reset-password (http, public); also via 12 more entry points with no control that stops this agent | HTTP client -> POST /v1/auth/reset-password handler -> auth.service -> MongoDB: Token | MISSING | - | - | C9 morgan.successHandler, C4 morgan.errorHandler, C11 helmet, C7 xss, C3 mongoSanitize, C5 cors, C6 authLimiter, C8 validate | CWE-306 | no blocking control on the weakest path: potential attack path |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Compromised external service: A2 User credentials

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A1 Personal data (PII) | POST /v1/auth/forgot-password, POST /v1/auth/login, POST /v1/auth/refresh-tokens, POST /v1/auth/register, POST /v1/auth/reset-password, POST /v1/auth/verify-email |
| A2 User credentials | POST /v1/auth/forgot-password, POST /v1/auth/login, POST /v1/auth/logout, POST /v1/auth/refresh-tokens, POST /v1/auth/register, POST /v1/auth/reset-password, POST /v1/auth/verify-email |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T3 | Insider with access to container: node-app (x2) | authorized_internal | insider | container: node-app, network: node-network | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T4 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Personal data (PII) | data | pii | MongoDB: User | POST /v1/users handler, POST /v1/auth/register handler, POST /v1/auth/login handler, POST /v1/auth/forgot-password handler, passport, email.service, user.service, PATCH /v1/users/{userId} handler |
| A2 | User credentials | data | credential | MongoDB: User, MongoDB: Token | auth.service, POST /v1/auth/reset-password handler, POST /v1/users handler, POST /v1/auth/register handler, POST /v1/auth/login handler, passport, POST /v1/auth/logout handler, user.service (+4) |
