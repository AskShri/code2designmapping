# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 12 agent and asset pairs evaluated, shown as 12 rows for 3 agent groups; 0 group and asset pairs have no modelled path. 6 MISSING, 4 UNVERIFIED, 2 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA2 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /api/auth/signin (http, unknown) | HTTP client -> POST /api/auth/signin handler -> MySQL: users | MISSING | - | - | C5 cors | CWE-306 | no blocking control on the weakest path: potential attack path |
| T1xA3 | Anonymous HTTP caller | unauthorized_external | User credentials | POST /api/auth/signin (http, unknown) | HTTP client -> POST /api/auth/signin handler -> MySQL: users | MISSING | - | - | C5 cors | CWE-306 | no blocking control on the weakest path: potential attack path |
| T2xA2 | Insider with access to repository: node-jwt-auth-sequelize | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | authJwt -> MySQL: users | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T2xA3 | Insider with access to repository: node-jwt-auth-sequelize | authorized_internal | User credentials | inside the boundary (process or container access) | authJwt -> MySQL: users | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA2 | Authenticated HTTP caller | authorized_external | Personal data (PII) | POST /api/auth/signin (http, unknown) | HTTP client -> POST /api/auth/signin handler -> MySQL: users | MISSING | - | - | C5 cors | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA3 | Authenticated HTTP caller | authorized_external | User credentials | POST /api/auth/signin (http, unknown) | HTTP client -> POST /api/auth/signin handler -> MySQL: users | MISSING | - | - | C5 cors | CWE-306 | no blocking control on the weakest path: potential attack path |
| T1xA1 | Anonymous HTTP caller | unauthorized_external | Functions guarded by authJwt.isAdmin in routes | GET /api/test/admin (http, unknown) | HTTP client -> GET /api/test/admin handler | UNVERIFIED | C1 authJwt.verifyToken, C3 authJwt.isAdmin | - | C5 cors | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T1xA4 | Anonymous HTTP caller | unauthorized_external | Functions guarded by verifySignUp.checkRolesExisted in routes | POST /api/auth/signup (http, unknown) | HTTP client -> POST /api/auth/signup handler | UNVERIFIED | C4 verifySignUp.checkRolesExisted | - | C5 cors | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T3xA1 | Authenticated HTTP caller | authorized_external | Functions guarded by authJwt.isAdmin in routes | GET /api/test/admin (http, unknown) | HTTP client -> GET /api/test/admin handler | UNVERIFIED | C3 authJwt.isAdmin | C1 authJwt.verifyToken | C5 cors | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T3xA4 | Authenticated HTTP caller | authorized_external | Functions guarded by verifySignUp.checkRolesExisted in routes | POST /api/auth/signup (http, unknown) | HTTP client -> POST /api/auth/signup handler | UNVERIFIED | C4 verifySignUp.checkRolesExisted | - | C5 cors | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T2xA1 | Insider with access to repository: node-jwt-auth-sequelize | authorized_internal | Functions guarded by authJwt.isAdmin in routes | inside the boundary (process or container access) | GET /api/test/admin handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |
| T2xA4 | Insider with access to repository: node-jwt-auth-sequelize | authorized_internal | Functions guarded by verifySignUp.checkRolesExisted in routes | inside the boundary (process or container access) | POST /api/auth/signup handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A2 Personal data (PII) | POST /api/auth/signin |
| A3 User credentials | POST /api/auth/signin |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T2 | Insider with access to repository: node-jwt-auth-sequelize | authorized_internal | insider | repository: node-jwt-auth-sequelize | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; read sensitive data it processes; tamper with the workload's processing | - | - | inferred |
| T3 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Functions guarded by authJwt.isAdmin in routes | privileged_function | internal | GET /api/test/admin handler | GET /api/test/admin handler |
| A2 | Personal data (PII) | data | pii | MySQL: users | authJwt, POST /api/auth/signup handler, verifySignUp, POST /api/auth/signin handler |
| A3 | User credentials | data | credential | MySQL: users | authJwt, POST /api/auth/signup handler, verifySignUp, POST /api/auth/signin handler |
| A4 | Functions guarded by verifySignUp.checkRolesExisted in routes | privileged_function | internal | POST /api/auth/signup handler | POST /api/auth/signup handler |
