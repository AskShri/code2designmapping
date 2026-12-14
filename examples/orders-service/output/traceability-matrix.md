# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 15 agent and asset pairs evaluated, shown as 15 rows for 5 agent groups; 0 group and asset pairs have no modelled path. 11 MISSING, 3 UNVERIFIED, 1 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA1 | Compromised external service | third_party_dependency | Secret STRIPE_SECRET_KEY | response to an outbound https call | Stripe Payments API -> stripe | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA2 | Compromised external service | third_party_dependency | Personal data (PII) | response to an outbound https call | Stripe Payments API -> stripe -> service | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA3 | Compromised external service | third_party_dependency | Financial data | response to an outbound https call | Stripe Payments API -> stripe | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA2 | Insider with access to container: api | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | service -> Postgres: orders | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA3 | Insider with access to container: api | authorized_internal | Financial data | inside the boundary (process or container access) | service -> Postgres: orders | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA1 | Rogue merchant operator | - | Secret STRIPE_SECRET_KEY | inside the boundary (process or container access) | POST /orders handler -> service -> stripe | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA2 | Rogue merchant operator | - | Personal data (PII) | inside the boundary (process or container access) | POST /orders handler -> service -> Postgres: orders | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA3 | Rogue merchant operator | - | Financial data | inside the boundary (process or container access) | POST /orders handler -> service -> Postgres: orders | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T5xA1 | Authenticated HTTP caller | authorized_external | Secret STRIPE_SECRET_KEY | POST /orders (http, public) | HTTP client -> POST /orders handler -> service -> stripe | MISSING (authorization not detected) | - | C2 requireJwt | C3 rateLimit, C1 CreateOrderRequest.parse | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T5xA2 | Authenticated HTTP caller | authorized_external | Personal data (PII) | POST /orders (http, public); also via 1 more entry points with no control that stops this agent | HTTP client -> POST /orders handler -> service -> Postgres: orders | MISSING (authorization not detected) | - | C2 requireJwt | C3 rateLimit, C1 CreateOrderRequest.parse | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T5xA3 | Authenticated HTTP caller | authorized_external | Financial data | POST /orders (http, public); also via 1 more entry points with no control that stops this agent | HTTP client -> POST /orders handler -> service -> Postgres: orders | MISSING (authorization not detected) | - | C2 requireJwt | C3 rateLimit, C1 CreateOrderRequest.parse | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T2xA1 | Anonymous HTTP caller | unauthorized_external | Secret STRIPE_SECRET_KEY | POST /orders (http, public) | HTTP client -> POST /orders handler -> service -> stripe | UNVERIFIED | C2 requireJwt | - | C3 rateLimit, C1 CreateOrderRequest.parse | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T2xA2 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /orders (http, public) | HTTP client -> POST /orders handler -> service -> Postgres: orders | UNVERIFIED | C2 requireJwt | - | C3 rateLimit, C1 CreateOrderRequest.parse | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T2xA3 | Anonymous HTTP caller | unauthorized_external | Financial data | POST /orders (http, public) | HTTP client -> POST /orders handler -> service -> Postgres: orders | UNVERIFIED | C2 requireJwt | - | C3 rateLimit, C1 CreateOrderRequest.parse | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T3xA1 | Insider with access to container: api | authorized_internal | Secret STRIPE_SECRET_KEY | inside the boundary (process or container access) | stripe (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T3 | Insider with access to container: api | authorized_internal | insider | container: api | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T4 | Rogue merchant operator | - | insider | outside all boundaries | authn, rate_limit | create fraudulent orders | - | - | declared |
| T5 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret STRIPE_SECRET_KEY | credential | secret | stripe | stripe |
| A2 | Personal data (PII) | data | pii | Postgres: orders, Redis: order:* | POST /orders handler, service |
| A3 | Financial data | data | financial | Postgres: orders, Redis: order:* | stripe, POST /orders handler, service |
