# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 36 agent and asset pairs evaluated, shown as 12 rows for 4 agent groups; 24 group and asset pairs have no modelled path. 12 MISSING.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA6 | Compromised external service | third_party_dependency | Personal data (PII) | response to an outbound https call | Postmark API -> auth (25os) -> MySQL: users | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA8 | Compromised external service | third_party_dependency | User credentials | response to an outbound https call | Github identity provider -> _route -> MySQL: accounts | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA9 | Compromised external service | third_party_dependency | Financial data | response to an outbound https call | Postmark API -> auth (25os) -> MySQL: users | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T2xA6 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /api/webhooks/stripe (http, unknown); also via 3 more entry points with no control that stops this agent | HTTP client -> POST /api/webhooks/stripe handler -> MySQL: users | MISSING | - | - | C3 stripe:webhooks.constructEvent | - | no blocking control on the weakest path: potential attack path |
| T2xA8 | Anonymous HTTP caller | unauthorized_external | User credentials | DELETE /api/posts/{postId} (http, unknown) | HTTP client -> DELETE /api/posts/{postId} handler -> route (wmhe) -> auth (25os) -> _route | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T2xA9 | Anonymous HTTP caller | unauthorized_external | Financial data | POST /api/webhooks/stripe (http, unknown); also via 3 more entry points with no control that stops this agent | HTTP client -> POST /api/webhooks/stripe handler -> MySQL: users | MISSING | - | - | C3 stripe:webhooks.constructEvent | - | no blocking control on the weakest path: potential attack path |
| T3xA6 | Insider with access to repository: nextjs-taxonomy | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | auth (25os) -> MySQL: users | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA8 | Insider with access to repository: nextjs-taxonomy | authorized_internal | User credentials | inside the boundary (process or container access) | _route -> MySQL: accounts | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA9 | Insider with access to repository: nextjs-taxonomy | authorized_internal | Financial data | inside the boundary (process or container access) | auth (25os) -> MySQL: users | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA6 | Authenticated HTTP caller | authorized_external | Personal data (PII) | PATCH /api/users/{userId} (http, unknown); also via 7 more entry points with no control that stops this agent | HTTP client -> PATCH /api/users/{userId} handler -> MySQL: users | MISSING (authorization not detected) | - | C1 getServerSession | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T4xA8 | Authenticated HTTP caller | authorized_external | User credentials | PATCH /api/users/{userId} (http, unknown) | HTTP client -> PATCH /api/users/{userId} handler -> auth (25os) -> _route | MISSING (authorization not detected) | - | C1 getServerSession | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T4xA9 | Authenticated HTTP caller | authorized_external | Financial data | PATCH /api/users/{userId} (http, unknown); also via 7 more entry points with no control that stops this agent | HTTP client -> PATCH /api/users/{userId} handler -> MySQL: users | MISSING (authorization not detected) | - | C1 getServerSession | - | - | authentication only: no authorization control detected on the path (check object- and function-level access) |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Compromised external service: A1 Secret POSTMARK_API_TOKEN, A2 Secret GITHUB_ACCESS_TOKEN, A3 Secret GITHUB_CLIENT_SECRET, A4 Secret STRIPE_WEBHOOK_SECRET, A5 Secret NEXTAUTH_SECRET, A7 Secret STRIPE_API_KEY
- T2 Anonymous HTTP caller: A1 Secret POSTMARK_API_TOKEN, A2 Secret GITHUB_ACCESS_TOKEN, A3 Secret GITHUB_CLIENT_SECRET, A4 Secret STRIPE_WEBHOOK_SECRET, A5 Secret NEXTAUTH_SECRET, A7 Secret STRIPE_API_KEY
- T3 Insider with access to repository: nextjs-taxonomy: A1 Secret POSTMARK_API_TOKEN, A2 Secret GITHUB_ACCESS_TOKEN, A3 Secret GITHUB_CLIENT_SECRET, A4 Secret STRIPE_WEBHOOK_SECRET, A5 Secret NEXTAUTH_SECRET, A7 Secret STRIPE_API_KEY
- T4 Authenticated HTTP caller: A1 Secret POSTMARK_API_TOKEN, A2 Secret GITHUB_ACCESS_TOKEN, A3 Secret GITHUB_CLIENT_SECRET, A4 Secret STRIPE_WEBHOOK_SECRET, A5 Secret NEXTAUTH_SECRET, A7 Secret STRIPE_API_KEY

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A6 Personal data (PII) | ANY /api/auth/{nextauth}, DELETE /api/posts/{postId}, PATCH /api/posts/{postId}, POST /api/webhooks/stripe |
| A9 Financial data | ANY /api/auth/{nextauth}, DELETE /api/posts/{postId}, PATCH /api/posts/{postId}, POST /api/webhooks/stripe |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T3 | Insider with access to repository: nextjs-taxonomy | authorized_internal | insider | repository: nextjs-taxonomy | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T4 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret POSTMARK_API_TOKEN | credential | secret | nextjs-taxonomy (qfrm) | nextjs-taxonomy (qfrm) |
| A2 | Secret GITHUB_ACCESS_TOKEN | credential | secret | nextjs-taxonomy (qfrm) | nextjs-taxonomy (qfrm) |
| A3 | Secret GITHUB_CLIENT_SECRET | credential | secret | nextjs-taxonomy (qfrm) | nextjs-taxonomy (qfrm) |
| A4 | Secret STRIPE_WEBHOOK_SECRET | credential | secret | nextjs-taxonomy (qfrm) | nextjs-taxonomy (qfrm) |
| A5 | Secret NEXTAUTH_SECRET | credential | secret | nextjs-taxonomy (qfrm) | nextjs-taxonomy (qfrm) |
| A6 | Personal data (PII) | data | pii | MySQL: users | auth (25os), PATCH /api/users/{userId} handler, _route, subscription, POST /api/webhooks/stripe handler, (...nextauth) |
| A7 | Secret STRIPE_API_KEY | credential | secret | nextjs-taxonomy (qfrm) | nextjs-taxonomy (qfrm) |
| A8 | User credentials | data | credential | MySQL: sessions, MySQL: accounts, MySQL: verification_tokens | _route, (...nextauth) |
| A9 | Financial data | data | financial | MySQL: users | auth (25os), PATCH /api/users/{userId} handler, _route, subscription, POST /api/webhooks/stripe handler, (...nextauth) |
