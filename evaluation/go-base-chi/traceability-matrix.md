# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 3 agent and asset pairs evaluated, shown as 3 rows for 3 agent groups; 0 group and asset pairs have no modelled path. 2 UNVERIFIED, 1 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA1 | Anonymous HTTP caller | unauthorized_external | Functions guarded by authorize.RequiresRole in admin | GET /admin (http, public) | HTTP client -> GET /admin handler | UNVERIFIED | C3 jwt.Authenticator, C1 authorize.RequiresRole | - | - | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T3xA1 | Authenticated HTTP caller | authorized_external | Functions guarded by authorize.RequiresRole in admin | GET /admin (http, public) | HTTP client -> GET /admin handler | UNVERIFIED | C1 authorize.RequiresRole | C3 jwt.Authenticator | - | - | a blocking control is on the path, but a link's authentication or encryption is unknown |
| T2xA1 | Insider with access to container: server | authorized_internal | Functions guarded by authorize.RequiresRole in admin | inside the boundary (process or container access) | GET /admin handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T2 | Insider with access to container: server | authorized_internal | insider | container: server | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; tamper with the workload's processing | - | - | inferred |
| T3 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Functions guarded by authorize.RequiresRole in admin | privileged_function | internal | GET /admin handler, GET /admin/accounts/{accountID} handler, GET /admin/accounts handler, POST /admin/accounts handler, PUT /admin/accounts/{accountID} handler, DELETE /admin/accounts/{accountID} handler | GET /admin handler, GET /admin/accounts/{accountID} handler, GET /admin/accounts handler, POST /admin/accounts handler, PUT /admin/accounts/{accountID} handler, DELETE /admin/accounts/{accountID} handler |
