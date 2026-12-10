# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 8 agent and asset pairs evaluated, shown as 4 rows for 4 agent groups; 4 group and asset pairs have no modelled path. 2 MISSING, 2 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA1 | Compromised external service | third_party_dependency | Secret STRIPE_SECRET_KEY | response to an outbound https call | Stripe API -> python (zyjt) | MISSING | - | - | - | CWE-489 | no blocking control on the weakest path: potential attack path |
| T1xA2 | Compromised external service | third_party_dependency | Secret STRIPE_WEBHOOK_SECRET | response to an outbound https call | Stripe API -> python (zyjt) | MISSING | - | - | - | CWE-489 | no blocking control on the weakest path: potential attack path |
| T3xA1 | Insider with access to repository: stripe-checkout-sample | authorized_internal | Secret STRIPE_SECRET_KEY | inside the boundary (process or container access) | python (zyjt) (inside) | INSIDE HOLDER | - | - | - | CWE-489 | the agent starts at the asset holder: no flow-level control can apply |
| T3xA2 | Insider with access to repository: stripe-checkout-sample | authorized_internal | Secret STRIPE_WEBHOOK_SECRET | inside the boundary (process or container access) | python (zyjt) (inside) | INSIDE HOLDER | - | - | - | CWE-489 | the agent starts at the asset holder: no flow-level control can apply |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T2 Anonymous HTTP caller: A1 Secret STRIPE_SECRET_KEY, A2 Secret STRIPE_WEBHOOK_SECRET
- T4 Authenticated HTTP caller: A1 Secret STRIPE_SECRET_KEY, A2 Secret STRIPE_WEBHOOK_SECRET

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T3 | Insider with access to repository: stripe-checkout-sample | authorized_internal | insider | repository: stripe-checkout-sample | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | exfiltrate secrets; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T4 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret STRIPE_SECRET_KEY | credential | secret | go, node, dotnet, nextjs, python (zyjt) | go, node, dotnet, nextjs, python (zyjt) |
| A2 | Secret STRIPE_WEBHOOK_SECRET | credential | secret | go, node, dotnet, nextjs, python (zyjt) | go, node, dotnet, nextjs, python (zyjt) |
