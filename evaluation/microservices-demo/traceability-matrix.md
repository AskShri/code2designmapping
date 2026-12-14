# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 17 agent and asset pairs evaluated, shown as 0 rows for 7 agent groups; 7 group and asset pairs have no modelled path. .

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Insider with access to container: currencyservice: A1 Secret SPANNER_CONNECTION_STRING
- T2 Compromised external service: A1 Secret SPANNER_CONNECTION_STRING
- T3 Insider with access to container: shippingservice: A1 Secret SPANNER_CONNECTION_STRING
- T4 Workload inside the deployment calling HTTP client endpoints: A1 Secret SPANNER_CONNECTION_STRING
- T5 Anonymous HTTP caller: A1 Secret SPANNER_CONNECTION_STRING
- T6 Insider with access to container: shoppingassistantservice: A1 Secret SPANNER_CONNECTION_STRING
- T7 Insider with access to container: cartservice: A1 Secret SPANNER_CONNECTION_STRING

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Insider with access to container: currencyservice (x5) | authorized_internal | insider | container: currencyservice, container: loadgenerator, container: adservice, repository: microservices-demo, container: paymentservice | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | tamper with the workload's processing | - | - | inferred |
| T2 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T3 | Insider with access to container: shippingservice (x5) | authorized_internal | insider | container: shippingservice, container: checkoutservice, container: emailservice, container: frontend, container: recommendationservice | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T4 | Workload inside the deployment calling HTTP client endpoints (x2) | unauthorized_internal | insider | outside all boundaries, outside all boundaries | - | call internal services directly | - | - | inferred |
| T5 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T6 | Insider with access to container: shoppingassistantservice (x2) | authorized_internal | insider | container: shoppingassistantservice, container: productcatalogservice | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T7 | Insider with access to container: cartservice | authorized_internal | insider | container: cartservice | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; tamper with the workload's processing | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret SPANNER_CONNECTION_STRING | credential | secret | cartservice | cartservice |
