# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 6 agent and asset pairs evaluated, shown as 0 rows for 4 agent groups; 4 group and asset pairs have no modelled path. .

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Compromised external service: A1 Secret DATABASE_PASSWORD
- T2 Insider with access to container: backend: A1 Secret DATABASE_PASSWORD
- T3 Anonymous HTTP caller: A1 Secret DATABASE_PASSWORD
- T4 Insider with access to container: frontend: A1 Secret DATABASE_PASSWORD

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T2 | Insider with access to container: backend (x3) | authorized_internal | insider | container: backend, network: private, network: public | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T3 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T4 | Insider with access to container: frontend | authorized_internal | insider | container: frontend | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | tamper with the workload's processing | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret DATABASE_PASSWORD | credential | secret | backend | backend |
