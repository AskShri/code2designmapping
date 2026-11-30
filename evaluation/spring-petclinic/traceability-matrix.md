# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 2 agent and asset pairs evaluated, shown as 2 rows for 2 agent groups; 0 group and asset pairs have no modelled path. 2 MISSING.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA1 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | POST /owners/{ownerId}/pets/new (http, unknown); also via 10 more entry points with no control that stops this agent | HTTP client -> POST /owners/{ownerId}/pets/new handler -> SQL database: owners | MISSING | - | - | C2 Valid | CWE-306 | no blocking control on the weakest path: potential attack path |
| T2xA1 | Insider with access to repository: spring-petclinic | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | POST /owners/{ownerId}/pets/new handler -> SQL database: owners | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A1 Personal data (PII) | GET /owners, GET /owners/{ownerId}, GET /owners/{ownerId}/edit, GET /owners/{ownerId}/pets/new, GET /owners/{ownerId}/pets/{petId}/edit, GET /owners/{ownerId}/pets/{petId}/visits/new, POST /owners/new, POST /owners/{ownerId}/edit, POST /owners/{ownerId}/pets/new, POST /owners/{ownerId}/pets/{petId}/edit, POST /owners/{ownerId}/pets/{petId}/visits/new |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T2 | Insider with access to repository: spring-petclinic | authorized_internal | insider | repository: spring-petclinic | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; read sensitive data it processes; tamper with the workload's processing | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Personal data (PII) | data | pii | SQL database: pets, SQL database: owners | POST /owners/{ownerId}/pets/new handler, POST /owners/new handler, VisitController, OwnerController, POST /owners/{ownerId}/pets/{petId}/visits/new handler, POST /owners/{ownerId}/pets/{petId}/edit handler, POST /owners/{ownerId}/edit handler, PetController (+1) |
