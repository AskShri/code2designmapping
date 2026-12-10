# Control-path traceability matrix

Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding (else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.

Reach mode `flow`. 54 agent and asset pairs evaluated, shown as 21 rows for 6 agent groups; 33 group and asset pairs have no modelled path. 15 MISSING, 4 PRESENT, 2 INSIDE HOLDER.

Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; **PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held.

| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1xA3 | Insider with access to container: eshopwebmvc | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | ManageController -> SQL Server: AspNetUsers | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA4 | Insider with access to container: eshopwebmvc | authorized_internal | User credentials | inside the boundary (process or container access) | ManageController -> SQL Server: AspNetUsers | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T1xA5 | Insider with access to container: eshopwebmvc | authorized_internal | Financial data | inside the boundary (process or container access) | CatalogItemViewModelService -> SQL Server: CatalogItem | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA3 | Anonymous HTTP caller | unauthorized_external | Personal data (PII) | GET /Account/ConfirmEmail (http, public); also via 3 more entry points with no control that stops this agent | HTTP client -> GET /Account/ConfirmEmail handler -> SQL Server: AspNetUsers | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA4 | Anonymous HTTP caller | unauthorized_external | User credentials | GET /Account/ConfirmEmail (http, public); also via 3 more entry points with no control that stops this agent | HTTP client -> GET /Account/ConfirmEmail handler -> SQL Server: AspNetUsers | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T3xA5 | Anonymous HTTP caller | unauthorized_external | Financial data | POST /Basket (http, public); also via 5 more entry points with no control that stops this agent | HTTP client -> POST /Basket handler -> SQL Server: CatalogItem | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T4xA3 | Insider with access to repository: eshoponweb | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | OrderService -> SQL Server: Order | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA4 | Insider with access to repository: eshoponweb | authorized_internal | User credentials | inside the boundary (process or container access) | IdentityTokenClaimService -> SQL Server: AspNetUsers | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T4xA5 | Insider with access to repository: eshoponweb | authorized_internal | Financial data | inside the boundary (process or container access) | OrderService -> SQL Server: BasketItem | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T5xA3 | Authenticated HTTP caller | authorized_external | Personal data (PII) | POST /Manage/SendVerificationEmail (http, public); also via 26 more entry points with no control that stops this agent | HTTP client -> POST /Manage/SendVerificationEmail handler -> SQL Server: AspNetUsers | MISSING (authorization not detected) | - | C4 Authorize | C6 ValidateAntiForgeryToken | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T5xA4 | Authenticated HTTP caller | authorized_external | User credentials | POST /Manage/SendVerificationEmail (http, public); also via 23 more entry points with no control that stops this agent | HTTP client -> POST /Manage/SendVerificationEmail handler -> SQL Server: AspNetUsers | MISSING (authorization not detected) | - | C4 Authorize | C6 ValidateAntiForgeryToken | - | authentication only: no authorization control detected on the path (check object- and function-level access) |
| T5xA5 | Authenticated HTTP caller | authorized_external | Financial data | POST /Basket (http, public); also via 9 more entry points with no control that stops this agent | HTTP client -> POST /Basket handler -> SQL Server: CatalogItem | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T6xA3 | Insider with access to container: eshoppublicapi | authorized_internal | Personal data (PII) | inside the boundary (process or container access) | POST /api/authenticate handler -> SQL Server: AspNetUsers | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T6xA4 | Insider with access to container: eshoppublicapi | authorized_internal | User credentials | inside the boundary (process or container access) | POST /api/authenticate handler -> SQL Server: AspNetUsers | MISSING | - | - | - | CWE-306 | no blocking control on the weakest path: potential attack path |
| T6xA5 | Insider with access to container: eshoppublicapi | authorized_internal | Financial data | inside the boundary (process or container access) | DeleteCatalogItemEndpoint -> SQL Server: CatalogItem | MISSING | - | - | - | - | no blocking control on the weakest path: potential attack path |
| T3xA7 | Anonymous HTTP caller | unauthorized_external | Functions guarded by Authorize in eshopwebmvc | POST /Admin/EditCatalogItem (http, public) | HTTP client -> POST /Admin/EditCatalogItem handler | PRESENT | C10 Authorize | - | - | - | a blocking control is on the path; whether it stops this agent is the team's call |
| T3xA9 | Anonymous HTTP caller | unauthorized_external | Functions guarded by Authorize in eshoppublicapi | DELETE /api/catalog-items/{catalogItemId} (http, public) | HTTP client -> DELETE /api/catalog-items/{catalogItemId} handler | PRESENT | C5 Authorize | - | - | - | a blocking control is on the path; whether it stops this agent is the team's call |
| T5xA7 | Authenticated HTTP caller | authorized_external | Functions guarded by Authorize in eshopwebmvc | POST /Admin/EditCatalogItem (http, public) | HTTP client -> POST /Admin/EditCatalogItem handler | PRESENT | C10 Authorize | - | - | - | a blocking control is on the path; whether it stops this agent is the team's call |
| T5xA9 | Authenticated HTTP caller | authorized_external | Functions guarded by Authorize in eshoppublicapi | DELETE /api/catalog-items/{catalogItemId} (http, public) | HTTP client -> DELETE /api/catalog-items/{catalogItemId} handler | PRESENT | C5 Authorize | - | - | - | a blocking control is on the path; whether it stops this agent is the team's call |
| T1xA7 | Insider with access to container: eshopwebmvc | authorized_internal | Functions guarded by Authorize in eshopwebmvc | inside the boundary (process or container access) | POST /Admin/EditCatalogItem handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |
| T6xA9 | Insider with access to container: eshoppublicapi | authorized_internal | Functions guarded by Authorize in eshoppublicapi | inside the boundary (process or container access) | DELETE /api/catalog-items/{catalogItemId} handler (inside) | INSIDE HOLDER | - | - | - | - | the agent starts at the asset holder: no flow-level control can apply |

## Pairs with no modelled path

These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.

- T1 Insider with access to container: eshopwebmvc: A1 Secret CatalogConnection, A2 Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY, A6 Secret IdentityConnection, A8 Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY, A9 Functions guarded by Authorize in eshoppublicapi
- T2 Compromised external service: A1 Secret CatalogConnection, A2 Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY, A3 Personal data (PII), A4 User credentials, A5 Financial data, A6 Secret IdentityConnection, A7 Functions guarded by Authorize in eshopwebmvc, A8 Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY, A9 Functions guarded by Authorize in eshoppublicapi
- T3 Anonymous HTTP caller: A1 Secret CatalogConnection, A2 Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY, A6 Secret IdentityConnection, A8 Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY
- T4 Insider with access to repository: eshoponweb: A1 Secret CatalogConnection, A2 Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY, A6 Secret IdentityConnection, A7 Functions guarded by Authorize in eshopwebmvc, A8 Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY, A9 Functions guarded by Authorize in eshoppublicapi
- T5 Authenticated HTTP caller: A1 Secret CatalogConnection, A2 Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY, A6 Secret IdentityConnection, A8 Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY
- T6 Insider with access to container: eshoppublicapi: A1 Secret CatalogConnection, A2 Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY, A6 Secret IdentityConnection, A7 Functions guarded by Authorize in eshopwebmvc, A8 Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY

## Unguarded entry points per asset

Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.

| Asset | Entry points |
|---|---|
| A3 Personal data (PII) | GET /Account/ConfirmEmail, POST /Account/Login, POST /Account/Register, POST /api/authenticate |
| A4 User credentials | GET /Account/ConfirmEmail, POST /Account/Login, POST /Account/Register, POST /api/authenticate |
| A5 Financial data | GET /, GET /Basket, GET /api/catalog-items, GET /api/catalog-items/{catalogItemId}, POST /Account/Login, POST /Basket |

## Threat agent profiles

Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.

| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |
|---|---|---|---|---|---|---|---|---|---|
| T1 | Insider with access to container: eshopwebmvc | authorized_internal | insider | container: eshopwebmvc | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing | - | - | inferred |
| T2 | Compromised external service | third_party_dependency | third_party | outside all boundaries | - | return malicious responses; harvest data sent to it | - | - | inferred |
| T3 | Anonymous HTTP caller | unauthorized_external | anonymous | outside all boundaries | - | reach data or functions without authenticating | - | - | inferred |
| T4 | Insider with access to repository: eshoponweb | authorized_internal | insider | repository: eshoponweb | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; exfiltrate secrets; read sensitive data it processes; tamper with the workload's processing; abuse its outbound access | - | - | inferred |
| T5 | Authenticated HTTP caller | authorized_external | authenticated | outside all boundaries | authn | access other users' data; use functions beyond their role | - | - | inferred |
| T6 | Insider with access to container: eshoppublicapi | authorized_internal | insider | container: eshoppublicapi | authn, authz, rate_limit, input_validation, csrf, cors, security_headers, audit_log | read data stores directly; read sensitive data it processes; tamper with the workload's processing | - | - | inferred |

## Assets

| Key | Asset | Kind | Data classes | Held by | Processed by |
|---|---|---|---|---|---|
| A1 | Secret CatalogConnection | credential | secret | Infrastructure | Infrastructure |
| A2 | Secret AZURE_SQL_CATALOG_CONNECTION_STRING_KEY | credential | secret | eshopwebmvc | eshopwebmvc |
| A3 | Personal data (PII) | data | pii | SQL Server: AspNetUsers, SQL Server: Order | ManageController, POST /Manage/SendVerificationEmail handler, GET/POST /Manage/EnableAuthenticator handler, GET /Account/ConfirmEmail handler, GET/POST /Manage/SetPassword handler, POST /api/authenticate handler, GET /Manage/GenerateRecoveryCodesWarning handler, POST /Manage/Disable2fa handler (+17) |
| A4 | User credentials | data | credential | SQL Server: AspNetUsers | ManageController, POST /Manage/SendVerificationEmail handler, GET/POST /Manage/EnableAuthenticator handler, GET /Account/ConfirmEmail handler, GET/POST /Manage/SetPassword handler, POST /api/authenticate handler, GET /Manage/GenerateRecoveryCodesWarning handler, POST /Manage/Disable2fa handler (+14) |
| A5 | Financial data | data | financial | SQL Server: BasketItem, SQL Server: CatalogItem, SQL Server: OrderItem | DeleteCatalogItemEndpoint, UpdateCatalogItemEndpoint, CatalogItemGetByIdEndpoint, CatalogItemViewModelService, OrderService, POST /Basket handler, CreateCatalogItemEndpoint, GetMyOrdersHandler (+6) |
| A6 | Secret IdentityConnection | credential | secret | Infrastructure | Infrastructure |
| A7 | Functions guarded by Authorize in eshopwebmvc | privileged_function | internal | POST /Admin/EditCatalogItem handler, GET /Admin/EditCatalogItem handler | POST /Admin/EditCatalogItem handler, GET /Admin/EditCatalogItem handler |
| A8 | Secret AZURE_SQL_IDENTITY_CONNECTION_STRING_KEY | credential | secret | eshopwebmvc | eshopwebmvc |
| A9 | Functions guarded by Authorize in eshoppublicapi | privileged_function | internal | DELETE /api/catalog-items/{catalogItemId} handler, PUT /api/catalog-items handler, POST /api/catalog-items handler | DELETE /api/catalog-items/{catalogItemId} handler, PUT /api/catalog-items handler, POST /api/catalog-items handler |
