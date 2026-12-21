# code2design report: eshoponweb

Commit `4da8212117e8`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 55 source files, 4 deployment descriptors and 0 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 91 processes, 14 data stores, 2 external entities, 5 trust boundaries, 205 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 6 threat-agent groups, 9 assets, 51 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 15 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `eshoponweb` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 55 | src/ApplicationCore/Constants/AuthorizationConstants.cs, src/ApplicationCore/Entities/BasketAggregate/Basket.cs, src/ApplicationCore/Entities/BasketAggregate/BasketItem.cs, src/ApplicationCore/Entities/CatalogBrand.cs ... |
| Deployment descriptors (deployment view) | 4 | docker-compose.override.yml, docker-compose.yml, src/PublicApi/Dockerfile, src/Web/Dockerfile |
| Dependency manifests | 0 | - |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 144 | src/ApplicationCore/CatalogSettings.cs, src/ApplicationCore/Entities/BaseEntity.cs, src/ApplicationCore/Entities/BuyerAggregate/Buyer.cs, src/ApplicationCore/Entities/BuyerAggregate/PaymentMethod.cs ... |

## Coverage

| Language | Files parsed |
|---|---|
| c_sharp | 244 |
| (test files, not modelled) | 45 |

Detectors: config@0.5, csharp@0.5, provided, synth@0.15.0

Facts: app 2, boundary_hint 7, call_edge 26, config_value 4, control 21, entry_point 58, listener 2, outbound_call 6, router 26, schema 8, store_access 164, store_relation 3, weakness 3

## Model

| Collection | Count |
|---|---|
| processes | 91 |
| entities | 2 |
| stores | 14 |
| boundaries | 5 |
| flows | 205 |
| entry_points | 57 |
| controls | 10 |
| weaknesses | 21 |
| schemas | 8 |
| assets | 9 |
| threat_agents | 6 |
| gaps | 23 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 51 entry points, 18 without a detected authentication control (18 of them published outside the deployment); 6 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: src/PublicApi/Program.cs port ? (TLS), src/Web/Program.cs port ? (TLS)
- **exit points carrying sensitive data**: none detected
- **weaknesses**: 3 high, 18 info (see stride-table.md and findings.sarif)

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /api/authenticate (path may lack a prefix) | public | none | SQL Server: AspNetUserTokens, SQL Server: AspNetRoles, SQL Server: AspNetUserRoles, SQL Server: AspNetUsers, SQL Server: AspNetUserClaims (+1) |
| GET /Order/MyOrders (path may lack a prefix) | public | Authorize | SQL Server: Order, SQL Server: OrderItem |
| GET /Order/Detail/{orderId} (path may lack a prefix) | public | Authorize | SQL Server: Order, SQL Server: OrderItem |
| GET /Account/ConfirmEmail (path may lack a prefix) | public | none | SQL Server: AspNetUsers |
| GET /Manage/TwoFactorAuthentication (path may lack a prefix) | public | Authorize | SQL Server: AspNetUserTokens, SQL Server: AspNetUsers |
| PUT /api/catalog-items (path may lack a prefix) | public | Authorize | SQL Server: CatalogItem |
| DELETE /api/catalog-items/{catalogItemId} (path may lack a prefix) | public | Authorize | SQL Server: CatalogItem |
| POST /Manage/SetPassword (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetRoles, SQL Server: AspNetUserRoles, SQL Server: AspNetUsers, SQL Server: AspNetUserClaims, SQL Server: AspNetRoleClaims |
| GET / (path may lack a prefix) | public | none | SQL Server: CatalogType, SQL Server: CatalogItem, SQL Server: CatalogBrand |
| GET /Manage/SetPassword (path may lack a prefix) | public | Authorize | SQL Server: AspNetUsers |
| GET /Basket (path may lack a prefix) | public | none | SQL Server: Basket, SQL Server: BasketItem, SQL Server: CatalogItem |
| POST /Account/Logout (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| POST /User/Logout (path may lack a prefix) | public | Authorize | - (may be incomplete, see below) |
| GET /swagger/index.html (infrastructure) (provided by Swashbuckle.AspNetCore) | public | none | - |
| GET /Manage/ExternalLogins (path may lack a prefix) | public | Authorize | SQL Server: AspNetUserLogins, SQL Server: AspNetUsers |
| POST /Admin/EditCatalogItem (path may lack a prefix) | public | Authorize | SQL Server: CatalogItem |
| GET /api/catalog-brands (path may lack a prefix) | public | none | SQL Server: CatalogBrand |
| GET /User (path may lack a prefix) | public | Authorize | SQL Server: AspNetRoles, SQL Server: AspNetUserRoles, SQL Server: AspNetUsers |
| GET /Basket/Success (path may lack a prefix) | public | Authorize | - (may be incomplete, see below) |
| POST /Account/Login (path may lack a prefix) | public | none | SQL Server: Basket, SQL Server: AspNetUserTokens, SQL Server: AspNetRoles, SQL Server: BasketItem, SQL Server: AspNetUserRoles (+3) |
| ANY /api_health_check (infrastructure) (provided by Microsoft.AspNetCore.Diagnostics.HealthChecks) | public | none | - |
| GET /Manage/ResetAuthenticatorWarning (path may lack a prefix) | public | Authorize | - (may be incomplete, see below) |
| GET /Manage/MyAccount (path may lack a prefix) | public | Authorize | SQL Server: AspNetUsers |
| POST /api/catalog-items (path may lack a prefix) | public | Authorize | SQL Server: CatalogItem |
| GET * (provided by Microsoft.AspNetCore.StaticFiles) | public | none | - |
| GET /swagger/{documentName}/swagger.json (infrastructure) (provided by Swashbuckle.AspNetCore) | public | none | - |
| GET /Error (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| POST /Manage/EnableAuthenticator (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUserTokens, SQL Server: AspNetUsers |
| GET /Account/Register (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| POST /Manage/LinkLogin (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUsers |
| POST /Account/Register (path may lack a prefix) | public | none | SQL Server: AspNetRoles, SQL Server: AspNetUserRoles, SQL Server: AspNetUsers, SQL Server: AspNetUserClaims, SQL Server: AspNetRoleClaims |
| GET /Manage/ChangePassword (path may lack a prefix) | public | Authorize | SQL Server: AspNetUsers |
| POST /Basket/Checkout (path may lack a prefix) | public | Authorize | SQL Server: Basket, SQL Server: BasketItem, SQL Server: CatalogItem, SQL Server: Order |
| GET /api/catalog-items/{catalogItemId} (path may lack a prefix) | public | none | SQL Server: CatalogItem |
| ANY /home_page_health_check (infrastructure) (provided by Microsoft.AspNetCore.Diagnostics.HealthChecks) | public | none | - |
| GET /Manage/LinkLoginCallback (path may lack a prefix) | public | Authorize | SQL Server: AspNetUserLogins, SQL Server: AspNetUsers |
| POST /Manage/ChangePassword (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetRoles, SQL Server: AspNetUserRoles, SQL Server: AspNetUsers, SQL Server: AspNetUserClaims, SQL Server: AspNetRoleClaims |
| GET /Manage/EnableAuthenticator (path may lack a prefix) | public | Authorize | SQL Server: AspNetUserTokens, SQL Server: AspNetUsers |
| POST /Manage/SendVerificationEmail (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUsers |
| POST /Manage/Disable2fa (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUsers |
| POST /Manage/GenerateRecoveryCodes (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUserTokens, SQL Server: AspNetUsers |
| GET /Account/Login (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| POST /Manage/RemoveLogin (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetRoles, SQL Server: AspNetUserLogins, SQL Server: AspNetUserRoles, SQL Server: AspNetUsers, SQL Server: AspNetUserClaims (+1) |
| GET /api/catalog-types (path may lack a prefix) | public | none | SQL Server: CatalogType |
| GET /swagger (infrastructure) (provided by Swashbuckle.AspNetCore) | public | none | - |
| GET /Basket/Checkout (path may lack a prefix) | public | Authorize | SQL Server: Basket, SQL Server: BasketItem, SQL Server: CatalogItem |
| GET /Account/Logout (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| GET /Privacy (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| POST /Basket (path may lack a prefix) | public | none | SQL Server: Basket, SQL Server: BasketItem, SQL Server: CatalogItem |
| GET /Admin/EditCatalogItem (path may lack a prefix) | public | Authorize | - (may be incomplete, see below) |
| GET /swagger/* (infrastructure) (provided by Swashbuckle.AspNetCore) | public | none | - |
| POST /Manage/MyAccount (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUsers |
| GET /api/catalog-items (path may lack a prefix) | public | none | SQL Server: CatalogItem |
| GET /Manage/GenerateRecoveryCodesWarning (path may lack a prefix) | public | Authorize | SQL Server: AspNetUsers |
| GET /Manage/ShowRecoveryCodes (path may lack a prefix) | public | Authorize | - (may be incomplete, see below) |
| GET /Manage/Disable2faWarning (path may lack a prefix) | public | Authorize | SQL Server: AspNetUsers |
| POST /Manage/ResetAuthenticator (path may lack a prefix) | public | Authorize, ValidateAntiForgeryToken | SQL Server: AspNetUserTokens, SQL Server: AspNetUsers |

### Routes that may be missing or shown under the wrong path

The entry points above are the ones the tool recognised. Check these places by hand: routes declared in a way the tool does not support are missing with their controls and everything they reach, and a prefix it could not resolve is missing from the paths under it.

- src/Web/Controllers/Api/BaseApiController.cs:8: a controller class for /api/[controller]/[action] is declared here, but no route of it was found (routes declared on an interface generated at build time, or a routing style the tool does not support).
- DELETE /api/catalog-items/{catalogItemId}, GET /, GET /Account/ConfirmEmail, GET /Account/Login (+46): the route prefix set at src/Web/Program.cs:76 (options.Conventions.Add(new RouteTokenTransformerConvention() is not a literal, so it may be missing from this path

### Where reach may be incomplete

11 of 57 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| src/Web/Areas/Identity/Pages/Account/Login.cshtml.cs:51 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Account/Login |
| src/Web/Areas/Identity/Pages/Account/Logout.cshtml.cs:27 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Account/Logout |
| src/Web/Areas/Identity/Pages/Account/Logout.cshtml.cs:42 | _logger.LogInformation() | this entry point reaches no store or service, and the tool could not tell whether _logger.LogInformation() runs the repository's own LogInformation() | POST /Account/Logout |
| src/Web/Areas/Identity/Pages/Account/Register.cshtml.cs:61 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Account/Register |
| src/Web/Controllers/ManageController.cs:389 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Manage/ShowRecoveryCodes |
| src/Web/Controllers/ManageController.cs:440 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Manage/ResetAuthenticatorWarning |
| src/Web/Controllers/UserController.cs:56 | _logger.LogInformation() | this entry point reaches no store or service, and the tool could not tell whether _logger.LogInformation() runs the repository's own LogInformation() | POST /User/Logout |
| src/Web/Pages/Admin/EditCatalogItem.cshtml.cs:24 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Admin/EditCatalogItem |
| src/Web/Pages/Basket/Success.cshtml.cs:14 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Basket/Success |
| src/Web/Pages/Error.cshtml.cs:14 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Error |
| src/Web/Pages/Privacy.cshtml.cs:7 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /Privacy |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded DEFAULT_PASSWORD | src/ApplicationCore/Constants/AuthorizationConstants.cs:8 |
| high | CWE-798 | SA_PASSWORD set in compose service 'sqlserver' | docker-compose.yml:23 |
| high | CWE-798 | hard-coded JWT_SECRET_KEY | src/ApplicationCore/Constants/AuthorizationConstants.cs:11 |
| info | CWE-306 | no authentication control detected on POST /Basket | src/Web/Pages/Basket/Index.cshtml.cs:33 |
| info | CWE-306 | no authentication control detected on POST /api/authenticate | src/PublicApi/AuthEndpoints/AuthenticateEndpoint.cs:29 |
| info | CWE-306 | no authentication control detected on GET /Account/Logout | src/Web/Areas/Identity/Pages/Account/Logout.cshtml.cs:27 |
| info | CWE-306 | no authentication control detected on POST /Account/Register | src/Web/Areas/Identity/Pages/Account/Register.cshtml.cs:66 |
| info | CWE-306 | no authentication control detected on POST /Account/Login | src/Web/Areas/Identity/Pages/Account/Login.cshtml.cs:68 |
| info | CWE-306 | no authentication control detected on GET / | src/Web/Pages/Index.cshtml.cs:18 |
| info | CWE-306 | no authentication control detected on GET /api/catalog-types | src/PublicApi/CatalogTypeEndpoints/CatalogTypeListEndpoint.cs:27 |
| info | CWE-306 | no authentication control detected on GET /Error | src/Web/Pages/Error.cshtml.cs:14 |
| info | CWE-306 | no authentication control detected on GET /api/catalog-items/{catalogItemId} | src/PublicApi/CatalogItemEndpoints/CatalogItemGetByIdEndpoint.cs:25 |
| info | CWE-306 | no authentication control detected on POST /Account/Logout | src/Web/Areas/Identity/Pages/Account/Logout.cshtml.cs:31 |
| info | CWE-306 | no authentication control detected on GET * | src/Web/Program.cs:186 |
| info | CWE-306 | no authentication control detected on GET /Basket | src/Web/Pages/Basket/Index.cshtml.cs:28 |
| info | CWE-306 | no authentication control detected on GET /Privacy | src/Web/Pages/Privacy.cshtml.cs:7 |
| info | CWE-306 | no authentication control detected on GET /Account/Login | src/Web/Areas/Identity/Pages/Account/Login.cshtml.cs:51 |
| info | CWE-306 | no authentication control detected on GET /Account/ConfirmEmail | src/Web/Areas/Identity/Pages/Account/ConfirmEmail.cshtml.cs:23 |
| info | CWE-306 | no authentication control detected on GET /Account/Register | src/Web/Areas/Identity/Pages/Account/Register.cshtml.cs:61 |
| info | CWE-306 | no authentication control detected on GET /api/catalog-items | src/PublicApi/CatalogItemEndpoints/CatalogItemListPagedEndpoint.cs:31 |
| info | CWE-306 | no authentication control detected on GET /api/catalog-brands | src/PublicApi/CatalogBrandEndpoints/CatalogBrandListEndpoint.cs:27 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Unresolved HTTP target | system | - |
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQL Server: Basket | mssql | - | unknown | container: sqlserver |
| SQL Server: AspNetUserTokens | mssql | - | unknown | container: sqlserver |
| SQL Server: AspNetRoles | mssql | - | unknown | container: sqlserver |
| SQL Server: BasketItem | mssql | financial | unknown | container: sqlserver |
| SQL Server: AspNetUserLogins | mssql | - | unknown | container: sqlserver |
| SQL Server: AspNetUserRoles | mssql | - | unknown | container: sqlserver |
| SQL Server: CatalogType | mssql | - | unknown | container: sqlserver |
| SQL Server: CatalogItem | mssql | financial | unknown | container: sqlserver |
| SQL Server: AspNetUsers | mssql | credential, pii | unknown | container: sqlserver |
| SQL Server: AspNetUserClaims | mssql | - | unknown | container: sqlserver |
| SQL Server: AspNetRoleClaims | mssql | - | unknown | container: sqlserver |
| SQL Server: CatalogBrand | mssql | - | unknown | container: sqlserver |
| SQL Server: Order | mssql | pii | unknown | container: sqlserver |
| SQL Server: OrderItem | mssql | financial | unknown | container: sqlserver |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 5 L2 views (dfd-l2-*.mmd); 40 of 57 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

Entry points with no sequence diagram (17): ANY /api_health_check, ANY /home_page_health_check, DELETE /api/catalog-items/{catalogItemId}, GET /Admin/EditCatalogItem, GET /Basket/Success, GET /Manage/ResetAuthenticatorWarning, GET /Manage/SetPassword, GET /Manage/ShowRecoveryCodes, GET /swagger, GET /swagger/*, GET /swagger/index.html, GET /swagger/{documentName}/swagger.json, POST /Manage/MyAccount, POST /Manage/SendVerificationEmail, POST /User/Logout, POST /api/catalog-items, PUT /api/catalog-items

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to container: eshoppublicapi reaches Personal data (PII) with no control that stops it (row trace:cucatmirom)
- **warning** `asset-without-control` Insider with access to container: eshopwebmvc reaches Personal data (PII) with no control that stops it (row trace:dbousb23v4)
- **warning** `asset-without-control` Insider with access to repository: eshoponweb reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to container: eshoppublicapi reaches User credentials with no control that stops it (row trace:7shytax2fq)
- **warning** `asset-without-control` Insider with access to container: eshopwebmvc reaches User credentials with no control that stops it (row trace:dgempxmmvf)
- **warning** `asset-without-control` Insider with access to repository: eshoponweb reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Financial data with no control that stops it (row trace:plvmiwcd4f)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Financial data with no control that stops it (row trace:4cuhiwckps)
- **warning** `asset-without-control` Insider with access to container: eshoppublicapi reaches Financial data with no control that stops it (row trace:ngz6yikkze)
- **warning** `asset-without-control` Insider with access to container: eshopwebmvc reaches Financial data with no control that stops it (row trace:2abxmen5z4)
- **warning** `asset-without-control` Insider with access to repository: eshoponweb reaches Financial data with no control that stops it (row trace:dk55l73vdc)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Basket handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /swagger/index.html handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/catalog-brands handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Account/ConfirmEmail handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/catalog-types handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET * handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /api_health_check handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Account/Register handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /Account/Register handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /home_page_health_check handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Account/Logout handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/authenticate handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /Account/Logout handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Error handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /Basket handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /swagger handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /swagger/* handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Privacy handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /swagger/{documentName}/swagger.json handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/catalog-items handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/catalog-items/{catalogItemId} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /Account/Login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /Account/Login handler
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded DEFAULT_PASSWORD (src/ApplicationCore/Constants/AuthorizationConstants.cs:8)
- **warning** `weakness-plaintext-credentials` CWE-798 SA_PASSWORD set in compose service 'sqlserver' (docker-compose.yml:23)
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded JWT_SECRET_KEY (src/ApplicationCore/Constants/AuthorizationConstants.cs:11)
- **info** `black-hole-or-miracle` process OrderWithItemsByIdSpec has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET * handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /Manage/SendVerificationEmail handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/ResetAuthenticatorWarning handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CatalogBrandListEndpoint has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/SetPassword handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CatalogItemGetByIdEndpoint has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/GenerateRecoveryCodesWarning handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process BasketQueryService has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Error handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /swagger handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process BasketWithItemsSpecification has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/ExternalLogins handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /swagger/{documentName}/swagger.json handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process IdentityTokenClaimService has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Basket/Success handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/MyAccount handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Admin/EditCatalogItem handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Privacy handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /swagger/index.html handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /User/Logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/Disable2faWarning handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CustomAuthStateProvider has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process CatalogItemListPagedEndpoint has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /Manage/LinkLogin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CustomerOrdersWithItemsSpecification has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Account/Logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/ChangePassword handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /swagger/* handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /api_health_check handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CustomerOrdersSpecification has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process CatalogLookupDataService has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Account/Login handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /home_page_health_check handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Manage/TwoFactorAuthentication handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /Account/Logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /Account/Register handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process HttpService has only outputs; a detector may be missing
- ... 124 more

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 57 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: eshoponweb (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Insider with access to container: eshopwebmvc (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 12 data store(s), holds 2 secret(s) and processes 3 data asset(s)
- Compromised external service (confidence 0.7): each of the 1 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 51 entry points are reachable from outside, 18 of them without a detected authentication control
- Insider with access to repository: eshoponweb (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 10 data store(s), holds 2 secret(s) and processes 3 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 33 entry points require authentication; a holder of valid credentials is a distinct agent
- Insider with access to container: eshoppublicapi (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 9 data store(s), holds 0 secret(s) and processes 3 data asset(s)

## Gaps and questions

- `unresolved` src/BlazorAdmin/CustomAuthStateProvider.cs:57: the target of an outbound call is built from a variable; the host is not resolvable statically
- `unknown_attribute` src/Infrastructure/Data/CatalogContextSeed.cs:32: Question: what is the authentication and encryption of the link to SQL Server: CatalogType?
- `unknown_attribute` src/Web/Controllers/ManageController.cs:236: Question: what is the authentication and encryption of the link to SQL Server: AspNetUsers?
- `unknown_attribute` src/Web/Areas/Identity/Pages/Account/Register.cshtml.cs:88: Question: what is the authentication and encryption of the link to SQL Server: AspNetRoles?
- `unknown_attribute` src/Web/Services/BasketViewModelService.cs:31: Question: what is the authentication and encryption of the link to SQL Server: Basket?
- `unknown_attribute` src/BlazorAdmin/CustomAuthStateProvider.cs:57: Question: what is the authentication and encryption of the link to Unresolved HTTP target?
- `unknown_attribute` src/PublicApi/CatalogItemEndpoints/UpdateCatalogItemEndpoint.cs:41: Question: what is the authentication and encryption of the link to SQL Server: CatalogItem?
- `unknown_attribute` src/Infrastructure/Identity/AppIdentityDbContextSeed.cs:29: Question: what is the authentication and encryption of the link to SQL Server: AspNetUserRoles?
- `unknown_attribute` src/PublicApi/CatalogBrandEndpoints/CatalogBrandListEndpoint.cs:40: Question: what is the authentication and encryption of the link to SQL Server: CatalogBrand?
- `unknown_attribute` src/Web/Features/MyOrders/GetMyOrdersHandler.cs:22: Question: what is the authentication and encryption of the link to SQL Server: Order?
- `unknown_attribute` src/Web/Controllers/ManageController.cs:539: Question: what is the authentication and encryption of the link to SQL Server: AspNetUserTokens?
- `unknown_attribute` src/ApplicationCore/Specifications/BasketWithItemsSpecification.cs:12: Question: what is the authentication and encryption of the link to SQL Server: BasketItem?
- `unknown_attribute` src/Web/Controllers/ManageController.cs:178: Question: what is the authentication and encryption of the link to SQL Server: AspNetUserClaims?
- `unknown_attribute` src/PublicApi/AuthEndpoints/AuthenticateEndpoint.cs:44: Question: what is the authentication and encryption of the link to SQL Server: AspNetRoleClaims?
- `unknown_attribute` src/Web/Controllers/ManageController.cs:242: Question: what is the authentication and encryption of the link to SQL Server: AspNetUserLogins?
- `unknown_attribute` src/ApplicationCore/Specifications/CustomerOrdersWithItemsSpecification.cs:11: Question: what is the authentication and encryption of the link to SQL Server: OrderItem?
- `unknown_attribute` src/Infrastructure/Data/CatalogContext.cs:20: Question: is SQL Server: BasketItem encrypted at rest? It holds financial.
- `unknown_attribute` src/Infrastructure/Data/CatalogContext.cs:15: Question: is SQL Server: CatalogItem encrypted at rest? It holds financial.
- `unknown_attribute` src/Infrastructure/Identity/AppIdentityDbContext.cs:7: Question: is SQL Server: AspNetUsers encrypted at rest? It holds credential, pii.
- `unknown_attribute` src/Infrastructure/Data/CatalogContext.cs:18: Question: is SQL Server: Order encrypted at rest? It holds pii.
- `unknown_attribute` src/Infrastructure/Data/CatalogContext.cs:19: Question: is SQL Server: OrderItem encrypted at rest? It holds financial.
- `unrecognised_route` src/Web/Controllers/Api/BaseApiController.cs:8: a controller class for /api/[controller]/[action] is declared here, but no route of it was found (routes declared on an interface generated at build time, or a routing style the tool does not support).
- `unresolved` src/Web/Program.cs:76: a route prefix is set from a value that is not a literal (options.Conventions.Add(new RouteTokenTransformerConvention(); paths under it may lack the prefix
