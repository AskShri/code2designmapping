# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| hard-coded DEFAULT_PASSWORD | Weakness (high) | S I E | - | - | ApplicationCore | CWE-798 Hard-coded or committed credentials at src/ApplicationCore/Constants/AuthorizationConstants.cs:8 |
| SA_PASSWORD set in compose service 'sqlserver' | Weakness (high) | S I E | - | - | eshoponweb | CWE-798 Hard-coded or committed credentials at docker-compose.yml:23 |
| hard-coded JWT_SECRET_KEY | Weakness (high) | S I E | - | - | ApplicationCore | CWE-798 Hard-coded or committed credentials at src/ApplicationCore/Constants/AuthorizationConstants.cs:11 |
| SQL Server: BasketItem | Data store | T R I D | financial | in container: sqlserver | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQL Server: CatalogItem | Data store | T R I D | financial | in container: sqlserver | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQL Server: AspNetUsers | Data store | T R I D | credential, pii | in container: sqlserver | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQL Server: Order | Data store | T R I D | pii | in container: sqlserver | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQL Server: OrderItem | Data store | T R I D | financial | in container: sqlserver | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQL Server: CatalogType -> CatalogContextSeed | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> GET /Manage/ExternalLogins handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Account/Login handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> POST /Account/Register handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: Basket -> BasketViewModelService | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| CustomAuthStateProvider -> Unresolved HTTP target | Data flow | T I D | - | repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> UpdateCatalogItemEndpoint | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/RemoveLogin handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> POST /api/authenticate handler | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/MyAccount handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogType -> CatalogTypeListEndpoint | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| AppIdentityDbContextSeed -> SQL Server: AspNetRoles | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| AppIdentityDbContextSeed -> SQL Server: AspNetUserRoles | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogBrand -> CatalogBrandListEndpoint | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| ManageController -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Basket handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> POST /Manage/ChangePassword handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: Order -> GetMyOrdersHandler | Data flow | T I D | pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /swagger/index.html handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: Basket -> BasketQueryService | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HttpService -> Unresolved HTTP target | Data flow | T I D | - | repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserTokens -> ManageController | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> AppIdentityDbContextSeed | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| POST /api/authenticate handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> POST /Account/Login handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> POST /Manage/RemoveLogin handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> POST /Account/Register handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/catalog-brands handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> IdentityTokenClaimService | Data flow | T I D | credential, pii | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserTokens -> POST /Account/Login handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/ResetAuthenticator handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> POST /Manage/ChangePassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Account/ConfirmEmail handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| HTTP client -> GET /api/catalog-types handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> GET /Manage/TwoFactorAuthentication handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> POST /Manage/ChangePassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> POST /Account/Login handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserTokens -> POST /api/authenticate handler | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: BasketItem -> BasketWithItemsSpecification | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> POST /Manage/SetPassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> CatalogItemViewModelService | Data flow | T I D | financial | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET * handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| POST /Account/Register handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserTokens -> GET /Manage/TwoFactorAuthentication handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY /api_health_check handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: CatalogBrand -> CatalogContextSeed | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/MyAccount handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserClaims -> POST /Manage/ChangePassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/GenerateRecoveryCodes handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Account/Register handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| GET /Account/ConfirmEmail handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: Basket -> BasketService | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> GET /Manage/SetPassword handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/GenerateRecoveryCodes handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> POST /Manage/RemoveLogin handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| AppIdentityDbContextSeed -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> CreateCatalogItemEndpoint | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| CatalogContextSeed -> SQL Server: CatalogBrand | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /Account/Register handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: AspNetRoleClaims -> POST /api/authenticate handler | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/SendVerificationEmail handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogType -> CatalogViewModelService | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/EnableAuthenticator handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogBrand -> CatalogViewModelService | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/SetPassword handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserLogins -> GET /Manage/ExternalLogins handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> IdentityTokenClaimService | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| OrderService -> SQL Server: Order | Data flow | T I D | pii | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserClaims -> POST /Manage/SetPassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/EnableAuthenticator handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> AppIdentityDbContextSeed | Data flow | T I D | credential, pii | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY /home_page_health_check handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: OrderItem -> CustomerOrdersWithItemsSpecification | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Account/Logout handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| HTTP client -> POST /api/authenticate handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| POST /Manage/GenerateRecoveryCodes handler -> SQL Server: AspNetUserTokens | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoles -> IdentityTokenClaimService | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /Account/Logout handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> GET /Manage/LinkLoginCallback handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Account/Register handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| CreateCatalogItemEndpoint -> SQL Server: CatalogItem | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> CatalogItemGetByIdEndpoint | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Error handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> POST /Manage/SetPassword handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: Basket -> OrderService | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /Basket handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| HTTP client -> GET /swagger handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> GET /Manage/GenerateRecoveryCodesWarning handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> POST /api/authenticate handler | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> POST /Basket handler | Data flow | T I D | financial | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/RemoveLogin handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserRoles -> POST /Manage/SetPassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /swagger/* handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: CatalogItem -> OrderService | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> GET /Manage/MyAccount handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| GET /Manage/LinkLoginCallback handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: BasketItem -> BasketQueryService | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserClaims -> POST /Account/Login handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/RemoveLogin handler -> SQL Server: AspNetUserLogins | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| UpdateCatalogItemEndpoint -> SQL Server: CatalogItem | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/Disable2fa handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| BasketViewModelService -> SQL Server: Basket | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| GET /Manage/LinkLoginCallback handler -> SQL Server: AspNetUserLogins | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> GET /Account/ConfirmEmail handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| CatalogContextSeed -> SQL Server: CatalogItem | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: OrderItem -> OrderWithItemsByIdSpec | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| ManageController -> SQL Server: AspNetUserTokens | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: OrderItem -> CustomerOrdersSpecification | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: Order -> GetOrderDetailsHandler | Data flow | T I D | pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> CatalogItemListPagedEndpoint | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/SendVerificationEmail handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| CatalogContextSeed -> SQL Server: CatalogType | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /api/authenticate handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Privacy handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| SQL Server: AspNetUserClaims -> POST /api/authenticate handler | Data flow | T I D | - | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoleClaims -> POST /Account/Login handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> CatalogViewModelService | Data flow | T I D | financial | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /swagger/{documentName}/swagger.json handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: AspNetRoleClaims -> POST /Account/Register handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/catalog-items handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> GET /Manage/ChangePassword handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> DeleteCatalogItemEndpoint | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserClaims -> POST /Manage/RemoveLogin handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| BasketService -> SQL Server: Basket | Data flow | T I D | - | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoleClaims -> POST /Manage/RemoveLogin handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoleClaims -> POST /Manage/ChangePassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetRoleClaims -> POST /Manage/SetPassword handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> GET /Manage/Disable2faWarning handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| CatalogLookupDataService -> Unresolved HTTP target | Data flow | T I D | - | repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> GET /Manage/EnableAuthenticator handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> CatalogContextSeed | Data flow | T I D | financial | container: sqlserver, repository: eshoponweb | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/catalog-items/{catalogItemId} handler | Data flow | T I D | - | Internet, container: eshoppublicapi | none | inbound crossing without authentication |
| SQL Server: AspNetUsers -> POST /Manage/LinkLogin handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /Account/Login handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| POST /Manage/ResetAuthenticator handler -> SQL Server: AspNetUsers | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUserClaims -> POST /Account/Register handler | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET / handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| CatalogItemViewModelService -> SQL Server: CatalogItem | Data flow | T I D | financial | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/ResetAuthenticator handler -> SQL Server: AspNetUserTokens | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| POST /Manage/EnableAuthenticator handler -> SQL Server: AspNetUserTokens | Data flow | T I D | - | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: CatalogItem -> BasketViewModelService | Data flow | T I D | financial | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Manage/Disable2fa handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /Account/Login handler | Data flow | T I D | - | Internet, container: eshopwebmvc | none | inbound crossing without authentication |
| DeleteCatalogItemEndpoint -> SQL Server: CatalogItem | Data flow | T I D | financial | container: sqlserver, container: eshoppublicapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQL Server: AspNetUsers -> POST /Account/Login handler | Data flow | T I D | credential, pii | container: sqlserver, container: eshopwebmvc | none | authentication=unknown, encryption=unknown: question for the team |
| Unresolved HTTP target | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQL Server: Basket | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: AspNetUserTokens | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: AspNetRoles | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: AspNetUserLogins | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: AspNetUserRoles | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: CatalogType | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: AspNetUserClaims | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: AspNetRoleClaims | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| SQL Server: CatalogBrand | Data store | T R I D | - | in container: sqlserver | encryption at rest: unknown |  |
| HTTP client -> POST /Manage/RemoveLogin handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> GET /Manage/LinkLoginCallback handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Manage/Disable2fa handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> POST /User/Logout handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Manage/SetPassword handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> POST /Manage/MyAccount handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> GET /Manage/ShowRecoveryCodes handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Manage/ResetAuthenticatorWarning handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Basket/Success handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> PUT /api/catalog-items handler | Data flow | T I D | - | Internet, container: eshoppublicapi | Authorize |  |
| HTTP client -> GET /Manage/SetPassword handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Basket/Checkout handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Manage/ChangePassword handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> GET /User handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Manage/TwoFactorAuthentication handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Manage/EnableAuthenticator handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Admin/EditCatalogItem handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Manage/ExternalLogins handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Manage/GenerateRecoveryCodes handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> POST /Manage/ResetAuthenticator handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> GET /Manage/MyAccount handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Order/MyOrders handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /api/catalog-items handler | Data flow | T I D | - | Internet, container: eshoppublicapi | Authorize |  |
| HTTP client -> GET /Manage/Disable2faWarning handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Admin/EditCatalogItem handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> DELETE /api/catalog-items/{catalogItemId} handler | Data flow | T I D | - | Internet, container: eshoppublicapi | Authorize |  |
| HTTP client -> POST /Manage/EnableAuthenticator handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> POST /Manage/LinkLogin handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> GET /Manage/GenerateRecoveryCodesWarning handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> GET /Manage/ChangePassword handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Manage/SendVerificationEmail handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize, ValidateAntiForgeryToken |  |
| HTTP client -> GET /Order/Detail/{orderId} handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| HTTP client -> POST /Basket/Checkout handler | Data flow | T I D | - | Internet, container: eshopwebmvc | Authorize |  |
| GET /api/catalog-items handler | Process | S T R I D E | - | - | none | entry point |
| GET /Basket/Checkout handler | Process | S T R I D E | - | - | Authorize | entry point |
| ManageController | Process | S T R I D E | - | - | n/a (internal) |  |
| OrderWithItemsByIdSpec | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Basket handler | Process | S T R I D E | - | - | none | entry point |
| DeleteCatalogItemEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| GET * handler | Process | S T R I D E | - | - | none | entry point |
| POST /Manage/SendVerificationEmail handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| POST /Manage/SetPassword handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| DELETE /api/catalog-items/{catalogItemId} handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Manage/ResetAuthenticatorWarning handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Manage/EnableAuthenticator handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /api/catalog-brands handler | Process | S T R I D E | - | - | none | entry point |
| UpdateCatalogItemEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| CatalogBrandListEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Account/ConfirmEmail handler | Process | S T R I D E | - | - | none | entry point |
| GET /Manage/SetPassword handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /api/authenticate handler | Process | S T R I D E | - | - | none | entry point |
| CatalogItemGetByIdEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Manage/GenerateRecoveryCodesWarning handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Manage/Disable2fa handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| POST /Admin/EditCatalogItem handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Manage/MyAccount handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| BasketQueryService | Process | S T R I D E | - | - | n/a (internal) |  |
| CatalogItemViewModelService | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Error handler | Process | S T R I D E | - | - | none | entry point |
| POST /Basket/Checkout handler | Process | S T R I D E | - | - | Authorize | entry point |
| BasketWithItemsSpecification | Process | S T R I D E | - | - | n/a (internal) |  |
| OrderService | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Manage/ExternalLogins handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Order/MyOrders handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /User handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Manage/RemoveLogin handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| POST /Basket handler | Process | S T R I D E | - | - | none | entry point |
| GET /Order/Detail/{orderId} handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /api/catalog-items/{catalogItemId} handler | Process | S T R I D E | - | - | none | entry point |
| IdentityTokenClaimService | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Basket/Success handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Manage/MyAccount handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Manage/EnableAuthenticator handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| GET /Admin/EditCatalogItem handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Privacy handler | Process | S T R I D E | - | - | none | entry point |
| CreateCatalogItemEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Manage/LinkLoginCallback handler | Process | S T R I D E | - | - | Authorize | entry point |
| GetMyOrdersHandler | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/catalog-types handler | Process | S T R I D E | - | - | none | entry point |
| BasketService | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /User/Logout handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Manage/Disable2faWarning handler | Process | S T R I D E | - | - | Authorize | entry point |
| CustomAuthStateProvider | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /Account/Register handler | Process | S T R I D E | - | - | none | entry point |
| CatalogItemListPagedEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /Manage/LinkLogin handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| GetOrderDetailsHandler | Process | S T R I D E | - | - | n/a (internal) |  |
| CustomerOrdersWithItemsSpecification | Process | S T R I D E | - | - | n/a (internal) |  |
| CatalogContextSeed | Process | S T R I D E | - | - | n/a (internal) |  |
| PUT /api/catalog-items handler | Process | S T R I D E | - | - | Authorize | entry point |
| GET /Account/Logout handler | Process | S T R I D E | - | - | none | entry point |
| GET /Manage/ChangePassword handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Manage/GenerateRecoveryCodes handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| CustomerOrdersSpecification | Process | S T R I D E | - | - | n/a (internal) |  |
| CatalogLookupDataService | Process | S T R I D E | - | - | n/a (internal) |  |
| AppIdentityDbContextSeed | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Account/Login handler | Process | S T R I D E | - | - | none | entry point |
| GET /Manage/TwoFactorAuthentication handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Manage/ResetAuthenticator handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| POST /Account/Logout handler | Process | S T R I D E | - | - | none | entry point |
| BasketViewModelService | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /Account/Register handler | Process | S T R I D E | - | - | none | entry point |
| HttpService | Process | S T R I D E | - | - | n/a (internal) |  |
| CatalogViewModelService | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /Manage/ChangePassword handler | Process | S T R I D E | - | - | Authorize, ValidateAntiForgeryToken | entry point |
| POST /api/catalog-items handler | Process | S T R I D E | - | - | Authorize | entry point |
| POST /Account/Login handler | Process | S T R I D E | - | - | none | entry point |
| CatalogTypeListEndpoint | Process | S T R I D E | - | - | n/a (internal) |  |
| GET / handler | Process | S T R I D E | - | - | none | entry point |
| GET /Manage/ShowRecoveryCodes handler | Process | S T R I D E | - | - | Authorize | entry point |
| no authentication control detected on POST /Basket | Weakness (info) | S E | - | - | ep:vh2z2ysd7o | CWE-306 Entry point without a detected authentication control (review) at src/Web/Pages/Basket/Index.cshtml.cs:33 |
| no authentication control detected on POST /api/authenticate | Weakness (info) | S E | - | - | ep:23cbx7we5v | CWE-306 Entry point without a detected authentication control (review) at src/PublicApi/AuthEndpoints/AuthenticateEndpoint.cs:29 |
| no authentication control detected on GET /Account/Logout | Weakness (info) | S E | - | - | ep:uv3oigal6r | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/Logout.cshtml.cs:27 |
| no authentication control detected on POST /Account/Register | Weakness (info) | S E | - | - | ep:nfnhbxbdtq | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/Register.cshtml.cs:66 |
| no authentication control detected on POST /Account/Login | Weakness (info) | S E | - | - | ep:fb5xyrbsjt | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/Login.cshtml.cs:68 |
| no authentication control detected on GET / | Weakness (info) | S E | - | - | ep:4tgi7bb4hn | CWE-306 Entry point without a detected authentication control (review) at src/Web/Pages/Index.cshtml.cs:18 |
| no authentication control detected on GET /api/catalog-types | Weakness (info) | S E | - | - | ep:ssgupimbyd | CWE-306 Entry point without a detected authentication control (review) at src/PublicApi/CatalogTypeEndpoints/CatalogTypeListEndpoint.cs:27 |
| no authentication control detected on GET /Error | Weakness (info) | S E | - | - | ep:kf55ewltad | CWE-306 Entry point without a detected authentication control (review) at src/Web/Pages/Error.cshtml.cs:14 |
| no authentication control detected on GET /api/catalog-items/{catalogItemId} | Weakness (info) | S E | - | - | ep:pdvfavm3uc | CWE-306 Entry point without a detected authentication control (review) at src/PublicApi/CatalogItemEndpoints/CatalogItemGetByIdEndpoint.cs:25 |
| no authentication control detected on POST /Account/Logout | Weakness (info) | S E | - | - | ep:6xm3cvbjwp | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/Logout.cshtml.cs:31 |
| no authentication control detected on GET * | Weakness (info) | S E | - | - | ep:hvifcfiz5a | CWE-306 Entry point without a detected authentication control (review) at src/Web/Program.cs:186 |
| no authentication control detected on GET /Basket | Weakness (info) | S E | - | - | ep:6eehdypeg3 | CWE-306 Entry point without a detected authentication control (review) at src/Web/Pages/Basket/Index.cshtml.cs:28 |
| no authentication control detected on GET /Privacy | Weakness (info) | S E | - | - | ep:uwu4a6kg4y | CWE-306 Entry point without a detected authentication control (review) at src/Web/Pages/Privacy.cshtml.cs:7 |
| no authentication control detected on GET /Account/Login | Weakness (info) | S E | - | - | ep:ruzqrlhryc | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/Login.cshtml.cs:51 |
| no authentication control detected on GET /Account/ConfirmEmail | Weakness (info) | S E | - | - | ep:36i2elu32s | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/ConfirmEmail.cshtml.cs:23 |
| no authentication control detected on GET /Account/Register | Weakness (info) | S E | - | - | ep:llgjevctur | CWE-306 Entry point without a detected authentication control (review) at src/Web/Areas/Identity/Pages/Account/Register.cshtml.cs:61 |
| no authentication control detected on GET /api/catalog-items | Weakness (info) | S E | - | - | ep:ybz7dorckm | CWE-306 Entry point without a detected authentication control (review) at src/PublicApi/CatalogItemEndpoints/CatalogItemListPagedEndpoint.cs:31 |
| no authentication control detected on GET /api/catalog-brands | Weakness (info) | S E | - | - | ep:dvohpi3wid | CWE-306 Entry point without a detected authentication control (review) at src/PublicApi/CatalogBrandEndpoints/CatalogBrandListEndpoint.cs:27 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | ManageController, POST /Manage/SendVerificationEmail handler, POST /Manage/SetPassword handler, GET /Manage/EnableAuthenticator handler, GET /Account/ConfirmEmail handler, GET /Manage/SetPassword handler, POST /api/authenticate handler, GET /Manage/GenerateRecoveryCodesWarning handler (+21) | SQL Server: AspNetUsers, SQL Server: Order | - |
| credential | ManageController, POST /Manage/SendVerificationEmail handler, POST /Manage/SetPassword handler, GET /Manage/EnableAuthenticator handler, GET /Account/ConfirmEmail handler, GET /Manage/SetPassword handler, POST /api/authenticate handler, GET /Manage/GenerateRecoveryCodesWarning handler (+18) | SQL Server: AspNetUsers | - |
| financial | OrderWithItemsByIdSpec, DeleteCatalogItemEndpoint, UpdateCatalogItemEndpoint, CatalogItemGetByIdEndpoint, BasketQueryService, CatalogItemViewModelService, BasketWithItemsSpecification, OrderService (+8) | SQL Server: BasketItem, SQL Server: CatalogItem, SQL Server: OrderItem | - |
