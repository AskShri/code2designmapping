# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| hard-coded AccessToken | Weakness (high) | S I E | - | - | Todo.Web | CWE-798 Hard-coded or committed credentials at Todo.Web/Server/Authentication/TokenNames.cs:5 |
| plain http:// to todoapi | Weakness (medium) | T I | - | - | AuthClient | CWE-319 Cleartext transport to a non-local host at Todo.Web/Server/AuthClient.cs:7 |
| plain http:// to todoapi | Weakness (medium) | T I | - | - | AuthClient | CWE-319 Cleartext transport to a non-local host at Todo.Web/Server/AuthClient.cs:33 |
| plain http:// to todoapi | Weakness (medium) | T I | - | - | AuthClient | CWE-319 Cleartext transport to a non-local host at Todo.Web/Server/AuthClient.cs:21 |
| SQLite: AspNetUsers | Data store | T R I D | credential, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQLite: AspNetUsers -> POST /users/login handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| POST /users/manage/2fa handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY / handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| POST /users/login handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> POST /users/token/{provider} handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /scalar handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> GET /auth/signin/{provider} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> POST /users/forgotPassword handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| POST /users/register handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> CurrentUserExtensions | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| GET /auth/login/{provider} handler -> Google | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> POST /auth/login handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| GET /auth/login/{provider} handler -> GitHub | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> POST /users/token/{provider} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> GET /openapi/v1.json handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| SQLite: Todo -> PUT /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> POST /users/refresh handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> GET /users/manage/info handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| ANY /todos/{path} handler -> todoapi | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=none: question for the team |
| SQLite: Todo -> GET /todos handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY /alive handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| POST /users/token/{provider} handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> POST /users/resendConfirmationEmail handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> POST /users/forgotPassword handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /users/resendConfirmationEmail handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> POST /users/register handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> POST /auth/register handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| GET /auth/login/{provider} handler -> Microsoft identity platform | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> POST /users/refresh handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> GET /users/confirmEmail handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| GET /users/confirmEmail handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Todo -> GET /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| AuthClient -> todoapi | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=none: question for the team |
| HTTP client -> POST /users/resetPassword handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> POST /users/login handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| SQLite: Todo -> DELETE /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /auth/login/{provider} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| POST /todos handler -> SQLite: Todo | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY /health handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> GET /scalar/{documentName} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| POST /users/resetPassword handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| GET /auth/login/{provider} handler -> Auth0 | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=tls: question for the team |
| POST /users/manage/info handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| Auth0 | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Google | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| Microsoft identity platform | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| todoapi | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| GitHub | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| SQLite: Todo | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| HTTP client -> ANY /todos/{path} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> GET /todos handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> POST /auth/logout handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> GET /users/manage/info handler | Data flow | T I D | - | repository: aspnet-todoapi | MapIdentityApi.RequireAuthorization |  |
| HTTP client -> GET /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> POST /users/manage/2fa handler | Data flow | T I D | - | repository: aspnet-todoapi | MapIdentityApi.RequireAuthorization |  |
| HTTP client -> POST /todos handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> PUT /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> POST /users/manage/info handler | Data flow | T I D | - | repository: aspnet-todoapi | MapIdentityApi.RequireAuthorization |  |
| HTTP client -> DELETE /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| POST /users/manage/info handler | Process | S T R I D E | - | - | MapIdentityApi.RequireAuthorization | entry point |
| POST /users/resetPassword handler | Process | S T R I D E | - | - | none | entry point |
| GET /todos/{id} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /todos handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| PUT /todos/{id} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /auth/login handler | Process | S T R I D E | - | - | none | entry point |
| ANY / handler | Process | S T R I D E | - | - | none | entry point |
| POST /users/register handler | Process | S T R I D E | - | - | none | entry point |
| GET /auth/signin/{provider} handler | Process | S T R I D E | - | - | none | entry point |
| AuthClient | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /todos handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /auth/logout handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /auth/register handler | Process | S T R I D E | - | - | none | entry point |
| GET /auth/login/{provider} handler | Process | S T R I D E | - | - | none | entry point |
| POST /users/resendConfirmationEmail handler | Process | S T R I D E | - | - | none | entry point |
| DELETE /todos/{id} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /users/token/{provider} handler | Process | S T R I D E | - | - | none | entry point |
| GET /users/manage/info handler | Process | S T R I D E | - | - | MapIdentityApi.RequireAuthorization | entry point |
| POST /users/manage/2fa handler | Process | S T R I D E | - | - | MapIdentityApi.RequireAuthorization | entry point |
| POST /users/login handler | Process | S T R I D E | - | - | none | entry point |
| GET /users/confirmEmail handler | Process | S T R I D E | - | - | none | entry point |
| ANY /todos/{path} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /users/refresh handler | Process | S T R I D E | - | - | none | entry point |
| POST /users/forgotPassword handler | Process | S T R I D E | - | - | none | entry point |
| CurrentUserExtensions | Process | S T R I D E | - | - | n/a (internal) |  |
| no authentication control detected on POST /users/refresh | Weakness (info) | S E | - | - | ep:ldgqapfyyv | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on POST /users/token/{provider} | Weakness (info) | S E | - | - | ep:5whbkqcy7h | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:24 |
| no authentication control detected on GET /auth/login/{provider} | Weakness (info) | S E | - | - | ep:i5jjy233jd | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:55 |
| no authentication control detected on GET /auth/signin/{provider} | Weakness (info) | S E | - | - | ep:r7mchiaeub | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:64 |
| no authentication control detected on POST /users/resendConfirmationEmail | Weakness (info) | S E | - | - | ep:f6alqrv57l | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on POST /users/resetPassword | Weakness (info) | S E | - | - | ep:rjt3sbnh6q | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on ANY / | Weakness (info) | S E | - | - | ep:ydlqdlkqj7 | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Program.cs:62 |
| no authentication control detected on POST /users/forgotPassword | Weakness (info) | S E | - | - | ep:c77qoagtiz | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on GET /users/confirmEmail | Weakness (info) | S E | - | - | ep:6oxem46a22 | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on POST /users/login | Weakness (info) | S E | - | - | ep:gjzer4cqxe | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on POST /auth/login | Weakness (info) | S E | - | - | ep:a2ptl52ygd | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:27 |
| no authentication control detected on POST /users/register | Weakness (info) | S E | - | - | ep:xsmhjxgwyv | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:20 |
| no authentication control detected on POST /auth/register | Weakness (info) | S E | - | - | ep:3tvhl5jtxp | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:14 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | POST /users/manage/info handler, POST /users/resetPassword handler, POST /users/register handler, POST /users/resendConfirmationEmail handler, POST /users/token/{provider} handler, GET /users/manage/info handler, POST /users/manage/2fa handler, POST /users/login handler (+4) | SQLite: AspNetUsers | - |
| credential | POST /users/manage/info handler, POST /users/resetPassword handler, POST /users/register handler, POST /users/resendConfirmationEmail handler, POST /users/token/{provider} handler, GET /users/manage/info handler, POST /users/manage/2fa handler, POST /users/login handler (+4) | SQLite: AspNetUsers | - |
