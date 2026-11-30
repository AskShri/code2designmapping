# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| hard-coded AccessToken | Weakness (high) | S I E | - | - | Todo.Web | CWE-798 Hard-coded or committed credentials at Todo.Web/Server/Authentication/TokenNames.cs:5 |
| SQLite: AspNetUsers | Data store | T R I D | credential, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| AuthClient -> Unresolved HTTP target | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> POST /users/token/{provider} handler | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /auth/signin/{provider} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| TodoClient -> Unresolved HTTP target | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: AspNetUsers -> CurrentUserExtensions | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /auth/login handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| HTTP client -> POST /users/token/{provider} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| SQLite: Todo -> PUT /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Todo -> GET /todos handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| POST /users/token/{provider} handler -> SQLite: AspNetUsers | Data flow | T I D | credential, pii | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /auth/register handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| SQLite: Todo -> GET /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Todo -> DELETE /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /auth/login/{provider} handler | Data flow | T I D | - | repository: aspnet-todoapi | none | inbound crossing without authentication |
| POST /todos handler -> SQLite: Todo | Data flow | T I D | - | repository: aspnet-todoapi | none | authentication=unknown, encryption=unknown: question for the team |
| Unresolved HTTP target | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQLite: Todo | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| HTTP client -> GET /todos handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> POST /auth/logout handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> GET /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> POST /todos handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> PUT /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| HTTP client -> DELETE /todos/{id} handler | Data flow | T I D | - | repository: aspnet-todoapi | RequireAuthorization |  |
| GET /todos/{id} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /todos handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| PUT /todos/{id} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /auth/login handler | Process | S T R I D E | - | - | none | entry point |
| GET /auth/signin/{provider} handler | Process | S T R I D E | - | - | none | entry point |
| AuthClient | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /todos handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| TodoClient | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /auth/logout handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /auth/register handler | Process | S T R I D E | - | - | none | entry point |
| GET /auth/login/{provider} handler | Process | S T R I D E | - | - | none | entry point |
| DELETE /todos/{id} handler | Process | S T R I D E | - | - | RequireAuthorization | entry point |
| POST /users/token/{provider} handler | Process | S T R I D E | - | - | none | entry point |
| CurrentUserExtensions | Process | S T R I D E | - | - | n/a (internal) |  |
| no authentication control detected on POST /users/token/{provider} | Weakness (info) | S E | - | - | ep:5whbkqcy7h | CWE-306 Entry point without a detected authentication control (review) at Todo.Api/Users/UsersApi.cs:24 |
| no authentication control detected on GET /auth/login/{provider} | Weakness (info) | S E | - | - | ep:i5jjy233jd | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:55 |
| no authentication control detected on GET /auth/signin/{provider} | Weakness (info) | S E | - | - | ep:r7mchiaeub | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:64 |
| no authentication control detected on POST /auth/login | Weakness (info) | S E | - | - | ep:a2ptl52ygd | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:27 |
| no authentication control detected on POST /auth/register | Weakness (info) | S E | - | - | ep:3tvhl5jtxp | CWE-306 Entry point without a detected authentication control (review) at Todo.Web/Server/AuthApi.cs:14 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | POST /users/token/{provider} handler, CurrentUserExtensions | SQLite: AspNetUsers | - |
| credential | POST /users/token/{provider} handler, CurrentUserExtensions | SQLite: AspNetUsers | - |
