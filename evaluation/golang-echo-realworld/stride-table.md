# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| SQLite: User | Data store | T R I D | credential, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQLite: Follow -> article (75oo) | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| SQLite: User -> article (75oo) | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Comment -> article (75oo) | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, jwtMiddleware | authentication=token, encryption=unknown: question for the team |
| user (2mvb) -> SQLite: User | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| article (75oo) -> SQLite: Comment | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{slug}/favorite handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| article (75oo) -> SQLite: User | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/articles/{slug} handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/user handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, jwtMiddleware | authentication=token, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{slug} handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /swagger/* handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| user (2mvb) -> SQLite: Follow | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users/login handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/{slug} handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Follow -> user (2mvb) | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /api/profiles/{username} handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, jwtMiddleware | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/{slug}/comments handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/tags handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{slug}/comments/{id} handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Tag -> article (75oo) | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite (table unresolved) -> article (75oo) | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| article (75oo) -> SQLite: Article | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: Article -> article (75oo) | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/feed handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/user handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, jwtMiddleware | authentication=token, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles/{slug}/comments handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| SQLite: User -> user (2mvb) | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles/{slug}/favorite handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, middleware.JWTWithConfig | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/profiles/{username}/follow handler | Data flow | T I D | - | container: app | middleware.CORSWithConfig, jwtMiddleware | authentication=token, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQLite: Article | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: Tag | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: Follow | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: Comment | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite (table unresolved) | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| user | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/articles/{slug}/comments handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| GET /api/articles/{slug} handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| GET /api/tags handler | Process | S T R I D E | - | - | middleware.CORSWithConfig | entry point |
| POST /api/articles handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| article | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/articles/{slug}/comments handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| GET /api/profiles/{username} handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, jwtMiddleware | entry point |
| GET /swagger/* handler | Process | S T R I D E | - | - | middleware.CORSWithConfig | entry point |
| PUT /api/articles/{slug} handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| DELETE /api/articles/{slug}/comments/{id} handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| POST /api/users handler | Process | S T R I D E | - | - | middleware.CORSWithConfig | entry point |
| POST /api/users/login handler | Process | S T R I D E | - | - | middleware.CORSWithConfig | entry point |
| DELETE /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, jwtMiddleware | entry point |
| DELETE /api/articles/{slug} handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| POST /api/articles/{slug}/favorite handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| DELETE /api/articles/{slug}/favorite handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| GET /api/articles handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| POST /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, jwtMiddleware | entry point |
| GET /api/user handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, jwtMiddleware | entry point |
| GET /api/articles/feed handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, middleware.JWTWithConfig | entry point |
| PUT /api/user handler | Process | S T R I D E | - | - | middleware.CORSWithConfig, jwtMiddleware | entry point |
| no authentication control detected on GET /swagger/* | Weakness (info) | S E | - | - | ep:fiffceeso6 | CWE-306 Entry point without a detected authentication control (review) at main.go:32 |
| authentication on POST /api/articles/{slug}/comments depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:u3uslacypo | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:39 |
| authentication on POST /api/articles/{slug}/favorite depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:2ljdkhb4de | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:41 |
| authentication on GET /api/articles depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:2xxuejqrbb | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:43 |
| no authentication control detected on POST /api/users/login | Weakness (info) | S E | - | - | ep:al3ovfgwzc | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:13 |
| authentication on GET /api/articles/feed depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:yuab26ezyk | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:36 |
| no authentication control detected on GET /api/tags | Weakness (info) | S E | - | - | ep:2jyt2tdcor | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:48 |
| no authentication control detected on POST /api/users | Weakness (info) | S E | - | - | ep:xdkawybe2a | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:12 |
| authentication on DELETE /api/articles/{slug}/favorite depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:4zxnxq37gt | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:42 |
| authentication on DELETE /api/articles/{slug} depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:r3qvmuiopz | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:38 |
| authentication on GET /api/articles/{slug} depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:kju3rn7hxf | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:44 |
| authentication on PUT /api/articles/{slug} depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:xhcvewtt77 | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:37 |
| authentication on POST /api/articles depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:s45224sx5a | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:35 |
| authentication on DELETE /api/articles/{slug}/comments/{id} depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:t5vjavea6p | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:40 |
| authentication on GET /api/articles/{slug}/comments depends on a conditionally registered control (middleware.JWTWithConfig) | Weakness (info) | S E | - | - | ep:iehjp4muvi | CWE-306 Entry point without a detected authentication control (review) at handler/routes.go:45 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | user (2mvb), article (75oo) | SQLite: User | - |
| credential | user (2mvb), article (75oo) | SQLite: User | - |
