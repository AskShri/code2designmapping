# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| POSTGRES_PASSWORD set in compose service 'postgres' | Weakness (high) | S I E | - | - | go-base-chi | CWE-798 Hard-coded or committed credentials at docker-compose.yml:33 |
| Postgres: Token | Data store | T R I D | credential, pii | in container: postgres | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| Postgres: Account | Data store | T R I D | credential, pii | in container: postgres | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| HTTP client -> PUT /api/profile handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /admin/accounts/{accountID} handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator, authorize.RequiresRole | authentication=token, encryption=unknown: question for the team |
| Postgres: Token -> accountStore | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET * handler | Data flow | T I D | - | Internet, container: server | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: Token -> authStore | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| admAccountStore -> Postgres: Account | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| admAccountStore -> Postgres: Token | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/account handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| accountStore -> Postgres: Account | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: Account -> admAccountStore | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: Account -> authStore | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| smtp -> SMTP mail relay | Data flow | T I D | - | container: server | none | authentication=unknown, encryption=unknown: question for the team |
| authStore -> Postgres: Account | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: Account -> accountStore | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /auth/refresh handler | Data flow | T I D | - | Internet, container: server | jwt.AuthenticateRefreshJWT | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /healthz handler | Data flow | T I D | - | Internet, container: server | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /admin handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator, authorize.RequiresRole | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /api/profile handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| accountStore -> Postgres: Profile | Data flow | T I D | - | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /auth/logout handler | Data flow | T I D | - | Internet, container: server | jwt.AuthenticateRefreshJWT | authentication=token, encryption=unknown: question for the team |
| HTTP client -> POST /admin/accounts handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator, authorize.RequiresRole | authentication=token, encryption=unknown: question for the team |
| HTTP client -> PUT /admin/accounts/{accountID} handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator, authorize.RequiresRole | authentication=token, encryption=unknown: question for the team |
| HTTP client -> PUT /api/account handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| accountStore -> Postgres: Token | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /auth/login handler | Data flow | T I D | - | Internet, container: server | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /admin/accounts handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator, authorize.RequiresRole | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /api/account handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| authStore -> Postgres: Token | Data flow | T I D | credential, pii | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| admAccountStore -> Postgres: Profile | Data flow | T I D | - | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/account/token/{tokenID} handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| HTTP client -> POST /auth/token handler | Data flow | T I D | - | Internet, container: server | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/account/token/{tokenID} handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator | authentication=token, encryption=unknown: question for the team |
| profileStore -> Postgres: Profile | Data flow | T I D | - | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: Profile -> profileStore | Data flow | T I D | - | container: postgres, container: server | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /admin/accounts/{accountID} handler | Data flow | T I D | - | Internet, container: server | jwt.Authenticator, authorize.RequiresRole | authentication=token, encryption=unknown: question for the team |
| SMTP mail relay | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Postgres: Profile | Data store | T R I D | - | in container: postgres | encryption at rest: unknown |  |
| PUT /api/profile handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| profileStore | Process | S T R I D E | - | - | n/a (internal) |  |
| DELETE /api/account/token/{tokenID} handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| GET * handler | Process | S T R I D E | - | - | none | entry point |
| TASK choresTicker handler | Process | S T R I D E | - | - | none | entry point |
| smtp | Process | S T R I D E | - | - | n/a (internal) |  |
| accountStore | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /auth/login handler | Process | S T R I D E | - | - | none | entry point |
| GET /admin handler | Process | S T R I D E | - | - | jwt.Authenticator, authorize.RequiresRole | entry point |
| GET /admin/accounts/{accountID} handler | Process | S T R I D E | - | - | jwt.Authenticator, authorize.RequiresRole | entry point |
| GET /api/account handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| POST /auth/logout handler | Process | S T R I D E | - | - | jwt.AuthenticateRefreshJWT | entry point |
| GET /api/profile handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| GET /admin/accounts handler | Process | S T R I D E | - | - | jwt.Authenticator, authorize.RequiresRole | entry point |
| POST /admin/accounts handler | Process | S T R I D E | - | - | jwt.Authenticator, authorize.RequiresRole | entry point |
| POST /auth/token handler | Process | S T R I D E | - | - | none | entry point |
| PUT /admin/accounts/{accountID} handler | Process | S T R I D E | - | - | jwt.Authenticator, authorize.RequiresRole | entry point |
| DELETE /api/account handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| POST /auth/refresh handler | Process | S T R I D E | - | - | jwt.AuthenticateRefreshJWT | entry point |
| PUT /api/account handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| DELETE /admin/accounts/{accountID} handler | Process | S T R I D E | - | - | jwt.Authenticator, authorize.RequiresRole | entry point |
| PUT /api/account/token/{tokenID} handler | Process | S T R I D E | - | - | jwt.Authenticator | entry point |
| admAccountStore | Process | S T R I D E | - | - | n/a (internal) |  |
| authStore | Process | S T R I D E | - | - | n/a (internal) |  |
| no authentication control detected on GET * | Weakness (info) | S E | - | - | ep:cj3zvbot4d | CWE-306 Entry point without a detected authentication control (review) at api/api.go:85 |
| no authentication control detected on POST /auth/token | Weakness (info) | S E | - | - | ep:6poh5w6xyj | CWE-306 Entry point without a detected authentication control (review) at auth/pwdless/api.go:73 |
| no authentication control detected on POST /auth/login | Weakness (info) | S E | - | - | ep:a2ptl52ygd | CWE-306 Entry point without a detected authentication control (review) at auth/pwdless/api.go:72 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | accountStore, admAccountStore, authStore | Postgres: Token, Postgres: Account | - |
| credential | accountStore, admAccountStore, authStore | Postgres: Token, Postgres: Account | - |
