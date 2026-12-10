# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| POSTGRES_PASSWORD committed in .env | Weakness (high) | S I E | - | - | fastapi-full-stack | CWE-798 Hard-coded or committed credentials at .env:17 |
| SECRET_KEY committed in .env | Weakness (high) | S I E | - | - | fastapi-full-stack | CWE-798 Hard-coded or committed credentials at .env:6 |
| hard-coded token_type | Weakness (high) | S I E | - | - | backend | CWE-798 Hard-coded or committed credentials at backend/app/models.py:116 |
| FIRST_SUPERUSER_PASSWORD committed in .env | Weakness (high) | S I E | - | - | fastapi-full-stack | CWE-798 Hard-coded or committed credentials at .env:8 |
| utils -> SMTP mail relay | Data flow | T I D | credential, pii | container: backend | none | EXIT POINT: sensitive data leaves the system; authentication=unknown, encryption=unknown: question for the team |
| Postgres: user | Data store | T R I D | credential, pii | in container: db | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| HTTP client -> DELETE /api/v1/users/{user_id} handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, get_current_active_superuser, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/v1/users/me handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /docs handler | Data flow | T I D | - | Internet, container: backend | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/private/users handler | Data flow | T I D | credential, pii | Internet, container: backend | CORSMiddleware, PrivateUserCreate (request schema) | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> PATCH /api/v1/users/me handler | Data flow | T I D | pii | Internet, container: backend | CORSMiddleware, UserUpdateMe (request schema), get_current_user | authentication=credentials, encryption=unknown: question for the team |
| PATCH /api/v1/users/me/password handler -> Postgres: user | Data flow | T I D | credential | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> db | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> GET /api/v1/users/{user_id} handler | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/utils/test-email handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, get_current_active_superuser | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /docs/oauth2-redirect handler | Data flow | T I D | - | Internet, container: backend | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/v1/items/{id} handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /redoc handler | Data flow | T I D | - | Internet, container: backend | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: item -> GET /api/v1/items/{id} handler | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/login/test-token handler | Data flow | T I D | pii | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| POST /api/v1/private/users handler -> Postgres: user | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PATCH /api/v1/users/me/password handler | Data flow | T I D | credential | Internet, container: backend | CORSMiddleware, UpdatePassword (request schema), get_current_user | authentication=credentials, encryption=unknown: question for the team |
| Postgres: user -> PATCH /api/v1/users/{user_id} handler | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/users handler | Data flow | T I D | pii | Internet, container: backend | CORSMiddleware, get_current_active_superuser | authentication=credentials, encryption=unknown: question for the team |
| Postgres: item -> GET /api/v1/items handler | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| DELETE /api/v1/users/me handler -> Postgres: item | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/v1/items/{id} handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, ItemUpdate (request schema), get_current_user | authentication=credentials, encryption=unknown: question for the team |
| DELETE /api/v1/items/{id} handler -> Postgres: item | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/utils/health-check handler | Data flow | T I D | - | Internet, container: backend | CORSMiddleware | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: item -> DELETE /api/v1/items/{id} handler | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/login/access-token handler | Data flow | T I D | credential | Internet, container: backend | CORSMiddleware | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| playwright -> backend | Data flow (inferred) | T I D | - | container: backend, container: playwright | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/items/{id} handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| POST /api/v1/items handler -> Postgres: item | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/users/{user_id} handler | Data flow | T I D | pii | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| DELETE /api/v1/users/{user_id} handler -> Postgres: user | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/items handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| Postgres: user -> crud | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| crud -> Postgres: item | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/openapi.json handler | Data flow | T I D | - | Internet, container: backend | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: user -> deps | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/users/signup handler | Data flow | T I D | credential, pii | Internet, container: backend | CORSMiddleware, UserRegister (request schema) | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| PUT /api/v1/items/{id} handler -> Postgres: item | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PATCH /api/v1/users/{user_id} handler | Data flow | T I D | credential, pii | Internet, container: backend | CORSMiddleware, get_current_active_superuser, UserUpdate (request schema) | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/reset-password handler | Data flow | T I D | credential, pii | Internet, container: backend | CORSMiddleware, NewPassword (request schema) | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: user -> GET /api/v1/users handler | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> DELETE /api/v1/users/{user_id} handler | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/items handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware, ItemCreate (request schema), get_current_user | authentication=credentials, encryption=unknown: question for the team |
| DELETE /api/v1/users/{user_id} handler -> Postgres: item | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/users handler | Data flow | T I D | credential, pii | Internet, container: backend | CORSMiddleware, get_current_active_superuser, UserCreate (request schema) | authentication=credentials, encryption=unknown: question for the team |
| Postgres: item -> PUT /api/v1/items/{id} handler | Data flow | T I D | - | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/password-recovery-html-content/{email} handler | Data flow | T I D | - | Internet, container: backend | CORSMiddleware, get_current_active_superuser | authentication=credentials, encryption=unknown: question for the team |
| app -> Sentry | Data flow | T I D | - | container: backend | none | authentication=unknown, encryption=tls: question for the team |
| PATCH /api/v1/users/me handler -> Postgres: user | Data flow | T I D | pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/v1/password-recovery/{email} handler | Data flow | T I D | internal | Internet, container: backend | CORSMiddleware | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /api/v1/users/me handler | Data flow | T I D | pii | Internet, container: backend | CORSMiddleware, get_current_user | authentication=credentials, encryption=unknown: question for the team |
| crud -> Postgres: user | Data flow | T I D | credential | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| DELETE /api/v1/users/me handler -> Postgres: user | Data flow | T I D | credential, pii | container: backend, container: db | none | authentication=unknown, encryption=unknown: question for the team |
| SMTP mail relay | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| Sentry | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Postgres: item | Data store | T R I D | - | in container: db | encryption at rest: unknown |  |
| GET /api/v1/items/{id} handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| GET /api/v1/items handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| PATCH /api/v1/users/{user_id} handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_active_superuser, UserUpdate (request schema) | entry point |
| POST /api/v1/utils/test-email handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_active_superuser | entry point |
| DELETE /api/v1/items/{id} handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| DELETE /api/v1/users/me handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| utils | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/v1/users/signup handler | Process | S T R I D E | - | - | CORSMiddleware, UserRegister (request schema) | entry point |
| GET /api/v1/users handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_active_superuser | entry point |
| POST /api/v1/login/access-token handler | Process | S T R I D E | - | - | CORSMiddleware | entry point |
| PATCH /api/v1/users/me handler | Process | S T R I D E | - | - | CORSMiddleware, UserUpdateMe (request schema), get_current_user | entry point |
| app | Process | S T R I D E | - | - | n/a (internal) |  |
| PATCH /api/v1/users/me/password handler | Process | S T R I D E | - | - | CORSMiddleware, UpdatePassword (request schema), get_current_user | entry point |
| POST /api/v1/login/test-token handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| POST /api/v1/users handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_active_superuser, UserCreate (request schema) | entry point |
| db | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/v1/items handler | Process | S T R I D E | - | - | CORSMiddleware, ItemCreate (request schema), get_current_user | entry point |
| POST /api/v1/private/users handler | Process | S T R I D E | - | - | CORSMiddleware, PrivateUserCreate (request schema) | entry point |
| GET /api/v1/users/{user_id} handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| crud | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/v1/password-recovery/{email} handler | Process | S T R I D E | - | - | CORSMiddleware | entry point |
| PUT /api/v1/items/{id} handler | Process | S T R I D E | - | - | CORSMiddleware, ItemUpdate (request schema), get_current_user | entry point |
| DELETE /api/v1/users/{user_id} handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_active_superuser, get_current_user | entry point |
| GET /api/v1/users/me handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_user | entry point |
| POST /api/v1/password-recovery-html-content/{email} handler | Process | S T R I D E | - | - | CORSMiddleware, get_current_active_superuser | entry point |
| POST /api/v1/reset-password handler | Process | S T R I D E | - | - | CORSMiddleware, NewPassword (request schema) | entry point |
| deps | Process | S T R I D E | - | - | n/a (internal) |  |
| no authentication control detected on POST /api/v1/password-recovery/{email} | Weakness (info) | S E | - | - | ep:zvx6asexrs | CWE-306 Entry point without a detected authentication control (review) at backend/app/api/routes/login.py:53 |
| no authentication control detected on POST /api/v1/reset-password | Weakness (info) | S E | - | - | ep:tt7z7txqki | CWE-306 Entry point without a detected authentication control (review) at backend/app/api/routes/login.py:77 |
| no authentication control detected on POST /api/v1/private/users | Weakness (info) | S E | - | - | ep:fjgxgn5wsl | CWE-306 Entry point without a detected authentication control (review) at backend/app/api/routes/private.py:23 |
| no authentication control detected on POST /api/v1/users/signup | Weakness (info) | S E | - | - | ep:s2g4fsb6is | CWE-306 Entry point without a detected authentication control (review) at backend/app/api/routes/users.py:146 |
| no authentication control detected on POST /api/v1/login/access-token | Weakness (info) | S E | - | - | ep:zhqgi6fae7 | CWE-306 Entry point without a detected authentication control (review) at backend/app/api/routes/login.py:23 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | PATCH /api/v1/users/{user_id} handler, DELETE /api/v1/users/me handler, utils, POST /api/v1/users/signup handler, GET /api/v1/users handler, PATCH /api/v1/users/me handler, POST /api/v1/login/test-token handler, POST /api/v1/users handler (+8) | Postgres: user | SMTP mail relay |
| credential | PATCH /api/v1/users/{user_id} handler, DELETE /api/v1/users/me handler, utils, POST /api/v1/users/signup handler, GET /api/v1/users handler, POST /api/v1/login/access-token handler, PATCH /api/v1/users/me/password handler, POST /api/v1/users handler (+7) | Postgres: user | SMTP mail relay |
