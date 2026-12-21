# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| email -> SMTP mail relay | Data flow | T I D | pii | container: app | none | EXIT POINT: sensitive data leaves the system; authentication=unknown, encryption=unknown: question for the team |
| Postgres: user | Data store | T R I D | credential, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| HTTP client -> GET /notifications handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| app (ntsz) -> SMTP mail relay | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> POST /api/users handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| models -> Postgres: notification | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> PUT /api/users/{id} handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: notification -> GET /notifications handler | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /export_posts handler | Data flow | T I D | - | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| Postgres: user -> GET/POST /send_message/{recipient} handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> GET /api/users/{id}/following handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/tokens handler | Data flow | T I D | - | container: app | token_auth.login_required | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /static/* handler | Data flow | T I D | - | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: user -> models | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| tests -> Postgres: post | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> GET /user/{username} handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> GET /user/{username}/popup handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| models -> Redis: rq:* | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| translate -> api.cognitive.microsofttranslator.com | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=tls: question for the team |
| Postgres: user -> forms (d3aj) | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> tasks | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/users/{id}/followers handler | Data flow | T I D | internal | container: app | token_auth.login_required | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /auth/logout handler | Data flow | T I D | - | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET/POST /auth/reset_password/{token} handler | Data flow | T I D | credential | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /follow/{username} handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| Postgres: notification -> models | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /unfollow/{username} handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /messages handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> PUT /api/users/{id} handler | Data flow | T I D | - | container: app | token_auth.login_required | authentication=token, encryption=unknown: question for the team |
| POST /api/users handler -> Postgres: user | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/users handler | Data flow | T I D | internal | container: app | token_auth.login_required | authentication=token, encryption=unknown: question for the team |
| Elasticsearch -> search | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: followers -> tests | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /explore handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /api/users/{id} handler | Data flow | T I D | - | container: app | token_auth.login_required | authentication=token, encryption=unknown: question for the team |
| Postgres: user -> GET/POST /auth/reset_password_request handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: post -> tasks | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> POST /unfollow/{username} handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: message -> GET /messages handler | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: post -> models | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: task -> tasks | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> forms (ibuk) | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: message -> models | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: post -> GET /search handler | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users handler | Data flow | T I D | - | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET/POST /send_message/{recipient} handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| Postgres: user -> tests | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| tests -> Postgres: user | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| GET / handler (+1 route) -> Postgres: post | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: user -> GET /api/users/{id}/followers handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/users/{id}/following handler | Data flow | T I D | internal | container: app | token_auth.login_required | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET/POST /auth/register handler | Data flow | T I D | credential, pii | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postgres: user -> POST /follow/{username} handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/tokens handler | Data flow | T I D | - | container: app | basic_auth.login_required | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET / handler (+1 route) | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| Postgres: user -> GET/POST /auth/login handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| search -> Elasticsearch | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /translate handler | Data flow | T I D | - | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /search handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| GET/POST /send_message/{recipient} handler -> Postgres: message | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| models -> Postgres: followers | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: task -> models | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET/POST /auth/reset_password_request handler | Data flow | T I D | pii | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| models -> Postgres: user | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| GET/POST /auth/register handler -> Postgres: user | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /user/{username}/popup handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| Postgres: user -> auth (hde2) | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /user/{username} handler | Data flow | T I D | internal | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| models -> Postgres: task | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: followers -> models | Data flow | T I D | - | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET/POST /edit_profile handler | Data flow | T I D | pii | container: app | login_required | authentication=session_id, encryption=unknown: question for the team |
| Postgres: user -> GET /api/users/{id} handler | Data flow | T I D | credential, pii | container: app | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET/POST /auth/login handler | Data flow | T I D | credential, pii | container: app | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| api.cognitive.microsofttranslator.com | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| SMTP mail relay | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Postgres: task | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: post | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Redis: rq:* | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Elasticsearch | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: notification | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: followers | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: message | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET\|POST /auth/reset_password/{token} handler | Process | S T R I D E | - | - | none | entry point |
| search | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /export_posts handler | Process | S T R I D E | - | - | login_required | entry point |
| POST /follow/{username} handler | Process | S T R I D E | - | - | login_required | entry point |
| GET /api/users/{id}/following handler | Process | S T R I D E | - | - | token_auth.login_required | entry point |
| GET /auth/logout handler | Process | S T R I D E | - | - | none | entry point |
| GET / handler (+1 route) | Process | S T R I D E | - | - | login_required | entry point |
| DELETE /api/tokens handler | Process | S T R I D E | - | - | token_auth.login_required | entry point |
| GET /messages handler | Process | S T R I D E | - | - | login_required | entry point |
| translate | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/users handler | Process | S T R I D E | - | - | none | entry point |
| tasks | Process | S T R I D E | - | - | n/a (internal) |  |
| forms | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /unfollow/{username} handler | Process | S T R I D E | - | - | login_required | entry point |
| GET /user/{username} handler | Process | S T R I D E | - | - | login_required | entry point |
| PUT /api/users/{id} handler | Process | S T R I D E | - | - | token_auth.login_required | entry point |
| models | Process | S T R I D E | - | - | n/a (internal) |  |
| auth | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /translate handler | Process | S T R I D E | - | - | login_required | entry point |
| forms | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /search handler | Process | S T R I D E | - | - | login_required | entry point |
| tests | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/users/{id}/followers handler | Process | S T R I D E | - | - | token_auth.login_required | entry point |
| GET /notifications handler | Process | S T R I D E | - | - | login_required | entry point |
| GET\|POST /auth/register handler | Process | S T R I D E | - | - | none | entry point |
| GET /static/* handler | Process | S T R I D E | - | - | none | entry point |
| GET\|POST /send_message/{recipient} handler | Process | S T R I D E | - | - | login_required | entry point |
| GET /api/users handler | Process | S T R I D E | - | - | token_auth.login_required | entry point |
| app | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/users/{id} handler | Process | S T R I D E | - | - | token_auth.login_required | entry point |
| GET /user/{username}/popup handler | Process | S T R I D E | - | - | login_required | entry point |
| email | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /explore handler | Process | S T R I D E | - | - | login_required | entry point |
| GET\|POST /edit_profile handler | Process | S T R I D E | - | - | login_required | entry point |
| GET\|POST /auth/reset_password_request handler | Process | S T R I D E | - | - | none | entry point |
| POST /api/tokens handler | Process | S T R I D E | - | - | basic_auth.login_required | entry point |
| GET\|POST /auth/login handler | Process | S T R I D E | - | - | none | entry point |
| no authentication control detected on GET /auth/reset_password/{token} | Weakness (info) | S E | - | - | ep:xmlsyjitka | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:72 |
| no authentication control detected on POST /api/users | Weakness (info) | S E | - | - | ep:xdkawybe2a | CWE-306 Entry point without a detected authentication control (review) at app/api/users.py:45 |
| no authentication control detected on GET /auth/reset_password_request | Weakness (info) | S E | - | - | ep:wxnjgwnbd7 | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:55 |
| no authentication control detected on POST /auth/reset_password_request | Weakness (info) | S E | - | - | ep:wn7d275qf2 | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:55 |
| no authentication control detected on GET /auth/logout | Weakness (info) | S E | - | - | ep:qy3m4hnx7h | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:33 |
| no authentication control detected on POST /auth/login | Weakness (info) | S E | - | - | ep:a2ptl52ygd | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:14 |
| no authentication control detected on GET /auth/login | Weakness (info) | S E | - | - | ep:3qbnkf6gbk | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:14 |
| no authentication control detected on POST /auth/reset_password/{token} | Weakness (info) | S E | - | - | ep:z6fkdbqj2s | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:72 |
| no authentication control detected on GET /static/* | Weakness (info) | S E | - | - | ep:ubz62ijrgf | CWE-306 Entry point without a detected authentication control (review) at app/__init__.py:32 |
| no authentication control detected on POST /auth/register | Weakness (info) | S E | - | - | ep:3tvhl5jtxp | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:39 |
| no authentication control detected on GET /auth/register | Weakness (info) | S E | - | - | ep:zg3mytg3uz | CWE-306 Entry point without a detected authentication control (review) at app/auth/routes.py:39 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | POST /follow/{username} handler, GET /api/users/{id}/following handler, POST /api/users handler, tasks, forms (d3aj), POST /unfollow/{username} handler, GET /user/{username} handler, PUT /api/users/{id} handler (+13) | Postgres: user | SMTP mail relay |
| credential | GET/POST /auth/reset_password/{token} handler, POST /follow/{username} handler, GET /api/users/{id}/following handler, POST /api/users handler, tasks, forms (d3aj), POST /unfollow/{username} handler, GET /user/{username} handler (+12) | Postgres: user | - |
