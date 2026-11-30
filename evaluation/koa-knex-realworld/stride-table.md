# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| cors() with default or wildcard origin | Weakness (medium) | I | - | - | koa-knex-realworld (qfrm) | CWE-942 Permissive cross-origin policy at src/lib/app.js:30 |
| HTTP client -> POST /api/users/login handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| DELETE /api/articles/{slug} handler -> Postgres: articles | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: articles -> articles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{slug} handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/{slug}/comments handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| PUT /api/articles/{slug} handler -> Postgres: articles_tags | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/profiles/{username}/follow handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| HTTP client -> PUT /api/articles/{slug} handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| HTTP client -> POST /api/users handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{slug}/favorite handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| Postgres: tags -> GET /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{slug}/comments/{comment} handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| Postgres: articles_tags -> GET /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/tags handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| HTTP client -> GET /api/user handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| Postgres: comments -> comments-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: users -> user-middleware | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| comments-controller -> Postgres: comments | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles/{slug}/comments handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| DELETE /api/articles/{slug} handler -> Postgres: favorites | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: favorites -> GET /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| Postgres: articles_tags -> articles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/user handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| POST /api/articles handler -> Postgres: articles | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: favorites -> articles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: users -> articles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: followers -> articles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /api/articles handler -> Postgres: articles_tags | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: users -> GET /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: tags -> GET /api/tags handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: articles -> GET /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| profiles-controller -> Postgres: followers | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| DELETE /api/articles/{slug} handler -> Postgres: articles_tags | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| Postgres: tags -> PUT /api/articles/{slug} handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /api/users handler -> Postgres: users | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| PUT /api/user handler -> Postgres: users | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/feed handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| Postgres: tags -> articles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| PUT /api/articles/{slug} handler -> Postgres: tags | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| articles-controller -> Postgres: articles | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles/{slug}/favorite handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt, auth | authentication=token, encryption=unknown: question for the team |
| Postgres: tags -> POST /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /api/articles handler -> Postgres: tags | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| Postgres: users -> POST /api/users/login handler | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/{slug} handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| PUT /api/articles/{slug} handler -> Postgres: articles | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/profiles/{username} handler | Data flow | T I D | - | repository: koa-knex-realworld | helmet, cors, jwt | authentication=token, encryption=unknown: question for the team |
| Postgres: users -> profiles-controller | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| articles-controller -> Postgres: favorites | Data flow | T I D | - | repository: koa-knex-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Postgres: favorites | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: articles_tags | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: followers | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: comments | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: tags | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: users | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| Postgres: articles | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| POST /api/articles/{slug}/favorite handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| user-middleware | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/tags handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |
| GET /api/articles handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |
| DELETE /api/articles/{slug} handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| GET /api/profiles/{username} handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |
| GET /api/articles/{slug} handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |
| PUT /api/user handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| POST /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| DELETE /api/articles/{slug}/comments/{comment} handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| DELETE /api/articles/{slug}/favorite handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| comments-controller | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/articles/{slug}/comments handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |
| articles-controller | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/user handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| POST /api/articles/{slug}/comments handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| GET /api/articles/feed handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| PUT /api/articles/{slug} handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| POST /api/articles handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| DELETE /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | helmet, cors, jwt, auth | entry point |
| profiles-controller | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/users handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |
| POST /api/users/login handler | Process | S T R I D E | - | - | helmet, cors, jwt | entry point |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
