# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| rejectUnauthorized: false | Weakness (high) | S T I | - | - | scripts | CWE-295 TLS certificate verification disabled at scripts/prepare-elasticsearch.js:15 |
| HTTP client -> GET /_app/refresh handler | Data flow | T I D | - | repository: fastify-example | @fastify/cors, authorize | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /_app/redirects handler | Data flow | T I D | internal | repository: fastify-example | @fastify/cors, authorize, csrfProtection | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET * handler | Data flow | T I D | - | repository: fastify-example | @fastify/cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /_app/status handler | Data flow | T I D | - | repository: fastify-example | @fastify/cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Elasticsearch -> elasticsearch | Data flow | T I D | - | repository: fastify-example | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /_app/redirect handler | Data flow | T I D | internal | repository: fastify-example | @fastify/cors, authorize, csrfProtection | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /_app handler | Data flow | T I D | - | repository: fastify-example | @fastify/cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| authorization -> Unresolved HTTP target | Data flow | T I D | - | repository: fastify-example | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /_app/redirect handler | Data flow | T I D | internal | repository: fastify-example | @fastify/cors, authorize, csrfProtection | authentication=credentials, encryption=unknown: question for the team |
| elasticsearch -> Elasticsearch | Data flow | T I D | - | repository: fastify-example | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /_app/redirect handler | Data flow | T I D | internal | repository: fastify-example | @fastify/cors, authorize, csrfProtection | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /_app/login/github/callback handler | Data flow | T I D | - | repository: fastify-example | @fastify/cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Unresolved HTTP target | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Elasticsearch | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET /_app handler | Process | S T R I D E | - | - | @fastify/cors | entry point |
| DELETE /_app/redirect handler | Process | S T R I D E | - | - | @fastify/cors, authorize, csrfProtection | entry point |
| GET /_app/login/github/callback handler | Process | S T R I D E | - | - | @fastify/cors | entry point |
| elasticsearch | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /_app/redirect handler | Process | S T R I D E | - | - | @fastify/cors, authorize, csrfProtection | entry point |
| GET /_app/refresh handler | Process | S T R I D E | - | - | @fastify/cors, authorize | entry point |
| PUT /_app/redirect handler | Process | S T R I D E | - | - | @fastify/cors, authorize, csrfProtection | entry point |
| GET * handler | Process | S T R I D E | - | - | @fastify/cors | entry point |
| authorization | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /_app/redirects handler | Process | S T R I D E | - | - | @fastify/cors, authorize, csrfProtection | entry point |
| no authentication control detected on GET * | Weakness (info) | S E | - | - | ep:cj3zvbot4d | CWE-306 Entry point without a detected authentication control (review) at routes/redirect/index.js:44 |
| no authentication control detected on GET /_app/login/github/callback | Weakness (info) | S E | - | - | ep:labsj3iteq | CWE-306 Entry point without a detected authentication control (review) at routes/frontend.js:66 |
| no authentication control detected on GET /_app | Weakness (info) | S E | - | - | ep:bejbjhiotj | CWE-306 Entry point without a detected authentication control (review) at routes/frontend.js:100 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
