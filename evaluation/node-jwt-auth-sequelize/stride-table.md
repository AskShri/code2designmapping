# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| hard-coded secret literal | Weakness (high) | S I E | - | - | config | CWE-798 Hard-coded or committed credentials at app/config/auth.config.js:2 |
| hard-coded PASSWORD literal | Weakness (high) | S I E | - | - | config | CWE-798 Hard-coded or committed credentials at app/config/db.config.js:4 |
| MySQL: user_roles | Data store | T R I D | credential, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| MySQL: users | Data store | T R I D | credential, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| HTTP client -> GET /api/test/admin handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | cors, authJwt.verifyToken, authJwt.isAdmin | authentication=token, encryption=unknown: question for the team |
| MySQL: roles -> POST /api/auth/signup handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: users -> verifySignUp | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| POST /api/auth/signup handler -> MySQL: users | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/auth/signin handler | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /api/auth/signup handler -> MySQL: user_roles | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/test/mod handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | cors, authJwt.verifyToken, authJwt.isModerator | authentication=token, encryption=unknown: question for the team |
| MySQL: roles -> POST /api/auth/signin handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: user_roles -> authJwt | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/test/user handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | cors, authJwt.verifyToken | authentication=token, encryption=unknown: question for the team |
| MySQL: user_roles -> POST /api/auth/signin handler | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET / handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| server -> MySQL: roles | Data flow | T I D | - | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: users -> POST /api/auth/signin handler | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/auth/signup handler | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | cors, verifySignUp.checkRolesExisted | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /api/test/all handler | Data flow | T I D | - | repository: node-jwt-auth-sequelize | cors | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| MySQL: roles -> authJwt | Data flow | T I D | - | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: users -> authJwt | Data flow | T I D | credential, pii | repository: node-jwt-auth-sequelize | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| MySQL: roles | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET /api/test/mod handler | Process | S T R I D E | - | - | cors, authJwt.verifyToken, authJwt.isModerator | entry point |
| GET / handler | Process | S T R I D E | - | - | cors | entry point |
| GET /api/test/admin handler | Process | S T R I D E | - | - | cors, authJwt.verifyToken, authJwt.isAdmin | entry point |
| authJwt | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/auth/signup handler | Process | S T R I D E | - | - | cors, verifySignUp.checkRolesExisted | entry point |
| GET /api/test/user handler | Process | S T R I D E | - | - | cors, authJwt.verifyToken | entry point |
| server | Process | S T R I D E | - | - | n/a (internal) |  |
| verifySignUp | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/auth/signin handler | Process | S T R I D E | - | - | cors | entry point |
| GET /api/test/all handler | Process | S T R I D E | - | - | cors | entry point |
| no authentication control detected on GET /api/test/all | Weakness (info) | S E | - | - | ep:raecl54xjb | CWE-306 Entry point without a detected authentication control (review) at app/routes/user.routes.js:13 |
| no authentication control detected on POST /api/auth/signup | Weakness (info) | S E | - | - | ep:2jxbhipr3d | CWE-306 Entry point without a detected authentication control (review) at app/routes/auth.routes.js:13 |
| no authentication control detected on GET / | Weakness (info) | S E | - | - | ep:jig5kz4ss7 | CWE-306 Entry point without a detected authentication control (review) at server.js:30 |
| no authentication control detected on POST /api/auth/signin | Weakness (info) | S E | - | - | ep:k336ro6qry | CWE-306 Entry point without a detected authentication control (review) at app/routes/auth.routes.js:22 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | authJwt, POST /api/auth/signup handler, verifySignUp, POST /api/auth/signin handler | MySQL: user_roles, MySQL: users | - |
| credential | authJwt, POST /api/auth/signup handler, verifySignUp, POST /api/auth/signin handler | MySQL: user_roles, MySQL: users | - |
