# code2design report: go-base-chi

Commit `ed4c6ac2bdbc`, code2design 0.6.0, IR 0.3.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 9 source files, 2 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 27 processes, 1 data stores, 1 external entities, 3 trust boundaries, 20 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 1 assets, 18 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 2 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `go-base-chi` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 9 | api/admin/accounts.go, api/admin/api.go, api/api.go, api/app/account.go ... |
| Deployment descriptors (deployment view) | 2 | Dockerfile, docker-compose.yml |
| Dependency manifests | 1 | go.mod |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 29 | api/admin/errors.go, api/app/errors.go, auth/authorize/errors.go, auth/authorize/roles.go ... |

## Coverage

| Language | Files parsed |
|---|---|
| go | 39 |
| (test files, not modelled) | 1 |

Detectors: config@0.5, go@0.5, synth@0.6.0

Facts: app 9, boundary_hint 3, control 3, declared_link 1, dependencies 1, entry_point 19, module 1, router 13, router_mount 12, store_access 1, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 27 |
| entities | 1 |
| stores | 1 |
| boundaries | 3 |
| flows | 20 |
| entry_points | 19 |
| controls | 3 |
| weaknesses | 4 |
| schemas | 0 |
| assets | 1 |
| threat_agents | 3 |
| gaps | 2 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 18 entry points, 3 without a detected authentication control (3 of them published outside the deployment); 1 infrastructure entry points (health, preflight, docs) not counted
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 72 declared in go.mod; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 high, 3 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| github.com/PuerkitoBio/goquery | - | go | go.mod | - |
| github.com/ajg/form | - | go | go.mod | - |
| github.com/andybalholm/cascadia | - | go | go.mod | - |
| github.com/asaskevich/govalidator | - | go | go.mod | - |
| github.com/cespare/xxhash/v2 | - | go | go.mod | - |
| github.com/decred/dcrd/dcrec/secp256k1/v4 | - | go | go.mod | - |
| github.com/fatih/color | - | go | go.mod | - |
| github.com/fsnotify/fsnotify | - | go | go.mod | - |
| github.com/go-chi/chi/v5 | - | go | go.mod | - |
| github.com/go-chi/cors | - | go | go.mod | - |
| github.com/go-chi/docgen | - | go | go.mod | - |
| github.com/go-chi/jwtauth/v5 | - | go | go.mod | - |
| github.com/go-chi/render | - | go | go.mod | - |
| github.com/go-ozzo/ozzo-validation | - | go | go.mod | - |
| github.com/goccy/go-json | - | go | go.mod | - |
| github.com/gofrs/uuid | - | go | go.mod | - |
| github.com/gorilla/css | - | go | go.mod | - |
| github.com/hashicorp/hcl | - | go | go.mod | - |
| github.com/inconshreveable/mousetrap | - | go | go.mod | - |
| github.com/jaytaylor/html2text | - | go | go.mod | - |
| github.com/jinzhu/inflection | - | go | go.mod | - |
| github.com/lestrrat-go/blackmagic | - | go | go.mod | - |
| github.com/lestrrat-go/httpcc | - | go | go.mod | - |
| github.com/lestrrat-go/httprc | - | go | go.mod | - |
| github.com/lestrrat-go/iter | - | go | go.mod | - |
| github.com/lestrrat-go/jwx/v2 | - | go | go.mod | - |
| github.com/lestrrat-go/option | - | go | go.mod | - |
| github.com/magiconair/properties | - | go | go.mod | - |
| github.com/mattn/go-colorable | - | go | go.mod | - |
| github.com/mattn/go-isatty | - | go | go.mod | - |
| github.com/mattn/go-runewidth | - | go | go.mod | - |
| github.com/mitchellh/mapstructure | - | go | go.mod | - |
| github.com/mssola/user_agent | - | go | go.mod | - |
| github.com/olekukonko/tablewriter | - | go | go.mod | - |
| github.com/pelletier/go-toml/v2 | - | go | go.mod | - |
| github.com/puzpuzpuz/xsync/v3 | - | go | go.mod | - |
| github.com/rivo/uniseg | - | go | go.mod | - |
| github.com/rogpeppe/go-internal | - | go | go.mod | - |
| github.com/sagikazarmark/locafero | - | go | go.mod | - |
| github.com/sagikazarmark/slog-shim | - | go | go.mod | - |
| github.com/segmentio/asm | - | go | go.mod | - |
| github.com/sirupsen/logrus | - | go | go.mod | - |
| github.com/sourcegraph/conc | - | go | go.mod | - |
| github.com/spf13/afero | - | go | go.mod | - |
| github.com/spf13/cast | - | go | go.mod | - |
| github.com/spf13/cobra | - | go | go.mod | - |
| github.com/spf13/pflag | - | go | go.mod | - |
| github.com/spf13/viper | - | go | go.mod | - |
| github.com/ssor/bom | - | go | go.mod | - |
| github.com/subosito/gotenv | - | go | go.mod | - |
| github.com/tmthrgd/go-hex | - | go | go.mod | - |
| github.com/uptrace/bun | - | go | go.mod | - |
| github.com/uptrace/bun/dialect/pgdialect | - | go | go.mod | - |
| github.com/uptrace/bun/driver/pgdriver | - | go | go.mod | - |
| github.com/uptrace/bun/extra/bundebug | - | go | go.mod | - |
| github.com/vanng822/css | - | go | go.mod | - |
| github.com/vanng822/go-premailer | - | go | go.mod | - |
| github.com/vmihailenco/msgpack/v5 | - | go | go.mod | - |
| github.com/vmihailenco/tagparser/v2 | - | go | go.mod | - |
| github.com/wneessen/go-mail | - | go | go.mod | - |
| go.opentelemetry.io/otel | - | go | go.mod | - |
| go.opentelemetry.io/otel/trace | - | go | go.mod | - |
| go.uber.org/multierr | - | go | go.mod | - |
| golang.org/x/crypto | - | go | go.mod | - |
| golang.org/x/exp | - | go | go.mod | - |
| golang.org/x/net | - | go | go.mod | - |
| golang.org/x/sys | - | go | go.mod | - |
| golang.org/x/text | - | go | go.mod | - |
| gopkg.in/check.v1 | - | go | go.mod | - |
| gopkg.in/ini.v1 | - | go | go.mod | - |
| gopkg.in/yaml.v3 | - | go | go.mod | - |
| mellium.im/sasl | - | go | go.mod | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/profile | public | jwt.Authenticator | - |
| GET /healthz (infrastructure) | public | none | - |
| POST /auth/token | public | none | - |
| POST /auth/login | public | none | - |
| POST /auth/refresh | public | jwt.AuthenticateRefreshJWT | - |
| POST /auth/logout | public | jwt.AuthenticateRefreshJWT | - |
| GET * | public | none | - |
| PUT /admin/accounts/{accountID} | public | jwt.Authenticator, authorize.RequiresRole | - |
| GET /admin | public | jwt.Authenticator, authorize.RequiresRole | - |
| PUT /api/profile | public | jwt.Authenticator | - |
| PUT /api/account/token/{tokenID} | public | jwt.Authenticator | - |
| GET /admin/accounts | public | jwt.Authenticator, authorize.RequiresRole | - |
| PUT /api/account | public | jwt.Authenticator | - |
| GET /admin/accounts/{accountID} | public | jwt.Authenticator, authorize.RequiresRole | - |
| DELETE /api/account | public | jwt.Authenticator | - |
| POST /admin/accounts | public | jwt.Authenticator, authorize.RequiresRole | - |
| GET /api/account | public | jwt.Authenticator | - |
| DELETE /admin/accounts/{accountID} | public | jwt.Authenticator, authorize.RequiresRole | - |
| DELETE /api/account/token/{tokenID} | public | jwt.Authenticator | - |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | POSTGRES_PASSWORD set in compose service 'postgres' | docker-compose.yml:33 |
| info | CWE-306 | no authentication control detected on GET * | api/api.go:85 |
| info | CWE-306 | no authentication control detected on POST /auth/token | auth/pwdless/api.go:73 |
| info | CWE-306 | no authentication control detected on POST /auth/login | auth/pwdless/api.go:72 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres | postgres | - | unknown | container: postgres |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 3 L2 views (dfd-l2-*.mmd); 19 of 19 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET * handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /healthz handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /auth/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /auth/token handler
- **warning** `weakness-plaintext-credentials` CWE-798 POSTGRES_PASSWORD set in compose service 'postgres' (docker-compose.yml:33)
- **info** `black-hole-or-miracle` process PUT /api/profile handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/account/token/{tokenID} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET * handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /auth/login handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/accounts/{accountID} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/account handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /auth/logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/profile handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /healthz handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /admin/accounts handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /admin/accounts handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /auth/token handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PUT /admin/accounts/{accountID} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /api/account handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /auth/refresh handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PUT /api/account handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /admin/accounts/{accountID} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PUT /api/account/token/{tokenID} handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` admin -> Postgres: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 19 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- admin -> Postgres (confidence 0.7): DB_DSN of service 'server' names host 'postgres' in docker-compose.yml; no call site was resolved in code
- Anonymous HTTP caller (confidence 0.9): 18 entry points are reachable from outside, 3 of them without a detected authentication control
- Insider with access to container: server (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 15 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unknown_attribute` api/app/profile.go: Question: is TLS terminated in front of the HTTP listener of server? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` docker-compose.yml:13: Question: what is the authentication and encryption of the link to Postgres?
