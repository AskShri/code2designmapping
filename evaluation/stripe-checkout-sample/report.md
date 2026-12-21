# code2design report: stripe-checkout-sample

Commit `c834ba3ae155`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 10 source files, 0 deployment descriptors and 6 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 33 processes, 0 data stores, 2 external entities, 1 trust boundaries, 39 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 2 assets, 23 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 2 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `stripe-checkout-sample` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 10 | server/dotnet/Program.cs, server/go/server.go, server/java/src/main/java/com/stripe/sample/Server.java, server/nextjs/app/api/checkout-session/route.ts ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 6 | client/react-cra/package.json, server/go/go.mod, server/java/pom.xml, server/nextjs/package.json ... |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 15 | client/html/index.js, client/html/success.js, client/react-cra/src/components/Checkout.jsx, client/react-cra/src/components/Success.jsx ... |

## Coverage

| Language | Files parsed |
|---|---|
| c_sharp | 3 |
| go | 1 |
| java | 1 |
| javascript | 8 |
| python | 1 |
| tsx | 4 |
| typescript | 7 |
| (test files, not modelled) | 0 |
| front-end asset, not analyzed | 1 (not analyzed) |
| no recognizer for .php | 4 (not analyzed) |
| no recognizer for .rb | 5 (not analyzed) |
| syntax errors at lines 18 (server/nextjs/app/layout.tsx); code in these regions may be missing | 1 (not analyzed) |

Detectors: config@0.5, csharp@0.5, go@0.5, java@0.5, js@0.5, py@0.5, synth@0.15.0, webhooks

Facts: app 3, config_value 12, control 12, dependencies 6, entry_point 23, listener 4, module 5, outbound_call 34, router 8, schema 6, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 33 |
| entities | 2 |
| stores | 0 |
| boundaries | 1 |
| flows | 39 |
| entry_points | 23 |
| controls | 10 |
| weaknesses | 19 |
| schemas | 5 |
| assets | 2 |
| threat_agents | 4 |
| gaps | 7 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 23 entry points, 18 without a detected authentication control (0 of them published outside the deployment), 3 guarded by conditionally registered middleware
- **listeners**: server/dotnet/Program.cs port ?, server/go/server.go port "0.0.0.0:4242", server/node/server.js port 4242, server/python/server.py port 4242
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 23 declared in client/react-cra/package.json, server/go/go.mod, server/java/pom.xml, server/nextjs/package.json, server/node/package.json, server/python/requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 medium, 18 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @stripe/stripe-js | ^8.6.1 | npm | client/react-cra/package.json | - |
| react | ^16.13.1 | npm | client/react-cra/package.json | - |
| react-dom | ^16.13.1 | npm | client/react-cra/package.json | - |
| react-router-dom | ^5.1.2 | npm | client/react-cra/package.json | - |
| github.com/joho/godotenv | - | go | server/go/go.mod | - |
| github.com/stripe/stripe-go/v84 | - | go | server/go/go.mod | external service client (Stripe API) |
| com.google.code.gson:gson | - | maven | server/java/pom.xml | - |
| com.sparkjava:spark-core | - | maven | server/java/pom.xml | - |
| com.stripe:stripe-java | - | maven | server/java/pom.xml | - |
| io.github.cdimascio:java-dotenv | - | maven | server/java/pom.xml | - |
| org.apache.httpcomponents:httpclient | - | maven | server/java/pom.xml | - |
| org.slf4j:slf4j-simple | - | maven | server/java/pom.xml | - |
| next | 16.1.5 | npm | server/nextjs/package.json | - |
| react | 19.0.0 | npm | server/nextjs/package.json | - |
| react-dom | 19.0.0 | npm | server/nextjs/package.json | - |
| stripe | ^20.2.0 | npm | server/nextjs/package.json | external service client (Stripe API) |
| body-parser | ^1.19.0 | npm | server/node/package.json | - |
| dotenv | ^17.2.4 | npm | server/node/package.json | - |
| express | ^4.17.1 | npm | server/node/package.json | - |
| stripe | ^20.2.0 | npm | server/node/package.json | external service client (Stripe API) |
| Flask==3.1.2 | - | pypi | server/python/requirements.txt | - |
| python-dotenv==0.21.0 | - | pypi | server/python/requirements.txt | - |
| stripe==14.2.0 | - | pypi | server/python/requirements.txt | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /webhook | unknown | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent (conditional) | - |
| GET /checkout-session | unknown | none | Stripe API |
| ANY /config | unknown | none | Stripe API |
| GET /config | unknown | none | Stripe API |
| GET /api/checkout-session | unknown | none | Stripe API |
| ANY /webhook | unknown | stripe:webhook.ConstructEvent, signature:stripe:webhook.ConstructEvent | Stripe API |
| POST /create-checkout-session | unknown | none | Stripe API |
| POST /webhook | unknown | stripe:EventUtility.ConstructEvent, signature:stripe:EventUtility.ConstructEvent | - |
| POST /api/webhook | unknown | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent (conditional) | - |
| POST /api/create-checkout-session | unknown | none | Stripe API |
| GET /checkout-session | unknown | none | Stripe API |
| GET /config | unknown | none | - |
| POST /create-checkout-session | unknown | none | Stripe API |
| GET /config | unknown | none | Stripe API |
| POST /webhook | unknown | stripe:Webhook.construct_event, signature:stripe:Webhook.construct_event (conditional) | Stripe API |
| GET / | unknown | none | - |
| ANY /create-checkout-session | unknown | none | Stripe API |
| GET /api/config | unknown | none | Stripe API |
| ANY /checkout-session | unknown | none | Stripe API |
| GET / | unknown | none | - |
| POST /create-checkout-session | unknown | none | - |
| ANY / | unknown | none | - (may be incomplete, see below) |
| GET /checkout-session | unknown | none | - |

### Where reach may be incomplete

1 of 23 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| server/go/server.go:42 | - | the handler of this entry point was not found, so nothing it reaches is shown | ANY / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| medium | CWE-489 | debug=True on the application server | server/python/server.py:119 |
| info | CWE-306 | no authentication control detected on GET /config | server/node/server.js:43 |
| info | CWE-306 | no authentication control detected on POST /api/create-checkout-session | server/nextjs/app/api/create-checkout-session/route.ts:4 |
| info | CWE-306 | no authentication control detected on ANY /create-checkout-session | server/go/server.go:45 |
| info | CWE-306 | no authentication control detected on GET /api/checkout-session | server/nextjs/app/api/checkout-session/route.ts:4 |
| info | CWE-306 | no authentication control detected on ANY /config | server/go/server.go:43 |
| info | CWE-306 | no authentication control detected on GET / | server/python/server.py:36 |
| info | CWE-306 | no authentication control detected on GET /checkout-session | server/python/server.py:51 |
| info | CWE-306 | no authentication control detected on ANY / | server/go/server.go:42 |
| info | CWE-306 | no authentication control detected on GET / | server/node/server.js:38 |
| info | CWE-306 | no authentication control detected on GET /api/config | server/nextjs/app/api/config/route.ts:4 |
| info | CWE-306 | no authentication control detected on POST /create-checkout-session | server/python/server.py:58 |
| info | CWE-306 | no authentication control detected on GET /config | server/python/server.py:41 |
| info | CWE-306 | no authentication control detected on GET /config | server/dotnet/Program.cs:48 |
| info | CWE-306 | no authentication control detected on ANY /checkout-session | server/go/server.go:44 |
| info | CWE-306 | no authentication control detected on GET /checkout-session | server/node/server.js:54 |
| info | CWE-306 | no authentication control detected on POST /create-checkout-session | server/dotnet/Program.cs:68 |
| info | CWE-306 | no authentication control detected on POST /create-checkout-session | server/node/server.js:60 |
| info | CWE-306 | no authentication control detected on GET /checkout-session | server/dotnet/Program.cs:61 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |
| Stripe API | system | api.stripe.com |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 5 L2 views (dfd-l2-*.mmd); 23 of 23 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Compromised external service reaches Secret STRIPE_SECRET_KEY with no control that stops it (row trace:a43nsdytqb)
- **warning** `asset-without-control` Compromised external service reaches Secret STRIPE_WEBHOOK_SECRET with no control that stops it (row trace:lwgtxkzxvi)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /create-checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /create-checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /create-checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /config handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/config handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /config handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /create-checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /config handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /config handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/create-checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /checkout-session handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY / handler
- **warning** `weakness-debug-mode-enabled` CWE-489 debug=True on the application server (server/python/server.py:119)
- **info** `black-hole-or-miracle` process ANY / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/webhook handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /create-checkout-session handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /webhook handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process go has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /config handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /checkout-session handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /webhook handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process python has only outputs; a detector may be missing
- **info** `unknown-link-attributes` HTTP client -> POST /webhook handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> POST /api/webhook handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET /api/checkout-session handler -> Stripe API: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` HTTP client -> POST /webhook handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/create-checkout-session handler -> Stripe API: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` GET /api/config handler -> Stripe API: authentication=unknown, encryption=tls

## Inferred elements (dashed in diagrams)

- repository: stripe-checkout-sample (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Compromised external service (confidence 0.7): each of the 1 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 23 entry points are reachable from outside, 21 of them without a detected authentication control
- Insider with access to repository: stripe-checkout-sample (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 0 data store(s), holds 2 secret(s) and processes 0 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 2 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unsupported_file` server/php/public/script.js: front-end asset, not analyzed: 1 file(s), e.g. server/php/public/script.js
- `unsupported_file` server/php/public/create-checkout-session.php: no recognizer for .php: 4 file(s), e.g. server/php/public/create-checkout-session.php, server/php/public/get-checkout-session.php, server/php/public/shared.php
- `unsupported_file` server/ruby/server.rb: no recognizer for .rb: 5 file(s), e.g. server/ruby/server.rb, spec/capybara_support.rb, spec/client_and_server_spec.rb
- `unsupported_file` server/nextjs/app/layout.tsx: syntax errors at lines 18 (server/nextjs/app/layout.tsx); code in these regions may be missing: 1 file(s), e.g. server/nextjs/app/layout.tsx
- `unknown_attribute` server/node/server.js: Question: is TLS terminated in front of the HTTP listener of stripe-checkout-sample? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` server/nextjs/app/api/checkout-session/route.ts:15: Question: what is the authentication of the link to Stripe API?
