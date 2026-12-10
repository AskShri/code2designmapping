# code2design report: nextjs-taxonomy

Commit `298a8857c712`, code2design 0.8.0, IR 0.3.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 28 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 37 processes, 4 data stores, 6 external entities, 1 trust boundaries, 50 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 9 assets, 9 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 12 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `nextjs-taxonomy` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 28 | app/(dashboard)/dashboard/billing/page.tsx, app/(dashboard)/dashboard/page.tsx, app/(editor)/editor/[postId]/page.tsx, app/(marketing)/page.tsx ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 101 | app/(auth)/layout.tsx, app/(auth)/login/page.tsx, app/(auth)/register/page.tsx, app/(dashboard)/dashboard/billing/loading.tsx ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 6 |
| tsx | 94 |
| typescript | 29 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, js@0.5, provided, synth@0.8.0

Facts: call_edge 18, config_value 6, control 6, dependencies 1, entry_point 10, module 1, outbound_call 14, router 8, schema 14, store_access 32

## Model

| Collection | Count |
|---|---|
| processes | 37 |
| entities | 6 |
| stores | 4 |
| boundaries | 1 |
| flows | 50 |
| entry_points | 10 |
| controls | 5 |
| weaknesses | 4 |
| schemas | 14 |
| assets | 9 |
| threat_agents | 4 |
| gaps | 20 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 9 entry points, 4 without a detected authentication control (0 of them published outside the deployment); 1 infrastructure entry points (health, preflight, docs) not counted
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 70 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 4 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @editorjs/code | ^2.8.0 | npm | package.json | - |
| @editorjs/editorjs | ^2.26.5 | npm | package.json | - |
| @editorjs/embed | ^2.5.3 | npm | package.json | - |
| @editorjs/header | ^2.7.0 | npm | package.json | - |
| @editorjs/inline-code | ^1.4.0 | npm | package.json | - |
| @editorjs/link | ^2.5.0 | npm | package.json | - |
| @editorjs/list | ^1.8.0 | npm | package.json | - |
| @editorjs/paragraph | ^2.9.0 | npm | package.json | - |
| @editorjs/table | ^2.2.1 | npm | package.json | - |
| @hookform/resolvers | ^3.1.0 | npm | package.json | - |
| @next-auth/prisma-adapter | ^1.0.6 | npm | package.json | data store client (sql) |
| @prisma/client | ^4.13.0 | npm | package.json | data store client (sql) |
| @radix-ui/react-accessible-icon | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-accordion | ^1.1.1 | npm | package.json | - |
| @radix-ui/react-alert-dialog | ^1.0.3 | npm | package.json | - |
| @radix-ui/react-aspect-ratio | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-avatar | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-checkbox | ^1.0.3 | npm | package.json | - |
| @radix-ui/react-collapsible | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-context-menu | ^2.1.3 | npm | package.json | - |
| @radix-ui/react-dialog | ^1.0.3 | npm | package.json | - |
| @radix-ui/react-dropdown-menu | ^2.0.4 | npm | package.json | - |
| @radix-ui/react-hover-card | ^1.0.5 | npm | package.json | - |
| @radix-ui/react-label | ^2.0.1 | npm | package.json | - |
| @radix-ui/react-menubar | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-navigation-menu | ^1.1.2 | npm | package.json | - |
| @radix-ui/react-popover | ^1.0.5 | npm | package.json | - |
| @radix-ui/react-progress | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-radio-group | ^1.1.2 | npm | package.json | - |
| @radix-ui/react-scroll-area | ^1.0.3 | npm | package.json | - |
| @radix-ui/react-select | ^1.2.1 | npm | package.json | - |
| @radix-ui/react-separator | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-slider | ^1.1.1 | npm | package.json | - |
| @radix-ui/react-slot | ^1.0.1 | npm | package.json | - |
| @radix-ui/react-switch | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-tabs | ^1.0.3 | npm | package.json | - |
| @radix-ui/react-toast | ^1.1.3 | npm | package.json | - |
| @radix-ui/react-toggle | ^1.0.2 | npm | package.json | - |
| @radix-ui/react-toggle-group | ^1.0.3 | npm | package.json | - |
| @radix-ui/react-tooltip | ^1.0.5 | npm | package.json | - |
| @t3-oss/env-nextjs | ^0.2.2 | npm | package.json | - |
| @typescript-eslint/parser | ^5.59.0 | npm | package.json | - |
| @vercel/analytics | ^1.0.0 | npm | package.json | - |
| @vercel/og | ^0.0.21 | npm | package.json | - |
| class-variance-authority | ^0.4.0 | npm | package.json | - |
| clsx | ^1.2.1 | npm | package.json | - |
| cmdk | ^0.1.22 | npm | package.json | - |
| concurrently | ^8.0.1 | npm | package.json | - |
| contentlayer | ^0.3.1 | npm | package.json | - |
| date-fns | ^2.29.3 | npm | package.json | - |
| lucide-react | ^0.92.0 | npm | package.json | - |
| next | 13.3.2-canary.13 | npm | package.json | - |
| next-auth | 4.22.1 | npm | package.json | - |
| next-contentlayer | ^0.3.1 | npm | package.json | - |
| next-themes | ^0.2.1 | npm | package.json | - |
| nodemailer | ^6.9.1 | npm | package.json | - |
| postmark | ^3.0.15 | npm | package.json | external service client (Postmark API) |
| prop-types | ^15.8.1 | npm | package.json | - |
| react | ^18.2.0 | npm | package.json | - |
| react-day-picker | ^8.7.1 | npm | package.json | - |
| react-dom | ^18.2.0 | npm | package.json | - |
| react-editor-js | ^2.1.0 | npm | package.json | - |
| react-hook-form | ^7.43.9 | npm | package.json | - |
| react-textarea-autosize | ^8.4.1 | npm | package.json | - |
| sharp | ^0.31.3 | npm | package.json | - |
| shiki | ^0.11.1 | npm | package.json | - |
| stripe | ^11.18.0 | npm | package.json | external service client (Stripe API) |
| tailwind-merge | ^1.12.0 | npm | package.json | - |
| tailwindcss-animate | ^1.0.5 | npm | package.json | - |
| zod | ^3.21.4 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/posts | unknown | getServerSession | MySQL: users, MySQL: posts |
| ANY /api/auth/{nextauth} | unknown | none | Postmark API, Github identity provider, MySQL: accounts, MySQL: users, MySQL: verification_tokens |
| GET /api/users/stripe | unknown | getServerSession | Stripe API, MySQL: users |
| PATCH /api/users/{userId} | unknown | getServerSession | MySQL: users |
| POST /api/posts | unknown | getServerSession | MySQL: users, MySQL: posts |
| PATCH /api/posts/{postId} | unknown | none | MySQL: users, MySQL: posts |
| GET /api/og | unknown | none | - |
| DELETE /api/posts/{postId} | unknown | none | MySQL: users, MySQL: posts |
| POST /api/webhooks/stripe | unknown | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent | Stripe API, MySQL: users |
| GET /robots.txt (infrastructure) | unknown | none | - |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on PATCH /api/posts/{postId} | app/api/posts/[postId]/route.ts:44 |
| info | CWE-306 | no authentication control detected on GET /api/og | app/api/og/route.tsx:15 |
| info | CWE-306 | no authentication control detected on ANY /api/auth/{nextauth} | pages/api/auth/[...nextauth].ts:6 |
| info | CWE-306 | no authentication control detected on DELETE /api/posts/{postId} | app/api/posts/[postId]/route.ts:14 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Postmark API | system | api.postmarkapp.com |
| api.github.com | system | api.github.com |
| Github identity provider | system | github.com |
| Unresolved HTTP target | system | - |
| HTTP client | system | - |
| Stripe API | system | api.stripe.com |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MySQL: accounts | mysql | credential | unknown | - |
| MySQL: users | mysql | financial, pii | unknown | - |
| MySQL: posts | mysql | - | unknown | - |
| MySQL: verification_tokens | mysql | credential | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 10 L2 views (dfd-l2-*.mmd); 10 of 10 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Compromised external service reaches Personal data (PII) with no control that stops it (row trace:4f7aofhhmu)
- **warning** `asset-without-control` Insider with access to repository: nextjs-taxonomy reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Compromised external service reaches User credentials with no control that stops it (row trace:g7ldx56zby)
- **warning** `asset-without-control` Insider with access to repository: nextjs-taxonomy reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Financial data with no control that stops it (row trace:plvmiwcd4f)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Financial data with no control that stops it (row trace:4cuhiwckps)
- **warning** `asset-without-control` Compromised external service reaches Financial data with no control that stops it (row trace:coswnf3key)
- **warning** `asset-without-control` Insider with access to repository: nextjs-taxonomy reaches Financial data with no control that stops it (row trace:dk55l73vdc)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /robots.txt handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/og handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> PATCH /api/posts/{postId} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /api/auth/{nextauth} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> DELETE /api/posts/{postId} handler
- **info** `black-hole-or-miracle` process _route has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/og handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /robots.txt handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process page (dashboard/billing) has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process subscription has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process page has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process route has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /api/auth/{nextauth} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process [...nextauth] has only outputs; a detector may be missing
- **info** `unknown-link-attributes` page -> api.github.com: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` POST /api/webhooks/stripe handler -> MySQL: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: posts -> route: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` page (dashboard/billing) -> Stripe API: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` MySQL: users -> subscription: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: posts -> GET /api/posts handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` route -> Unresolved HTTP target: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: posts -> POST /api/posts handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` [...nextauth] -> Github identity provider: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` _route -> Github identity provider: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` DELETE /api/posts/{postId} handler -> MySQL: posts: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PATCH /api/users/{userId} handler -> MySQL: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` _route -> MySQL: verification_tokens: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` [...nextauth] -> MySQL: verification_tokens: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` [...nextauth] -> MySQL: accounts: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: users -> auth: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` _route -> MySQL: accounts: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: posts -> page ((dashboard)/dashboard): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/posts handler -> MySQL: posts: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` _route -> MySQL: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` GET /api/users/stripe handler -> Stripe API: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` POST /api/webhooks/stripe handler -> Stripe API: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` [...nextauth] -> MySQL: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` auth -> Postmark API: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` MySQL: posts -> page: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PATCH /api/posts/{postId} handler -> MySQL: posts: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: nextjs-taxonomy (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Compromised external service (confidence 0.7): each of the 5 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 9 entry points are reachable from outside, 4 of them without a detected authentication control
- Insider with access to repository: nextjs-taxonomy (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 4 data store(s), holds 6 secret(s) and processes 3 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 5 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` prisma/schema.prisma:13: Prisma model accounts is defined but no code accesses it; not shown as a store
- `unresolved` prisma/schema.prisma:35: Prisma model sessions is defined but no code accesses it; not shown as a store
- `unresolved` prisma/schema.prisma:45: Prisma model users is defined but no code accesses it; not shown as a store
- `unresolved` prisma/schema.prisma:66: Prisma model verification_tokens is defined but no code accesses it; not shown as a store
- `unresolved` prisma/schema.prisma:75: Prisma model posts is defined but no code accesses it; not shown as a store
- `unresolved` app/api/og/route.tsx:7: the target of an outbound call is built from a variable; the host is not resolvable statically
- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` app/api/posts/route.ts: Question: is TLS terminated in front of the HTTP listener of nextjs-taxonomy? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` app/(marketing)/page.tsx:10: Question: what is the authentication of the link to api.github.com?
- `unknown_attribute` app/api/webhooks/stripe/route.ts:35: Question: what is the authentication and encryption of the link to MySQL: users?
- `unknown_attribute` app/api/posts/[postId]/route.ts:85: Question: what is the authentication and encryption of the link to MySQL: posts?
- `unknown_attribute` app/(dashboard)/dashboard/billing/page.tsx:37: Question: what is the authentication of the link to Stripe API?
- `unknown_attribute` app/api/og/route.tsx:7: Question: what is the authentication and encryption of the link to Unresolved HTTP target?
- `unknown_attribute` pages/api/auth/[...nextauth].ts:6: Question: what is the authentication of the link to Github identity provider?
- `unknown_attribute` app/api/auth/[...nextauth]/_route.ts:5: Question: what is the authentication and encryption of the link to MySQL: verification_tokens?
- `unknown_attribute` pages/api/auth/[...nextauth].ts:6: Question: what is the authentication and encryption of the link to MySQL: accounts?
- `unknown_attribute` lib/auth.ts:48: Question: what is the authentication of the link to Postmark API?
- `unknown_attribute` app/api/auth/[...nextauth]/_route.ts:5: Question: is MySQL: accounts encrypted at rest? It holds credential.
- `unknown_attribute` app/api/auth/[...nextauth]/_route.ts:5: Question: is MySQL: users encrypted at rest? It holds financial, pii.
- `unknown_attribute` app/api/auth/[...nextauth]/_route.ts:5: Question: is MySQL: verification_tokens encrypted at rest? It holds credential.
