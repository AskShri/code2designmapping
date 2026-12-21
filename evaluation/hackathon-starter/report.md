# code2design report: hackathon-starter

Commit `81d7f6911bf0`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 12 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 118 processes, 3 data stores, 29 external entities, 1 trust boundaries, 223 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 24 assets, 102 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 74 MISSING, 0 WEAK, 2 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `hackathon-starter` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 12 | app.js, config/nodemailer.js, config/passport.js, config/token-revocation.js ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 5 | config/cacheBust.js, config/flash.js, config/morgan.js, controllers/home.js ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 54 |
| (test files, not modelled) | 37 |
| front-end asset, not analyzed | 3 (not analyzed) |

Detectors: config@0.5, js@0.5, synth@0.14.0

Facts: app 1, auth_strategy 12, config_value 23, control 76, dependencies 1, entry_point 102, listener 1, module 1, outbound_call 75, route_hook 1, router 1, schema 67, store_access 67, unresolved 2, weakness 13

## Model

| Collection | Count |
|---|---|
| processes | 118 |
| entities | 29 |
| stores | 3 |
| boundaries | 1 |
| flows | 223 |
| entry_points | 102 |
| controls | 12 |
| weaknesses | 70 |
| schemas | 29 |
| assets | 24 |
| threat_agents | 4 |
| gaps | 47 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 102 entry points, 57 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: app.js port app.get('port')
- **exit points carrying sensitive data**: SMTP mail relay
- **third-party dependencies**: 49 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 12 high, 1 medium, 57 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @fortawesome/fontawesome-free | ^7.3.1 | npm | package.json | - |
| @huggingface/inference | ^4.14.2 | npm | package.json | external service client (Hugging Face Inference API) |
| @keyv/mongo | ^6.1.0 | npm | package.json | data store client (mongodb) |
| @langchain/core | ^1.5.2 | npm | package.json | - |
| @langchain/groq | ^1.3.2 | npm | package.json | external service client (Groq API) |
| @langchain/langgraph | ^1.7.7 | npm | package.json | - |
| @langchain/langgraph-checkpoint-mongodb | ^1.5.2 | npm | package.json | data store client (mongodb) |
| @langchain/mongodb | ^1.3.1 | npm | package.json | data store client (mongodb) |
| @langchain/textsplitters | ^1.0.2 | npm | package.json | - |
| @node-rs/bcrypt | ^2.0.0 | npm | package.json | - |
| @popperjs/core | ^2.11.8 | npm | package.json | - |
| @simplewebauthn/browser | ^14.0.0 | npm | package.json | - |
| @simplewebauthn/server | ^14.1.0 | npm | package.json | - |
| bootstrap | ^5.3.9 | npm | package.json | - |
| bootstrap-social | github:SeattleDevs/bootstrap-social | npm | package.json | - |
| bowser | ^2.15.1 | npm | package.json | - |
| chart.js | ^4.6.3 | npm | package.json | - |
| cheerio | ^1.2.0 | npm | package.json | - |
| compression | ^1.8.2 | npm | package.json | - |
| connect-mongo | ^6.0.0 | npm | package.json | data store client (mongodb) |
| errorhandler | ^1.5.2 | npm | package.json | - |
| express | ^5.3.0 | npm | package.json | - |
| express-rate-limit | ^8.7.5 | npm | package.json | - |
| express-session | ^1.19.0 | npm | package.json | - |
| jquery | ^4.1.0 | npm | package.json | - |
| keyv | ^6.1.0 | npm | package.json | - |
| langchain | ^1.6.10 | npm | package.json | - |
| lusca | ^1.7.0 | npm | package.json | - |
| mailchecker | ^6.0.21 | npm | package.json | - |
| mongodb | ^7.10.0 | npm | package.json | data store client (mongodb) |
| mongoose | ^9.13.2 | npm | package.json | data store client (mongodb) |
| morgan | ^1.12.1 | npm | package.json | - |
| multer | ^2.5.0 | npm | package.json | - |
| nodemailer | ^10.6.4 | npm | package.json | external service client (SMTP mail relay) |
| oauth | ^0.10.2 | npm | package.json | - |
| otpauth | ^9.6.0 | npm | package.json | - |
| passport | ^0.7.0 | npm | package.json | - |
| passport-local | ^1.0.0 | npm | package.json | - |
| passport-oauth1 | ^1.3.0 | npm | package.json | - |
| passport-oauth2 | ^1.8.0 | npm | package.json | - |
| passport-oauth2-refresh | ^2.2.0 | npm | package.json | - |
| passport-steam-openid | ^1.1.12 | npm | package.json | external service client (Steam identity provider) |
| patch-package | ^8.0.1 | npm | package.json | - |
| pdfjs-dist | ^6.5.438 | npm | package.json | - |
| pug | ^3.0.4 | npm | package.json | - |
| qr | ^0.7.2 | npm | package.json | - |
| sass | ^1.108.2 | npm | package.json | - |
| validator | ^13.15.35 | npm | package.json | - |
| vanilla-cookieconsent | ^3.3.1 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /forgot | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| POST /ai/ai-agent/chat | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| POST /api/twilio | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.twilio.com |
| GET /auth/steam | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | - (may be incomplete, see below) |
| GET /api/google/drive | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | www.googleapis.com |
| GET /api | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /ai/ai-agent | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /auth/linkedin/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | api.linkedin.com, MongoDB: User |
| POST /api/upload | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter, lusca | - (may be incomplete, see below) |
| GET /account/verify | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | SMTP mail relay |
| GET /api/twilio | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /account/2fa/totp/setup | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /api/paypal/cancel | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /api/foursquare | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Unresolved HTTP target |
| GET /login/2fa/totp | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, login2FALimiter | MongoDB: User |
| POST /login/2fa/resend | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter | SMTP mail relay, MongoDB: User |
| POST /ai/rag/ask | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Groq API, MongoDB (collection unresolved) (may be incomplete, see below) |
| GET /auth/discord/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | discord.com, MongoDB: User |
| GET /login/2fa | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, login2FALimiter | SMTP mail relay, MongoDB: User |
| POST /ai/llm-camera | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter, lusca | Groq API |
| GET /auth/github/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | api.github.com, MongoDB: User |
| GET /ai/llm-classifier | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /auth/github | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | api.github.com, MongoDB: User |
| POST /ai/llm-classifier | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Groq API |
| GET /auth/discord | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | discord.com, MongoDB: User |
| GET /api/lob | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Unresolved HTTP target, api.lob.com |
| POST /account/logout-everywhere | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - (may be incomplete, see below) |
| GET /account/webauthn/register | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| POST /ai/rag/ingest | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | MongoDB (collection unresolved) (may be incomplete, see below) |
| POST /account/password | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /login/verify/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | MongoDB: User |
| GET /api/facebook | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | graph.facebook.com |
| GET /api/openlibrary | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | openlibrary.org |
| GET /api/scraping | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | news.ycombinator.com |
| POST /contact | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | recaptchaenterprise.googleapis.com, SMTP mail relay |
| GET /api/pubchem | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | pubchem.ncbi.nlm.nih.gov |
| GET /api/github | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.github.com |
| GET /api/wikipedia | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | en.wikipedia.org |
| GET /account/unlink/{provider} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | Unresolved HTTP target, MongoDB: User |
| POST /reset/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | SMTP mail relay, MongoDB: User |
| POST /account/2fa/totp/setup | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| POST /forgot | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter | SMTP mail relay, MongoDB: User |
| GET /auth/tumblr/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | api.tumblr.com, MongoDB: User |
| POST /login/webauthn-start | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | - (may be incomplete, see below) |
| GET /api/tvmaze | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Unresolved HTTP target |
| POST /account/2fa/totp/remove | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /auth/facebook/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | graph.facebook.com, MongoDB: User |
| GET /auth/x/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | api.twitter.com, MongoDB: User |
| POST /account/webauthn/remove | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - (may be incomplete, see below) |
| POST /account/delete | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /auth/microsoft/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | graph.microsoft.com, MongoDB: User |
| GET /api/here-maps | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /api/paypal/success | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.sandbox.paypal.com |
| POST /ai/ai-agent/reset | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET / | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /ai | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /logout | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /auth/facebook | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | graph.facebook.com, MongoDB: User |
| POST /signup | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | SMTP mail relay, MongoDB: User |
| GET /login/webauthn-start | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /api/steam | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | Unresolved HTTP target |
| GET /auth/twitch | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | api.twitch.tv, MongoDB: User |
| POST /login | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | SMTP mail relay, MongoDB: User |
| GET /account | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - (may be incomplete, see below) |
| GET /auth/steam/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | - (may be incomplete, see below) |
| POST /account/webauthn/verify | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - (may be incomplete, see below) |
| POST /login/2fa | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, login2FALimiter | MongoDB: User |
| GET /api/paypal | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.sandbox.paypal.com |
| GET /auth/tumblr | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | api.tumblr.com, MongoDB: User |
| POST /account/2fa/email/enable | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /auth/google/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | www.googleapis.com, MongoDB: User |
| GET /auth/failure | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /api/quickbooks | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | sandbox-quickbooks.api.intuit.com |
| POST /account/2fa/email/remove | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /api/google-maps | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| GET /api/upload | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, lusca | - (may be incomplete, see below) |
| GET /ai/rag | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - (may be incomplete, see below) |
| POST /api/stripe | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.stripe.com |
| GET /account/verify/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - (may be incomplete, see below) |
| GET /api/tumblr | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | api.tumblr.com |
| ... 22 more | | | |

### Where reach may be incomplete

34 of 102 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| app.js:150 | - | reaches MongoDB (collection unresolved), whose table or collection the tool could not name | POST /ai/rag/ask, POST /ai/rag/ingest |
| app.js:251 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |
| app.js:252 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /login |
| app.js:260 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /login/webauthn-start |
| app.js:261 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /login/webauthn-start |
| app.js:263 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /logout |
| app.js:264 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /forgot |
| app.js:268 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /signup |
| app.js:270 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /contact |
| app.js:273 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /account/verify/{token} |
| app.js:274 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /account |
| app.js:283 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /account/logout-everywhere |
| app.js:285 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /account/webauthn/register |
| app.js:286 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /account/webauthn/register |
| app.js:287 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /account/webauthn/verify |
| app.js:288 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /account/webauthn/remove |
| app.js:293 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api |
| app.js:300 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/twilio |
| app.js:309 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/paypal/cancel |
| app.js:311 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/upload |
| app.js:312 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /api/upload |
| app.js:313 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/here-maps |
| app.js:314 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/google-maps |
| app.js:327 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /ai |
| app.js:328 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /ai/llm-classifier |
| app.js:330 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /ai/llm-camera |
| app.js:332 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /ai/rag |
| app.js:335 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /ai/ai-agent |
| app.js:336 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /ai/ai-agent/chat |
| app.js:346 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /auth/failure |
| app.js:407 | - | the handler of this entry point was not found, so nothing it reaches is shown | GET /auth/steam |
| app.js:408 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /auth/steam/callback |
| controllers/ai-agent.js:306 | postAIAgentReset() | postAIAgentReset() uses mongoose, but no table or collection access in it was recognised | POST /ai/ai-agent/reset |
| controllers/ai-agent.js:313 | <anon:313>() | <anon:313>() uses mongoose, but no table or collection access in it was recognised | POST /ai/ai-agent/reset |
| controllers/ai-agent.js:317 | <anon:317>() | <anon:317>() uses mongoose, but no table or collection access in it was recognised | POST /ai/ai-agent/reset |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:551 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:441 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:498 |
| high | CWE-798 | hard-coded accessTokenURL literal | config/passport.js:379 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:811 |
| high | CWE-798 | hard-coded accessTokenURL literal | config/passport.js:662 |
| high | CWE-798 | hard-coded requestTokenURL literal | config/passport.js:661 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:783 |
| high | CWE-798 | hard-coded requestTokenURL literal | config/passport.js:378 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:605 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:314 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:249 |
| medium | CWE-319 | plain http:// to api.steampowered.com | config/passport.js:743 |
| info | CWE-306 | no authentication control detected on POST /api/upload | app.js:312 |
| info | CWE-306 | no authentication control detected on GET / | app.js:251 |
| info | CWE-306 | no authentication control detected on GET /forgot | app.js:264 |
| info | CWE-306 | no authentication control detected on POST /login/2fa/resend | app.js:257 |
| info | CWE-306 | no authentication control detected on POST /forgot | app.js:265 |
| info | CWE-306 | no authentication control detected on GET /signup | app.js:268 |
| info | CWE-306 | no authentication control detected on GET /api/paypal | app.js:307 |
| info | CWE-306 | no authentication control detected on POST /api/stripe | app.js:298 |
| info | CWE-306 | no authentication control detected on GET /ai | app.js:327 |
| info | CWE-306 | no authentication control detected on GET /contact | app.js:270 |
| info | CWE-306 | no authentication control detected on GET /auth/failure | app.js:346 |
| info | CWE-306 | no authentication control detected on POST /api/twilio | app.js:301 |
| info | CWE-306 | no authentication control detected on POST /ai/ai-agent/chat | app.js:336 |
| info | CWE-306 | no authentication control detected on GET /api/google-maps | app.js:314 |
| info | CWE-306 | no authentication control detected on GET /login/2fa | app.js:255 |
| info | CWE-306 | no authentication control detected on GET /ai/rag | app.js:332 |
| info | CWE-306 | no authentication control detected on GET /login/2fa/totp | app.js:258 |
| info | CWE-306 | no authentication control detected on POST /ai/rag/ask | app.js:334 |
| info | CWE-306 | no authentication control detected on GET /login/verify/{token} | app.js:254 |
| info | CWE-306 | no authentication control detected on GET /api/stripe | app.js:297 |
| info | CWE-306 | no authentication control detected on POST /reset/{token} | app.js:267 |
| info | CWE-306 | no authentication control detected on POST /ai/llm-classifier | app.js:329 |
| info | CWE-306 | no authentication control detected on GET /api/github | app.js:305 |
| info | CWE-306 | no authentication control detected on POST /login/webauthn-verify | app.js:262 |
| info | CWE-306 | no authentication control detected on GET /api/paypal/cancel | app.js:309 |
| info | CWE-306 | no authentication control detected on GET /account/webauthn/register | app.js:286 |
| info | CWE-306 | no authentication control detected on POST /login | app.js:253 |
| info | CWE-306 | no authentication control detected on GET /api/pubchem | app.js:320 |
| info | CWE-306 | no authentication control detected on GET /api/paypal/success | app.js:308 |
| info | CWE-306 | no authentication control detected on GET /api/openlibrary | app.js:295 |
| info | CWE-306 | no authentication control detected on GET /api/giphy | app.js:322 |
| info | CWE-306 | no authentication control detected on GET /reset/{token} | app.js:266 |
| info | CWE-306 | no authentication control detected on POST /ai/rag/ingest | app.js:333 |
| info | CWE-306 | no authentication control detected on POST /login/2fa/totp | app.js:259 |
| info | CWE-306 | no authentication control detected on GET /ai/llm-camera | app.js:330 |
| info | CWE-306 | no authentication control detected on GET /api/lob | app.js:310 |
| info | CWE-306 | no authentication control detected on GET /api/itunes | app.js:294 |
| info | CWE-306 | no authentication control detected on GET /api | app.js:293 |
| info | CWE-306 | no authentication control detected on POST /ai/ai-agent/reset | app.js:337 |
| info | CWE-306 | no authentication control detected on GET /login | app.js:252 |
| info | CWE-306 | no authentication control detected on POST /signup | app.js:269 |
| info | CWE-306 | no authentication control detected on GET /api/tvmaze | app.js:319 |
| info | CWE-306 | no authentication control detected on POST /ai/llm-camera | app.js:331 |
| info | CWE-306 | no authentication control detected on GET /api/upload | app.js:311 |
| info | CWE-306 | no authentication control detected on GET /api/twilio | app.js:300 |
| info | CWE-306 | no authentication control detected on GET /ai/llm-classifier | app.js:328 |
| info | CWE-306 | no authentication control detected on POST /login/2fa | app.js:256 |
| info | CWE-306 | no authentication control detected on POST /contact | app.js:271 |
| info | CWE-306 | no authentication control detected on GET /logout | app.js:263 |
| info | CWE-306 | no authentication control detected on GET /api/chart | app.js:316 |
| info | CWE-306 | no authentication control detected on GET /login/webauthn-start | app.js:261 |
| info | CWE-306 | no authentication control detected on POST /login/webauthn-start | app.js:260 |
| info | CWE-306 | no authentication control detected on GET /ai/ai-agent | app.js:335 |
| info | CWE-306 | no authentication control detected on GET /api/here-maps | app.js:313 |
| info | CWE-306 | no authentication control detected on GET /api/foursquare | app.js:302 |
| info | CWE-306 | no authentication control detected on GET /api/wikipedia | app.js:321 |
| info | CWE-306 | no authentication control detected on GET /api/scraping | app.js:299 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| news.ycombinator.com | system | news.ycombinator.com |
| api.linkedin.com | system | api.linkedin.com |
| graph.facebook.com | system | graph.facebook.com |
| api.twitter.com | system | api.twitter.com |
| www.alphavantage.co | system | www.alphavantage.co |
| Steam identity provider | system | - |
| api.github.com | system | api.github.com |
| recaptchaenterprise.googleapis.com | system | recaptchaenterprise.googleapis.com |
| api.twilio.com | system | api.twilio.com |
| api.tumblr.com | system | api.tumblr.com |
| www.googleapis.com | system | www.googleapis.com |
| SMTP mail relay | system | - |
| Unresolved HTTP target | system | - |
| Groq API | llm_api | api.groq.com |
| api.giphy.com | system | api.giphy.com |
| sandbox-quickbooks.api.intuit.com | system | sandbox-quickbooks.api.intuit.com |
| discord.com | system | discord.com |
| api.twitch.tv | system | api.twitch.tv |
| graph.microsoft.com | system | graph.microsoft.com |
| api.steampowered.com | system | api.steampowered.com |
| api.stripe.com | system | api.stripe.com |
| HTTP client | system | - |
| pubchem.ncbi.nlm.nih.gov | system | pubchem.ncbi.nlm.nih.gov |
| sheets.googleapis.com | system | sheets.googleapis.com |
| api.sandbox.paypal.com | system | api.sandbox.paypal.com |
| openlibrary.org | system | openlibrary.org |
| api.lob.com | system | api.lob.com |
| en.wikipedia.org | system | en.wikipedia.org |
| Hugging Face Inference API | llm_api | api-inference.huggingface.co |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MongoDB (collection unresolved) | mongodb | - | unknown | - |
| MongoDB: Session | mongodb | - | unknown | - |
| MongoDB: User | mongodb | credential, pii | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 4 L2 views (dfd-l2-*.mmd); 40 of 102 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

Entry points with no sequence diagram (62): GET /account, GET /account/2fa/totp/setup, GET /account/unlink/{provider}, GET /account/verify, GET /account/verify/{token}, GET /ai/llm-classifier, GET /ai/rag, GET /api, GET /api/facebook, GET /api/google-maps, GET /api/google/drive, GET /api/google/sheets, GET /api/here-maps, GET /api/paypal/cancel, GET /api/quickbooks, GET /api/steam, GET /api/tumblr, GET /api/twilio, GET /api/twitch, GET /api/upload, GET /auth/discord, GET /auth/discord/callback, GET /auth/facebook, GET /auth/facebook/callback, GET /auth/failure, GET /auth/github, GET /auth/github/callback, GET /auth/google, GET /auth/google/callback, GET /auth/linkedin, GET /auth/linkedin/callback, GET /auth/microsoft, GET /auth/microsoft/callback, GET /auth/quickbooks, GET /auth/quickbooks/callback, GET /auth/steam, GET /auth/steam/callback, GET /auth/tumblr, GET /auth/tumblr/callback, GET /auth/twitch, GET /auth/twitch/callback, GET /auth/x, GET /auth/x/callback, GET /contact, GET /forgot, GET /login, GET /login/webauthn-start, GET /logout, GET /signup, POST /account/2fa/email/enable, POST /account/2fa/email/remove, POST /account/2fa/totp/remove, POST /account/2fa/totp/setup, POST /account/delete, POST /account/logout-everywhere, POST /account/password, POST /account/profile, POST /account/webauthn/register, POST /account/webauthn/remove, POST /account/webauthn/verify (+2)

## Lint

- **warning** `asset-without-control` Compromised external service reaches Secret TWITCH_CLIENT_SECRET with no control that stops it (row trace:brjrf3jt5s)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret TWITCH_CLIENT_SECRET with no control that stops it (row trace:i7gd6eurna)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret PAYPAL_SECRET with no control that stops it (row trace:kkevpsxnnr)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret PAYPAL_SECRET with no control that stops it (row trace:vf3h3qyxta)
- **warning** `asset-without-control` Compromised external service reaches Secret PAYPAL_SECRET with no control that stops it (row trace:6zvs6rdbh4)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret PAYPAL_SECRET with no control that stops it (row trace:fjmbtibsqm)
- **warning** `asset-without-control` Compromised external service reaches Secret MICROSOFT_CLIENT_SECRET with no control that stops it (row trace:t5g5dbnoma)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret MICROSOFT_CLIENT_SECRET with no control that stops it (row trace:adiwnxvnl3)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret FOURSQUARE_APIKEY with no control that stops it (row trace:bjevdgjhtt)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret FOURSQUARE_APIKEY with no control that stops it (row trace:7vdpsy5nwz)
- **warning** `asset-without-control` Compromised external service reaches Secret FOURSQUARE_APIKEY with no control that stops it (row trace:babmiied56)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret FOURSQUARE_APIKEY with no control that stops it (row trace:7uiozi2awa)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret GROQ_API_KEY with no control that stops it (row trace:kk74k6u4yd)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret GROQ_API_KEY with no control that stops it (row trace:m267nljbfp)
- **warning** `asset-without-control` Compromised external service reaches Secret GROQ_API_KEY with no control that stops it (row trace:olmctyygv2)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret GROQ_API_KEY with no control that stops it (row trace:aaqbt567s7)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret TUMBLR_SECRET with no control that stops it (row trace:ggzegl3pfk)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret TUMBLR_SECRET with no control that stops it (row trace:wxhi3ayswk)
- **warning** `asset-without-control` Compromised external service reaches Secret TUMBLR_SECRET with no control that stops it (row trace:5cyzvhvpl6)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret TUMBLR_SECRET with no control that stops it (row trace:cssskmzvtu)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Compromised external service reaches Personal data (PII) with no control that stops it (row trace:4f7aofhhmu)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Compromised external service reaches Secret QUICKBOOKS_CLIENT_SECRET with no control that stops it (row trace:57xsrd4vv4)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret QUICKBOOKS_CLIENT_SECRET with no control that stops it (row trace:pkjyudmjkg)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Compromised external service reaches User credentials with no control that stops it (row trace:g7ldx56zby)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `asset-without-control` Compromised external service reaches Secret GITHUB_SECRET with no control that stops it (row trace:h5eiyrfnbw)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret GITHUB_SECRET with no control that stops it (row trace:qo57ysuqp7)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret HERE_API_KEY with no control that stops it (row trace:jj4dzjciwc)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret HERE_API_KEY with no control that stops it (row trace:gjyzdwxmwo)
- **warning** `asset-without-control` Compromised external service reaches Secret HERE_API_KEY with no control that stops it (row trace:yodi2oj6u7)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret HERE_API_KEY with no control that stops it (row trace:q7y6hu5zbg)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret SMTP_PASSWORD with no control that stops it (row trace:bm4t73oxtb)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret SMTP_PASSWORD with no control that stops it (row trace:py3kcz5txy)
- **warning** `asset-without-control` Compromised external service reaches Secret SMTP_PASSWORD with no control that stops it (row trace:mfdrz2lepv)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret SMTP_PASSWORD with no control that stops it (row trace:chp4e2su5f)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret FACEBOOK_SECRET with no control that stops it (row trace:odvgkxk2dr)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret FACEBOOK_SECRET with no control that stops it (row trace:fcqigjiplh)
- **warning** `asset-without-control` Compromised external service reaches Secret FACEBOOK_SECRET with no control that stops it (row trace:qo2yyjhhny)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret FACEBOOK_SECRET with no control that stops it (row trace:yjs5ezg3l5)
- **warning** `asset-without-control` Compromised external service reaches Secret X_SECRET with no control that stops it (row trace:3yc2gbgqxg)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret X_SECRET with no control that stops it (row trace:d4wa5ilz57)
- **warning** `asset-without-control` Compromised external service reaches Secret GOOGLE_CLIENT_SECRET with no control that stops it (row trace:4hups6nzgd)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret GOOGLE_CLIENT_SECRET with no control that stops it (row trace:ojkknpwnqd)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret GOOGLE_MAP_API_KEY with no control that stops it (row trace:s3u73xghqi)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret GOOGLE_MAP_API_KEY with no control that stops it (row trace:sp4vf5hhot)
- **warning** `asset-without-control` Compromised external service reaches Secret GOOGLE_MAP_API_KEY with no control that stops it (row trace:awqirwohbo)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret GOOGLE_MAP_API_KEY with no control that stops it (row trace:6fnvwugre6)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret TWILIO_TOKEN with no control that stops it (row trace:ndcdlpzta4)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret TWILIO_TOKEN with no control that stops it (row trace:uakhekuvgn)
- **warning** `asset-without-control` Compromised external service reaches Secret TWILIO_TOKEN with no control that stops it (row trace:ry6y7f6a7k)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret TWILIO_TOKEN with no control that stops it (row trace:xerpn26urf)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret SESSION_SECRET with no control that stops it (row trace:e7nbz5fgjx)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret SESSION_SECRET with no control that stops it (row trace:fjqlzitnmf)
- **warning** `asset-without-control` Compromised external service reaches Secret SESSION_SECRET with no control that stops it (row trace:tj37jnvcm2)
- **warning** `asset-without-control` Compromised external service reaches Secret LINKEDIN_SECRET with no control that stops it (row trace:oqqnafwhiw)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret LINKEDIN_SECRET with no control that stops it (row trace:gunboxhewi)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret GOOGLE_API_KEY with no control that stops it (row trace:xdfecqobck)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret GOOGLE_API_KEY with no control that stops it (row trace:oaw4hb2eva)
- **warning** `asset-without-control` Compromised external service reaches Secret GOOGLE_API_KEY with no control that stops it (row trace:ybttmqqcrp)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret GOOGLE_API_KEY with no control that stops it (row trace:dugbhvy3mq)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret GIPHY_API_KEY with no control that stops it (row trace:hgd5mnluyf)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret GIPHY_API_KEY with no control that stops it (row trace:r6pz5gril2)
- **warning** `asset-without-control` Compromised external service reaches Secret GIPHY_API_KEY with no control that stops it (row trace:nle3hhonmy)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret GIPHY_API_KEY with no control that stops it (row trace:nliarsgptc)
- **warning** `asset-without-control` Anonymous HTTP caller reaches Functions guarded by passportConfig.isAuthorized in hackathon-starter with no control that stops it (row trace:lvm75n6fhq)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Functions guarded by passportConfig.isAuthorized in hackathon-starter with no control that stops it (row trace:72jowtvww4)
- **warning** `asset-without-control` Compromised external service reaches Functions guarded by passportConfig.isAuthorized in hackathon-starter with no control that stops it (row trace:ekej7wiaji)
- **warning** `asset-without-control` Compromised external service reaches Secret DISCORD_CLIENT_SECRET with no control that stops it (row trace:7ldz6eb5xb)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret DISCORD_CLIENT_SECRET with no control that stops it (row trace:tfr3u6ndfy)
- **warning** `isolated-node` store MongoDB: Session has no flows
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/upload handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/stripe handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /ai handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /reset/{token} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /forgot handler
- ... 208 more

## Inferred elements (dashed in diagrams)

- repository: hackathon-starter (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- passport -> Steam identity provider (confidence 0.6): the Steam identity provider SDK is imported in config/passport.js but no call site could be resolved
- Compromised external service (confidence 0.7): each of the 28 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 102 entry points are reachable from outside, 57 of them without a detected authentication control
- Insider with access to repository: hackathon-starter (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 20 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 45 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` app.js:367: the handler 'passport.authenticate' of GET /auth/facebook in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:371: the handler 'passport.authenticate' of GET /auth/github in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:375: the handler 'passport.authenticate' of GET /auth/google in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:379: the handler 'passport.authenticate' of GET /auth/x in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:383: the handler 'passport.authenticate' of GET /auth/linkedin in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:387: the handler 'passport.authenticate' of GET /auth/microsoft in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:391: the handler 'passport.authenticate' of GET /auth/twitch in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:395: the handler 'passport.authenticate' of GET /auth/discord in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:403: the handler 'passport.authorize' of GET /auth/tumblr in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:407: the handler 'passport.authorize' of GET /auth/steam in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:411: the handler 'passport.authorize' of GET /auth/quickbooks in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:150: a mongodb access could not be traced to a collection; it is shown as a separate store
- `unresolved` config/token-revocation.js:110: the target of an outbound call is built from a variable; the host is not resolvable statically
- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unsupported_file` public/js/cookieconsent-bundle.js: front-end asset, not analyzed: 3 file(s), e.g. public/js/cookieconsent-bundle.js, public/js/main.js, public/js/theme.js
- `unresolved` app.js: HEAD route at app.js:232 has a non-literal path (fileUrl); it is not modelled
- `unresolved` app.js: GET route at app.js:233 has a non-literal path (fileUrl); it is not modelled
- `unresolved` models/Session.js:33: MongoDB: Session is declared but no code access to it was detected (unsupported language, dynamic client, or a missing recognizer)
- `unknown_attribute` app.js: Question: is TLS terminated in front of the HTTP listener of hackathon-starter? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` controllers/user.js:80: Question: what is the authentication and encryption of the link to SMTP mail relay?
- `unknown_attribute` controllers/ai-agent.js:184: Question: what is the authentication and encryption of the link to MongoDB (collection unresolved)?
- `unknown_attribute` controllers/api.js:34: Question: what is the authentication and encryption of the link to Unresolved HTTP target?
- `unknown_attribute` controllers/user.js:469: Question: what is the authentication and encryption of the link to MongoDB: User?
- `unknown_attribute` config/passport.js:823: Question: what is the authentication of the link to discord.com?
- `unknown_attribute` config/passport.js:565: Question: what is the authentication of the link to graph.microsoft.com?
- `unknown_attribute` config/passport.js:452: Question: what is the authentication of the link to www.googleapis.com?
- `unknown_attribute` controllers/api.js:114: Question: what is the authentication of the link to graph.facebook.com?
- `unknown_attribute` config/passport.js:743: Question: what is the authentication of the link to api.steampowered.com?
- `unknown_attribute` controllers/api.js:1062: Question: what is the authentication of the link to api.sandbox.paypal.com?
- `unknown_attribute` controllers/api.js:158: Question: what is the authentication of the link to api.github.com?
- `unknown_attribute` controllers/api.js:661: Question: what is the authentication of the link to api.twitch.tv?
- `unknown_attribute` controllers/contact.js:15: Question: what is the authentication of the link to recaptchaenterprise.googleapis.com?
- `unknown_attribute` controllers/api.js:231: Question: what is the authentication of the link to sandbox-quickbooks.api.intuit.com?
- `unknown_attribute` controllers/api.js:262: Question: what is the authentication of the link to openlibrary.org?
- `unknown_attribute` controllers/api.js:1507: Question: what is the authentication of the link to en.wikipedia.org?
- `unknown_attribute` controllers/api.js:1285: Question: what is the authentication of the link to sheets.googleapis.com?
- `unknown_attribute` controllers/api.js:1609: Question: what is the authentication of the link to api.giphy.com?
- `unknown_attribute` controllers/api.js:494: Question: what is the authentication of the link to api.stripe.com?
- `unknown_attribute` config/passport.js:510: Question: what is the authentication of the link to api.linkedin.com?
- `unknown_attribute` controllers/api.js:135: Question: what is the authentication of the link to news.ycombinator.com?
- `unknown_attribute` controllers/api.js:1113: Question: what is the authentication of the link to api.lob.com?
- `unknown_attribute` controllers/api.js:609: Question: what is the authentication of the link to api.twilio.com?
- `unknown_attribute` config/passport.js:392: Question: what is the authentication of the link to api.twitter.com?
- `unknown_attribute` controllers/api.js:740: Question: what is the authentication of the link to www.alphavantage.co?
- `unknown_attribute` controllers/api.js:81: Question: what is the authentication of the link to api.tumblr.com?
- `unknown_attribute` controllers/api.js:1392: Question: what is the authentication of the link to pubchem.ncbi.nlm.nih.gov?
- `unknown_attribute` models/User.js:287: Question: is MongoDB: User encrypted at rest? It holds credential, pii.
