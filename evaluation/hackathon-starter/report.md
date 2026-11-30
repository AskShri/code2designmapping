# code2design report: hackathon-starter

Commit `fb53b17c28c9`, code2design 0.5.2, IR 0.3.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 12 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 117 processes, 3 data stores, 32 external entities, 1 trust boundaries, 217 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 26 assets, 101 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 81 MISSING, 0 WEAK, 2 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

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
| javascript | 53 |
| (test files, not modelled) | 36 |
| front-end asset, not analyzed | 3 (not analyzed) |

Detectors: config@0.5, js@0.5, synth@0.5.2

Facts: app 1, auth_strategy 11, config_value 24, control 74, dependencies 1, entry_point 101, listener 1, module 1, outbound_call 84, router 1, schema 65, store_access 66, unresolved 2, weakness 7

## Model

| Collection | Count |
|---|---|
| processes | 117 |
| entities | 32 |
| stores | 3 |
| boundaries | 1 |
| flows | 217 |
| entry_points | 101 |
| controls | 12 |
| weaknesses | 63 |
| schemas | 28 |
| assets | 26 |
| threat_agents | 4 |
| gaps | 40 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 101 entry points, 56 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: app.js port app.get('port')
- **exit points carrying sensitive data**: SMTP mail relay, Stripe API
- **third-party dependencies**: 62 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 6 high, 1 medium, 56 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @fortawesome/fontawesome-free | ^7.3.1 | npm | package.json | - |
| @googleapis/drive | ^27.0.0 | npm | package.json | external service client (Google Drive API) |
| @googleapis/sheets | ^18.1.2 | npm | package.json | external service client (Google Sheets API) |
| @huggingface/inference | ^4.13.32 | npm | package.json | external service client (Hugging Face Inference API) |
| @keyv/mongo | ^6.1.0 | npm | package.json | data store client (mongodb) |
| @langchain/core | ^1.3.2 | npm | package.json | - |
| @langchain/groq | ^1.3.1 | npm | package.json | external service client (Groq API) |
| @langchain/langgraph | ^1.6.0 | npm | package.json | - |
| @langchain/langgraph-checkpoint-mongodb | ^1.5.1 | npm | package.json | data store client (mongodb) |
| @langchain/mongodb | ^1.3.1 | npm | package.json | data store client (mongodb) |
| @langchain/textsplitters | ^1.0.2 | npm | package.json | - |
| @lob/lob-typescript-sdk | ^1.4.2 | npm | package.json | external service client (Lob API) |
| @node-rs/bcrypt | ^2.0.0 | npm | package.json | - |
| @octokit/rest | ^22.0.1 | npm | package.json | external service client (GitHub API) |
| @passport-js/passport-twitter | ^1.0.10 | npm | package.json | - |
| @popperjs/core | ^2.11.8 | npm | package.json | - |
| @simplewebauthn/browser | ^14.0.0 | npm | package.json | - |
| @simplewebauthn/server | ^14.0.3 | npm | package.json | - |
| @zapier/secret-scrubber | ^1.1.6 | npm | package.json | - |
| bootstrap | ^5.3.8 | npm | package.json | - |
| bootstrap-social | github:SeattleDevs/bootstrap-social | npm | package.json | - |
| bowser | ^2.15.0 | npm | package.json | - |
| chart.js | ^4.6.1 | npm | package.json | - |
| cheerio | ^1.2.0 | npm | package.json | - |
| compression | ^1.8.2 | npm | package.json | - |
| connect-mongo | ^6.0.0 | npm | package.json | data store client (mongodb) |
| errorhandler | ^1.5.2 | npm | package.json | - |
| express | ^5.3.0 | npm | package.json | - |
| express-rate-limit | ^8.7.3 | npm | package.json | - |
| express-session | ^1.19.0 | npm | package.json | - |
| jquery | ^4.0.0 | npm | package.json | - |
| keyv | ^6.1.0 | npm | package.json | - |
| langchain | ^1.6.0 | npm | package.json | - |
| lastfm | ^0.9.4 | npm | package.json | external service client (Last.fm API) |
| lusca | ^1.7.0 | npm | package.json | - |
| mailchecker | ^6.0.21 | npm | package.json | - |
| mongodb | ^7.8.0 | npm | package.json | data store client (mongodb) |
| mongoose | ^9.11.4 | npm | package.json | data store client (mongodb) |
| morgan | ^1.12.1 | npm | package.json | - |
| multer | ^2.5.0 | npm | package.json | - |
| nodemailer | ^10.3.1 | npm | package.json | external service client (SMTP mail relay) |
| oauth | ^0.10.2 | npm | package.json | - |
| otpauth | ^9.6.0 | npm | package.json | - |
| passport | ^0.7.0 | npm | package.json | - |
| passport-facebook | ^3.0.0 | npm | package.json | external service client (Facebook identity provider) |
| passport-github2 | ^0.1.12 | npm | package.json | external service client (GitHub identity provider) |
| passport-google-oauth | ^2.0.0 | npm | package.json | external service client (Google identity provider) |
| passport-local | ^1.0.0 | npm | package.json | - |
| passport-oauth1 | ^1.3.0 | npm | package.json | - |
| passport-oauth2 | ^1.8.0 | npm | package.json | - |
| passport-oauth2-refresh | ^2.2.0 | npm | package.json | - |
| passport-steam-openid | ^1.1.12 | npm | package.json | external service client (Steam identity provider) |
| patch-package | ^8.0.1 | npm | package.json | - |
| pdfjs-dist | ^6.5.438 | npm | package.json | - |
| pug | ^3.0.4 | npm | package.json | - |
| qr | ^0.7.2 | npm | package.json | - |
| sass | ^1.107.1 | npm | package.json | - |
| stripe | ^23.1.0 | npm | package.json | external service client (Stripe API) |
| twilio | ^6.2.0 | npm | package.json | external service client (Twilio API) |
| twitch-passport | ^1.0.6 | npm | package.json | - |
| validator | ^13.15.35 | npm | package.json | - |
| vanilla-cookieconsent | ^3.2.1 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /forgot | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| POST /ai/ai-agent/chat | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| POST /api/twilio | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Twilio API |
| GET /auth/steam | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | - |
| GET /api/google/drive | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | Google Drive API |
| GET /api | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /ai/ai-agent | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /auth/linkedin/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | api.linkedin.com, MongoDB: User |
| POST /api/upload | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter, lusca | - |
| GET /account/verify | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | SMTP mail relay |
| GET /api/twilio | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /account/2fa/totp/setup | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /api/paypal/cancel | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /api/foursquare | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Unresolved HTTP target |
| GET /login/2fa/totp | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, login2FALimiter | MongoDB: User |
| POST /login/2fa/resend | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter | SMTP mail relay, MongoDB: User |
| POST /ai/rag/ask | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Groq API, MongoDB (collection unresolved) |
| GET /api/nyt | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.nytimes.com |
| GET /auth/discord/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | discord.com, MongoDB: User |
| GET /login/2fa | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, login2FALimiter | SMTP mail relay, MongoDB: User |
| POST /ai/llm-camera | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter, lusca | Groq API |
| GET /auth/github/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | MongoDB: User |
| GET /ai/llm-classifier | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /auth/github | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | MongoDB: User |
| POST /ai/llm-classifier | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Groq API |
| GET /auth/discord | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | discord.com, MongoDB: User |
| GET /api/lob | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Lob API, Unresolved HTTP target |
| POST /account/logout-everywhere | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - |
| GET /account/webauthn/register | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| POST /ai/rag/ingest | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | MongoDB (collection unresolved) |
| POST /account/password | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /login/verify/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | MongoDB: User |
| GET /api/facebook | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | graph.facebook.com |
| GET /api/scraping | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | news.ycombinator.com |
| POST /contact | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | recaptchaenterprise.googleapis.com, SMTP mail relay |
| GET /api/pubchem | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | pubchem.ncbi.nlm.nih.gov |
| GET /api/github | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /api/wikipedia | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | en.wikipedia.org |
| GET /account/unlink/{provider} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | Unresolved HTTP target, MongoDB: User |
| POST /reset/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | SMTP mail relay, MongoDB: User |
| POST /account/2fa/totp/setup | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| POST /forgot | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, strictLimiter | SMTP mail relay, MongoDB: User |
| GET /auth/tumblr/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | api.tumblr.com, MongoDB: User |
| POST /login/webauthn-start | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | - |
| POST /account/2fa/totp/remove | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /auth/facebook/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | MongoDB: User |
| GET /auth/x/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | - |
| POST /account/webauthn/remove | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - |
| POST /account/delete | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /auth/microsoft/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | graph.microsoft.com, MongoDB: User |
| GET /api/here-maps | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /api/paypal/success | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.sandbox.paypal.com |
| POST /ai/ai-agent/reset | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET / | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /ai | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /logout | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /auth/facebook | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | MongoDB: User |
| POST /signup | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | SMTP mail relay, MongoDB: User |
| GET /login/webauthn-start | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /api/steam | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | Unresolved HTTP target |
| GET /auth/twitch | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | MongoDB: User |
| POST /login | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, loginLimiter | SMTP mail relay, MongoDB: User |
| GET /account | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - |
| GET /auth/steam/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | - |
| POST /account/webauthn/verify | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - |
| POST /login/2fa | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, login2FALimiter | MongoDB: User |
| GET /api/paypal | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | api.sandbox.paypal.com |
| GET /auth/tumblr | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authorize | api.tumblr.com, MongoDB: User |
| POST /account/2fa/email/enable | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /auth/google/callback | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passport.authenticate | MongoDB: User |
| GET /auth/failure | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /api/quickbooks | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | sandbox-quickbooks.api.intuit.com |
| POST /account/2fa/email/remove | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | MongoDB: User |
| GET /api/google-maps | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| GET /api/upload | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, lusca | - |
| GET /ai/rag | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | - |
| POST /api/stripe | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | Stripe API |
| GET /account/verify/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated | - |
| GET /api/tumblr | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection, passportConfig.isAuthenticated, passportConfig.isAuthorized | api.tumblr.com |
| GET /reset/{token} | unknown | morganLogger, limiter, lusca.xframe, lusca.xssProtection | MongoDB: User |
| ... 21 more | | | |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:703 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:730 |
| high | CWE-798 | hard-coded accessTokenURL literal | config/passport.js:582 |
| high | CWE-798 | hard-coded requestTokenURL literal | config/passport.js:581 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:487 |
| high | CWE-798 | hard-coded tokenURL literal | config/passport.js:434 |
| medium | CWE-319 | plain http:// to api.steampowered.com | config/passport.js:663 |
| info | CWE-306 | no authentication control detected on POST /api/upload | app.js:312 |
| info | CWE-306 | no authentication control detected on GET / | app.js:251 |
| info | CWE-306 | no authentication control detected on GET /forgot | app.js:264 |
| info | CWE-306 | no authentication control detected on POST /login/2fa/resend | app.js:257 |
| info | CWE-306 | no authentication control detected on POST /forgot | app.js:265 |
| info | CWE-306 | no authentication control detected on GET /signup | app.js:268 |
| info | CWE-306 | no authentication control detected on GET /api/paypal | app.js:307 |
| info | CWE-306 | no authentication control detected on POST /api/stripe | app.js:298 |
| info | CWE-306 | no authentication control detected on GET /ai | app.js:326 |
| info | CWE-306 | no authentication control detected on GET /contact | app.js:270 |
| info | CWE-306 | no authentication control detected on GET /auth/failure | app.js:345 |
| info | CWE-306 | no authentication control detected on POST /api/twilio | app.js:301 |
| info | CWE-306 | no authentication control detected on POST /ai/ai-agent/chat | app.js:335 |
| info | CWE-306 | no authentication control detected on GET /api/google-maps | app.js:314 |
| info | CWE-306 | no authentication control detected on GET /login/2fa | app.js:255 |
| info | CWE-306 | no authentication control detected on GET /ai/rag | app.js:331 |
| info | CWE-306 | no authentication control detected on GET /login/2fa/totp | app.js:258 |
| info | CWE-306 | no authentication control detected on POST /ai/rag/ask | app.js:333 |
| info | CWE-306 | no authentication control detected on GET /login/verify/{token} | app.js:254 |
| info | CWE-306 | no authentication control detected on GET /api/stripe | app.js:297 |
| info | CWE-306 | no authentication control detected on POST /reset/{token} | app.js:267 |
| info | CWE-306 | no authentication control detected on POST /ai/llm-classifier | app.js:328 |
| info | CWE-306 | no authentication control detected on GET /api/github | app.js:305 |
| info | CWE-306 | no authentication control detected on POST /login/webauthn-verify | app.js:262 |
| info | CWE-306 | no authentication control detected on GET /api/paypal/cancel | app.js:309 |
| info | CWE-306 | no authentication control detected on GET /account/webauthn/register | app.js:286 |
| info | CWE-306 | no authentication control detected on POST /login | app.js:253 |
| info | CWE-306 | no authentication control detected on GET /api/pubchem | app.js:319 |
| info | CWE-306 | no authentication control detected on GET /api/paypal/success | app.js:308 |
| info | CWE-306 | no authentication control detected on GET /api/giphy | app.js:321 |
| info | CWE-306 | no authentication control detected on GET /reset/{token} | app.js:266 |
| info | CWE-306 | no authentication control detected on POST /ai/rag/ingest | app.js:332 |
| info | CWE-306 | no authentication control detected on POST /login/2fa/totp | app.js:259 |
| info | CWE-306 | no authentication control detected on GET /ai/llm-camera | app.js:329 |
| info | CWE-306 | no authentication control detected on GET /api/lob | app.js:310 |
| info | CWE-306 | no authentication control detected on GET /api/nyt | app.js:295 |
| info | CWE-306 | no authentication control detected on GET /api | app.js:293 |
| info | CWE-306 | no authentication control detected on POST /ai/ai-agent/reset | app.js:336 |
| info | CWE-306 | no authentication control detected on GET /login | app.js:252 |
| info | CWE-306 | no authentication control detected on POST /signup | app.js:269 |
| info | CWE-306 | no authentication control detected on POST /ai/llm-camera | app.js:330 |
| info | CWE-306 | no authentication control detected on GET /api/upload | app.js:311 |
| info | CWE-306 | no authentication control detected on GET /api/twilio | app.js:300 |
| info | CWE-306 | no authentication control detected on GET /api/lastfm | app.js:294 |
| info | CWE-306 | no authentication control detected on GET /ai/llm-classifier | app.js:327 |
| info | CWE-306 | no authentication control detected on POST /login/2fa | app.js:256 |
| info | CWE-306 | no authentication control detected on POST /contact | app.js:271 |
| info | CWE-306 | no authentication control detected on GET /logout | app.js:263 |
| info | CWE-306 | no authentication control detected on GET /api/chart | app.js:316 |
| info | CWE-306 | no authentication control detected on GET /login/webauthn-start | app.js:261 |
| info | CWE-306 | no authentication control detected on POST /login/webauthn-start | app.js:260 |
| info | CWE-306 | no authentication control detected on GET /ai/ai-agent | app.js:334 |
| info | CWE-306 | no authentication control detected on GET /api/here-maps | app.js:313 |
| info | CWE-306 | no authentication control detected on GET /api/foursquare | app.js:302 |
| info | CWE-306 | no authentication control detected on GET /api/wikipedia | app.js:320 |
| info | CWE-306 | no authentication control detected on GET /api/scraping | app.js:299 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Google Sheets API | system | sheets.googleapis.com |
| Lob API | system | api.lob.com |
| news.ycombinator.com | system | news.ycombinator.com |
| Google identity provider | system | - |
| api.linkedin.com | system | api.linkedin.com |
| graph.facebook.com | system | graph.facebook.com |
| www.alphavantage.co | system | www.alphavantage.co |
| Steam identity provider | system | - |
| recaptchaenterprise.googleapis.com | system | recaptchaenterprise.googleapis.com |
| api.tumblr.com | system | api.tumblr.com |
| Last.fm API | system | - |
| SMTP mail relay | system | - |
| GitHub identity provider | system | - |
| Unresolved HTTP target | system | - |
| Groq API | llm_api | api.groq.com |
| Twilio API | system | api.twilio.com |
| api.giphy.com | system | api.giphy.com |
| sandbox-quickbooks.api.intuit.com | system | sandbox-quickbooks.api.intuit.com |
| discord.com | system | discord.com |
| api.twitch.tv | system | api.twitch.tv |
| graph.microsoft.com | system | graph.microsoft.com |
| Google Drive API | system | www.googleapis.com |
| api.steampowered.com | system | api.steampowered.com |
| HTTP client | system | - |
| Facebook identity provider | system | - |
| Stripe API | system | api.stripe.com |
| GitHub API | system | api.github.com |
| pubchem.ncbi.nlm.nih.gov | system | pubchem.ncbi.nlm.nih.gov |
| api.sandbox.paypal.com | system | api.sandbox.paypal.com |
| api.nytimes.com | system | api.nytimes.com |
| en.wikipedia.org | system | en.wikipedia.org |
| Hugging Face Inference API | llm_api | api-inference.huggingface.co |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MongoDB (collection unresolved) | mongodb | - | unknown | - |
| MongoDB: Session | mongodb | - | unknown | - |
| MongoDB: User | mongodb | credential, pii | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 4 L2 views (dfd-l2-*.mmd); 40 of 101 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

Entry points with no sequence diagram (61): GET /account, GET /account/2fa/totp/setup, GET /account/unlink/{provider}, GET /account/verify, GET /account/verify/{token}, GET /api/facebook, GET /api/github, GET /api/google-maps, GET /api/google/drive, GET /api/google/sheets, GET /api/here-maps, GET /api/paypal/cancel, GET /api/quickbooks, GET /api/steam, GET /api/stripe, GET /api/tumblr, GET /api/twilio, GET /api/twitch, GET /api/upload, GET /auth/discord, GET /auth/discord/callback, GET /auth/facebook, GET /auth/facebook/callback, GET /auth/failure, GET /auth/github, GET /auth/github/callback, GET /auth/google, GET /auth/google/callback, GET /auth/linkedin, GET /auth/linkedin/callback, GET /auth/microsoft, GET /auth/microsoft/callback, GET /auth/quickbooks, GET /auth/quickbooks/callback, GET /auth/steam, GET /auth/steam/callback, GET /auth/tumblr, GET /auth/tumblr/callback, GET /auth/twitch, GET /auth/twitch/callback, GET /auth/x, GET /auth/x/callback, GET /contact, GET /forgot, GET /login, GET /login/webauthn-start, GET /logout, GET /signup, POST /account/2fa/email/enable, POST /account/2fa/email/remove, POST /account/2fa/totp/remove, POST /account/2fa/totp/setup, POST /account/delete, POST /account/logout-everywhere, POST /account/password, POST /account/profile, POST /account/webauthn/register, POST /account/webauthn/remove, POST /account/webauthn/verify, POST /api/upload (+1)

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
- **warning** `asset-without-control` Anonymous HTTP caller reaches Financial data with no control that stops it (row trace:plvmiwcd4f)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Financial data with no control that stops it (row trace:4cuhiwckps)
- **warning** `asset-without-control` Compromised external service reaches Financial data with no control that stops it (row trace:coswnf3key)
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
- **warning** `asset-without-control` Anonymous HTTP caller reaches Secret LASTFM_SECRET with no control that stops it (row trace:pcs3v4n4jn)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret LASTFM_SECRET with no control that stops it (row trace:5ruzlgvrss)
- **warning** `asset-without-control` Compromised external service reaches Secret LASTFM_SECRET with no control that stops it (row trace:xc5px37gpr)
- **warning** `asset-without-control` Insider with access to repository: hackathon-starter reaches Secret LASTFM_SECRET with no control that stops it (row trace:546lb2vvl5)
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
- ... 199 more

## Inferred elements (dashed in diagrams)

- repository: hackathon-starter (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- passport -> Facebook identity provider (confidence 0.6): the Facebook identity provider SDK is imported in config/passport.js but no call site could be resolved
- passport -> Google identity provider (confidence 0.6): the Google identity provider SDK is imported in config/passport.js but no call site could be resolved
- api -> GitHub API (confidence 0.6): the GitHub API SDK is imported in controllers/api.js but no call site could be resolved
- passport -> Steam identity provider (confidence 0.6): the Steam identity provider SDK is imported in config/passport.js but no call site could be resolved
- passport -> GitHub identity provider (confidence 0.6): the GitHub identity provider SDK is imported in config/passport.js but no call site could be resolved
- Compromised external service (confidence 0.7): each of the 31 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 101 entry points are reachable from outside, 56 of them without a detected authentication control
- Insider with access to repository: hackathon-starter (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 21 secret(s) and processes 3 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 45 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` app.js:366: the handler 'passport.authenticate' of GET /auth/facebook in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:370: the handler 'passport.authenticate' of GET /auth/github in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:374: the handler 'passport.authenticate' of GET /auth/google in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:378: the handler 'passport.authenticate' of GET /auth/x in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:382: the handler 'passport.authenticate' of GET /auth/linkedin in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:386: the handler 'passport.authenticate' of GET /auth/microsoft in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:390: the handler 'passport.authenticate' of GET /auth/twitch in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:394: the handler 'passport.authenticate' of GET /auth/discord in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:402: the handler 'passport.authorize' of GET /auth/tumblr in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:406: the handler 'passport.authorize' of GET /auth/steam in app.js could not be resolved; what it reaches is not modelled
- `unresolved` app.js:410: the handler 'passport.authorize' of GET /auth/quickbooks in app.js could not be resolved; what it reaches is not modelled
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
- `unknown_attribute` controllers/api.js:41: Question: what is the authentication and encryption of the link to Unresolved HTTP target?
- `unknown_attribute` controllers/user.js:469: Question: what is the authentication and encryption of the link to MongoDB: User?
- `unknown_attribute` config/passport.js:742: Question: what is the authentication of the link to discord.com?
- `unknown_attribute` config/passport.js:501: Question: what is the authentication of the link to graph.microsoft.com?
- `unknown_attribute` controllers/api.js:121: Question: what is the authentication of the link to graph.facebook.com?
- `unknown_attribute` config/passport.js:663: Question: what is the authentication of the link to api.steampowered.com?
- `unknown_attribute` controllers/api.js:990: Question: what is the authentication of the link to api.sandbox.paypal.com?
- `unknown_attribute` controllers/api.js:589: Question: what is the authentication of the link to api.twitch.tv?
- `unknown_attribute` controllers/contact.js:15: Question: what is the authentication of the link to recaptchaenterprise.googleapis.com?
- `unknown_attribute` controllers/api.js:241: Question: what is the authentication of the link to sandbox-quickbooks.api.intuit.com?
- `unknown_attribute` controllers/api.js:1358: Question: what is the authentication of the link to en.wikipedia.org?
- `unknown_attribute` controllers/api.js:271: Question: what is the authentication of the link to api.nytimes.com?
- `unknown_attribute` controllers/api.js:1460: Question: what is the authentication of the link to api.giphy.com?
- `unknown_attribute` config/passport.js:446: Question: what is the authentication of the link to api.linkedin.com?
- `unknown_attribute` controllers/api.js:142: Question: what is the authentication of the link to news.ycombinator.com?
- `unknown_attribute` controllers/api.js:668: Question: what is the authentication of the link to www.alphavantage.co?
- `unknown_attribute` controllers/api.js:88: Question: what is the authentication of the link to api.tumblr.com?
- `unknown_attribute` controllers/api.js:1243: Question: what is the authentication of the link to pubchem.ncbi.nlm.nih.gov?
- `unknown_attribute` models/User.js:287: Question: is MongoDB: User encrypted at rest? It holds credential, pii.
