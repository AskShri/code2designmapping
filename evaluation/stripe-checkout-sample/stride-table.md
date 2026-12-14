# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| debug=True on the application server | Weakness (medium) | I E | - | - | python (zyjt) | CWE-489 Debug mode enabled on the application server at server/python/server.py:119 |
| HTTP client -> POST /webhook handler (gub5) | Data flow | T I D | - | repository: stripe-checkout-sample | stripe:EventUtility.ConstructEvent, signature:stripe:EventUtility.ConstructEvent | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> POST /webhook handler (ydiy) | Data flow | T I D | internal | repository: stripe-checkout-sample | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/webhook handler | Data flow | T I D | - | repository: stripe-checkout-sample | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /create-checkout-session handler (bxf4) | Data flow | T I D | internal | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /create-checkout-session handler (iu66) | Data flow | T I D | internal | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> ANY /create-checkout-session handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /api/checkout-session handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /config handler (nkkm) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> ANY /webhook handler | Data flow | T I D | - | repository: stripe-checkout-sample | stripe:webhook.ConstructEvent, signature:stripe:webhook.ConstructEvent | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /api/config handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| GET /api/checkout-session handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> GET / handler (dbwr) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> ANY /config handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /checkout-session handler (vfer) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET / handler (qpzg) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /create-checkout-session handler (e2pm) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /config handler (g7oc) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> ANY /checkout-session handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /checkout-session handler (szei) | Data flow | T I D | internal | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /webhook handler (fgwf) | Data flow | T I D | - | repository: stripe-checkout-sample | stripe:Webhook.construct_event, signature:stripe:Webhook.construct_event | authentication=unknown, encryption=unknown: question for the team |
| POST /api/create-checkout-session handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> GET /config handler (oqg3) | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /api/create-checkout-session handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /checkout-session handler (pjea) | Data flow | T I D | internal | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| GET /api/config handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> ANY / handler | Data flow | T I D | - | repository: stripe-checkout-sample | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Stripe API | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| GET /checkout-session handler (szei) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| ANY /checkout-session handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| GET /config handler (g7oc) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| ANY /webhook handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| GET /config handler (oqg3) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| ANY /config handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| ANY /create-checkout-session handler -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| GET /checkout-session handler (pjea) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| POST /create-checkout-session handler (bxf4) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| go (ngfl) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| POST /create-checkout-session handler (iu66) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| POST /webhook handler (fgwf) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| python (zyjt) -> Stripe API | Data flow | T I D | - | repository: stripe-checkout-sample | none |  |
| ANY /config handler | Process | S T R I D E | - | - | none | entry point |
| ANY / handler | Process | S T R I D E | - | - | none | entry point |
| POST /api/webhook handler | Process | S T R I D E | - | - | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent | entry point |
| POST /create-checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| GET / handler | Process | S T R I D E | - | - | none | entry point |
| POST /create-checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| POST /webhook handler | Process | S T R I D E | - | - | stripe:Webhook.construct_event, signature:stripe:Webhook.construct_event | entry point |
| GET /config handler | Process | S T R I D E | - | - | none | entry point |
| POST /api/create-checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| POST /webhook handler | Process | S T R I D E | - | - | stripe:EventUtility.ConstructEvent, signature:stripe:EventUtility.ConstructEvent | entry point |
| POST /create-checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| GET /api/config handler | Process | S T R I D E | - | - | none | entry point |
| go | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /config handler | Process | S T R I D E | - | - | none | entry point |
| ANY /webhook handler | Process | S T R I D E | - | - | stripe:webhook.ConstructEvent, signature:stripe:webhook.ConstructEvent | entry point |
| ANY /create-checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| GET /config handler | Process | S T R I D E | - | - | none | entry point |
| GET /checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| GET / handler | Process | S T R I D E | - | - | none | entry point |
| GET /checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| GET /api/checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| GET /checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| POST /webhook handler | Process | S T R I D E | - | - | stripe:webhooks.constructEvent, signature:stripe:webhooks.constructEvent | entry point |
| ANY /checkout-session handler | Process | S T R I D E | - | - | none | entry point |
| python | Process | S T R I D E | - | - | n/a (internal) |  |
| no authentication control detected on GET /config | Weakness (info) | S E | - | - | ep:rskbp3zbes | CWE-306 Entry point without a detected authentication control (review) at server/node/server.js:43 |
| no authentication control detected on POST /api/create-checkout-session | Weakness (info) | S E | - | - | ep:p6omsrzpbp | CWE-306 Entry point without a detected authentication control (review) at server/nextjs/app/api/create-checkout-session/route.ts:4 |
| no authentication control detected on ANY /create-checkout-session | Weakness (info) | S E | - | - | ep:tlqeysmcfk | CWE-306 Entry point without a detected authentication control (review) at server/go/server.go:45 |
| no authentication control detected on GET /api/checkout-session | Weakness (info) | S E | - | - | ep:cpr2yj3x3s | CWE-306 Entry point without a detected authentication control (review) at server/nextjs/app/api/checkout-session/route.ts:4 |
| no authentication control detected on ANY /config | Weakness (info) | S E | - | - | ep:aqjk35whno | CWE-306 Entry point without a detected authentication control (review) at server/go/server.go:43 |
| no authentication control detected on GET / | Weakness (info) | S E | - | - | ep:rydj6jalfz | CWE-306 Entry point without a detected authentication control (review) at server/python/server.py:36 |
| no authentication control detected on GET /checkout-session | Weakness (info) | S E | - | - | ep:plqa33ti57 | CWE-306 Entry point without a detected authentication control (review) at server/python/server.py:51 |
| no authentication control detected on ANY / | Weakness (info) | S E | - | - | ep:ydlqdlkqj7 | CWE-306 Entry point without a detected authentication control (review) at server/go/server.go:42 |
| no authentication control detected on GET / | Weakness (info) | S E | - | - | ep:wvsmsshjyn | CWE-306 Entry point without a detected authentication control (review) at server/node/server.js:38 |
| no authentication control detected on GET /api/config | Weakness (info) | S E | - | - | ep:ul3aqeiunc | CWE-306 Entry point without a detected authentication control (review) at server/nextjs/app/api/config/route.ts:4 |
| no authentication control detected on POST /create-checkout-session | Weakness (info) | S E | - | - | ep:gqe3rf6hoz | CWE-306 Entry point without a detected authentication control (review) at server/python/server.py:58 |
| no authentication control detected on GET /config | Weakness (info) | S E | - | - | ep:byahbzfpnb | CWE-306 Entry point without a detected authentication control (review) at server/python/server.py:41 |
| no authentication control detected on GET /config | Weakness (info) | S E | - | - | ep:q3ae777ts2 | CWE-306 Entry point without a detected authentication control (review) at server/dotnet/Program.cs:48 |
| no authentication control detected on ANY /checkout-session | Weakness (info) | S E | - | - | ep:w2ygplwzp6 | CWE-306 Entry point without a detected authentication control (review) at server/go/server.go:44 |
| no authentication control detected on GET /checkout-session | Weakness (info) | S E | - | - | ep:5uhbv34sld | CWE-306 Entry point without a detected authentication control (review) at server/node/server.js:54 |
| no authentication control detected on POST /create-checkout-session | Weakness (info) | S E | - | - | ep:xh76z2btlf | CWE-306 Entry point without a detected authentication control (review) at server/dotnet/Program.cs:68 |
| no authentication control detected on POST /create-checkout-session | Weakness (info) | S E | - | - | ep:r5r7grgcxy | CWE-306 Entry point without a detected authentication control (review) at server/node/server.js:60 |
| no authentication control detected on GET /checkout-session | Weakness (info) | S E | - | - | ep:yu53j56luf | CWE-306 Entry point without a detected authentication control (review) at server/dotnet/Program.cs:61 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
