# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| MySQL: Session | Data store | T R I D | credential | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| MySQL: Account | Data store | T R I D | credential | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| MySQL: User | Data store | T R I D | financial, pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| MySQL: VerificationToken | Data store | T R I D | credential | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| page (nne7) -> api.github.com | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=tls: question for the team |
| POST /api/webhooks/stripe handler -> MySQL: User | Data flow | T I D | financial, pii | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: Post -> route (wmhe) | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| page (dashboard/billing) -> Stripe API | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=tls: question for the team |
| MySQL: User -> subscription | Data flow | T I D | financial, pii | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: Post -> GET /api/posts handler | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| route (pxwt) -> Unresolved HTTP target | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: Post -> POST /api/posts handler | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY /api/auth/{nextauth} handler | Data flow | T I D | - | repository: nextjs-taxonomy | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| DELETE /api/posts/{postId} handler -> MySQL: Post | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/og handler | Data flow | T I D | internal | repository: nextjs-taxonomy | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| PATCH /api/users/{userId} handler -> MySQL: User | Data flow | T I D | financial, pii | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| MySQL: User -> auth (25os) | Data flow | T I D | financial, pii | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/posts handler | Data flow | T I D | - | repository: nextjs-taxonomy | getServerSession | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> PATCH /api/users/{userId} handler | Data flow | T I D | internal | repository: nextjs-taxonomy | getServerSession | authentication=session_id, encryption=unknown: question for the team |
| MySQL: Post -> page ((dashboard)/dashboard) | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| POST /api/posts handler -> MySQL: Post | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/webhooks/stripe handler | Data flow | T I D | - | repository: nextjs-taxonomy | stripe:webhooks.constructEvent | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> PATCH /api/posts/{postId} handler | Data flow | T I D | internal | repository: nextjs-taxonomy | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /api/posts handler | Data flow | T I D | internal | repository: nextjs-taxonomy | getServerSession | authentication=session_id, encryption=unknown: question for the team |
| GET /api/users/stripe handler -> Stripe API | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=tls: question for the team |
| HTTP client -> GET /api/users/stripe handler | Data flow | T I D | - | repository: nextjs-taxonomy | getServerSession | authentication=session_id, encryption=unknown: question for the team |
| POST /api/webhooks/stripe handler -> Stripe API | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=tls: question for the team |
| auth (25os) -> Postmark API | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=tls: question for the team |
| MySQL: Post -> page (ncei) | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| PATCH /api/posts/{postId} handler -> MySQL: Post | Data flow | T I D | - | repository: nextjs-taxonomy | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/posts/{postId} handler | Data flow | T I D | internal | repository: nextjs-taxonomy | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| Postmark API | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| api.github.com | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| Unresolved HTTP target | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| Stripe API | External entity | S R | - | - | - | outbound dependency: confirm credential storage, TLS and timeouts |
| MySQL: Post | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| auth | Process | S T R I D E | - | - | n/a (internal) |  |
| PATCH /api/users/{userId} handler | Process | S T R I D E | - | - | getServerSession | entry point |
| GET /api/og handler | Process | S T R I D E | - | - | none | entry point |
| GET /api/posts handler | Process | S T R I D E | - | - | getServerSession | entry point |
| DELETE /api/posts/{postId} handler | Process | S T R I D E | - | - | none | entry point |
| page (dashboard/billing) | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/posts handler | Process | S T R I D E | - | - | getServerSession | entry point |
| PATCH /api/posts/{postId} handler | Process | S T R I D E | - | - | none | entry point |
| subscription | Process | S T R I D E | - | - | n/a (internal) |  |
| ANY /api/auth/{nextauth} handler | Process | S T R I D E | - | - | none | entry point |
| page | Process | S T R I D E | - | - | n/a (internal) |  |
| page | Process | S T R I D E | - | - | n/a (internal) |  |
| route | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /api/webhooks/stripe handler | Process | S T R I D E | - | - | stripe:webhooks.constructEvent | entry point |
| page ((dashboard)/dashboard) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/users/stripe handler | Process | S T R I D E | - | - | getServerSession | entry point |
| route | Process | S T R I D E | - | - | n/a (internal) |  |
| no authentication control detected on PATCH /api/posts/{postId} | Weakness (info) | S E | - | - | ep:ca4mldgsib | CWE-306 Entry point without a detected authentication control (review) at app/api/posts/[postId]/route.ts:44 |
| no authentication control detected on GET /api/og | Weakness (info) | S E | - | - | ep:hc4df6yxyf | CWE-306 Entry point without a detected authentication control (review) at app/api/og/route.tsx:15 |
| no authentication control detected on ANY /api/auth/{nextauth} | Weakness (info) | S E | - | - | ep:7xrydk4r5z | CWE-306 Entry point without a detected authentication control (review) at pages/api/auth/[...nextauth].ts:6 |
| no authentication control detected on DELETE /api/posts/{postId} | Weakness (info) | S E | - | - | ep:mi3lylnt5v | CWE-306 Entry point without a detected authentication control (review) at app/api/posts/[postId]/route.ts:14 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | auth (25os), PATCH /api/users/{userId} handler, subscription, POST /api/webhooks/stripe handler | MySQL: User | - |
| credential | - | MySQL: Session, MySQL: Account, MySQL: VerificationToken | - |
| financial | auth (25os), PATCH /api/users/{userId} handler, subscription, POST /api/webhooks/stripe handler | MySQL: User | - |
