# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| hard-coded SECRET_KEY | Weakness (high) | S I E | - | - | conduit | CWE-798 Hard-coded or committed credentials at conduit/settings.py:23 |
| SQLite: profiles_profile | Data store | T R I D | pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQLite: authentication_user | Data store | T R I D | pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| HTTP client -> GET /api/articles/{pk} handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| relations -> SQLite: articles_tag | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: profiles_profile -> views (apps/authentication) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/articles/{pk} handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: profiles_profile -> views (apps/profiles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users handler | Data flow | T I D | internal | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| signals -> SQLite: profiles_profile | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_article -> POST /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/tags handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: authentication_user -> backends | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET/PATCH/PUT /api/user handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{article_slug}/comments/{comment_pk}... | Data flow | T I D | - | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/feed handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET/POST /api/articles/{article_slug}/comments handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: articles_comment -> views (apps/articles) | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> POST /api/profiles/{username}/follow handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| serializers (apps/articles) -> SQLite: articles_comment | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users/login handler | Data flow | T I D | internal | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| serializers (apps/authentication) -> SQLite: authentication_user | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> ANY /admin/login handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /api handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: profiles_profile -> views (apps/articles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: profiles_profile -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_article -> DELETE /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| serializers (apps/authentication) -> SQLite: profiles_profile | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: profiles_profile -> POST /api/profiles/{username}/follow handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/profiles/{username} handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: authentication_user -> views (apps/authentication) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_article -> views (apps/articles) | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| serializers (apps/articles) -> SQLite: articles_article | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_tag -> relations | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_tag -> views (apps/articles) | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> ANY /admin handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQLite: articles_comment | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: articles_article | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: articles_tag | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET\|PATCH\|PUT /api/user handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| relations | Process | S T R I D E | - | - | n/a (internal) |  |
| ANY /admin handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /api/articles handler | Process | S T R I D E | - | - | none | entry point |
| GET /api/articles/{pk} handler | Process | S T R I D E | - | - | none | entry point |
| signals | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/profiles/{username} handler | Process | S T R I D E | - | - | none | entry point |
| POST /api/articles handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| POST /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| views (apps/authentication) | Process | S T R I D E | - | - | n/a (internal) |  |
| ANY /admin/login handler | Process | S T R I D E | - | - | none | entry point |
| DELETE /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| views (apps/articles) | Process | S T R I D E | - | - | n/a (internal) |  |
| DELETE /api/articles/{article_slug}/comments/{comment_pk} handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| POST /api/users handler | Process | S T R I D E | - | - | none | entry point |
| POST /api/users/login handler | Process | S T R I D E | - | - | none | entry point |
| serializers (apps/articles) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/tags handler | Process | S T R I D E | - | - | none | entry point |
| GET /api handler | Process | S T R I D E | - | - | none | entry point |
| serializers (apps/authentication) | Process | S T R I D E | - | - | n/a (internal) |  |
| PUT /api/articles/{pk} handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| backends | Process | S T R I D E | - | - | n/a (internal) |  |
| views (apps/profiles) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/articles/feed handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| DELETE /api/articles/{article_slug}/favorite handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| POST /api/articles/{article_slug}/favorite handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| GET\|POST /api/articles/{article_slug}/comments handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| no authentication control detected on GET /api/articles | Weakness (info) | S E | - | - | ep:2xxuejqrbb | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:14 |
| no authentication control detected on POST /api/users/login | Weakness (info) | S E | - | - | ep:al3ovfgwzc | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/authentication/urls.py:10 |
| no authentication control detected on GET /api/tags | Weakness (info) | S E | - | - | ep:2jyt2tdcor | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:27 |
| no authentication control detected on POST /api/users | Weakness (info) | S E | - | - | ep:xdkawybe2a | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/authentication/urls.py:9 |
| no authentication control detected on GET /api/profiles/{username} | Weakness (info) | S E | - | - | ep:jn7ylv2ipt | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/profiles/urls.py:6 |
| no authentication control detected on GET /api/articles/{article_slug}/comments | Weakness (info) | S E | - | - | ep:kky32qvqnk | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:21 |
| no authentication control detected on ANY /admin/login | Weakness (info) | S E | - | - | ep:ane4lnkfsm | CWE-306 Entry point without a detected authentication control (review) at conduit/urls.py:20 |
| no authentication control detected on GET /api | Weakness (info) | S E | - | - | ep:2nzbpspygo | CWE-306 Entry point without a detected authentication control (review) at conduit/urls.py:22 |
| no authentication control detected on GET /api/articles/{pk} | Weakness (info) | S E | - | - | ep:elw44m5kgr | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:14 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | signals, POST /api/profiles/{username}/follow handler, views (apps/authentication), DELETE /api/profiles/{username}/follow handler, views (apps/articles), serializers (apps/authentication), backends, views (apps/profiles) | SQLite: profiles_profile, SQLite: authentication_user | - |
