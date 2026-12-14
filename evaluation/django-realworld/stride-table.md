# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| hard-coded SECRET_KEY | Weakness (high) | S I E | - | - | conduit | CWE-798 Hard-coded or committed credentials at conduit/settings.py:23 |
| SQLite: profiles_profile | Data store | T R I D | pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQLite: authentication_user | Data store | T R I D | pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/{pk} handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| relations -> SQLite: articles_tag | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/password_change handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: profiles_profile -> views (apps/authentication) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /api/articles/{pk} handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| GET /admin/logout handler -> SQLite: django_session | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: profiles_profile -> views (apps/profiles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: authentication_user -> serializers (apps/articles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/password_change/done handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/password_change handler -> SQLite: django_session | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/password_change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users handler | Data flow | T I D | internal | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/logout handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| signals -> SQLite: profiles_profile | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_article -> POST /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/logout handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /api/profiles/{username}/follow handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group handler -> SQLite: auth_group | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/tags handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/delete handler -> SQLite: authentication_user_groups | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> backends | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/password_change handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/login handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group handler -> SQLite: authentication_user_groups | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_admin_log -> GET /admin handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET/PATCH/PUT /api/user handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /admin/login handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{article_slug}/comments/{comment_pk}... | Data flow | T I D | - | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/password_change handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/logout handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /admin/auth/group/add handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles/feed handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /admin/logout handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /api/articles/{article_slug}/favorite handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET/POST /api/articles/{article_slug}/comments handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /admin/auth/group handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_comment -> views (apps/articles) | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| POST /admin/login handler -> SQLite: django_session | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/change handler -> SQLite: auth_group | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user_groups -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> DELETE /api/articles/{article_slug}/favorite handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/profiles/{username}/follow handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| serializers (apps/articles) -> SQLite: articles_comment | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> views (apps/articles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/users/login handler | Data flow | T I D | internal | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| serializers (apps/authentication) -> SQLite: authentication_user | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/add handler -> SQLite: auth_group | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/login handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/password_change handler -> SQLite: authentication_user | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/add handler -> SQLite: django_admin_log | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/jsi18n handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: profiles_profile -> views (apps/articles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /admin/login handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> POST /api/articles handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /admin/jsi18n handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/delete handler -> SQLite: django_admin_log | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: profiles_profile -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> serializers (apps/profiles) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_article -> DELETE /api/articles/{article_slug}/favorite handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| serializers (apps/authentication) -> SQLite: profiles_profile | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /api/articles handler | Data flow | T I D | internal | repository: django-realworld | IsAuthenticatedOrReadOnly | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: profiles_profile -> POST /api/profiles/{username}/follow handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth/group handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/profiles/{username} handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: authentication_user -> views (apps/authentication) | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group/add handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> POST /admin/login handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: articles_article -> views (apps/articles) | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/delete handler -> SQLite: auth_group | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/change handler -> SQLite: django_admin_log | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/password_change/done handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/password_change/done handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /api/articles handler | Data flow | T I D | - | repository: django-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| serializers (apps/articles) -> SQLite: articles_article | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group handler -> SQLite: django_admin_log | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_tag -> relations | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/jsi18n handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | repository: django-realworld | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_admin_log -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles_tag -> views (apps/articles) | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: authentication_user -> GET /admin/auth/group/add handler | Data flow | T I D | pii | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /api/profiles/{username}/follow handler | Data flow | T I D | - | repository: django-realworld | IsAuthenticated | authentication=session_id, encryption=unknown: question for the team |
| POST /admin/logout handler -> SQLite: django_session | Data flow | T I D | - | repository: django-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQLite: authentication_user_groups | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: django_session | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: articles_comment | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: django_content_type | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_permission | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: django_admin_log | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_group_permissions | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: articles_article | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_group | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: articles_tag | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET\|PATCH\|PUT /api/user handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| GET /admin/auth/group handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /api handler | Process | S T R I D E | - | - | none | entry point |
| relations | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/articles handler | Process | S T R I D E | - | - | none | entry point |
| GET /admin/r/{content_type_id}/{object_id} handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /api/articles/{pk} handler | Process | S T R I D E | - | - | none | entry point |
| serializers (apps/profiles) | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /admin/logout handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| signals | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/profiles/{username} handler | Process | S T R I D E | - | - | none | entry point |
| GET /admin/auth/group/add handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/login handler | Process | S T R I D E | - | - | none | entry point |
| POST /api/articles handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| POST /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| POST /admin/password_change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| views (apps/authentication) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /admin/jsi18n handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| DELETE /api/profiles/{username}/follow handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| views (apps/articles) | Process | S T R I D E | - | - | n/a (internal) |  |
| DELETE /api/articles/{article_slug}/comments/{comment_pk} handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| GET /admin/auth/group/{object_id}/delete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/login handler | Process | S T R I D E | - | - | none | entry point |
| POST /admin/auth/group handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id} handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group/add handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id}/history handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /api/users handler | Process | S T R I D E | - | - | none | entry point |
| GET /admin/logout handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id}/change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group/{object_id}/delete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group/{object_id}/change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/password_change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /api/users/login handler | Process | S T R I D E | - | - | none | entry point |
| GET /admin/password_change/done handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| serializers (apps/articles) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/tags handler | Process | S T R I D E | - | - | none | entry point |
| serializers (apps/authentication) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /admin handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| PUT /api/articles/{pk} handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| backends | Process | S T R I D E | - | - | n/a (internal) |  |
| views (apps/profiles) | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /api/articles/feed handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| DELETE /api/articles/{article_slug}/favorite handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| POST /api/articles/{article_slug}/favorite handler | Process | S T R I D E | - | - | IsAuthenticated | entry point |
| GET\|POST /api/articles/{article_slug}/comments handler | Process | S T R I D E | - | - | IsAuthenticatedOrReadOnly | entry point |
| no authentication control detected on GET /api/articles | Weakness (info) | S E | - | - | ep:2xxuejqrbb | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:14 |
| no authentication control detected on GET /admin/login | Weakness (info) | S E | - | - | ep:hjg3kd66rt | CWE-306 Entry point without a detected authentication control (review) at conduit/urls.py:20 |
| no authentication control detected on POST /api/users/login | Weakness (info) | S E | - | - | ep:al3ovfgwzc | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/authentication/urls.py:10 |
| no authentication control detected on GET /api/tags | Weakness (info) | S E | - | - | ep:2jyt2tdcor | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:27 |
| no authentication control detected on POST /api/users | Weakness (info) | S E | - | - | ep:xdkawybe2a | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/authentication/urls.py:9 |
| no authentication control detected on GET /api/profiles/{username} | Weakness (info) | S E | - | - | ep:jn7ylv2ipt | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/profiles/urls.py:6 |
| no authentication control detected on GET /api/articles/{article_slug}/comments | Weakness (info) | S E | - | - | ep:kky32qvqnk | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:21 |
| no authentication control detected on GET /api | Weakness (info) | S E | - | - | ep:2nzbpspygo | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:14 |
| no authentication control detected on GET /api/articles/{pk} | Weakness (info) | S E | - | - | ep:elw44m5kgr | CWE-306 Entry point without a detected authentication control (review) at conduit/apps/articles/urls.py:14 |
| no authentication control detected on POST /admin/login | Weakness (info) | S E | - | - | ep:ls4sjpwsyp | CWE-306 Entry point without a detected authentication control (review) at conduit/urls.py:20 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | GET /admin/auth/group handler, GET /admin/auth handler, GET /admin/r/{content_type_id}/{object_id} handler, serializers (apps/profiles), POST /admin/logout handler, signals, GET /admin/auth/group/add handler, GET /admin/login handler (+26) | SQLite: profiles_profile, SQLite: authentication_user | - |
