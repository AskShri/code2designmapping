# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| SQLite: auth_group_permissions -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/jsi18n handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/delete handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group/add handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/autocomplete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_admin_log -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/login handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> POST /admin/logout handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group handler -> SQLite: auth_group | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/add handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/add handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/password_change/done handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/user handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/user/add handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/add handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user/add handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/password_change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/autocomplete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/login handler -> SQLite: django_session | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user handler -> SQLite: auth_user | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_admin_log -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/jsi18n handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> POST /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/login handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_admin_log -> GET /admin handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/password_change handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| POST /admin/auth/user/{object_id}/delete handler -> SQLite: auth_user | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/delete handler -> SQLite: auth_group | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/{object_id}/delete handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/{object_id}/change handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/change handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| POST /admin/auth/group/add handler -> SQLite: auth_group | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/logout handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/user/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/logout handler -> SQLite: django_session | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_group -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> POST /admin/login handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/delete handler -> SQLite: auth_user_groups | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/r/{content_type_id}/{object_id} handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/add handler -> SQLite: auth_user | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/password_change/done handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/password_change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/password_change/done handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group/{object_id}/change handler -> SQLite: auth_group | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/user handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/auth/group handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> POST /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/login handler | Data flow | T I D | - | Internet, container: web | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/{object_id}/change handler -> SQLite: auth_user | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/{object_id}/password handler -> SQLite: django_admin_log | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/group handler -> SQLite: auth_user_groups | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> POST /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/group/{object_id}/history handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/password_change handler -> SQLite: auth_user | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/group/{object_id} handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> GET /admin/auth/group handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/autocomplete handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> POST /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/group/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /admin/login handler | Data flow | T I D | - | Internet, container: web | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> POST /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> GET /admin/auth/group/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_groups -> GET /admin/auth/user/{object_id}/change handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/jsi18n handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user_user_permissions -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group_permissions -> GET /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/auth/user/{object_id}/password handler -> SQLite: auth_user | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> GET /admin/auth/user handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_user -> POST /admin/auth/group/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| POST /admin/password_change handler -> SQLite: django_session | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_permission -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: django_content_type -> POST /admin/auth/user/add handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /admin/password_change handler | Data flow | T I D | - | Internet, container: web | django admin staff session | authentication=session_id, encryption=unknown: question for the team |
| SQLite: django_session -> GET /admin/auth/user/{object_id}/delete handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: auth_group -> POST /admin/auth/user/{object_id}/password handler | Data flow | T I D | - | container: web | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQLite: auth_user_groups | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_user | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_user_user_permissions | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: django_session | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: django_content_type | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_permission | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: django_admin_log | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_group_permissions | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: auth_group | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET /admin/r/{content_type_id}/{object_id} handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user/{object_id} handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group/{object_id}/change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/password_change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/jsi18n handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/password_change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/user/{object_id}/change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user/{object_id}/delete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id}/delete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user/{object_id}/change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id} handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user/{object_id}/password handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/login handler | Process | S T R I D E | - | - | none | entry point |
| POST /admin/auth/user/{object_id}/delete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group/add handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/user handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/add handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id}/history handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group/{object_id}/change handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/login handler | Process | S T R I D E | - | - | none | entry point |
| POST /admin/auth/user/add handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/password_change/done handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/logout handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/group/{object_id}/delete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user/{object_id}/history handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/group handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| POST /admin/auth/user/{object_id}/password handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/autocomplete handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| GET /admin/auth/user/add handler | Process | S T R I D E | - | - | django admin staff session | entry point |
| no authentication control detected on GET /admin/login | Weakness (info) | S E | - | - | ep:ugwnxnztvv | CWE-306 Entry point without a detected authentication control (review) at app/example/urls.py:20 |
| no authentication control detected on POST /admin/login | Weakness (info) | S E | - | - | ep:wlhllgeluy | CWE-306 Entry point without a detected authentication control (review) at app/example/urls.py:20 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
