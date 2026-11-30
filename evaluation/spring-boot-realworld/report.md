# code2design report: spring-boot-realworld

Commit `ee17e31aafe7`, code2design 0.6.0, IR 0.3.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 20 source files, 0 deployment descriptors and 0 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 31 processes, 8 data stores, 1 external entities, 1 trust boundaries, 76 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 1 assets, 19 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `spring-boot-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 20 | src/main/java/io/spring/RealWorldApplication.java, src/main/java/io/spring/api/ArticleApi.java, src/main/java/io/spring/api/ArticleFavoriteApi.java, src/main/java/io/spring/api/ArticlesApi.java ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 0 | - |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 73 | src/main/java/io/spring/JacksonCustomizations.java, src/main/java/io/spring/MyBatisConfig.java, src/main/java/io/spring/Util.java, src/main/java/io/spring/api/exception/CustomizeExceptionHandler.java ... |

## Coverage

| Language | Files parsed |
|---|---|
| java | 116 |
| (test files, not modelled) | 23 |

Detectors: java@0.5, synth@0.6.0

Facts: app 1, config_value 1, control 8, entry_point 19, router 8, store_access 53, unresolved 14, weakness 2

## Model

| Collection | Count |
|---|---|
| processes | 31 |
| entities | 1 |
| stores | 8 |
| boundaries | 1 |
| flows | 76 |
| entry_points | 19 |
| controls | 7 |
| weaknesses | 7 |
| schemas | 0 |
| assets | 1 |
| threat_agents | 3 |
| gaps | 23 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 19 entry points, 5 without a detected authentication control (0 of them published outside the deployment)
- **exit points carrying sensitive data**: none detected
- **weaknesses**: 1 high, 1 medium, 5 info (see stride-table.md and findings.sarif)

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /articles/{slug}/comments | unknown | Spring Security authenticated(/**), Valid | SQLite: follows, SQLite: comments, SQLite (table unresolved) |
| POST /articles/{slug}/favorite | unknown | Spring Security authenticated(/**) | SQLite: articles, SQLite: follows, SQLite: article_favorites, SQLite (table unresolved) |
| POST /articles | unknown | Spring Security authenticated(/**), Valid | SQLite: articles, SQLite: tags, SQLite: follows, SQLite: article_tags, SQLite (table unresolved) |
| PUT /user | unknown | Spring Security authenticated(/**), Valid | SQLite: users |
| GET /tags | unknown | none | SQLite: tags |
| GET /user | unknown | Spring Security authenticated(/**) | SQLite: users |
| GET /articles | unknown | none | SQLite: articles, SQLite: follows, SQLite (table unresolved) |
| DELETE /profiles/{username}/follow | unknown | Spring Security authenticated(/**) | SQLite: follows, SQLite: users |
| ANY /users/login | unknown | Spring Security authenticated(/**), Valid | SQLite: users |
| GET /articles/{slug}/comments | unknown | none | SQLite: follows, SQLite (table unresolved) |
| ANY /users | unknown | Spring Security authenticated(/**), Valid | SQLite: users |
| DELETE /articles/{slug} | unknown | Spring Security authenticated(/**) | SQLite: articles, SQLite (table unresolved) |
| GET /articles/feed | unknown | Spring Security authenticated(/articles/feed) | SQLite: articles, SQLite: follows, SQLite (table unresolved) |
| DELETE /articles/{slug}/comments/{id} | unknown | Spring Security authenticated(/**) | SQLite: comments, SQLite (table unresolved) |
| POST /profiles/{username}/follow | unknown | Spring Security authenticated(/**) | SQLite: follows, SQLite: users |
| DELETE /articles/{slug}/favorite | unknown | Spring Security authenticated(/**) | SQLite: articles, SQLite: follows, SQLite: article_favorites, SQLite (table unresolved) |
| GET /articles/{slug} | unknown | none | SQLite: articles, SQLite: follows, SQLite (table unresolved) |
| GET /profiles/{username} | unknown | none | SQLite: follows, SQLite: users |
| PUT /articles/{slug} | unknown | Spring Security authenticated(/**), Valid | SQLite: articles, SQLite: tags, SQLite: follows, SQLite: article_tags, SQLite (table unresolved) |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | jwt.secret has a literal value in application.properties | src/main/resources/application.properties:9 |
| medium | CWE-352 | Spring Security CSRF protection disabled | src/main/java/io/spring/api/security/WebSecurityConfig.java:38 |
| info | CWE-306 | no authentication control detected on GET /profiles/{username} | src/main/java/io/spring/api/ProfileApi.java:28 |
| info | CWE-306 | no authentication control detected on GET /tags | src/main/java/io/spring/api/TagsApi.java:17 |
| info | CWE-306 | no authentication control detected on GET /articles/{slug}/comments | src/main/java/io/spring/api/CommentsApi.java:53 |
| info | CWE-306 | no authentication control detected on GET /articles | src/main/java/io/spring/api/ArticlesApi.java:48 |
| info | CWE-306 | no authentication control detected on GET /articles/{slug} | src/main/java/io/spring/api/ArticleApi.java:35 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQLite: articles | sqlite | - | unknown | - |
| SQLite: tags | sqlite | - | unknown | - |
| SQLite: follows | sqlite | - | unknown | - |
| SQLite: article_favorites | sqlite | - | unknown | - |
| SQLite: article_tags | sqlite | - | unknown | - |
| SQLite: users | sqlite | - | unknown | - |
| SQLite: comments | sqlite | - | unknown | - |
| SQLite (table unresolved) | sqlite | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 19 of 19 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /articles/{slug} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /articles/{slug}/comments handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /profiles/{username} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /tags handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /articles handler
- **warning** `weakness-csrf-disabled` CWE-352 Spring Security CSRF protection disabled (src/main/java/io/spring/api/security/WebSecurityConfig.java:38)
- **warning** `weakness-plaintext-credentials` CWE-798 jwt.secret has a literal value in application.properties (src/main/resources/application.properties:9)
- **info** `black-hole-or-miracle` process CommentQueryService has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process TagsQueryService has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ProfileQueryService has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ArticleQueryService has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process UserQueryService has only inputs; a detector may be missing
- **info** `unknown-link-attributes` SQLite: users -> ProfileQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: article_favorites -> MyBatisArticleFavoriteRepository: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite (table unresolved) -> MyBatisArticleRepository: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: users -> MyBatisUserRepository: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite (table unresolved) -> ArticleQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: users -> UserQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: tags -> TagsQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: follows -> ArticleQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisUserRepository -> SQLite: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: tags -> MyBatisArticleRepository: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisArticleRepository -> SQLite: tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: comments -> MyBatisCommentRepository: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisArticleFavoriteRepository -> SQLite: article_favorites: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisArticleRepository -> SQLite: articles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisCommentRepository -> SQLite: comments: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: articles -> ArticleQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: follows -> ProfileQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: follows -> CommentQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: article_favorites -> ArticleQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisArticleRepository -> SQLite: article_tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: follows -> MyBatisUserRepository: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite (table unresolved) -> CommentQueryService: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MyBatisUserRepository -> SQLite: follows: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: spring-boot-realworld (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 19 entry points are reachable from outside, 5 of them without a detected authentication control
- Insider with access to repository: spring-boot-realworld (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 8 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 14 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java:31: a sqlite access could not be traced to a table; it is shown as a separate store
- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.findById has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.findBySlug has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.findArticlesWithCursor has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.findArticles has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.findArticlesOfAuthorsWithCursor has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.queryArticles has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/ArticleQueryService.java: MyBatis mapper method ArticleReadService.findArticlesOfAuthors has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/CommentQueryService.java: MyBatis mapper method CommentReadService.findById has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/CommentQueryService.java: MyBatis mapper method CommentReadService.findByArticleId has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/application/CommentQueryService.java: MyBatis mapper method CommentReadService.findByArticleIdWithCursor has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/infrastructure/repository/MyBatisArticleRepository.java: MyBatis mapper method ArticleMapper.findById has no SQL in an annotation or XML mapper; its table is unknown
- `unresolved` src/main/java/io/spring/infrastructure/repository/MyBatisArticleRepository.java: MyBatis mapper method ArticleMapper.findBySlug has no SQL in an annotation or XML mapper; its table is unknown
- `unknown_attribute` src/main/java/io/spring/api/CommentsApi.java: Question: is TLS terminated in front of the HTTP listener of spring-boot-realworld? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/main/java/io/spring/application/ProfileQueryService.java:19: Question: what is the authentication and encryption of the link to SQLite: users?
- `unknown_attribute` src/main/java/io/spring/infrastructure/repository/MyBatisArticleFavoriteRepository.java:21: Question: what is the authentication and encryption of the link to SQLite: article_favorites?
- `unknown_attribute` src/main/java/io/spring/infrastructure/repository/MyBatisArticleRepository.java:22: Question: what is the authentication and encryption of the link to SQLite (table unresolved)?
- `unknown_attribute` src/main/java/io/spring/application/TagsQueryService.java:14: Question: what is the authentication and encryption of the link to SQLite: tags?
- `unknown_attribute` src/main/java/io/spring/application/ArticleQueryService.java:82: Question: what is the authentication and encryption of the link to SQLite: follows?
- `unknown_attribute` src/main/java/io/spring/infrastructure/repository/MyBatisCommentRepository.java:26: Question: what is the authentication and encryption of the link to SQLite: comments?
- `unknown_attribute` src/main/java/io/spring/infrastructure/repository/MyBatisArticleRepository.java:25: Question: what is the authentication and encryption of the link to SQLite: articles?
- `unknown_attribute` src/main/java/io/spring/infrastructure/repository/MyBatisArticleRepository.java:38: Question: what is the authentication and encryption of the link to SQLite: article_tags?
