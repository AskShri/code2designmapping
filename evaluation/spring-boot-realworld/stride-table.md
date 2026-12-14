# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| jwt.secret has a literal value in application.properties | Weakness (high) | S I E | - | - | spring-boot-realworld | CWE-798 Hard-coded or committed credentials at src/main/resources/application.properties:9 |
| Spring Security CSRF protection disabled | Weakness (medium) | T | - | - | spring (io/spring) (e5ef) | CWE-352 CSRF protection disabled at src/main/java/io/spring/api/security/WebSecurityConfig.java:38 |
| HTTP client -> PUT /user handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**), Valid | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> ANY /schema.json handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /articles/{slug} handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: users -> ProfileQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: article_favorites -> MyBatisArticleFavoriteRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: users -> MyBatisUserRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /articles/{slug}/favorite handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> POST /users handler | Data flow | T I D | - | repository: spring-boot-realworld | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: users -> CommentQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: users -> UserQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: tags -> TagsQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /articles/{slug}/comments handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**), Valid | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> POST /articles handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**), Valid | authentication=credentials, encryption=unknown: question for the team |
| SQLite: follows -> ArticleQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisUserRepository -> SQLite: users | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: articles -> MyBatisArticleRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: tags -> MyBatisArticleRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisArticleRepository -> SQLite: tags | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /profiles/{username}/follow handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> GET /articles/{slug}/comments handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /user handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| HTTP client -> POST /articles/{slug}/favorite handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| RealWorldApplication -> SQLite: flyway_schema_history | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> DELETE /articles/{slug} handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| SQLite: comments -> MyBatisCommentRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisArticleFavoriteRepository -> SQLite: article_favorites | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisArticleRepository -> SQLite: articles | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisCommentRepository -> SQLite: comments | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /profiles/{username} handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /articles/feed handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/articles/feed) | authentication=credentials, encryption=unknown: question for the team |
| SQLite: articles -> ArticleQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /graphql handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: article_tags -> ArticleQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /graphiql handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: comments -> CommentQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /users/login handler | Data flow | T I D | - | repository: spring-boot-realworld | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /articles/{slug}/comments/{id} handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| SQLite: tags -> ArticleQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /tags handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQLite: users -> ArticleQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: follows -> ProfileQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> PUT /articles/{slug} handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**), Valid | authentication=credentials, encryption=unknown: question for the team |
| SQLite: article_tags -> MyBatisArticleRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /articles handler | Data flow | T I D | - | repository: spring-boot-realworld | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /profiles/{username}/follow handler | Data flow | T I D | - | repository: spring-boot-realworld | Spring Security authenticated(/**) | authentication=credentials, encryption=unknown: question for the team |
| SQLite: follows -> CommentQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: article_favorites -> ArticleQueryService | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisArticleRepository -> SQLite: article_tags | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| SQLite: follows -> MyBatisUserRepository | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| MyBatisUserRepository -> SQLite: follows | Data flow | T I D | - | repository: spring-boot-realworld | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQLite: articles | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: flyway_schema_history | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: tags | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: follows | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: article_favorites | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: article_tags | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: users | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQLite: comments | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| DELETE /articles/{slug}/favorite handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| DELETE /profiles/{username}/follow handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| POST /users/login handler | Process | S T R I D E | - | - | Valid | entry point |
| CommentQueryService | Process | S T R I D E | - | - | n/a (internal) |  |
| RealWorldApplication | Process | S T R I D E | - | - | n/a (internal) |  |
| TagsQueryService | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /articles/{slug} handler | Process | S T R I D E | - | - | none | entry point |
| GET /articles/{slug}/comments handler | Process | S T R I D E | - | - | none | entry point |
| POST /articles handler | Process | S T R I D E | - | - | Spring Security authenticated(/**), Valid | entry point |
| DELETE /articles/{slug}/comments/{id} handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| MyBatisCommentRepository | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /articles/{slug}/comments handler | Process | S T R I D E | - | - | Spring Security authenticated(/**), Valid | entry point |
| MyBatisUserRepository | Process | S T R I D E | - | - | n/a (internal) |  |
| DELETE /articles/{slug} handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| GET /articles/feed handler | Process | S T R I D E | - | - | Spring Security authenticated(/articles/feed) | entry point |
| GET /articles handler | Process | S T R I D E | - | - | none | entry point |
| GET /user handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| GET /tags handler | Process | S T R I D E | - | - | none | entry point |
| MyBatisArticleFavoriteRepository | Process | S T R I D E | - | - | n/a (internal) |  |
| ProfileQueryService | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /profiles/{username} handler | Process | S T R I D E | - | - | none | entry point |
| POST /articles/{slug}/favorite handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| PUT /articles/{slug} handler | Process | S T R I D E | - | - | Spring Security authenticated(/**), Valid | entry point |
| POST /users handler | Process | S T R I D E | - | - | Valid | entry point |
| POST /graphql handler | Process | S T R I D E | - | - | none | entry point |
| PUT /user handler | Process | S T R I D E | - | - | Spring Security authenticated(/**), Valid | entry point |
| ArticleQueryService | Process | S T R I D E | - | - | n/a (internal) |  |
| MyBatisArticleRepository | Process | S T R I D E | - | - | n/a (internal) |  |
| UserQueryService | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /profiles/{username}/follow handler | Process | S T R I D E | - | - | Spring Security authenticated(/**) | entry point |
| no authentication control detected on POST /graphql | Weakness (info) | S E | - | - | ep:7xsy7rcnky | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/graphql/ArticleDatafetcher.java:42 |
| no authentication control detected on GET /profiles/{username} | Weakness (info) | S E | - | - | ep:y2lbsktdwv | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/ProfileApi.java:28 |
| no authentication control detected on GET /tags | Weakness (info) | S E | - | - | ep:co4cqaii6u | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/TagsApi.java:17 |
| no authentication control detected on POST /users/login | Weakness (info) | S E | - | - | ep:gjzer4cqxe | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/UsersApi.java:47 |
| no authentication control detected on GET /articles/{slug}/comments | Weakness (info) | S E | - | - | ep:hitjd46smz | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/CommentsApi.java:53 |
| no authentication control detected on GET /articles | Weakness (info) | S E | - | - | ep:fefcu2tbml | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/ArticlesApi.java:48 |
| no authentication control detected on GET /articles/{slug} | Weakness (info) | S E | - | - | ep:xlrktqzssg | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/ArticleApi.java:35 |
| no authentication control detected on POST /users | Weakness (info) | S E | - | - | ep:h6mp3mvntj | CWE-306 Entry point without a detected authentication control (review) at src/main/java/io/spring/api/UsersApi.java:39 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
