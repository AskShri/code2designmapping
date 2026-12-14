# Ground truth

Hand-written from reading each sample's source. Vocabulary:

* `entry_points`: `METHOD /path` (route parameters normalized to `:param`), or `grpc Name` for gRPC services. Infrastructure entry points (health, preflight, docs) are listed under `infrastructure` and scored separately. A gRPC service counts as authenticated only when every one of its methods requires authentication. Background tasks (Celery, RQ, BullMQ jobs) are `TASK <function name>`; message consumers are `CONSUME <technology>/<queue or subject>`, followed by the message name when one queue dispatches several kinds of message to different handlers. Each entry point is listed once, under `entry_points` or under `infrastructure`.
* `stores`: `technology:logical` with the logical name lower-cased, or `technology:*` when any store of that technology counts.
* `entities`: a distinctive substring of the external entity's name (case-insensitive).
* `edges`: `[entry point, target]` reachability edges: the handler of that entry point reaches the target (a store, an entity, or `svc:<service>` for another service in the same repository) directly or through calls. This is the question a threat model asks ("does this route reach the users table?"), so it is what is scored, rather than the module-level flow layout.

Scoring (scripts/evaluate.py): precision = matched predictions / predictions, recall = matched truths / truths, per collection. A prediction matches a truth when both ends match under the rules above.

Additions (second iteration):

* `authenticated`: the entry points that require authentication (an enforcing guard, not optional auth). Scored as precision/recall of the entry points the tool credits with an `authn` control.
* A store written `*:name` matches any technology (used where the engine is configurable, e.g. JPA with H2/MySQL/Postgres profiles).
* Path parameters in any syntax (`:id`, `{id}`, `<int:id>`) normalize to `:param`; trailing slashes are ignored; multi-method routes are listed once per method.

Additions (v0.8):

* Provided routes (routes a framework or library registers because the application enabled it, such as Spring Actuator, Swagger or Scalar pages, the Django admin and the DRF API root) are listed like routes the application writes. Documentation, health and metadata routes go under `infrastructure`; admin sites, OAuth start, static files, API roots and management endpoints that expose internals (Actuator `env`, `beans`, `loggers`, ...) go under `entry_points`.
* Automatic protocol answers (HEAD twins of GET routes, automatic OPTIONS) are not listed separately.
* Each provided route was checked by a second reader against the library source at the version the sample pins.
* A status route that reports liveness and the deployed version is a health route: `infrastructure` (Fastify `GET /_app/status`). A CORS preflight answered by middleware with no route of its own is not listed (Django `corsheaders`); an `OPTIONS` route the application registers is (`app.options('*', cors())`).

Additions (round 13, after the second hold-out round):

* An admin site is listed as the URLs the library builds at the pinned version (Django: `AdminSite.get_urls()` and `ModelAdmin.get_urls()` for each registered model), not as one `ANY /admin` route. The tables those views use are stores, framework-owned ones included (`django_session` with database sessions, `django_admin_log`, `django_content_type`, `auth_*`). `django-realworld` was revised to this; the round-2 readers applied it independently.
* A gRPC reflection service is an infrastructure entry point (`grpc ServerReflection`), like the health service. `microservices-demo` was revised to list the one its shipping service registers.
* An EF Core delete of a principal whose dependents have a required foreign key (cascade by convention, or `OnDelete(Cascade)`) also deletes from the dependent tables. The round-2 reader of `dotnet-clean-arch` listed this; the round-1 reader of `aspnetcore-realworld` explicitly left out dependents removed only by the cascade. The hold-out files are left as written, so that difference shows as 3 extra edges in round 1.

Additions (round 15, after the third hold-out round):

* A table the application's database holds is a store even when only the framework uses it: a SQLAlchemy association table (`followers` in `flask-microblog`), the history table of Flyway or Liquibase (`flyway_schema_history` in `spring-boot-realworld`, `databasechangelog` in jhipster). The round-3 reader of go-wtf left out its hand-written `migrations` table; that hold-out file is left as written.
* Actuator `@Selector` operations are routes of their own when their endpoint is exposed (`env/{toMatch}`, `configprops/{prefix}`, `loggers/{name}`, `caches/{cache}`, `metrics/{requiredMetricName}`), listed like their parent. `spring-petclinic` exposes every endpoint and was revised.
* A loop the application starts at boot that repeats work on a timer is a background task, `TASK <function name>` (`go-base-chi` `choresTicker`, which deletes expired tokens hourly).

