# Fourth hold-out round

Five more open-source applications the tool had never been run on, named in a commit (f9a20c1) before any scoring:
a FastAPI app with SQLAlchemy, JWT and Celery, an Express TypeScript app on routing-controllers, TypeORM, TypeDI and
GraphQL, a Go gin app with GORM and a Redis cache, the MyBatis JPetStore (Spring MVC with SQL in mapper XML), and an
ASP.NET Core CQRS app with MediatR, EF Core writes, Dapper reads over SQL views, an outbox and Quartz jobs.

For each, one reader wrote the ground truth from the source and a second reader re-derived it and corrected it,
both without running the tool, reading its code or seeing its results. Four second readers changed nothing; the
fifth added 7 edges (the base tables behind the SQL views the Dapper queries read). Changes and open questions are
in each file under `second_reader`. The files were scored as written, at the frozen v0.14.0 commit (1830cbd),
before any change made in response.

This round's main purpose was to test v0.14's gap reporting (`reach_gaps`) out of sample: its rules were worked out
on rounds 1 to 3.

## Scores at first contact (precision/recall)

`first-contact-v0.14.json` holds them in full.

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| fastapi-react | 0.27/0.27 | 1.00/1.00 | 0.00/0.00 | 0.33/0.33 | 0.00/0.00 |
| express-ts-boilerplate | -/0.00 | -/0.00 | -/0.00 | 0.00/0.00 | -/0.00 |
| go-gin-example | 0.93/0.82 | -/0.00 | 1.00/1.00 | 0.00/0.00 | -/0.00 |
| jpetstore | 1.00/0.85 | - | -/0.00 | -/0.00 | -/0.00 |
| dotnet-cqrs-api | 1.00/0.75 | 0.50/0.67 | - | 0.00/0.00 | 0.00/0.00 |
| **Mean** | **0.80/0.54** | **0.75/0.42** | **0.50/0.25** | **0.08/0.07** | **0.00/0.00** |

The pattern of the first three rounds holds: routes are mostly found, and not one edge is. What the misses come from,
in short (not yet diagnosed cause by cause):

* fastapi-react: the routers' `/api` and `/api/v1` prefixes are lost, so every application route is a miss; the
  store is `postgres:*` (the table name is not read).
* express-ts-boilerplate: routing-controllers' decorator controllers are not recognised, so no route is found; the
  stores are found under `sql:` (the engine, Postgres, comes from the environment).
* go-gin-example: GORM's table prefix and singular table names are not applied (`sql:article` for `blog_article`), and
  the Redis cache keys are not named.
* jpetstore: the SQL lives in MyBatis mapper XML, which the tool does not read, so no store is found.
* dotnet-cqrs-api: the Quartz jobs are not tasks, and the Dapper SQL over views and the EF Core schema-qualified
  tables are not named.

## Gap reporting, out of sample

`gap-coverage-v0.14.json` holds the detail (`python3 scripts/gap_coverage.py --set holdout4 --code <v0.14 checkout>`).

| | Missed edges on found routes | On a flagged route (firm signs) | With the weak signs too | False alarms (complete routes flagged) |
|---|---|---|---|---|
| Rounds 1 to 3 (in sample) | 306 | 122 (0.40) | 155 (0.51) | 8% on the tuned samples |
| Round 4 (out of sample) | 82 | 52 (0.63) | 63 (0.77) | 3 of 15 here |

On fresh code the firm signs flagged the routes behind 63% of the missed edges, more than on the rounds they were
built on. The sign that carried most of it is "reached database code in which no access was recognised": jpetstore's
MyBatis mapper calls, the Dapper queries, the GORM calls on prefixed tables. Two limits:

* Coverage is measured on routes the tool found. express-ts-boilerplate's routes were not found at all, so its
  misses are not counted; a route the tool does not see cannot carry a flag. The report should also say when an
  application's routes are not recognised; it does not yet.
* The three false alarms are go-gin's two file-upload routes (they reach code that uses the database client but
  only writes files) and one jpetstore cart route; 15 complete routes is too few to put a rate on.

Any later score on these five is no longer a hold-out score.
