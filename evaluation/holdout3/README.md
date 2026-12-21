# Third hold-out round

Five more open-source applications the tool had never been run on, named in a commit (03539f2) before any
scoring: a Flask app (blueprints, SQLAlchemy, Flask-JWT-Extended), a NestJS boilerplate (URI versioning, TypeORM
or Mongoose by configuration, social logins), a Go net/http app (gorilla/mux, SQLite, GitHub OAuth, WebSocket
events), a JHipster Spring Boot app (Spring Security, JPA, management endpoints), and an ASP.NET Core repository
with three FastEndpoints apps.

For each, one reader wrote the ground truth from the source and a second reader re-derived it from the source and
corrected it, both without running the tool, reading its code or seeing its results. The second reader's changes
and open questions are in each file under `second_reader`. The files were then scored as written, with no label
rewriting, at the frozen v0.12.0 commit (a380c28), before any change made in response.

`first-contact-v0.12.json` holds that score in full. Summary (precision/recall):

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| flask-realworld | 1.00/0.95 | - | 1.00/1.00 | 0.83/0.62 | 1.00/0.18 |
| nestjs-boilerplate | 0.00/0.00 | 1.00/0.43 | 0.00/0.00 | 0.56/0.83 | 0.00/0.00 |
| go-wtf | 0.79/0.86 | 0.50/0.33 | 0.88/0.93 | 0.75/0.60 | -/0.00 |
| jhipster-sample | 0.97/0.66 | 0.50/0.20 | 1.00/0.61 | 1.00/0.88 | 1.00/0.18 |
| ardalis-clean-arch | -/0.00 | 0.50/0.10 | - | 0.10/0.11 | -/0.00 |
| **Mean** | **0.69/0.49** | **0.62/0.27** | **0.72/0.64** | **0.65/0.61** | **0.67/0.07** |

Entry points and authentication are found better than at the first contact of round 1 (0.40/0.40) and round 2
(0.47/0.11). Edges are not: recall is 0.07. Some differences are in the form of a label only (`ANY /assets`
against `GET /assets/*`); they are counted as misses here.

`python3 scripts/holdout.py --set holdout3 -v` re-runs the comparison against the current tool; add
`--code <checkout>` to score another version. Any later score on these five is no longer a hold-out score.

## After the fixes (no longer hold-out)

Every miss and extra was traced to a cause in the tool or the scoring (71 causes); the 52 general ones were fixed (`docs/review-findings.md`, Round 15). At v0.13.0:

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| flask-realworld | 1.00/0.95 | - | 1.00/1.00 | 1.00/1.00 | 0.99/0.95 |
| nestjs-boilerplate | 0.95/1.00 | 1.00/0.86 | 1.00/1.00 | 0.67/1.00 | 0.72/1.00 |
| go-wtf | 0.84/0.95 | 0.50/0.33 | 0.93/0.93 | 0.83/1.00 | 0.97/0.89 |
| jhipster-sample | 0.95/0.95 | 0.86/0.60 | 0.98/0.90 | 1.00/1.00 | 0.98/0.90 |
| ardalis-clean-arch | 1.00/0.95 | 0.62/0.50 | - | 0.33/0.33 | 0.62/0.62 |
| **Mean** | **0.95/0.96** | **0.74/0.57** | **0.98/0.96** | **0.77/0.87** | **0.86/0.87** |

These show the fixes work on these five; they are not a prediction for a new application. What remains:

* Label forms: `ANY` against `GET` for routes registered without a method (go-wtf `/`, `/assets`, `/events`, `/metrics`; ardalis `/health`, `/alive`), `mssql:` against `sqlserver:` (ardalis), `ANY /h2-console/*` against `GET`/`POST /h2-console/**` (jhipster).
* nestjs-boilerplate: its two Dockerfiles copy different env files into place, one selecting PostgreSQL and one MongoDB, so the tool describes both persistence implementations and reports the choice as a gap. The readers described the PostgreSQL one.
* Judgement calls: Flask's default static route, ORM side effects of deleting an article, the `migrations` bookkeeping table, `GET /` of the NestJS app as infrastructure, `prometheus` and `jhiopenapigroups` as infrastructure or not.
* Scoring: the readers list authentication and edges on infrastructure routes, which the scorer does not count (jhipster `/management`, `/v3/api-docs`).
* Not fixed because the rounds' readers disagree: Scalar's asset routes and Actuator's `health/**`.

