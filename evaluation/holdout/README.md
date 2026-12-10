# Hold-out applications

Five open-source applications the tool had never been run on. For each, an independent reader wrote the ground
truth by hand from the source, following `../ground-truth/README.md`, without running the tool or reading its code.
The tool was then scored at the frozen v0.10 commit, before any change was made in response.

`first-contact-v0.10.json` holds that first score in full. Summary (precision/recall):

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| fastapi-realworld (FastAPI, raw SQL) | 0.00/0.00 | -/0.00 | 0.00/0.00 | 0.00/0.00 | -/0.00 |
| bulletproof-nodejs (Express, typedi, mongoose) | 0.00/0.00 | 1.00/1.00 | 0.00/0.00 | 1.00/0.50 | -/0.00 |
| go-clean-arch (echo, database/sql) | 1.00/1.00 | - | - | 0.00/0.00 | -/0.00 |
| spring-polls (Spring Security, JPA) | 1.00/1.00 | - | 1.00/1.00 | 1.00/1.00 | 0.97/0.60 |
| aspnetcore-realworld (MVC, MediatR, EF Core) | 0.00/0.00 | -/0.00 | 0.00/0.00 | 1.00/1.00 | 0.00/0.00 |
| **Mean** | **0.40/0.40** | **1.00/0.33** | **0.25/0.25** | **0.60/0.50** | **0.48/0.12** |

## What the first contact showed

One cause accounted for most of the misses: in three of the five applications the route prefix is not a
literal at the mount call. It is a settings field (`settings.api_prefix`), a key of a config object
(`config.api.prefix`) or an MVC convention class. With the prefix wrong, every route, every authenticated
route and every edge of that application counted as a miss. The other causes were SQL kept in named query
files or in variables, requests dispatched to handlers that share a short name, and stores read by the
login step of a route.

## After the fixes (v0.11, no longer a hold-out score)

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| fastapi-realworld | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 |
| bulletproof-nodejs | 1.00/0.44 | 1.00/1.00 | 1.00/0.29 | 1.00/0.50 | 1.00/0.25 |
| go-clean-arch | 1.00/1.00 | - | - | 1.00/1.00 | 1.00/1.00 |
| spring-polls | 1.00/1.00 | - | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 |
| aspnetcore-realworld | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 |
| **Mean** | **1.00/0.89** | **1.00/1.00** | **1.00/0.82** | **1.00/0.90** | **1.00/0.85** |

Still missed, all in bulletproof-nodejs:

* The five routes of the Agendash dashboard mounted with `app.use('/dash', basicAuth(...), agendash(agenda))`
  and its `agendaJobs` collection. The tool does not know the routes a mounted third-party Express UI serves.
* `GET /api/users/me` to `users`: the middleware loads the user through a model fetched from the DI
  container by a string key (`Container.get('userModel')`), registered in a loop elsewhere.
* `POST /api/auth/signup` to Mailgun: the mail client is injected by a string key (`@Inject('emailClient')`).

These numbers measure how well the fixes work on the applications they were written for. They say nothing
about the next unseen application; the first-contact table above is the honest estimate of that.

Any later score on these five is no longer a hold-out score: once the tool has been changed in response to them
they are part of the tuning set. `samples.json` pins each repository and commit; `python3 scripts/holdout.py -v`
re-runs the comparison.
