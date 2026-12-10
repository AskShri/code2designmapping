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

Any later score on these five is no longer a hold-out score: once the tool has been changed in response to them
they are part of the tuning set. `samples.json` pins each repository and commit; `python3 scripts/holdout.py -v`
re-runs the comparison.
