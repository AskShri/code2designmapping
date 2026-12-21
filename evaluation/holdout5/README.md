# Fifth hold-out round

Five more open-source applications the tool had never been run on, named in a commit (7f921c8) before any scoring:
Flask's flasky (blueprints, Flask-Login, a token-authenticated API, mail), an Express REST boilerplate (Mongoose,
Passport JWT and OAuth logins, mail), Three Dots Labs' wild-workouts (Go services with OpenAPI-generated chi handlers,
gRPC between them, Firestore, Firebase auth), a Spring Boot RealWorld (Spring Security JWT, JPA on H2), and
BeautifulRestApi (a small read-only ASP.NET Core MVC API over EF Core in-memory; the checkout has no authentication).

For each, one reader wrote the ground truth from the source and a second reader re-derived it; all five second
readers confirmed the files without content changes (open questions under `second_reader`). The files were scored as
written at the frozen v0.15.0 commit (fb309b4), before any change. This round's purpose was to measure both kinds of
gap report out of sample: v0.14's reach gaps were last shaped before round 4, and v0.15's route gaps were shaped
while looking at rounds 1 to 4.

## Scores at first contact (precision/recall)

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| flasky | 0.98/0.96 | - | 1.00/1.00 | 0.71/0.83 | 0.94/0.62 |
| express-rest-boilerplate | 1.00/1.00 | 1.00/0.50 | 1.00/1.00 | 0.75/1.00 | 1.00/0.60 |
| wild-workouts | 0.50/0.15 | - | -/0.00 | 0.00/0.00 | 0.00/0.00 |
| realworld-springboot | 1.00/1.00 | - | 0.50/0.18 | 0.00/0.00 | 0.00/0.00 |
| beautiful-rest-api | 0.17/0.17 | - | - | 0.00/0.00 | 0.00/0.00 |
| **Mean** | **0.73/0.66** | **1.00/0.50** | **0.83/0.55** | **0.29/0.37** | **0.39/0.24** |

First-contact edge recall is above 0.12 for the first time (0.12, 0.00, 0.07, 0.00, then 0.24): on the two
applications built the way earlier rounds' fixes cover (Flask with SQLAlchemy, Express with Mongoose and Passport),
most edges are found. Where the misses come from, in short:

* wild-workouts: the generated chi handlers register `options.BaseURL + "/path"`, so the routes are not found; the
  Firestore collections are not stores; an unused MySQL repository is.
* realworld-springboot: routes and their security are found (authentication recall 0.18 aside), but no table is named,
  so no edge matches (stores and edges 0.00).
* beautiful-rest-api: the routes are found, but as `/Comments` from `[Route("/[controller]")]`; ASP.NET routing is
  case-insensitive and the scorer is not, so they count as misses. The in-memory EF Core stores are not named.

## The gap reports, out of sample

`gap-coverage-v0.15.json` and `route-coverage-v0.15.json` hold the detail.

| | Missed | On a flag (firm signs) | With weak signs | False alarms |
|---|---|---|---|---|
| Reach gaps, round 4 (first out-of-sample test) | 82 edges | 52 (0.63) | 63 (0.77) | 3 of 15 complete routes |
| Reach gaps, round 5 | 129 edges | 50 (0.39) | 55 (0.43) | 0 of 21 (1 with weak signs) |
| Route gaps, rounds 1 to 4 (in sample) | 475 routes | 123 (0.26) | | 32 flags, 21 matching |
| Route gaps, round 5 | 19 routes | 0 | | 7 flags, none matching |

Reach gaps held up with no false alarms, at a lower coverage than round 4: realworld-springboot's 70 missed edges are
45 flagged (its JPA repositories are code the tool recognised as data access but could not name a table for), while
flasky's misses (template and serializer reads, the user loader) and express-rest-boilerplate's (Passport strategies,
token models) have no sign in the code the tool reads.

Route gaps did not carry over. None of the 19 missed routes was flagged: wild-workouts' paths are built as
`BaseURL + "/path"`, which neither the route-like rule (a path literal) nor the prefix rule (a prefix call) matches,
and beautiful-rest-api's are a case difference. Their 7 flags are all noise: Express `router.route('/register')`
chains whose routes the tool did find, on another line. On fresh code the route signs, shaped on four rounds, matched
nothing; they should be read as in-sample only until they are reworked and tested again.

Any later score on these five is no longer a hold-out score.
