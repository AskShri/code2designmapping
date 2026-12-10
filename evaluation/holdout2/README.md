# Second hold-out round

Five further open-source applications the tool had never been run on, chosen to differ from the first round:
a Django REST Framework app with Celery and the Django admin, a Koa app in TypeScript, a Go service with REST,
gRPC, RabbitMQ and NATS RPC, a Spring REST API whose controllers implement generated OpenAPI interfaces, and a
.NET app built from minimal-API endpoint groups and MediatR.

For each, one reader wrote the ground truth by hand from the source and a second reader checked it against the
source, without running the tool, reading its code, or seeing any of its past results. The second reader's
changes and open questions are in each file under `second_reader`. Labels were then rewritten to the conventions
of `../ground-truth/README.md` (gRPC at service level, tasks and message consumers), without changing content; each
file lists those rewrites under `label_normalization`. Only then was the tool scored, at the frozen v0.11.0 commit
(7684453), before any change made in response.

`first-contact-v0.11.json` holds that score in full. Summary (precision/recall):

| Application | Entry points | Infrastructure | Authenticated | Stores | Edges |
|---|---|---|---|---|---|
| django-styleguide (DRF, Celery, admin) | 0.43/0.05 | - | 0.00/0.00 | 0.41/0.28 | 0.27/0.00 |
| koa-ts-rest (Koa, TypeORM, koa-jwt) | 1.00/0.14 | -/0.00 | -/0.00 | 1.00/1.00 | -/0.00 |
| go-clean-template (Fiber, gRPC, AMQP and NATS RPC) | 0.92/0.35 | 0.67/0.50 | 1.00/0.30 | 0.00/0.00 | -/0.00 |
| petclinic-rest (Spring, generated interfaces) | 0.00/0.00 | 1.00/0.78 | - | 0.90/1.00 | -/0.00 |
| dotnet-clean-arch (minimal-API groups, MediatR) | 0.00/0.00 | 0.40/0.40 | 0.00/0.00 | 0.00/0.00 | 0.00/0.00 |
| **Mean** | **0.47/0.11** | **0.69/0.42** | **0.25/0.07** | **0.46/0.46** | **0.14/0.00** |

This is well below the first round's first contact (entry points 0.40/0.40, edges 0.48/0.12), and far below
the tuned samples. It is the current best estimate of how the tool does on an application it has not seen.

`python3 scripts/holdout.py --set holdout2 -v` re-runs the comparison against the current tool; add
`--code <checkout>` to score another version. Any later score on these five is no longer a hold-out score.
