# code2design

Turn a repository or a pull request into a design: data flow diagrams (DFDs),
per-entry-point control flows, and a threat-model-ready element inventory.

The transformation is built around three properties:

| Property    | How it is guaranteed                                                                 |
|-------------|--------------------------------------------------------------------------------------|
| Accurate    | Every element and flow carries code evidence (`file:line` plus a content hash that `verify` re-checks). Nothing is drawn without a fact behind it; inferred items carry confidence and a rationale and are drawn dashed. Measured against hand-written ground truth on 19 samples. |
| Consistent  | One fact vocabulary and one routing model for every framework, a single canonical IR with content-addressed IDs that ignore line numbers and checkout paths, and sorted iteration everywhere. Outputs are byte-identical across runs and Python hash seeds. |
| Clear       | Leveled diagrams (L0/L1/L2) with node and edge budgets, explicit trust boundaries, a fixed notation with a legend, unique sanitised labels, and controls drawn in execution order. |

Start with [docs/design.md](docs/design.md). [docs/research.md](docs/research.md) surveys existing tools and papers (Code2DFD, CodeBoarding, GitDiagram, Threagile, pytm, OTM, Apiiro, AppMap and others). The IR is specified in [schema/dfd-ir.schema.json](schema/dfd-ir.schema.json); [docs/facts.md](docs/facts.md) describes the fact vocabulary and routing model; [docs/standards.md](docs/standards.md) lists the standards the outputs follow (DFD notation, STRIDE, CWE, OTM 0.2.0, SARIF 2.1.0). [examples/orders-service](examples/orders-service) walks one small service from source to diagrams.

## Prototype (v0.6)

`code2design/` is a working implementation: tree-sitter parsing, a class-aware function-level call graph, and detectors for Express/Fastify, NestJS, Flask, FastAPI, Django, Go (net/http including Go 1.22 patterns, gin, gorilla, chi, gRPC), Spring MVC and Security, ASP.NET Core (controllers, minimal APIs, Razor Pages, gRPC), ORMs resolved to tables (SQLAlchemy, SQLModel, Django, mongoose, Prisma, TypeORM, Spring Data, GORM, EF Core), docker compose, Kubernetes, Dockerfiles and Terraform.

```bash
pip install -e ".[dev]"
code2design analyze path/to/repo --out .code2design          # reads path/to/repo/.code2design/overrides.yaml if present
code2design diff base/model.ir.json head/model.ir.json        # design delta for a pull request
code2design verify .code2design/model.ir.json --repo path/to/repo
code2design export .code2design/model.ir.json --format sarif --source-root path/to/repo  # or otm
python -m pytest                                              # 825 tests: frameworks, determinism, ID stability, standards, overrides, threat-model alignment
python scripts/evaluate.py evaluation/samples.json            # 32-sample evaluation (expects the clones listed there)
```

Outputs: `model.ir.json`, `model.otm.json`, `findings.sarif`, `report.md` (threat-model status, scope, inputs, coverage, attack surface, third-party components, weaknesses, lint, gaps and questions), `stride-table.md`, `traceability-matrix.md` / `.json` / `.csv`, `diagrams/threat-model.mmd`, `diagrams/*.mmd` (L0, L1, one L2 per L1 process with modelled flows, sequence diagrams for up to 40 entry points; the report names any left out), `facts.jsonl`, `lint.json`.

Evaluation ([docs/evaluation.md](docs/evaluation.md)): 32 open-source applications in five languages. All runs are deterministic across hash seeds, schema-valid, OTM- and SARIF-valid, free of lint errors, and every diagram renders. On 19 ground-truth samples, each checked by two independent readers, entry points, authentication, data stores, external systems and reachability edges match at 1.0 precision and recall. Those samples were used while building the tool. On five applications it had never seen, first-contact recall was far lower (entry points 0.40, edges 0.12), mostly because of route prefixes that are not literals; after fixes they are at 0.89 and 0.85 ([evaluation/holdout/README.md](evaluation/holdout/README.md)). A second round of five more applications started lower (entry points 0.11, edges 0.00), each using a framework mechanism the tool did not yet model; after fixes it is at 0.80 and 0.77 ([evaluation/holdout2/README.md](evaluation/holdout2/README.md)). A third round started at entry points 0.49 and edges 0.07; after fixes 0.96 and 0.87 ([evaluation/holdout3/README.md](evaluation/holdout3/README.md)). Expect routes and authentication on a new application to be found well, and what they reach to be found poorly until its mechanisms are known.

Each entry point also says where the tool could not follow its path to the end (`reach_gaps` in the IR, "Where reach may be incomplete" in the report, a `[model]` question in the PR comment): a call into the application's own code that resolves to nothing or only to test doubles, reached database code in which no access was recognised, a table it could not name. On the three hold-out rounds, 40% of the edges missed at first contact sit on an entry point flagged this way, against 8% of the complete entry points of the tuned samples; the rules were worked out on those same rounds. On a fourth round of five fresh applications they did better: 63% of the missed edges on a flagged entry point ([evaluation/holdout4/README.md](evaluation/holdout4/README.md)). The model also says where routes may be missing: route-like code that produced no entry point, a controller with no route found, and a prefix set from a value the tool could not resolve (`unrecognised_route` gaps, `path_gap` on entry points). Over the four hold-out rounds these signs point at 45% of the routes missed at first contact, leaving out the 201 routes of a Django admin that has no route code of its own to point at; but that is in-sample, and on a fifth round of fresh applications they flagged none of the 19 missed routes, while the reach gaps flagged 39% of the missed edges with no false alarms ([evaluation/holdout5/README.md](evaluation/holdout5/README.md)). The rest come from mechanisms with no visible sign in the code the tool reads (an ORM loading related rows, a framework hook that runs around the handler), so an unflagged entry point is not proof of a complete reach.

## Pull request action

`action.yml` runs the tool on a pull request: it analyzes the base and the head, writes the design delta to the job summary, uploads the head model, and (optionally) keeps one comment on the pull request up to date.

```yaml
permissions:
  contents: read
  pull-requests: write        # only for the comment
jobs:
  design:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0       # recommended; a shallow checkout fetches the base itself
      - uses: AskShri/code2designmapping@v0.15.0   # a release tag, or a commit SHA
        with:
          path: .              # directory to analyze
          comment: "true"      # "false" writes the job summary only
          fail-on-revisit: "false"
```

The comment leads with the threat-model revisit triggers and the questions the change raises (a new entry point without authentication, a login without an authorization check, data newly crossing a trust boundary, a new external system or data store), each naming the elements it concerns and their file and line where there is one. Inputs, outputs and notes for monorepos and forks: [docs/action.md](docs/action.md). A workflow to copy: [examples/workflows/design-delta.yml](examples/workflows/design-delta.yml).

## Intended uses

* Understanding an unfamiliar service or a large PR quickly.
* Threat modeling, aligned with Black Duck's approach where it can be derived from code: a threat-model diagram (component view plus agents, assets and controls), Black Duck's traceability matrix of missing and weak controls, team judgements recorded with `assess`, and revisit triggers on every PR. Assets, threat agents, controls, weaknesses (with CWE and severity) and trust boundaries are first-class; the tool also emits a STRIDE-per-element table and a control-path traceability matrix (see [docs/threat-modeling-alignment.md](docs/threat-modeling-alignment.md)), and exports OTM for threat modeling tools and SARIF for code scanning.
* Architecture drift detection: a PR comment that lists new entry points, external entities, data stores and boundary crossings, and changed or removed controls, security-relevant changes first.
