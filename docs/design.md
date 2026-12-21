# code2design: Design Document

**Status:** v0.6. Design plus a working prototype (`code2design/`) evaluated on 23 sample applications with ground-truth precision/recall on ten (`evaluation.md`). Section 3.4 states what is implemented; `review-findings.md` records four review rounds and their resolution; `threat-modeling-alignment.md` maps the outputs to the Black Duck approach.
**Scope:** A tool that takes a repository snapshot or a pull request and produces a design view of the system: a leveled data flow diagram (DFD), per-entry-point control flows, and a machine-readable element inventory suitable for threat modeling.

---

## 1. Goals and non-goals

### Goals

1. **Accurate.** Every box and arrow on the diagram can be traced back to specific code. The tool prefers saying "unknown" over guessing, and visibly marks anything it inferred rather than observed.
2. **Consistent.** The same input always produces the same output, byte for byte. Two people running it on the same commit get identical diagrams. A PR produces a stable, reviewable delta rather than a re-drawn picture.
3. **Clear.** Diagrams are leveled, bounded in size, use one fixed notation, and name things the way the code and the team name them.
4. **Reusable downstream.** The primary output is a structured model, not a picture. Pictures, threat-model files, and PR comments are all renderings of that model.

### Non-goals (for v1)

* Full-program dataflow analysis (taint tracking to the variable level). We model flows between architectural elements, not between expressions.
* Runtime tracing. The design allows optional runtime evidence (OpenTelemetry traces, access logs) as a later input, but v1 is static.
* UI/UX diagrams, class diagrams, or ER diagrams.
* Fully automatic threat *enumeration*. We produce the inputs a threat model needs (elements, flows, boundaries, data classes, controls) and a STRIDE-per-element starting table. Risk rating stays with humans.

---

## 2. Vocabulary

The tool uses the classic DFD element set with a few security-oriented attributes, because that is what threat-modeling tools and reviewers already understand.

| Element            | Meaning in this tool                                                                              | Typical code evidence                                   |
|--------------------|---------------------------------------------------------------------------------------------------|---------------------------------------------------------|
| External entity    | An actor or system outside the code under analysis that sends or receives data.                   | HTTP route handler (caller side), outbound HTTP client, SDK client for a third-party service, CLI invocation, message consumer. |
| Process            | A unit of the system that transforms data. Hierarchical: a service at L0, a module at L1, a handler or job at L2. | Package/module boundaries, route handlers, workers, scheduled jobs. |
| Data store         | Anything that persists or buffers data.                                                           | DB client construction, ORM models, cache clients, queue/topic clients, filesystem writes, object-storage SDKs. |
| Data flow          | Directed movement of data between two elements, with a protocol and a data classification.        | Call edges between elements, request/response schemas, message payload types. |
| Trust boundary     | A line across which the level of trust changes. Contains elements.                                | Network edge (ingress), process/container boundary, auth middleware, IAM role, VPC/subnet from IaC. |
| Control            | A security-relevant mechanism attached to a flow or element.                                      | Auth middleware, input validation, TLS config, rate limiter, encryption calls, authorization checks. |
| Asset              | Something worth protecting: sensitive data, a credential or key, a privileged function.           | Schema fields with sensitive data classes, the stores that hold them, secrets read from config. |
| Threat agent       | Who could attack, with their access level, location and goals. Defaults are derived, one per way into the system, and edited by the team. | Public entry points (anonymous and authenticated callers), each trust boundary (insider), each external dependency (hostile responder). |

The asset, threat agent, control and trust boundary elements, together with the component diagram, are the "security model of the system" that Black Duck's threat modeling guidance asks for; `threat-modeling-alignment.md` maps that guidance step by step.

**Levels.**
* **L0 (context):** the whole repository as one process, plus every external entity and data store it touches.
* **L1:** the repository decomposed into top-level processes (services, apps, or packages, depending on repo shape).
* **L2:** one L1 process decomposed into entry points and the internal processes they call.

**Control flow view.** For each entry point (route, consumer, job, command), the ordered chain of processes it passes through: middleware, handler, service, repository, store, outbound calls. Rendered as a sequence diagram or a flowchart. This is the "how does a request move" view; the DFD is the "what talks to what and with which data" view. Both come from the same IR.

---

## 3. How the three quality properties are achieved

This section is the heart of the design. Everything in later sections exists to serve one of these three.

### 3.1 Accuracy

**Evidence-first model.** The IR forbids an element or flow without at least one `evidence` entry (`path`, `line range`, the detector that produced it, and a `content_hash` of the referenced text). The renderer refuses to draw an unevidenced element. This is a schema constraint, not a convention. The hash lets `verify` report elements whose underlying code changed even when the line numbers still resolve (the pattern vibeX uses for "anchored" claims).

**Observed vs. inferred.** Every element and flow carries `origin: observed | inferred | declared`:
* `observed` comes from a deterministic detector reading code or config.
* `declared` comes from a human override file checked into the repo.
* `inferred` comes from the LLM enrichment stage or from a heuristic. It carries a `confidence` in [0,1] and a `rationale` string. Inferred items render with a dashed outline and are listed separately in the report.

**Say "unknown" explicitly.** Security attributes that a detector cannot determine (`authentication`, `encryption`, `encryption_at_rest`) are recorded as `unknown`, never guessed, and the report lists each unknown as a question for the team, the way FlowStrider reports missing metadata.

**Static analysis does the structure; the language model does the labeling.** The call graph, entry points, store clients, and outbound clients are found by parsers and framework recognizers. The language model is only allowed to: name and describe processes, group functions into a process when the module structure is ambiguous, classify data sensitivity of a schema, and propose a purpose for a flow. It cannot create an element or a flow. Every LLM proposal must reference existing fact IDs; proposals that reference nothing are discarded.

**Closed-world detectors with explicit coverage.** Each framework recognizer declares what it can and cannot see (for example, "Express: detects `app.<verb>` and `router.<verb>` with literal paths; does not resolve dynamically built routers"). The report lists the recognizers that ran and the files that no recognizer understood, so a reader knows where the blind spots are.

**Verification pass.** After synthesis, a checker re-derives a sample of claims from the raw facts: every flow's endpoints exist, every evidence span exists in the commit, every entry point maps to a real symbol. Any failure is a hard error, not a warning.

**Ground-truth benchmark.** A curated set of repositories with hand-made DFDs. Node and flow precision/recall are computed on every change to the tool (see section 10).

### 3.2 Consistency

**Single canonical IR.** All inputs converge to one JSON document (`schema/dfd-ir.schema.json`). All outputs are produced from it. No renderer reads source code.

**Content-addressed stable IDs.** An element's ID is a hash of its *identity tuple*, not its position or discovery order:
* Process: L0 `(process, L0)`; L1 `(process, L1, module or service directory)`; module `(process, module, file)`; handler `(process, handler, service key, fn, file, qualified function name[, class])` for a resolved handler function, `(process, handler, service key, inline, file, "METHOD path")` for an anonymous inline handler (the call graph names those by line, and lines never enter an ID), `(process, handler, service key, route, registering file, "METHOD path")` when the handler is unresolved (or is a library gRPC health or reflection service)
* Entry point: `(entry_point, protocol, method, normalized path, service key)`, plus the deployable unit (the deepest manifest directory) when several units serve that route and the declaring file when several files of one unit declare it; every declaration of such a route gets the suffix, so the choice does not depend on fact order. The *service key* is a directory under the analysed root: the build context of the service the file belongs to, the L1 module directory in a multi-service repository, else `.`. It is never a display name: `--name`, the model name derived from a manifest, git remote or checkout directory, and compose service labels are display fields only, so changing them re-IDs nothing. Adding a compose file whose build context is a subdirectory still re-keys the routes below it.
* Repository boundary: `(boundary, repository)`
* Control: `(control, kind, file, name[, detail][, conditional])`: `name` is the bare identifier in every language, `detail` a captured policy argument, and a conditional registration is a different control from an unconditional one
* External entity: `(kind=external, canonical host or SDK service name, direction)`
* Data store: `(kind=store, technology, logical name)` where the logical name is the table/bucket/topic/collection when known, else the client variable's declaring module.
* Flow: `(source id, target id, protocol, payload type)`

IDs survive refactors that move files only when the identity tuple is unchanged; a rename is a delete plus an add, which is what a reviewer would expect. Renames can be reconciled in the override file.

**Run manifest.** `provenance` records the commit, the tool and recognizer versions, the hash of every input file that produced a fact, and the LLM model and prompt hash, so two runs can be compared and a changed output can be attributed.

**Deterministic pipeline.** No wall-clock time, no random seeds, no map iteration order leaks. All collections are sorted by ID before serialization and before layout. The LLM stage runs at temperature 0 with a pinned model, its output is cached by input hash, and its proposals are *validated and canonicalized* before entering the IR, so an upstream model change can alter a label but never the graph structure.

**Deterministic layout.** Rendering uses explicit ordering (by level, then by ID) and fixed subgraph nesting. Mermaid and DOT output are text, so diffs between runs are reviewable. For PR mode we diff the IR, never the picture.

**Controlled vocabulary.** Protocols, store technologies, data classifications, and control kinds are enumerations in the schema. A detector cannot emit "Postgres", "postgres", and "PostgreSQL" as three technologies.

**Determinism test.** CI runs the pipeline twice on the benchmark and fails if any byte differs.

### 3.3 Clarity

**Leveling with hard budgets.** Each rendered diagram has a maximum of 25 nodes and 40 edges. L1 processes are drawn with the count of their hidden children ("payments (+4)") and get their own L2 view. When a view is still over the node budget, the least-connected external services and stores are collapsed into "other ..." nodes, then the deepest processes are grouped (by first route segment, else by module, else into name-ordered chunks), each group drawn as one node with its member count. When flows are over the edge budget, every drawn node keeps its heaviest flow and the rest of the budget goes by weight; the number of flows not drawn is shown in a note on the diagram. Collapsing is deterministic and nothing is silently removed: model.ir.json has every element. Sequence diagrams are written for the first 40 entry points in priority order (public and unauthenticated first); the report names the rest.

**One notation.** Gane-Sarson shapes: rectangles for external entities, rounded rectangles for processes, open-ended rectangles for stores, dashed boxes for trust boundaries. Edge labels carry `protocol: payload`. A legend is always rendered.

**Naming rules.** Process names come from code identifiers, de-camel-cased and de-snaked, never from LLM prose unless the identifier is meaningless (`handler1`). External entities are named by hostname or SDK service (`Stripe API`, `S3: invoices-bucket`). Stores are named `Technology: logical-name`. Names are unique within a diagram; collisions get a disambiguating suffix from the module path.

**Focus views.** Besides the leveled DFDs, the tool emits one control-flow view per entry point and one "neighborhood" view per data store (everything that reads or writes it). Reviewers rarely want the whole graph; they want "what touches the users table".

**Boundaries are always drawn.** A DFD without trust boundaries is not useful for threat modeling, so if no boundary can be derived, the tool draws the single default boundary ("this repository") and flags the gap in the report.

---

## 3.4 What the prototype implements (v0.6)

| Stage | Implemented | Not yet |
|---|---|---|
| Ingest | tree-sitter for JavaScript, TypeScript, TSX, Python, Go, Java, C#; import resolution with tsconfig paths, re-exports, Python submodules and Go import paths; a class index (typed fields, DI constructors, generic bases, interface implementations); a function-level call graph across all six languages with interface fan-out; test, generated and minified files skipped; other languages reported as gaps | SCIP cross-references, monorepo workspaces as services |
| Facts | A registry of 19 fact kinds with required fields, checked on every `add` ([facts.md](facts.md)) | |
| Detectors | Express/Fastify (mount tables, chained and anonymous routers, wrapped handlers, middleware arrays, in-handler validation), NestJS (controllers, guards, global prefix, `forRoutes` middleware, TypeORM repositories), Flask/FastAPI/Django (blueprints, routers, stacked decorators, `Depends` and `Annotated` aliases), Go (net/http with Go 1.22 patterns, gin, gorilla, chi, groups passed across packages, gRPC, database/sql, GORM, go-redis, Mongo), Spring (class and method mappings, Security filter chain, Spring Data repositories to tables, JdbcTemplate, RedisTemplate, Kafka), ASP.NET Core (controller tokens, `[Authorize]`/`[AllowAnonymous]`, minimal APIs, Razor Pages, gRPC, EF Core, IDistributedCache); ORMs resolved to tables; ~50 SDKs including LLM APIs; compose, Kubernetes, Dockerfile, Terraform; weaknesses with CWE | Ruby, PHP, Kotlin, Rust; GraphQL schemas; declarative recognizer packs |
| Synthesis | One routing model for every framework (full paths, ordered controls by scope); one handler process per handler function; function-level attribution of every access; per-entry-point `reaches` and `call_chain`; exposure (public/internal) from deployment descriptors; ORM model schemas mapped to store data classes; request data classes propagated along call paths; stores with candidate engines when configuration selects one; declared links from deployment environment; boundaries without duplicates; weaknesses with severity, CWE and STRIDE and line-free identities; assets; threat agents by exposure; gaps and questions; human overrides | LLM enrichment |
| Validation | JSON Schema, structural and security lint including every reference field, `verify` (content-hash re-check of every evidence span), 34 tests, 23-sample evaluation with ground truth on 10 | Evidence re-verification at an arbitrary past commit |
| Rendering and export | Mermaid L0/L1/L2 with budgets and unique sanitised labels; sequence diagrams from ordered controls, call chain and reaches; STRIDE table with weaknesses first; traceability matrix on the least-controlled path; report; design delta; OTM 0.2.0 with threats and mitigations; SARIF 2.1.0 | Threagile, Threat Dragon, pytm, DOT, HTML report, PR comment posting |

## 4. Architecture

```mermaid
flowchart LR
    subgraph Input
        R[Repo snapshot] 
        P[PR: base + head]
    end
    subgraph Extract["Extract (deterministic)"]
        I[Ingest and index]
        D[Detectors / recognizers]
        C[Config and IaC readers]
    end
    subgraph Synthesize
        F[(Fact store)]
        S[Model synthesis]
        E[LLM enrichment, constrained]
        O[Override merge]
    end
    subgraph Validate
        V[Schema and DFD lint]
        X[Evidence verification]
    end
    subgraph Output
        IR[(IR JSON)]
        M[Mermaid / DOT / PlantUML]
        T[Threat Dragon / pytm / STRIDE table]
        Δ[IR diff and PR comment]
    end
    R --> I
    P --> I
    I --> D --> F
    I --> C --> F
    F --> S --> E --> O --> V --> X --> IR
    IR --> M
    IR --> T
    IR --> Δ
```

The pipeline is a sequence of pure functions over files. Each stage writes its output to the work directory so any stage can be re-run and inspected on its own:

```
.code2design/
  facts.jsonl          # raw detector output, one fact per line
  model.ir.json        # canonical IR
  report.md            # coverage, gaps, inferred items, lint results
  diagrams/            # rendered views
  exports/             # threat-model exports
```

---

## 5. Stage details

### 5.1 Ingest and index

* Accepts a local path, a git URL plus ref, or `owner/repo#pr`. PR mode resolves base and head SHAs and runs the rest of the pipeline on both.
* Detects languages and frameworks from manifests (`package.json`, `pyproject.toml`, `go.mod`, `pom.xml`, `Cargo.toml`, `*.csproj`) and from file extensions.
* Builds a syntax index with tree-sitter for every supported language, and a cross-reference index with SCIP (Sourcegraph Code Intelligence Protocol) when an indexer is available for the language. SCIP gives definition/reference resolution across files, which is what turns "this function calls `db.query`" into "this module writes the orders table".
* Records the exact commit, the tool version, and the recognizer versions in the IR `provenance` block.

### 5.2 Detectors (fact extraction)

A detector is a small, testable function: `(index, file) -> [Fact]`. Facts are flat records, never graphs:

```json
{"kind": "entry_point", "protocol": "http", "method": "POST", "path": "/orders",
 "symbol": "src/orders/routes.ts::createOrder", "evidence": {"path": "src/orders/routes.ts", "start": 42, "end": 58}, "detector": "express-routes@1.2"}
```

Fact kinds:

| Fact kind         | Produced by                                                                                     |
|-------------------|-------------------------------------------------------------------------------------------------|
| `entry_point`     | HTTP/gRPC/GraphQL route recognizers, message consumer recognizers, CLI command recognizers, scheduler recognizers. |
| `outbound_call`   | HTTP client recognizers (fetch, axios, requests, net/http), SDK recognizers (AWS, GCP, Stripe, Twilio, SendGrid), gRPC stubs. |
| `store_access`    | DB drivers and ORMs (pg, Prisma, SQLAlchemy, GORM, JDBC, Mongo), cache clients, queue producers, filesystem and object-storage writes. Includes `operation: read | write | delete` when determinable. |
| `call_edge`       | Call graph edges between symbols, from SCIP or tree-sitter plus heuristic resolution.          |
| `module`          | Package/module structure with a size metric.                                                   |
| `schema`          | Request/response/message/row types: TypeScript interfaces, Pydantic models, protobufs, OpenAPI, JSON Schema, ORM models. Field names and types are kept for data classification. |
| `control`         | Auth middleware registration, validation decorators, TLS settings, rate limiters, crypto calls, authorization checks (`@PreAuthorize`, `requireRole`). |
| `weakness`        | Negative findings a detector can prove: plaintext credentials in code or config, `http://` to a non-local host, TLS verification disabled, an entry point registered before any auth middleware, a secret read from env at import time. Modeled after Code2DFD's `plaintext_credentials`, `ssl` and `http_security` extractors. |
| `boundary_hint`   | Dockerfiles, compose services, Kubernetes manifests, Terraform resources (VPC, subnet, security group, IAM role), serverless configs, env-var reads of secrets. |
| `config_value`    | Resolved string constants for hosts, ports, bucket names, topic names, table names, when they are literal or trace to an env var name. |

Design rules for detectors:
* Each detector has a **coverage statement** and a **false-positive policy** in its docstring, and both are surfaced in the report.
* Detectors never call the LLM.
* Detectors are versioned; the version is part of the fact and the IR provenance, so output changes can be attributed.
* Unknown dynamic constructs produce an `unresolved` fact rather than nothing, so the gap is visible.

**Initial recognizer catalog (v1 target).**

| Language   | Entry points                                  | Outbound / stores                                             |
|------------|-----------------------------------------------|---------------------------------------------------------------|
| TypeScript | Express, Fastify, NestJS, Next.js API routes  | fetch, axios, pg, Prisma, TypeORM, ioredis, kafkajs, aws-sdk v3 |
| Python     | FastAPI, Flask, Django, Celery, Click         | requests, httpx, SQLAlchemy, Django ORM, psycopg, redis, boto3, pika |
| Go         | net/http, chi, gin, gRPC servers, cobra       | net/http client, database/sql, GORM, go-redis, sarama, aws-sdk-go |
| Java       | Spring MVC/WebFlux, JAX-RS, Kafka listeners   | RestTemplate, WebClient, JPA, JDBC, Lettuce, Kafka producers   |
| Config     | OpenAPI, protobuf, GraphQL SDL                | Dockerfile, compose, Kubernetes, Terraform, serverless.yml     |
| LLM APIs   | n/a                                           | OpenAI, Anthropic, Bedrock, Vertex SDK clients, recognized as external entities of kind `llm_api` so that PII reaching a model provider is an explicit exit point |

Two ways to add recognizers without touching the core, borrowed from Structurizr's component-finder strategies and Semgrep rule packs:
* **Declarative recognizers** in YAML: a tree-sitter query or a Semgrep pattern plus the fact it emits (`kind`, `technology`, `operation`, `protocol`). Teams can add their in-house HTTP client or ORM wrapper in a few lines.
* **Rule-pack import.** A detector runs a curated Semgrep (or CodeQL) rule pack whose sink and source definitions already cover the mainstream frameworks, and converts matches to facts. This covers most of the catalog above at low cost and is the Phase 2 path to breadth.

### 5.3 Model synthesis

Synthesis turns flat facts into the hierarchical IR. It is deterministic and does the following in order:

1. **Process tree.** Build the process hierarchy from module structure. Repo root is the L0 process. L1 processes are chosen by repo shape: one per service in a monorepo (detected via workspaces, compose services, or `cmd/*`), else one per top-level package. L2 processes are entry-point handlers and the internal modules they call, discovered by walking `call_edge` facts from each entry point with a bounded depth.
2. **Entity and store nodes.** `outbound_call` facts become external entities keyed by canonical host or SDK service. `store_access` facts become stores keyed by technology plus logical name. Multiple facts with the same identity tuple merge into one node with multiple evidence entries.
3. **Flows.** Flows are always recorded between the finest-level elements (L2 processes, entities, stores). Higher-level views roll flows up to the ancestor process at that level and merge duplicates, so one IR serves every level. For each entry point, the caller is an external entity named by the protocol and any auth control (`HTTP client (authenticated)`), unless a consumer is identified elsewhere in the repo. Each `store_access` reachable from a process becomes a flow in the direction of the operation (read: store to process; write: process to store; unknown: bidirectional and flagged). Each `outbound_call` becomes a flow to the external entity, with a response flow back if the call site uses the result.
4. **Security attributes.** Each flow gets `authentication` (none, credentials, session_id, token, client_certificate, two_factor, unknown) and `encryption` (tls, none, unknown), derived from the controls on its entry point, the protocol, and client configuration (for example `rejectUnauthorized: false` yields `encryption: none` plus a weakness). Each store gets `encryption_at_rest` (yes, no, unknown) from IaC when available. The values are modelled on Threagile's; `docs/standards.md` gives the mapping and what has no Threagile equivalent.
5. **Payloads.** Flows pick up a payload type from `schema` facts attached to the entry point, ORM model, or message type. Data classification is computed from field names using a rule list (`email`, `ssn`, `card_number`, `password`, `token`), then optionally refined by the LLM stage with a rationale.
6. **Boundaries.** Boundaries are built from `boundary_hint` facts: each container/service is a boundary; each IaM role or network segment from IaC is a boundary; the public ingress is the outermost. Entities are placed outside all boundaries unless IaC places them inside (an RDS instance inside the VPC). A flow that crosses a boundary gets `crosses_boundary: [ids]`.
7. **Assets and threat agents.** Assets are derived from schema fields with sensitive data classes (grouped by class), the stores that hold them, and secrets read from config. Default threat agents are derived one per way in: an anonymous caller at each public entry point, an authenticated caller where an `authn` control exists, an insider per trust boundary, and a potentially hostile responder per external dependency. Both carry `origin: inferred` until the team declares or edits them in overrides.
8. **Controls and weaknesses.** `weakness` facts become entries in the `weaknesses` collection, attached to the element or flow they concern. `control` facts attach to the entry points or flows they guard, resolved through middleware registration order.

**LLM enrichment (constrained).** Runs after synthesis with the IR and relevant source excerpts as input, and returns a list of *proposals* in a fixed JSON format:

```json
{"op": "set_description", "target": "proc_7f3a", "value": "Validates and persists new orders", "refs": ["fact_12", "fact_19"]}
{"op": "set_data_class", "target": "flow_91c0", "value": "pii", "confidence": 0.8, "rationale": "payload contains customer email and address", "refs": ["fact_44"]}
{"op": "group", "targets": ["proc_1", "proc_2"], "name": "Payment processing", "confidence": 0.6, "refs": ["fact_3"]}
```

Allowed ops are only: `set_description`, `set_display_name` (when the identifier is uninformative), `set_data_class`, `set_purpose`, `group`. Proposals that reference unknown facts, target unknown nodes, or use any other op are rejected and kept in an `unverified` list in the report (StrideGPT's pattern), so reviewers can see what the model wanted to add without it ever entering the IR. Accepted proposals are applied with `origin: inferred`. Prompts and model are pinned and recorded in provenance. The stage is optional (`--no-llm`), and the tool is fully functional without it.

**Override merge.** A checked-in `.code2design/overrides.yaml` lets a team correct and extend the model durably:

```yaml
rename:
  - target: "api.stripe.com"            # an element name, an ID such as ext:k3jd9s0a1m, or "METHOD /path"
    to: "Stripe Payments API"
    author: "a.person@example.com"
add_boundary:
  - name: "PCI zone"
    kind: network_segment
    contains: ["POST /payments handler", "Postgres: payments"]
    author: "a.person@example.com"
suppress:
  - target: "telemetry.example.com"
    reason: "test double, not a production dependency"
    author: "a.person@example.com"
    expires: 2027-06-30
set_attribute:
  - target: "flow:p4k2m7xq3a"           # flows have no name; use the ID from model.ir.json
    encryption: tls
    authentication: credentials
    author: "a.person@example.com"
set_data_class:
  - target: "Postgres: orders"
    value: pii
    author: "a.person@example.com"
mark_infrastructure:
  - target: "GET /api/health"
    author: "a.person@example.com"
```

The other operations are `add_asset`, `add_threat_agent`, `add_control`, `mark_out_of_scope` and `assess` (see the docstring of `code2design/overrides.py`). `id` and `from` are accepted as aliases of `target`. A name that matches several elements is ambiguous and is not applied; the gap lists the IDs to use.

Overrides are applied last and carry `origin: declared`. Values are checked against the IR's vocabularies before they are written: a value outside them is skipped with an `unresolved` gap, unquoted YAML `yes`/`no` for `encryption_at_rest` is read as the string, and a single string where a list is expected is a one-element list. Problems with the file itself (unreadable, not YAML, an unknown or misspelled operation, an operation that is not a list, an entry without its required keys) are `override_invalid` gaps, which lint reports as errors, so the run fails rather than silently ignoring them. After applying, the passes synthesis derives are re-run for what changed (unauthenticated-entry-point weaknesses, inbound flow authentication, the inferred authenticated caller, open questions). Every entry names an `author`; an optional `expires` date turns the entry into a warning after that date. An override for an ID that no longer exists is a warning in the report. Both are how stale human assertions are caught (vibeX's "asserted" claims with expiry).

### 5.4 Validation

Two layers, both blocking:

**Schema validation** against `schema/dfd-ir.schema.json`, run by `lint` (and so by `analyze`, `export` and `diff`) with a dependency-free validator. Element definitions are closed (`unevaluatedProperties: false`), every ID reference names the collection it must point into, and a weakness kind fixes its CWE and severity. A violation is a lint error with its JSON path; `export` and `diff` refuse such a model.

**DFD lint** (classic structural rules plus security rules):

| Rule                           | Severity | Rationale                                                   |
|--------------------------------|----------|-------------------------------------------------------------|
| Element has no evidence        | error    | Accuracy guarantee.                                         |
| Flow endpoint missing          | error    | Graph integrity.                                            |
| Store to store direct flow     | error    | DFD rule; a process must mediate.                           |
| Entity to entity direct flow   | error    | Same.                                                       |
| Flow with `authentication: unknown` or `encryption: unknown` crossing a boundary | warning | Listed as a question for the team in the report. |
| Process with inputs but no outputs (or vice versa) | warning | "Black hole" / "miracle" processes usually indicate a missing detector. |
| Flow crosses boundary with no control | warning | Highlighted for threat modeling.                      |
| Flow carries `pii`/`secret` over `http` (not `https`) | warning | Security hygiene.                           |
| Diagram exceeds node budget    | info     | Triggers automatic collapsing.                              |
| Override targets missing ID    | warning  | Stale annotations.                                          |
| Asset reachable by an agent with no effective control (`asset-without-control`) | warning | One per agent group and asset with a MISSING matrix row the team has not assessed. |
| Threat agent with `origin: inferred` older than N releases | info | Derived agents should be reviewed and declared. |

**Evidence verification** re-opens every evidence span at the recorded commit, checks that the referenced symbol still exists there, and compares the span's `content_hash`; a mismatch is reported as "evidence changed" even when the lines still resolve. Lint errors veto the run before any quality score is computed (the veto-then-rubric ordering from drawing-agent).

### 5.5 Rendering and exports

All renderers take the IR and a view selector. Views:

* `l0`, `l1`, `l2:<process-id>`
* `flow:<entry-point-id>` (control flow as a sequence diagram)
* `store:<store-id>` (neighborhood)
* `boundary:<boundary-id>`

Formats:

| Format            | Use                                                                 |
|-------------------|---------------------------------------------------------------------|
| Mermaid           | Renders natively in GitHub, GitLab, and most wikis. Default for PR comments. |
| Graphviz DOT (planned) | Higher-quality layout for large views; SVG/PNG output.              |
| PlantUML (planned) | Teams already standardised on it.                                   |
| Structurizr DSL (planned) | For teams that keep C4 models; L0/L1 map onto Context and Container. |
| Open Threat Model (OTM) | IriusRisk's open interchange format (CC-BY-SA, schema 0.2.0). Boundaries map to trust zones, elements to components with a single parent, flows to dataflows, schemas to assets, evidence to `code` representations with `file` and `line`. Consumed by IriusRisk and StartLeft tooling. |
| Threagile YAML (planned) | Technical assets, communication links (protocol, authentication, authorization, data assets sent/received), data assets and trust boundaries, so Threagile's rule set runs unchanged. |
| OWASP Threat Dragon JSON (planned) | Direct import into Threat Dragon for threat enumeration.      |
| pytm Python (planned) | OWASP pytm script, so its rule engine can run on the model. `order`, `isResponse` and `sourceFiles` are populated from `call_chain`, `direction` and evidence. |
| STRIDE table (Markdown/CSV) | One row per element with applicable STRIDE categories, data classes handled, boundary crossings, and existing controls. |
| Traceability matrix (Markdown, JSON, CSV) | Black Duck's matrix: one row per (threat agent, asset) pair with the attack surface, the flow-directed path crossing the fewest blocking controls, control status (MISSING, WEAK, UNVERIFIED, PRESENT, INSIDE HOLDER), weaknesses on the path, a stable `row_id` and a `path_fingerprint`. The CSV has Black Duck's core and optional columns, leaving attack, impact and likelihood blank for the team. See `trace.py` and `threat-modeling-alignment.md`. |
| Threat-model diagram (Mermaid) | `diagrams/threat-model.mmd`: the L1 component view overlaid with threat-agent groups, asset badges, blocking controls and missing-control paths. |
| SARIF 2.1.0 | Weaknesses with CWE, severity and location, for code scanning. |
| HTML report (planned) | Self-contained page with all views, legend, coverage, and the inferred-items list. |

Rendering rules: nodes sorted by ID within each subgraph; edge labels `protocol: payload [data-class]`; inferred elements dashed; boundaries as nested subgraphs; a legend block in every diagram.

### 5.6 PR mode and design diff

In PR mode the tool runs on base and head and diffs the two IRs by stable ID. The base IR is cached by commit, and head is computed incrementally: files outside the PR's change set reuse their cached facts, so a PR run costs roughly the size of the change rather than the size of the repository (CodeBoarding's incremental mode). The diff is itself a schema'd document and is rendered as a PR comment:

```
## Design delta for #482 (3 files changed in scope)

### New
+ External entity: Twilio Messaging API  (src/notify/sms.ts:14)
+ Flow: Order service -> Twilio Messaging API  https: SmsRequest [pii: phone]   crosses: ingress egress boundary, no control attached

### Removed
- Control: rate limiter on POST /orders  (was src/orders/routes.ts:31)

### Changed
~ Flow: Order service -> Postgres: orders  now also writes `customer_phone` (schema change)

### Unchanged: 14 elements, 22 flows.
[L1 diagram with changes highlighted]
```

Severity hints in the delta are rule-based (new boundary crossing without control, removed control, new store, new external entity, new weakness, new PII in a payload, and new *exit points*: flows to an external entity carrying `pii`, `financial`, `credential` or `secret`, with LLM API clients called out separately) and are listed before cosmetic changes. The delta is what makes the tool useful in review: a reviewer sees architectural change, not a diagram to re-read.

Scope handling: the diff is computed on the whole IR, but the comment lists only elements whose evidence intersects the PR's changed files, plus any element whose flows changed. The full diff is attached as a file.

---

## 6. IR specification

The normative definition is `schema/dfd-ir.schema.json`. Summary:

```
Model (IR 0.2)
  provenance   { tool_version, commit, generated_from, detectors[], scope, input_hashes, overrides_file? }
  processes[]  { id, identity, name, code_name?, level 0|1|2, parent?, module, origin, confidence?, rationale?, evidence[] }
  entities[]   { id, identity, name, kind: human|system|llm_api, host?, sdk_service?, origin, evidence[] }
  stores[]     { id, identity, name, technology, logical_name?, candidate_engines?, data_classes[], encryption_at_rest, origin, evidence[] }
  boundaries[] { id, identity, name, kind, contains[], origin, evidence[] }
  flows[]      { id, identity, source, target, protocol, direction, authentication, encryption, purpose?,
                 payload?: {schema_ref?, name, data_classes[]}, crosses_boundary[], controls[], origin, confidence?, evidence[] }
  entry_points[] { id, identity, process, protocol, method, path, exposure: public|internal|unknown, infrastructure?,
                   controls[] (execution order), call_chain[], reaches[], reach_gaps[]?, evidence[] }
               reach_gaps[] { kind: handler_not_found|unfollowed_call|unrecognised_access|unnamed_table|unclear_call|reaches_nothing,
                              path, line, call?, reason }: where the tool could not follow the entry point's path to the end
               path_gap?: why the path may lack a prefix (a prefix set from a value the tool could not resolve)
  controls[]   { id, identity, kind, name, scope: route|router|service|handler, conditional?, applies_to[], evidence[] }
  weaknesses[] { id, identity, kind, name, severity, cwe, stride[], applies_to[], evidence[] }
  schemas[]    { id, identity, name, fields[]: {name, type, data_class}, evidence[] }
  assets[]     { id, identity, name, kind, data_classes[], held_by[], processed_by[], origin, evidence[] }
  threat_agents[] { id, identity, name, access, location?, entry[], passes_controls[], goals[], origin, confidence?, evidence[] }
  gaps[]       { kind: unresolved|unsupported_file|no_boundary_info|override_target_missing|unknown_attribute|unrecognised_route, path?, line?, detail }
```

Enumerations (closed, extensible only by a schema change; the schema's lists are tested against `code2design/model.py` and `code2design/overrides.py`):

* `protocol`: `http`, `https`, `grpc`, `graphql`, `websocket`, `amqp`, `kafka`, `sqs`, `pubsub`, `sql`, `redis`, `mongo`, `file`, `s3`, `smtp`, `cli`, `in_process`, `unknown`
* `technology` (stores): `postgres`, `mysql`, `sqlite`, `mssql`, `sql` (engine chosen by configuration), `mongodb`, `dynamodb`, `redis`, `memcached`, `elasticsearch`, `kafka`, `rabbitmq`, `sqs`, `s3`, `gcs`, `filesystem`, `unknown`
* `data_class`: `public`, `internal`, `pii`, `financial`, `health`, `credential`, `secret`, `unknown`
* `control.kind`: `authn`, `authz` (the two blocking kinds), `input_validation`, `rate_limit`, `tls`, `encryption_at_rest`, `signing`, `audit_log`, `csrf`, `cors`, `security_headers`
* `weakness.kind` (with CWE): `plaintext_credentials` (798), `tls_verification_disabled` (295), `unencrypted_transport` (319), `permissive_cors` (942), `csrf_disabled` (352), `public_data_store` (668), `unencrypted_data_store` (312), `debug_mode_enabled` (489), `unauthenticated_entry_point` (306)
* `flow.authentication`: `none`, `credentials`, `session_id`, `token`, `client_certificate`, `two_factor`, `unknown` (modelled on Threagile; see the mapping in `standards.md`)
* `flow.encryption`: `tls`, `none`, `unknown`; `store.encryption_at_rest`: `yes`, `no`, `unknown`
* `boundary.kind`: `internet`, `network_segment`, `host`, `container`, `process`, `iam_role`, `auth_context`, `repository`
* `origin`: `observed`, `inferred`, `declared`

ID format: `<kind>:<base32(sha256(identity tuple))[:10]>`, for example `proc:k3jd9s0a1m`. The identity tuple is also stored in the clear in `identity` so IDs can be debugged. Identity tuples never contain line numbers or absolute paths, so IDs survive reformatting, code moves within a file and a different checkout directory (tested).

---

## 7. Human-in-the-loop

The tool is designed so that corrections are cheap and durable:

* The HTML report lists every inferred element with its rationale and a one-click "accept as declared" or "suppress" action that writes to `overrides.yaml`.
* The gaps list tells reviewers which files produced nothing, so they can decide whether a recognizer is missing or the file is irrelevant.
* Overrides are reviewed in the same PR as the code change, so the design annotations stay next to the code and go through the same review.

---

## 8. Threat modeling integration

The model already contains what STRIDE-per-element needs. The exporter adds:

* **Element applicability table.** External entity: S, R. Process: S, T, R, I, D, E. Data store: T, R, I, D. Data flow: T, I, D. Standard STRIDE mapping.
* **Priority hints.** Exit points first (flows to an external entity carrying `pii`, `financial`, `credential` or `secret`; LLM API clients called out), then weaknesses, then flows that cross a boundary without a control or with unknown authentication or encryption, stores holding sensitive classes, and entry points without `authn`.
* **Control-path traceability matrix.** For every threat agent and asset, the flow-directed path from the agent's entry to the asset's holder, the controls on it and Black Duck's control status (missing or weak), worst first. Team judgements are recorded with `assess` and go stale when the path changes; see `threat-modeling-alignment.md`.
* **Data asset view.** For each data class, where it is processed and where it is stored (Threagile's `data_assets_processed` and `data_assets_stored`), so a reviewer can answer "where does PII live" without reading the diagram.
* **Threat Dragon export (planned)** preserves IDs in `properties.code2design_id` so re-exports update rather than duplicate.
* **pytm export (planned)** emits `Boundary`, `Actor`, `Server`, `Datastore`, `Dataflow` objects with `protocol`, `data`, `isEncrypted`, `authenticatesSource` populated from controls, so pytm's built-in threat library can run unchanged.

Threat modeling needs the model to stay current, which is why PR mode and stable IDs matter more than any single diagram.

---

## 9. Delivery

**CLI**

```
code2design analyze <path|url> [--ref <sha>] [--out .code2design] [--no-llm] [--level l0|l1|l2]
code2design render <ir.json> --view l1 --format mermaid
code2design diff <base.ir.json> <head.ir.json> --format markdown
code2design export <ir.json> --format otm|sarif          # threat-dragon and pytm are planned
code2design lint <ir.json>
code2design verify <ir.json> --repo <path>
```

**MCP server and assistant skill.** `code2design serve --mcp` exposes `analyze`, `query` (elements, flows, neighborhoods by ID or name) and `diff` so coding assistants can ask "what does this handler talk to" and get evidence-backed answers; a thin Claude Code skill wraps the same commands. This is how the most-adopted tools in this space are used today.

**GitHub Action** runs `analyze` on base and head, posts the design delta as a sticky PR comment, uploads the HTML report as an artifact, and can fail the check on configurable lint severities (for example, "new boundary crossing without control" blocks until an override with a reason is added).

**Configuration** (`.code2design/config.yaml`): node budget, LLM on/off and model, recognizers to enable, data-class rules, paths to ignore, severity gates.

---

## 10. Evaluation and testing

| What is measured             | How                                                                                         | Target for v1 |
|------------------------------|---------------------------------------------------------------------------------------------|---------------|
| Node precision / recall      | Against ground-truth IRs: microSecEnD's 17 hand-made, security-annotated Java microservice DFDs (TUHH, MSR 2023) plus hand-made IRs for 8 TypeScript/Python/Go repos. Matched by identity tuple. | P ≥ 0.9, R ≥ 0.8 for entities and stores; R ≥ 0.7 for L2 processes |
| Flow precision / recall (headline) | Same benchmark, edge-level F1. Reported twice: with and without the LLM stage, as an ablation. | F1 ≥ 0.8 |
| Security attribute accuracy  | `authentication`, `encryption`, controls and weaknesses against microSecEnD's annotations. `unknown` counts as neither hit nor miss but is reported as a coverage figure. | P ≥ 0.9 on non-unknown values |
| Clarity rubric               | Automated score per diagram: node budget respected, every boundary labeled, no edge without protocol and payload, no name collisions, legend present. | 100% on benchmark |
| Determinism                  | Run twice per benchmark repo, compare bytes.                                               | 100% |
| Stability under no-op change | Apply whitespace/comment-only commits; IR diff must be empty.                              | 100% |
| Stability under file move    | Move a module; only `evidence.path` changes.                                                | 100% |
| Clarity                      | Reviewer study: 5 engineers unfamiliar with a benchmark repo answer 10 architecture questions from the L1 diagram alone. | ≥ 80% correct |
| Inferred-item acceptance     | Share of LLM proposals accepted by reviewers in the HTML report.                            | tracked, not gated |
| Runtime                      | Mid-size repo (200k LoC) without LLM.                                                       | < 2 minutes |

Testing layers: unit tests per detector with fixture files; golden IR tests per benchmark repo; lint rule tests; renderer snapshot tests; an end-to-end PR-mode test on a repo with a scripted sequence of commits.

---

## 11. Technology choices

| Concern              | Choice                                       | Why                                                                 |
|----------------------|----------------------------------------------|---------------------------------------------------------------------|
| Implementation       | Python 3.12, typed, `pydantic` models mirroring the schema | Fast to iterate on detectors; strong ecosystem for parsing and LLM clients. |
| Parsing              | tree-sitter with language grammars            | One API for all languages, fast, tolerant of broken code in PRs.    |
| Cross-references     | SCIP indexes (scip-typescript, scip-python, scip-go, scip-java) when available; tree-sitter heuristics as fallback | Precise symbol resolution across files without a full build in most cases. |
| Optional deep analysis | CodeQL or Semgrep rule packs as additional fact sources | Reuse existing sink/source definitions for stores and outbound calls. |
| LLM                  | Claude via the Anthropic SDK, structured JSON output, temperature 0, pinned model ID | Constrained proposals need reliable structured output.               |
| Rendering            | Mermaid (text), Graphviz (SVG)               | Text diffs for PRs; quality layout for reports.                      |
| Threat model formats | Threat Dragon JSON v2, pytm                  | Open formats with active communities.                               |
| Packaging            | `pipx`-installable CLI, Docker image, GitHub Action | Zero-setup in CI.                                                   |

---

## 12. Roadmap

**Phase 1 (MVP, ~6 weeks).** TypeScript/Express and Python/FastAPI recognizers; stores: Postgres drivers, Redis, S3; outbound: fetch/axios/requests/httpx. IR, lint, Mermaid L0/L1, STRIDE table. Benchmark with 6 repos. No LLM.

**Phase 2.** L2 and control-flow views; boundaries from Dockerfile/compose/Kubernetes; overrides with author and expiry; PR mode with cached base IR, design delta and GitHub Action; HTML report with unknowns and unverified proposals; Semgrep rule-pack fact source; OTM and Threat Dragon exports.

**Phase 3.** Go and Java recognizers (Java validated on microSecEnD); Terraform boundaries with reference-derived flows (StartLeft-style mappings); LLM enrichment with proposal validation; declarative YAML recognizers; pytm, Threagile and Structurizr exports; MCP server; evaluation study on clarity.

**Phase 4.** Optional runtime evidence (OpenTelemetry traces, AppMap recordings) to confirm or add flows; CodeQL or Joern taint queries from schema fields to outbound call sites for field-level payload accuracy; monorepo cross-service flows resolved through service discovery config; compliance mode that diffs a declared model (overrides or an imported OTM file) against the extracted one.

---

## 13. Risks and open questions

* **Dynamic code.** Dynamically registered routes, reflection, and dependency injection containers defeat static recognizers. Mitigation: `unresolved` facts, visible gaps, overrides, and later runtime evidence.
* **Monorepo scale.** Cross-service flows require resolving service names from config (compose service names, Kubernetes services, env vars). This is config-driven in Phase 4; until then cross-service calls appear as external entities, which is accurate but less helpful.
* **Over-collapsing.** Node budgets can hide important detail. Mitigation: focus views and a per-view budget override.
* **LLM drift.** A new model version could change labels across the whole repo in one run. Mitigation: pinned model, cache by input hash, labels only (never structure), and the diff shows label-only changes as cosmetic.
* **Ground truth cost.** Hand-made DFDs for 20 repos are expensive. Start with 6 and grow with real user corrections from `overrides.yaml`.
* **Prior art says the hard part is not the first diagram but keeping it true.** Every tool surveyed in `research.md` that is used in anger (Apiiro, AppMap, CodeBoarding, vibeX) converged on continuous regeneration and drift detection. The first full model still needs a human read; from then on the tool guards it.
* **Open question:** should L1 processes in a single-service repo be packages or bounded contexts? Packages are deterministic; bounded contexts are clearer. Proposal: packages by default, with an override to group them, and use that override data to inform a later heuristic.

---

## Appendix A: Worked example

See `examples/orders-service/` for the inputs and outputs. The service has one HTTP entry point, a Postgres table, a Redis cache, and an outbound call to Stripe. The example shows:

1. the source excerpts with line numbers,
2. the facts the detectors emit,
3. the synthesized IR,
4. the rendered L1 DFD in Mermaid,
5. the control-flow view for `POST /orders`,
6. the STRIDE table export.
