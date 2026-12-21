# code2design report: microservices-demo

Commit `c7cb6d5bfd6e`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 22 source files, 41 deployment descriptors and 10 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 61 processes, 3 data stores, 8 external entities, 15 trust boundaries, 70 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 7 threat-agent groups, 1 assets, 22 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `microservices-demo` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 22 | src/adservice/src/main/java/hipstershop/AdService.java, src/adservice/src/main/java/hipstershop/AdServiceClient.java, src/cartservice/src/Program.cs, src/cartservice/src/Startup.cs ... |
| Deployment descriptors (deployment view) | 41 | .github/release-cluster/frontend-service.yaml, kubernetes-manifests/adservice.yaml, kubernetes-manifests/cartservice.yaml, kubernetes-manifests/checkoutservice.yaml ... |
| Dependency manifests | 10 | src/checkoutservice/go.mod, src/currencyservice/package.json, src/emailservice/requirements.txt, src/frontend/go.mod ... |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 19 | kustomize/components/shopping-assistant/scripts/generate_sql_from_products.py, src/cartservice/src/cartstore/ICartStore.cs, src/cartservice/src/services/CartService.cs, src/cartservice/src/services/HealthCheckService.cs ... |

## Coverage

| Language | Files parsed |
|---|---|
| c_sharp | 9 |
| go | 29 |
| java | 2 |
| javascript | 6 |
| python | 13 |
| (test files, not modelled) | 18 |

Detectors: config@0.5, csharp@0.5, go@0.5, java@0.5, js@0.5, py@0.5, synth@0.15.0

Facts: app 5, boundary_hint 52, call_edge 1, config_value 1, declared_link 18, dependencies 10, entry_point 34, listener 11, module 6, outbound_call 48, router 3, schema 2, service_host 39, store_access 23, weakness 7

## Model

| Collection | Count |
|---|---|
| processes | 61 |
| entities | 8 |
| stores | 3 |
| boundaries | 15 |
| flows | 70 |
| entry_points | 34 |
| controls | 0 |
| weaknesses | 18 |
| schemas | 1 |
| assets | 1 |
| threat_agents | 17 |
| gaps | 12 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **grpc**: 9 entry points, 9 without a detected authentication control (0 of them published outside the deployment); 10 infrastructure entry points (health, preflight, docs) not counted
- **http**: 13 entry points, 13 without a detected authentication control (11 of them published outside the deployment); 2 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: src/adservice/src/main/java/hipstershop/AdService.java port port, src/cartservice/src/Program.cs port ?, src/cartservice/src/Startup.cs port ?, src/checkoutservice/main.go port fmt.Sprintf(":%s", port, src/emailservice/email_server.py port '[::]:'+port, src/frontend/main.go port addr+":"+srvPort, src/frontend/main.go port profiler.Config{, src/productcatalogservice/server.go port fmt.Sprintf(":%s", port, src/recommendationservice/recommendation_server.py port '[::]:'+port, src/shippingservice/main.go port port, src/shoppingassistantservice/shoppingassistantservice.py port 8080
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 390 declared in src/checkoutservice/go.mod, src/currencyservice/package.json, src/emailservice/requirements.txt, src/frontend/go.mod, src/loadgenerator/requirements.txt, src/paymentservice/package.json, src/productcatalogservice/go.mod, src/recommendationservice/requirements.txt, src/shippingservice/go.mod, src/shoppingassistantservice/requirements.txt; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 2 high, 5 medium, 11 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| cloud.google.com/go | - | go | src/checkoutservice/go.mod | - |
| cloud.google.com/go/auth | - | go | src/checkoutservice/go.mod | - |
| cloud.google.com/go/auth/oauth2adapt | - | go | src/checkoutservice/go.mod | - |
| cloud.google.com/go/compute/metadata | - | go | src/checkoutservice/go.mod | - |
| cloud.google.com/go/profiler | - | go | src/checkoutservice/go.mod | external service client (Google Cloud Profiler) |
| github.com/cenkalti/backoff/v5 | - | go | src/checkoutservice/go.mod | - |
| github.com/cespare/xxhash/v2 | - | go | src/checkoutservice/go.mod | - |
| github.com/felixge/httpsnoop | - | go | src/checkoutservice/go.mod | - |
| github.com/go-logr/logr | - | go | src/checkoutservice/go.mod | - |
| github.com/go-logr/stdr | - | go | src/checkoutservice/go.mod | - |
| github.com/google/pprof | - | go | src/checkoutservice/go.mod | - |
| github.com/google/s2a-go | - | go | src/checkoutservice/go.mod | - |
| github.com/google/uuid | - | go | src/checkoutservice/go.mod | - |
| github.com/googleapis/enterprise-certificate-proxy | - | go | src/checkoutservice/go.mod | - |
| github.com/googleapis/gax-go/v2 | - | go | src/checkoutservice/go.mod | - |
| github.com/grpc-ecosystem/grpc-gateway/v2 | - | go | src/checkoutservice/go.mod | - |
| github.com/pkg/errors | - | go | src/checkoutservice/go.mod | - |
| github.com/sirupsen/logrus | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/auto/sdk | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/otel | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/otel/exporters/otlp/otlptrace | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc | - | go | src/checkoutservice/go.mod | external service client (OTLP collector) |
| go.opentelemetry.io/otel/metric | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/otel/sdk | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/otel/trace | - | go | src/checkoutservice/go.mod | - |
| go.opentelemetry.io/proto/otlp | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/crypto | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/net | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/oauth2 | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/sync | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/sys | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/text | - | go | src/checkoutservice/go.mod | - |
| golang.org/x/time | - | go | src/checkoutservice/go.mod | - |
| google.golang.org/api | - | go | src/checkoutservice/go.mod | - |
| google.golang.org/genproto | - | go | src/checkoutservice/go.mod | - |
| google.golang.org/genproto/googleapis/api | - | go | src/checkoutservice/go.mod | - |
| google.golang.org/genproto/googleapis/rpc | - | go | src/checkoutservice/go.mod | - |
| google.golang.org/grpc | - | go | src/checkoutservice/go.mod | - |
| google.golang.org/protobuf | - | go | src/checkoutservice/go.mod | - |
| @google-cloud/profiler | 8.0.1 | npm | src/currencyservice/package.json | - |
| @google-cloud/trace-agent | 8.0.0 | npm | src/currencyservice/package.json | - |
| @grpc/grpc-js | 1.14.4 | npm | src/currencyservice/package.json | - |
| @grpc/proto-loader | 0.8.1 | npm | src/currencyservice/package.json | - |
| @opentelemetry/api | 1.9.1 | npm | src/currencyservice/package.json | - |
| @opentelemetry/exporter-otlp-grpc | 0.26.0 | npm | src/currencyservice/package.json | - |
| @opentelemetry/instrumentation-grpc | 0.222.0 | npm | src/currencyservice/package.json | - |
| @opentelemetry/resources | 2.11.0 | npm | src/currencyservice/package.json | - |
| @opentelemetry/sdk-node | 0.222.0 | npm | src/currencyservice/package.json | - |
| @opentelemetry/sdk-trace-base | 2.11.0 | npm | src/currencyservice/package.json | - |
| @opentelemetry/semantic-conventions | 1.43.0 | npm | src/currencyservice/package.json | - |
| async | 3.2.6 | npm | src/currencyservice/package.json | - |
| google-protobuf | 4.0.2 | npm | src/currencyservice/package.json | - |
| pino | 10.3.1 | npm | src/currencyservice/package.json | - |
| xml2js | 0.6.2 | npm | src/currencyservice/package.json | - |
| cachetools==5.3.2 | - | pypi | src/emailservice/requirements.txt | - |
| certifi==2024.7.4 | - | pypi | src/emailservice/requirements.txt | - |
| charset-normalizer==3.3.2 | - | pypi | src/emailservice/requirements.txt | - |
| google-api-core[grpc]==2.28.1 | - | pypi | src/emailservice/requirements.txt | - |
| google-auth==2.23.4 | - | pypi | src/emailservice/requirements.txt | - |
| google-cloud-trace==1.17.0 | - | pypi | src/emailservice/requirements.txt | - |
| googleapis-common-protos==1.72.0 | - | pypi | src/emailservice/requirements.txt | - |
| grpcio-health-checking==1.76.0 | - | pypi | src/emailservice/requirements.txt | - |
| grpcio-status==1.76.0 | - | pypi | src/emailservice/requirements.txt | - |
| grpcio==1.76.0 | - | pypi | src/emailservice/requirements.txt | - |
| idna==3.7 | - | pypi | src/emailservice/requirements.txt | - |
| importlib-metadata==6.8.0 | - | pypi | src/emailservice/requirements.txt | - |
| jinja2==3.1.6 | - | pypi | src/emailservice/requirements.txt | - |
| markupsafe==2.1.3 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-api==1.39.1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-distro==0.60b1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-exporter-otlp-proto-common==1.39.1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-exporter-otlp-proto-grpc==1.39.1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-instrumentation-grpc==0.60b1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-instrumentation==0.60b1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-proto==1.39.1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-sdk==1.39.1 | - | pypi | src/emailservice/requirements.txt | - |
| opentelemetry-semantic-conventions==0.60b1 | - | pypi | src/emailservice/requirements.txt | - |
| packaging==25.0 | - | pypi | src/emailservice/requirements.txt | - |
| proto-plus==1.27.0 | - | pypi | src/emailservice/requirements.txt | - |
| protobuf==6.33.5 | - | pypi | src/emailservice/requirements.txt | - |
| pyasn1-modules==0.3.0 | - | pypi | src/emailservice/requirements.txt | - |
| pyasn1==0.5.0 | - | pypi | src/emailservice/requirements.txt | - |
| python-json-logger==4.0.0 | - | pypi | src/emailservice/requirements.txt | - |
| requests==2.32.5 | - | pypi | src/emailservice/requirements.txt | - |
| rsa==4.9 | - | pypi | src/emailservice/requirements.txt | - |
| typing-extensions==4.15.0 | - | pypi | src/emailservice/requirements.txt | - |
| urllib3==2.6.3 | - | pypi | src/emailservice/requirements.txt | - |
| wrapt==1.16.0 | - | pypi | src/emailservice/requirements.txt | - |
| zipp==3.19.1 | - | pypi | src/emailservice/requirements.txt | - |
| cloud.google.com/go | - | go | src/frontend/go.mod | - |
| cloud.google.com/go/auth | - | go | src/frontend/go.mod | - |
| cloud.google.com/go/auth/oauth2adapt | - | go | src/frontend/go.mod | - |
| cloud.google.com/go/compute/metadata | - | go | src/frontend/go.mod | - |
| cloud.google.com/go/profiler | - | go | src/frontend/go.mod | external service client (Google Cloud Profiler) |
| github.com/cenkalti/backoff/v5 | - | go | src/frontend/go.mod | - |
| github.com/cespare/xxhash/v2 | - | go | src/frontend/go.mod | - |
| github.com/felixge/httpsnoop | - | go | src/frontend/go.mod | - |
| github.com/gabriel-vasile/mimetype | - | go | src/frontend/go.mod | - |
| github.com/go-logr/logr | - | go | src/frontend/go.mod | - |
| github.com/go-logr/stdr | - | go | src/frontend/go.mod | - |
| github.com/go-playground/locales | - | go | src/frontend/go.mod | - |
| github.com/go-playground/universal-translator | - | go | src/frontend/go.mod | - |
| github.com/go-playground/validator/v10 | - | go | src/frontend/go.mod | - |
| github.com/google/pprof | - | go | src/frontend/go.mod | - |
| github.com/google/s2a-go | - | go | src/frontend/go.mod | - |
| github.com/google/uuid | - | go | src/frontend/go.mod | - |
| github.com/googleapis/enterprise-certificate-proxy | - | go | src/frontend/go.mod | - |
| github.com/googleapis/gax-go/v2 | - | go | src/frontend/go.mod | - |
| github.com/gorilla/mux | - | go | src/frontend/go.mod | - |
| github.com/grpc-ecosystem/grpc-gateway/v2 | - | go | src/frontend/go.mod | - |
| github.com/leodido/go-urn | - | go | src/frontend/go.mod | - |
| github.com/pkg/errors | - | go | src/frontend/go.mod | - |
| github.com/sirupsen/logrus | - | go | src/frontend/go.mod | - |
| go.opentelemetry.io/auto/sdk | - | go | src/frontend/go.mod | - |
| go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc | - | go | src/frontend/go.mod | - |
| go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp | - | go | src/frontend/go.mod | - |
| go.opentelemetry.io/otel | - | go | src/frontend/go.mod | - |
| go.opentelemetry.io/otel/exporters/otlp/otlptrace | - | go | src/frontend/go.mod | - |
| ... 270 more | | | | |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET / | internal | none | - (may be incomplete, see below) |
| grpc CurrencyService | internal | none | - (may be incomplete, see below) |
| GET / (path may lack a prefix) | public | none | - |
| grpc RecommendationService | internal | none | - |
| grpc Health (infrastructure) | internal | none | - |
| grpc ShippingService | internal | none | - (may be incomplete, see below) |
| grpc ProductCatalogService | internal | none | Postgres (may be incomplete, see below) |
| POST /cart (path may lack a prefix) | public | none | - |
| grpc Health (infrastructure) | internal | none | - |
| grpc ServerReflection (infrastructure) (provided by grpc reflection) | internal | none | - |
| grpc EmailService | internal | none | - (may be incomplete, see below) |
| ANY /_healthz (path may lack a prefix) (infrastructure) | public | none | - |
| GET /cart (path may lack a prefix) | public | none | - |
| POST / | internal | none | Google Gemini API, Postgres (may be incomplete, see below) |
| POST /setCurrency (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| GET /assistant (path may lack a prefix) | public | none | - |
| POST /cart/empty (path may lack a prefix) | public | none | - |
| GET /product/{id} (path may lack a prefix) | public | none | Service at $PACKAGING_SERVICE_URL |
| grpc Health (infrastructure) | internal | none | - |
| grpc Health (infrastructure) | internal | none | - |
| grpc PaymentService | internal | none | - (may be incomplete, see below) |
| grpc Health (infrastructure) | internal | none | - |
| grpc CartService | internal | none | Postgres, SQL database: CartItems, Redis (may be incomplete, see below) |
| POST /cart/checkout (path may lack a prefix) | public | none | - |
| grpc CheckoutService | internal | none | - |
| GET /logout (path may lack a prefix) | public | none | - (may be incomplete, see below) |
| grpc AdService | internal | none | - (may be incomplete, see below) |
| grpc Health (infrastructure) | internal | none | - |
| grpc Health (infrastructure) | internal | none | - |
| grpc Health (infrastructure) | internal | none | - |
| ANY /robots.txt (path may lack a prefix) (infrastructure) | public | none | - |
| GET /product-meta/{ids} (path may lack a prefix) | public | none | - |
| POST /bot (path may lack a prefix) | public | none | - |
| grpc Health (infrastructure) | internal | none | - |

### Routes that may be missing or shown under the wrong path

The entry points above are the ones the tool recognised. Check these places by hand: routes declared in a way the tool does not support are missing with their controls and everything they reach, and a prefix it could not resolve is missing from the paths under it.

- ANY /_healthz, ANY /robots.txt, GET /, GET /assistant (+9): the route prefix set at src/frontend/main.go:159 (r.PathPrefix(baseUrl + "/static/").Handler(http.StripPrefix(baseUrl+"/static/", http.FileServer(http.Dir("./static/"))))) is not a literal, so it may be missing from this path

### Where reach may be incomplete

11 of 34 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| src/shoppingassistantservice/shoppingassistantservice.py:41 | - | reaches Postgres, whose table or collection the tool could not name | POST /, grpc CartService, grpc ProductCatalogService |
| src/adservice/src/main/java/hipstershop/AdService.java:59 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | grpc AdService |
| src/cartservice/src/Startup.cs:77 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |
| src/currencyservice/server.js:70 | sdk.start() | this entry point reaches no store or service, and the tool could not tell whether sdk.start() runs the repository's own start() | grpc CurrencyService |
| src/emailservice/email_server.py:99 | EmailService.send_email() | this entry point reaches no store or service, and the tool could not tell whether EmailService.send_email() runs the repository's own send_email() | grpc EmailService |
| src/frontend/main.go:155 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | POST /setCurrency |
| src/frontend/main.go:156 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /logout |
| src/paymentservice/server.js:88 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | grpc PaymentService |
| src/shippingservice/main.go:92 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | grpc ShippingService |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | ALLOYDB_SECRET_NAME literal in Deployment shoppingassistantservice | kustomize/components/shopping-assistant/shoppingassistantservice.yaml:61 |
| high | CWE-798 | GOOGLE_API_KEY literal in Deployment shoppingassistantservice | kustomize/components/shopping-assistant/shoppingassistantservice.yaml:51 |
| medium | CWE-319 | grpc.insecure_channel | src/recommendationservice/recommendation_server.py:135 |
| medium | CWE-319 | gRPC client with insecure credentials | src/frontend/main.go:230 |
| medium | CWE-319 | gRPC client with insecure credentials | src/checkoutservice/main.go:215 |
| medium | CWE-319 | gRPC client with insecure credentials | src/productcatalogservice/server.go:212 |
| medium | CWE-319 | gRPC channel usePlaintext() | src/adservice/src/main/java/hipstershop/AdServiceClient.java:45 |
| info | CWE-306 | no authentication control detected on GET /cart | src/frontend/main.go:152 |
| info | CWE-306 | no authentication control detected on POST /bot | src/frontend/main.go:163 |
| info | CWE-306 | no authentication control detected on GET /assistant | src/frontend/main.go:158 |
| info | CWE-306 | no authentication control detected on POST /cart | src/frontend/main.go:153 |
| info | CWE-306 | no authentication control detected on GET /logout | src/frontend/main.go:156 |
| info | CWE-306 | no authentication control detected on GET / | src/frontend/main.go:150 |
| info | CWE-306 | no authentication control detected on POST /cart/checkout | src/frontend/main.go:157 |
| info | CWE-306 | no authentication control detected on GET /product/{id} | src/frontend/main.go:151 |
| info | CWE-306 | no authentication control detected on POST /cart/empty | src/frontend/main.go:154 |
| info | CWE-306 | no authentication control detected on POST /setCurrency | src/frontend/main.go:155 |
| info | CWE-306 | no authentication control detected on GET /product-meta/{ids} | src/frontend/main.go:162 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| Internal HTTP client | system | - |
| OTLP collector | system | - |
| Google Gemini API | llm_api | generativelanguage.googleapis.com |
| Internal gRPC client | system | - |
| Service at $PACKAGING_SERVICE_URL | system | - |
| HTTP client | system | - |
| Google Cloud APIs | system | - |
| Google Cloud Profiler | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres | postgres | - | unknown | - |
| SQL database: CartItems | sql | - | unknown | - |
| Redis | redis | - | unknown | container: redis-cart |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 11 L2 views (dfd-l2-*.mmd); 34 of 34 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /assistant handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC ServerReflection handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /robots.txt handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /cart handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /cart/checkout handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /setCurrency handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /bot handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /cart handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /product-meta/{ids} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /_healthz handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /cart/empty handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /product/{id} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /logout handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: Internal gRPC client -> gRPC Health handler
- **warning** `weakness-plaintext-credentials` CWE-798 ALLOYDB_SECRET_NAME literal in Deployment shoppingassistantservice (kustomize/components/shopping-assistant/shoppingassistantservice.yaml:61)
- **warning** `weakness-plaintext-credentials` CWE-798 GOOGLE_API_KEY literal in Deployment shoppingassistantservice (kustomize/components/shopping-assistant/shoppingassistantservice.yaml:51)
- **warning** `weakness-unencrypted-transport` CWE-319 grpc.insecure_channel (src/recommendationservice/recommendation_server.py:135)
- **warning** `weakness-unencrypted-transport` CWE-319 gRPC client with insecure credentials (src/frontend/main.go:230)
- **warning** `weakness-unencrypted-transport` CWE-319 gRPC client with insecure credentials (src/checkoutservice/main.go:215)
- **warning** `weakness-unencrypted-transport` CWE-319 gRPC client with insecure credentials (src/productcatalogservice/server.go:212)
- **warning** `weakness-unencrypted-transport` CWE-319 gRPC channel usePlaintext() (src/adservice/src/main/java/hipstershop/AdServiceClient.java:45)
- **info** `black-hole-or-miracle` process checkoutservice has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC CheckoutService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /setCurrency handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process productcatalogservice has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC AdService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC CartService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /_healthz handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC ProductCatalogService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC EmailService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC PaymentService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC ShippingService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process recommendation_server has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process catalog_loader has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC RecommendationService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /logout handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process frontend has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /robots.txt handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC ServerReflection handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC CurrencyService handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process shippingservice has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process email_server has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process gRPC Health handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` frontend -> Google Cloud Profiler: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` rpc -> gRPC CurrencyService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` POST /cart/checkout handler -> gRPC CheckoutService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` frontend -> OTLP collector: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` checkoutservice -> gRPC CurrencyService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` Postgres -> POST / handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` rpc -> gRPC RecommendationService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` RedisCartStore -> Redis: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` rpc -> gRPC AdService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` shoppingassistantservice -> Google Cloud APIs: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` productcatalogservice -> Google Cloud Profiler: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` productcatalogservice -> OTLP collector: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` SQL database: CartItems -> SpannerCartStore: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` checkoutservice -> Google Cloud Profiler: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` checkoutservice -> gRPC ProductCatalogService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` Postgres -> shoppingassistantservice: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Redis -> RedisCartStore: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` rpc -> gRPC CartService handler: authentication=unknown, encryption=none
- **info** `unknown-link-attributes` email_server -> OTLP collector: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` checkoutservice -> gRPC ShippingService handler: authentication=unknown, encryption=none
- ... 18 more

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 13 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- repository: microservices-demo (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- email_server -> OTLP collector (confidence 0.6): the OTLP collector SDK is imported in src/emailservice/email_server.py but no call site could be resolved
- recommendation_server -> OTLP collector (confidence 0.6): the OTLP collector SDK is imported in src/recommendationservice/recommendation_server.py but no call site could be resolved
- loadgenerator -> frontend (itml) (confidence 0.7): FRONTEND_ADDR of service 'loadgenerator' names host 'frontend' in release/kubernetes-manifests.yaml; no call site was resolved in code
- Insider with access to container: currencyservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Compromised external service (confidence 0.7): each of the 5 outbound dependencies is a potentially hostile responder
- Insider with access to container: loadgenerator (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Insider with access to container: shippingservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Workload inside the deployment calling HTTP client endpoints (confidence 0.7): these entry points are not published outside the deployment; a caller must already be inside it
- Insider with access to container: adservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Insider with access to container: checkoutservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Anonymous HTTP caller (confidence 0.9): 11 entry points are reachable from outside, 11 of them without a detected authentication control
- Insider with access to container: shoppingassistantservice (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Insider with access to repository: microservices-demo (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Insider with access to container: emailservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Insider with access to container: productcatalogservice (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 1 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Insider with access to container: cartservice (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 3 data store(s), holds 1 secret(s) and processes 0 data asset(s)
- Workload inside the deployment calling gRPC client endpoints (confidence 0.7): these entry points are not published outside the deployment; a caller must already be inside it
- Insider with access to container: frontend (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Insider with access to container: paymentservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Insider with access to container: recommendationservice (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic

## Gaps and questions

- `unknown_attribute` src/cartservice/src/Program.cs: Question: is TLS terminated in front of the HTTP listener of cartservice? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/frontend/main.go: Question: is TLS terminated in front of the HTTP listener of frontend? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/shoppingassistantservice/shoppingassistantservice.py: Question: is TLS terminated in front of the HTTP listener of shoppingassistantservice? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/frontend/main.go:199: Question: what is the authentication of the link to Google Cloud Profiler?
- `unknown_attribute` src/frontend/main.go:180: Question: what is the authentication of the link to OTLP collector?
- `unknown_attribute` src/shoppingassistantservice/shoppingassistantservice.py:91: Question: what is the authentication and encryption of the link to Postgres?
- `unknown_attribute` src/cartservice/src/cartstore/RedisCartStore.cs:60: Question: what is the authentication and encryption of the link to Redis?
- `unknown_attribute` src/shoppingassistantservice/shoppingassistantservice.py:35: Question: what is the authentication of the link to Google Cloud APIs?
- `unknown_attribute` src/cartservice/src/cartstore/SpannerCartStore.cs:64: Question: what is the authentication and encryption of the link to SQL database: CartItems?
- `unknown_attribute` src/frontend/packaging_info.go:54: Question: what is the authentication and encryption of the link to Service at $PACKAGING_SERVICE_URL?
- `unknown_attribute` src/shoppingassistantservice/shoppingassistantservice.py:82: Question: what is the authentication of the link to Google Gemini API?
- `unresolved` src/frontend/main.go:159: a route prefix is set from a value that is not a literal (r.PathPrefix(baseUrl + "/static/").Handler(http.StripPrefix(baseUrl+"/static/", http.FileServer(http.Dir("./static/"))))); paths under it may lack the prefix
