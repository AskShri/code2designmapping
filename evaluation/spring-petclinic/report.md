# code2design report: spring-petclinic

Commit `1a87d2987d2c`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 14 source files, 3 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 49 processes, 7 data stores, 1 external entities, 1 trust boundaries, 90 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 2 threat-agent groups, 1 assets, 36 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 2 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `spring-petclinic` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 14 | src/main/java/org/springframework/samples/petclinic/PetClinicApplication.java, src/main/java/org/springframework/samples/petclinic/owner/Owner.java, src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java, src/main/java/org/springframework/samples/petclinic/owner/Pet.java ... |
| Deployment descriptors (deployment view) | 3 | docker-compose.yml, k8s/db.yml, k8s/petclinic.yml |
| Dependency manifests | 1 | pom.xml |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 16 | src/main/java/org/springframework/samples/petclinic/PetClinicRuntimeHints.java, src/main/java/org/springframework/samples/petclinic/model/BaseEntity.java, src/main/java/org/springframework/samples/petclinic/model/NamedEntity.java, src/main/java/org/springframework/samples/petclinic/model/Person.java ... |

## Coverage

| Language | Files parsed |
|---|---|
| java | 50 |
| (test files, not modelled) | 20 |

Detectors: config@0.5, java@0.5, synth@0.14.0

Facts: app 1, boundary_hint 4, call_edge 19, control 5, dependencies 1, entry_point 41, module 1, router 7, schema 4, service_host 2, store_access 56, weakness 3

## Model

| Collection | Count |
|---|---|
| processes | 49 |
| entities | 1 |
| stores | 7 |
| boundaries | 1 |
| flows | 90 |
| entry_points | 41 |
| controls | 3 |
| weaknesses | 39 |
| schemas | 4 |
| assets | 1 |
| threat_agents | 2 |
| gaps | 10 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 36 entry points, 36 without a detected authentication control (0 of them published outside the deployment); 5 infrastructure entry points (health, preflight, docs) not counted
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 24 declared in pom.xml; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 3 high, 36 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| com.github.ben-manes.caffeine:caffeine | - | maven | pom.xml | - |
| com.h2database:h2 | - | maven | pom.xml | - |
| com.mysql:mysql-connector-j | - | maven | pom.xml | - |
| com.puppycrawl.tools:checkstyle | - | maven | pom.xml | - |
| io.spring.nohttp:nohttp-checkstyle | - | maven | pom.xml | - |
| jakarta.xml.bind:jakarta.xml.bind-api | - | maven | pom.xml | - |
| javax.cache:cache-api | - | maven | pom.xml | - |
| org.postgresql:postgresql | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-devtools | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-docker-compose | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-actuator | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-cache | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-data-jpa | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-data-jpa-test | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-thymeleaf | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-validation | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-webmvc | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-starter-webmvc-test | - | maven | pom.xml | - |
| org.springframework.boot:spring-boot-testcontainers | - | maven | pom.xml | - |
| org.testcontainers:testcontainers-junit-jupiter | - | maven | pom.xml | - |
| org.testcontainers:testcontainers-mysql | - | maven | pom.xml | - |
| org.webjars.npm:bootstrap | - | maven | pom.xml | - |
| org.webjars.npm:font-awesome | - | maven | pom.xml | - |
| org.webjars:webjars-locator-lite | - | maven | pom.xml | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /actuator/env/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| POST /owners/{ownerId}/edit | unknown | Valid | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator/caches (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/loggers (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/env (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/info (infrastructure) (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/conditions (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/configprops (provided by spring-boot-starter-actuator) | unknown | none | - |
| POST /owners/{ownerId}/pets/new | unknown | Valid | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator (infrastructure) (provided by spring-boot-starter-actuator) | unknown | none | - |
| POST /actuator/loggers/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/health (infrastructure) (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/metrics/{param} (infrastructure) (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/sbom/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /vets | unknown | none | SQL database: vet_specialties, SQL database: specialties, SQL database: vets |
| GET / | unknown | none | - (may be incomplete, see below) |
| DELETE /actuator/caches/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/caches/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /owners/find | unknown | none | - (may be incomplete, see below) |
| GET /oups | unknown | none | - (may be incomplete, see below) |
| POST /owners/{ownerId}/pets/{petId}/edit | unknown | Valid | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator/scheduledtasks (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/sbom (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /owners/new | unknown | none | - (may be incomplete, see below) |
| POST /owners/new | unknown | Valid | SQL database: pets, SQL database: owners, SQL database: visits |
| GET /owners/{ownerId}/edit | unknown | none | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator/threaddump (provided by spring-boot-starter-actuator) | unknown | none | - |
| ANY /h2-console/* (provided by h2 console) | unknown | none | - |
| GET /actuator/loggers/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /actuator/beans (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /owners | unknown | none | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator/metrics (infrastructure) (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /owners/{ownerId}/pets/{petId}/visits/new | unknown | none | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator/mappings (provided by spring-boot-starter-actuator) | unknown | none | - |
| POST /owners/{ownerId}/pets/{petId}/visits/new | unknown | Valid | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /owners/{ownerId}/pets/{petId}/edit | unknown | none | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /actuator/configprops/{param} (provided by spring-boot-starter-actuator) | unknown | none | - |
| DELETE /actuator/caches (provided by spring-boot-starter-actuator) | unknown | none | - |
| GET /vets.html | unknown | none | SQL database: vet_specialties, SQL database: specialties, SQL database: vets |
| GET /owners/{ownerId} | unknown | none | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |
| GET /owners/{ownerId}/pets/new | unknown | none | SQL database: pets, SQL database: owners, SQL database: visits, SQL database: types |

### Where reach may be incomplete

4 of 41 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:72 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /owners/new |
| src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:89 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /owners/find |
| src/main/java/org/springframework/samples/petclinic/system/CrashController.java:31 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /oups |
| src/main/java/org/springframework/samples/petclinic/system/WelcomeController.java:25 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | POSTGRES_PASSWORD set in compose service 'postgres' | docker-compose.yml:19 |
| high | CWE-798 | MYSQL_PASSWORD set in compose service 'mysql' | docker-compose.yml:10 |
| high | CWE-798 | MYSQL_ALLOW_EMPTY_PASSWORD set in compose service 'mysql' | docker-compose.yml:8 |
| info | CWE-306 | no authentication control detected on GET /oups | src/main/java/org/springframework/samples/petclinic/system/CrashController.java:31 |
| info | CWE-306 | no authentication control detected on GET / | src/main/java/org/springframework/samples/petclinic/system/WelcomeController.java:25 |
| info | CWE-306 | no authentication control detected on GET /actuator/mappings | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/sbom | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /owners/find | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:89 |
| info | CWE-306 | no authentication control detected on GET /actuator/env | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /owners/{ownerId} | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:178 |
| info | CWE-306 | no authentication control detected on GET /actuator/threaddump | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/caches/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/env/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/scheduledtasks | pom.xml:43 |
| info | CWE-306 | no authentication control detected on ANY /h2-console/* | pom.xml:76 |
| info | CWE-306 | no authentication control detected on GET /owners | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:94 |
| info | CWE-306 | no authentication control detected on POST /owners/{ownerId}/pets/{petId}/visits/new | src/main/java/org/springframework/samples/petclinic/owner/VisitController.java:97 |
| info | CWE-306 | no authentication control detected on GET /vets.html | src/main/java/org/springframework/samples/petclinic/vet/VetController.java:45 |
| info | CWE-306 | no authentication control detected on DELETE /actuator/caches/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on POST /owners/new | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:77 |
| info | CWE-306 | no authentication control detected on GET /actuator/configprops | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/loggers | pom.xml:43 |
| info | CWE-306 | no authentication control detected on POST /owners/{ownerId}/pets/new | src/main/java/org/springframework/samples/petclinic/owner/PetController.java:107 |
| info | CWE-306 | no authentication control detected on GET /actuator/loggers/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /owners/{ownerId}/pets/new | src/main/java/org/springframework/samples/petclinic/owner/PetController.java:100 |
| info | CWE-306 | no authentication control detected on GET /owners/{ownerId}/pets/{petId}/visits/new | src/main/java/org/springframework/samples/petclinic/owner/VisitController.java:90 |
| info | CWE-306 | no authentication control detected on GET /actuator/sbom/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on POST /owners/{ownerId}/edit | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:153 |
| info | CWE-306 | no authentication control detected on GET /owners/{ownerId}/pets/{petId}/edit | src/main/java/org/springframework/samples/petclinic/owner/PetController.java:139 |
| info | CWE-306 | no authentication control detected on GET /actuator/caches | pom.xml:43 |
| info | CWE-306 | no authentication control detected on POST /actuator/loggers/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/beans | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /owners/{ownerId}/edit | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:148 |
| info | CWE-306 | no authentication control detected on GET /owners/new | src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:72 |
| info | CWE-306 | no authentication control detected on GET /actuator/configprops/{param} | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /vets | src/main/java/org/springframework/samples/petclinic/vet/VetController.java:72 |
| info | CWE-306 | no authentication control detected on DELETE /actuator/caches | pom.xml:43 |
| info | CWE-306 | no authentication control detected on GET /actuator/conditions | pom.xml:43 |
| info | CWE-306 | no authentication control detected on POST /owners/{ownerId}/pets/{petId}/edit | src/main/java/org/springframework/samples/petclinic/owner/PetController.java:144 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQL database: vet_specialties | sql (one of mysql, postgres) | - | unknown | - |
| SQL database: pets | sql (one of mysql, postgres) | pii | unknown | - |
| SQL database: specialties | sql (one of mysql, postgres) | - | unknown | - |
| SQL database: owners | sql (one of mysql, postgres) | pii | unknown | - |
| SQL database: vets | sql (one of mysql, postgres) | - | unknown | - |
| SQL database: visits | sql (one of mysql, postgres) | - | unknown | - |
| SQL database: types | sql (one of mysql, postgres) | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 1 L2 views (dfd-l2-*.mmd); 40 of 41 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

Entry points with no sequence diagram (1): GET /actuator/metrics/{param}

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Insider with access to repository: spring-petclinic reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> DELETE /actuator/caches/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/metrics handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /owners/{ownerId}/pets/{petId}/visits/new handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /owners/{ownerId}/edit handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/sbom/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/beans handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/{ownerId}/pets/{petId}/edit handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/info handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/env handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> DELETE /actuator/caches handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/threaddump handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/caches/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/scheduledtasks handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /vets.html handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /owners/new handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/configprops/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> ANY /h2-console/* handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/env/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/loggers handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/sbom handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /oups handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/configprops handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /actuator/loggers/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /owners/{ownerId}/pets/{petId}/edit handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/new handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/{ownerId} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/find handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /owners/{ownerId}/pets/new handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/{ownerId}/edit handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/conditions handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/health handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/mappings handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/loggers/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/{ownerId}/pets/new handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /vets handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /owners/{ownerId}/pets/{petId}/visits/new handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/metrics/{param} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /actuator/caches handler
- **warning** `weakness-plaintext-credentials` CWE-798 POSTGRES_PASSWORD set in compose service 'postgres' (docker-compose.yml:19)
- **warning** `weakness-plaintext-credentials` CWE-798 MYSQL_PASSWORD set in compose service 'mysql' (docker-compose.yml:10)
- **warning** `weakness-plaintext-credentials` CWE-798 MYSQL_ALLOW_EMPTY_PASSWORD set in compose service 'mysql' (docker-compose.yml:8)
- **info** `black-hole-or-miracle` process GET /actuator/loggers/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/conditions handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/metrics handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /owners/new handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process VetController has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/metrics/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/threaddump handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /actuator/caches/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/sbom handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process ANY /h2-console/* handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/beans handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/info handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/env/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/health handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/mappings handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/scheduledtasks handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process VisitController has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/sbom/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /oups handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/caches handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process PetTypeFormatter has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process OwnerController has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /vets handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/caches/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /actuator/loggers/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /owners/find handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/loggers handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/configprops handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/configprops/{param} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process DELETE /actuator/caches handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /actuator/env handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` SQL database: vet_specialties -> VetController: authentication=unknown, encryption=unknown
- ... 37 more

## Inferred elements (dashed in diagrams)

- repository: spring-petclinic (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 36 entry points are reachable from outside, 36 of them without a detected authentication control
- Insider with access to repository: spring-petclinic (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 7 data store(s), holds 0 secret(s) and processes 1 data asset(s)

## Gaps and questions

- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/PetClinicApplication.java: Question: is TLS terminated in front of the HTTP listener of spring-petclinic? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/vet/VetController.java:69: Question: what is the authentication and encryption of the link to SQL database: vet_specialties?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/owner/PetController.java:64: Question: what is the authentication and encryption of the link to SQL database: types?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/owner/PetController.java:126: Question: what is the authentication and encryption of the link to SQL database: visits?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/owner/PetController.java:199: Question: what is the authentication and encryption of the link to SQL database: pets?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:67: Question: what is the authentication and encryption of the link to SQL database: owners?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/vet/VetController.java:69: Question: what is the authentication and encryption of the link to SQL database: vets?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/vet/VetController.java:69: Question: what is the authentication and encryption of the link to SQL database: specialties?
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/owner/Pet.java:44: Question: is SQL database: pets encrypted at rest? It holds pii.
- `unknown_attribute` src/main/java/org/springframework/samples/petclinic/owner/Owner.java:48: Question: is SQL database: owners encrypted at rest? It holds pii.
