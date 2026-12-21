# STRIDE per element

Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. STRIDE letters: S Spoofing, T Tampering, R Repudiation, I Information disclosure, D Denial of service, E Elevation of privilege. Risk ratings are left to the team.

| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |
|---|---|---|---|---|---|---|
| POSTGRES_PASSWORD set in compose service 'postgres' | Weakness (high) | S I E | - | - | spring-petclinic | CWE-798 Hard-coded or committed credentials at docker-compose.yml:19 |
| MYSQL_PASSWORD set in compose service 'mysql' | Weakness (high) | S I E | - | - | spring-petclinic | CWE-798 Hard-coded or committed credentials at docker-compose.yml:10 |
| MYSQL_ALLOW_EMPTY_PASSWORD set in compose service 'mysql' | Weakness (high) | S I E | - | - | spring-petclinic | CWE-798 Hard-coded or committed credentials at docker-compose.yml:8 |
| SQL database: pets | Data store | T R I D | pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| SQL database: owners | Data store | T R I D | pii | in no boundary | encryption at rest: unknown | holds sensitive data: confirm encryption at rest, access control and retention |
| HTTP client -> DELETE /actuator/caches/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/metrics handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /owners/{ownerId}/pets/{petId}/visits/new handler | Data flow | T I D | pii | repository: spring-petclinic | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: vet_specialties -> VetController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: types -> PetController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| POST /owners/{ownerId}/pets/new handler -> SQL database: visits | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| PetController -> SQL database: pets | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /owners/{ownerId}/edit handler | Data flow | T I D | pii | repository: spring-petclinic | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: visits -> PetController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/sbom/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /owners/{ownerId}/pets/{petId}/visits/new handler -> SQL database: visits | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/beans handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: pets -> PetController | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /owners/{ownerId}/pets/{petId}/edit handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: owners -> OwnerController | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| POST /owners/{ownerId}/pets/new handler -> SQL database: pets | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| POST /owners/{ownerId}/pets/new handler -> SQL database: owners | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: vets -> VetController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/info handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET / handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: owners -> VisitController | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/env handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /owners/{ownerId}/edit handler -> SQL database: visits | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /owners handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> DELETE /actuator/caches handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/threaddump handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: visits -> VisitController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/caches/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: specialties -> VetController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: specialties -> GET /vets handler | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| POST /owners/{ownerId}/pets/{petId}/visits/new handler -> SQL database: owners | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: vets -> GET /vets handler | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/scheduledtasks handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /owners/new handler -> SQL database: pets | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| POST /owners/new handler -> SQL database: owners | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /vets.html handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: visits -> OwnerController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| POST /owners/{ownerId}/edit handler -> SQL database: pets | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /owners/new handler | Data flow | T I D | pii | repository: spring-petclinic | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: owners -> PetController | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: types -> VisitController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| PetController -> SQL database: visits | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/configprops/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> ANY /h2-console/* handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/env/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/loggers handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/sbom handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /oups handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/configprops handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /actuator/loggers/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> POST /owners/{ownerId}/pets/{petId}/edit handler | Data flow | T I D | pii | repository: spring-petclinic | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /owners/new handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /owners/{ownerId} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /owners/new handler -> SQL database: visits | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| PetController -> SQL database: owners | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /owners/find handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: pets -> GET /owners/{ownerId} handler | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> POST /owners/{ownerId}/pets/new handler | Data flow | T I D | pii | repository: spring-petclinic | Valid | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /owners/{ownerId}/edit handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/conditions handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /owners/{ownerId}/edit handler -> SQL database: owners | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/health handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/mappings handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: types -> OwnerController | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/loggers/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: types -> PetTypeFormatter | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: pets -> VisitController | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: types -> GET /owners/{ownerId} handler | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: visits -> GET /owners/{ownerId} handler | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /owners/{ownerId}/pets/new handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /vets handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client -> GET /owners/{ownerId}/pets/{petId}/visits/new handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| POST /owners/{ownerId}/pets/{petId}/visits/new handler -> SQL database: pets | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: vet_specialties -> GET /vets handler | Data flow | T I D | - | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/metrics/{param} handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| SQL database: owners -> GET /owners/{ownerId} handler | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| SQL database: pets -> OwnerController | Data flow | T I D | pii | repository: spring-petclinic | none | authentication=unknown, encryption=unknown: question for the team |
| HTTP client -> GET /actuator/caches handler | Data flow | T I D | - | repository: spring-petclinic | none | inbound crossing without authentication; authentication=none, encryption=unknown: question for the team |
| HTTP client | External entity | S R | - | - | - | inbound caller: verify authentication on every entry point |
| SQL database: vet_specialties | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQL database: specialties | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQL database: vets | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQL database: visits | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| SQL database: types | Data store | T R I D | - | in no boundary | encryption at rest: unknown |  |
| GET /actuator/loggers/{param} handler | Process | S T R I D E | - | - | none | entry point |
| GET /owners/{ownerId}/pets/{petId}/visits/new handler | Process | S T R I D E | - | - | none | entry point |
| GET /owners/{ownerId}/edit handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/conditions handler | Process | S T R I D E | - | - | none | entry point |
| GET /owners/new handler | Process | S T R I D E | - | - | none | entry point |
| VetController | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /owners/{ownerId}/pets/{petId}/edit handler | Process | S T R I D E | - | - | none | entry point |
| POST /owners/{ownerId}/pets/new handler | Process | S T R I D E | - | - | Valid | entry point |
| GET /actuator/threaddump handler | Process | S T R I D E | - | - | none | entry point |
| DELETE /actuator/caches/{param} handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/sbom handler | Process | S T R I D E | - | - | none | entry point |
| ANY /h2-console/* handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/beans handler | Process | S T R I D E | - | - | none | entry point |
| POST /owners/new handler | Process | S T R I D E | - | - | Valid | entry point |
| GET /owners/{ownerId}/pets/new handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/env/{param} handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/mappings handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/scheduledtasks handler | Process | S T R I D E | - | - | none | entry point |
| VisitController | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /actuator/sbom/{param} handler | Process | S T R I D E | - | - | none | entry point |
| GET /oups handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/caches handler | Process | S T R I D E | - | - | none | entry point |
| PetTypeFormatter | Process | S T R I D E | - | - | n/a (internal) |  |
| OwnerController | Process | S T R I D E | - | - | n/a (internal) |  |
| POST /owners/{ownerId}/pets/{petId}/visits/new handler | Process | S T R I D E | - | - | Valid | entry point |
| POST /owners/{ownerId}/pets/{petId}/edit handler | Process | S T R I D E | - | - | Valid | entry point |
| GET /vets handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/caches/{param} handler | Process | S T R I D E | - | - | none | entry point |
| POST /actuator/loggers/{param} handler | Process | S T R I D E | - | - | none | entry point |
| GET /owners handler | Process | S T R I D E | - | - | none | entry point |
| GET / handler | Process | S T R I D E | - | - | none | entry point |
| GET /owners/find handler | Process | S T R I D E | - | - | none | entry point |
| POST /owners/{ownerId}/edit handler | Process | S T R I D E | - | - | Valid | entry point |
| GET /vets.html handler | Process | S T R I D E | - | - | none | entry point |
| PetController | Process | S T R I D E | - | - | n/a (internal) |  |
| GET /actuator/loggers handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/configprops handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/configprops/{param} handler | Process | S T R I D E | - | - | none | entry point |
| DELETE /actuator/caches handler | Process | S T R I D E | - | - | none | entry point |
| GET /actuator/env handler | Process | S T R I D E | - | - | none | entry point |
| GET /owners/{ownerId} handler | Process | S T R I D E | - | - | none | entry point |
| no authentication control detected on GET /oups | Weakness (info) | S E | - | - | ep:ljsz63p6ee | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/system/CrashController.java:31 |
| no authentication control detected on GET / | Weakness (info) | S E | - | - | ep:jig5kz4ss7 | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/system/WelcomeController.java:25 |
| no authentication control detected on GET /actuator/mappings | Weakness (info) | S E | - | - | ep:scigqzyivq | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/sbom | Weakness (info) | S E | - | - | ep:m65t444pld | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /owners/find | Weakness (info) | S E | - | - | ep:liuqrvmjyw | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:89 |
| no authentication control detected on GET /actuator/env | Weakness (info) | S E | - | - | ep:6wdfvoi5oa | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /owners/{ownerId} | Weakness (info) | S E | - | - | ep:w7xv2txfgq | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:178 |
| no authentication control detected on GET /actuator/threaddump | Weakness (info) | S E | - | - | ep:nzqerehoyp | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/caches/{param} | Weakness (info) | S E | - | - | ep:kkcehjcfrz | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/env/{param} | Weakness (info) | S E | - | - | ep:4mpz3fttqj | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/scheduledtasks | Weakness (info) | S E | - | - | ep:ltlzr6ycw2 | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on ANY /h2-console/* | Weakness (info) | S E | - | - | ep:oiyqf3xcxz | CWE-306 Entry point without a detected authentication control (review) at pom.xml:76 |
| no authentication control detected on GET /owners | Weakness (info) | S E | - | - | ep:pudtvrm65y | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:94 |
| no authentication control detected on POST /owners/{ownerId}/pets/{petId}/visits/new | Weakness (info) | S E | - | - | ep:ssujljemwk | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/VisitController.java:97 |
| no authentication control detected on GET /vets.html | Weakness (info) | S E | - | - | ep:vlufte7rcw | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/vet/VetController.java:45 |
| no authentication control detected on DELETE /actuator/caches/{param} | Weakness (info) | S E | - | - | ep:jkhbjbac3s | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on POST /owners/new | Weakness (info) | S E | - | - | ep:mk5eeiv65c | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:77 |
| no authentication control detected on GET /actuator/configprops | Weakness (info) | S E | - | - | ep:b34a4zre57 | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/loggers | Weakness (info) | S E | - | - | ep:6s5xd5ilxq | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on POST /owners/{ownerId}/pets/new | Weakness (info) | S E | - | - | ep:dvk6sn73aa | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/PetController.java:107 |
| no authentication control detected on GET /actuator/loggers/{param} | Weakness (info) | S E | - | - | ep:ozimcdjw7h | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /owners/{ownerId}/pets/new | Weakness (info) | S E | - | - | ep:xe3yizhaku | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/PetController.java:100 |
| no authentication control detected on GET /owners/{ownerId}/pets/{petId}/visits/new | Weakness (info) | S E | - | - | ep:sbwbbaqanv | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/VisitController.java:90 |
| no authentication control detected on GET /actuator/sbom/{param} | Weakness (info) | S E | - | - | ep:jgz3iu2rrr | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on POST /owners/{ownerId}/edit | Weakness (info) | S E | - | - | ep:5o2qqyrs4j | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:153 |
| no authentication control detected on GET /owners/{ownerId}/pets/{petId}/edit | Weakness (info) | S E | - | - | ep:taqvdu3ck6 | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/PetController.java:139 |
| no authentication control detected on GET /actuator/caches | Weakness (info) | S E | - | - | ep:67slzpig2c | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on POST /actuator/loggers/{param} | Weakness (info) | S E | - | - | ep:fg7jcpdtzq | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/beans | Weakness (info) | S E | - | - | ep:phjv7f5vxx | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /owners/{ownerId}/edit | Weakness (info) | S E | - | - | ep:nsydvaqkea | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:148 |
| no authentication control detected on GET /owners/new | Weakness (info) | S E | - | - | ep:mgm5fnuq6r | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/OwnerController.java:72 |
| no authentication control detected on GET /actuator/configprops/{param} | Weakness (info) | S E | - | - | ep:utux3trppn | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /vets | Weakness (info) | S E | - | - | ep:jhqpwwkfkk | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/vet/VetController.java:72 |
| no authentication control detected on DELETE /actuator/caches | Weakness (info) | S E | - | - | ep:uwhu3ydjlv | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on GET /actuator/conditions | Weakness (info) | S E | - | - | ep:aufgejb7jv | CWE-306 Entry point without a detected authentication control (review) at pom.xml:43 |
| no authentication control detected on POST /owners/{ownerId}/pets/{petId}/edit | Weakness (info) | S E | - | - | ep:lkcpyh3myo | CWE-306 Entry point without a detected authentication control (review) at src/main/java/org/springframework/samples/petclinic/owner/PetController.java:144 |

## Data assets

| Data class | Processed by | Stored in | Leaves the system via |
|---|---|---|---|
| pii | POST /owners/{ownerId}/pets/new handler, POST /owners/new handler, VisitController, OwnerController, POST /owners/{ownerId}/pets/{petId}/visits/new handler, POST /owners/{ownerId}/pets/{petId}/edit handler, POST /owners/{ownerId}/edit handler, PetController (+1) | SQL database: pets, SQL database: owners | - |
