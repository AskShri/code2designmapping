# Standards the output follows

code2design does not invent formats where a standard exists. This table lists each standard, where
it appears, and what the tool does to conform.

| Standard | Used for | How code2design conforms |
|---|---|---|
| Data flow diagram notation (Yourdon/DeMarco and Gane-Sarson elements, Microsoft Threat Modeling Tool conventions) | Every diagram | Four element types only: external entity (rectangle), process (rounded), data store (cylinder), data flow (arrow); trust boundaries as dashed groups; a legend on every DFD. Lint rejects store-to-store and entity-to-entity flows. Leveled views: L0 context, L1 services or packages, L2 handlers and modules |
| STRIDE per element | `stride-table.md`, weakness `stride` field, OTM threat categories | Entities S R, processes S T R I D E, stores T R I D, flows T I D. Each weakness kind maps to its STRIDE categories in `model.WEAKNESSES` |
| CWE | Weakness `cwe`, SARIF rules, OTM `cwes` | Every weakness kind has one CWE: 798 hard-coded credentials, 295 certificate validation, 319 cleartext transmission, 942 permissive CORS, 352 CSRF, 668 public data store (exposure to the wrong sphere), 312 unencrypted storage, 489 debug code, 306 missing authentication |
| Open Threat Model (OTM) 0.2.0 | `model.otm.json`, `export --format otm` | Boundaries to `trustZones`; one Internet zone of type `internet` (the IR's own internet boundary when it has one) for anonymous callers and resolved third parties; callers already inside the deployment and elements outside every boundary in `tz-unplaced`; outbound targets with no resolvable host in `tz-unknown`. Elements to `components` with one parent each and unique names, flows to `dataflows`. Weaknesses to `threats`, attached to the dataflow they were found on (cleartext transport, disabled certificate checks) or else to the components they affect. Each control becomes a `mitigation` referenced by a threat instance: one threat `stride:<element>:<letter>` per STRIDE category a control on that element addresses (authn S, authz E, csrf/input validation/signing/security headers T, rate limit D, TLS T I, encryption at rest and CORS I, audit log R), state `implemented` (`proposed` when registered conditionally); controls attached to nothing are left out. Deviation: `risk.likelihood` is `null` with attribute `likelihoodRated: false`, because likelihood is a team judgement; the schema allows null, the OTM README asks for a number. `representations[].repository` only when a repository URL is known (`--repo-url` or the git remote). Validated against the official `otm_schema.json` on every evaluation sample |
| SARIF 2.1.0 | `findings.sarif`, `export --format sarif` | One rule per weakness kind with fullDescription, help (text and Markdown), precision, `security-severity`, the tags `CWE-NNN` and `external/cwe/cwe-NNN`, and a relationship to a CWE `taxonomies` entry; one result per weakness with its file and line and the DFD elements it applies to. Artifact URIs are relative to the repository root (the analysed directory's prefix inside its git repository is prepended), percent-encoded, under `SRCROOT`, which is declared without a fixed URI; with a repository URL, `versionControlProvenance` maps to it. GitHub code scanning matches alerts only by `partialFingerprints.primaryLocationLineHash`: `analyze` computes it with the same algorithm as github/codeql-action, `export` does when given `--source-root`, otherwise the upload-sarif action fills it in from the checkout. The line-free identity is kept as `c2dWeaknessId/v1`. Review prompts (`unauthenticated_entry_point`, severity info) are not failures: they are left out unless `--sarif-review` is given, and then have kind `review`, level `none` and no security-severity. Validated against the official SARIF 2.1.0 schema with URI format checking in the tests |
| JSON Schema 2020-12 | `schema/dfd-ir.schema.json` | `lint` validates every model against the schema (closed element definitions, per-collection ID prefixes, weakness kind bound to its CWE and severity) and reports violations as errors, so `analyze` fails and `export` and `diff` refuse such a model; schema enumerations are tested to match the model's and the overrides' vocabularies |
| Threagile link attributes | Flow `authentication`, `encryption`; store `encryption_at_rest` | Modelled on Threagile, not identical; `unknown` when code cannot tell, and every `unknown` on a boundary-crossing link becomes a question in the report. No Threagile export exists yet; the mapping one would use is below |
| Mermaid | `diagrams/*.mmd` | Labels are sanitised (quotes, brackets, angle brackets, pipes, comment markers); every diagram is parsed and rendered in headless Chromium during evaluation |
| Black Duck threat modeling guidance | Report status table, `threat-model.mmd`, traceability matrix (Markdown, JSON, CSV), overrides, design delta | Component view plus an overlay of assets, threat agents (Cigital canonical classes), controls and trust zones; Black Duck's matrix columns and missing/weak control vocabulary; revisit triggers; likelihood, impact and attack fields left to people. Details and deliberate differences in `threat-modeling-alignment.md` |

## Threagile value mapping

The IR's link and store attributes are modelled on Threagile's but spelled and scoped differently. An
exporter to Threagile YAML would map them as follows; code2design has no such exporter yet.

| IR field | IR value | Threagile |
|---|---|---|
| flow `authentication` | `none`, `credentials`, `token` | the same |
| | `session_id`, `client_certificate`, `two_factor` | `session-id`, `client-certificate`, `two-factor` |
| | `unknown` | no equivalent: emit `none` plus a tag or question, never claim it is known. Threagile's `externalized` is not produced |
| flow `encryption` | `tls` / `none` | no link attribute: the encrypted or plain protocol variant (`https`/`http`, `wss`/`ws`, `jdbc-encrypted`/`jdbc`, `smtp-encrypted`/`smtp`, ...) |
| | `unknown` | the plain variant plus a tag |
| store `encryption_at_rest` | `yes` | `transparent` (a lower bound: key ownership is unknown) |
| | `no` | `none` |
| | `unknown` | `none` plus a tag |
