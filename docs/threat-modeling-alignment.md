# Alignment with the Black Duck (Synopsys, Cigital) threat-modeling approach

This document says what Black Duck prescribes for system modelling, diagramming and threat-model
artifacts, where code2design follows it, and where it deliberately does not. Black Duck is the
former Synopsys Software Integrity Group; its method descends from Cigital, which Synopsys acquired
in 2016. The rule throughout: align where the practice can be derived from code or recorded as a
human decision, and never invent what Black Duck itself leaves to people.

## How the sources were read

blackduck.com and synopsys.com cannot be fetched from the environment this was written in, so
every source was read through web-search results that summarise the page. Each claim was then
re-checked by an independent, differently worded search, and claims without independent support
were dropped (237 researched, 124 kept). Every statement below carries a support tag:

- **[STRONG]** confirmed by two or more independent sources, or by Black Duck plus its Cigital predecessor;
- **[ONE-SRC]** confirmed, but resting on one page or deck;
- **[WEAK]** only partly supported; the corrected, narrower wording is what is used here.

Quoted wording may differ from the pages. Reading them directly would tighten this document.

| Key | Source |
|---|---|
| S1 | AppSec Decoded: Guide to Creating a System Model in Threat Modeling, https://www.blackduck.com/blog/creating-a-system-model-in-threat-modeling.html |
| S2 | The Step-by-Step Guide to Threat Modeling, https://www.blackduck.com/blog/threat-modeling-guide.html |
| S3 | The 5 Pillars of a Successful Threat Model, https://www.blackduck.com/blog/5-pillars-successful-threat-model.html |
| S4 | Threat Modeling glossary, https://www.blackduck.com/glossary/what-is-threat-modeling.html |
| S5 | Jim DelGrosso (Cigital), Threat Modeling, SecAppDev 2015 handout |
| S6 | Cigital, Secure Design: Threat Modeling (Amit Sethi, OWASP Cleveland 2016), slideshare |
| S7 | Andrew Lee-Thorp (Cigital), Threat Modeling Lab, SecAppDev 2017 handout |
| S8 | Essential Threat Modeling Questions for Agile Sprints, https://www.blackduck.com/blog/threat-modeling-questions.html |
| S9 | Effective Threat Modeling in SDLC, https://www.blackduck.com/blog/threat-modeling-sdlc.html |
| S10 | Software Risk Analysis & Assessment in the SDLC, https://www.blackduck.com/blog/software-risk-analysis.html |
| S11 | Architecture Risk Analysis, Black Duck Community article |
| S12 | Application & Architectural Risk Assessments, Black Duck services page |
| S13 | Architecture Risk Analysis datasheet (Black Duck) |
| S14 | Is Threat Modeling Compatible with Agile and DevSecOps? (Synopsys / Black Duck blog) |
| S17 | Securing Connected Medical Devices for FDA Submissions, white paper (Black Duck) |
| S18 | Manage AppSec Risk at Enterprise Scale, e-book (Black Duck) |
| S20 | Adam Shostack, Threat Model Thursday: Synopsys (2018) |
| S21 | Threat Modeling datasheet, https://www.blackduck.com/content/dam/black-duck/en-us/datasheets/threat-modeling-datasheet.pdf |
| S23 | BSIMM16 report (Black Duck) |
| S24 | BSIMM15, Architecture Analysis practice |

## The process, and how far the tool takes each step

Black Duck's five steps are scoping, data gathering, system model, attack model and risk analysis
**[ONE-SRC S1]**. The step-by-step guide orders the same content as: component diagram; add assets,
controls, threat agents and trust zones; review dataflows and connections component by component;
traceability matrix; risk analysis **[STRONG S2]**. The Cigital lab order behind it is: draw only a
component diagram; add assets and threat agents; add existing controls; ask whether an agent can
reach an asset or defeat a control **[STRONG S5, S7]**; then build the matrix, rank risks and propose
mitigations **[ONE-SRC S6]**.

Every run writes this table at the top of `report.md` ("Threat model status"), filled in with that run's numbers:

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | records include/exclude globs, depth, and human `mark_out_of_scope` decisions (drawn greyed, not removed) | agree scope with stakeholders **[ONE-SRC S1]** |
| 2. Data gathering | lists the source files (logical view), deployment descriptors (deployment view) and manifests that produced facts, and files read with nothing recognized ("Inputs" section) | interviews, architecture documents, runtime configuration |
| 3. System model | components, data stores, external entities, flows, trust zones; L1 component view and the threat-model diagram | review names and boundaries; answer the gaps |
| 4. Attack model | threat agents by access, assets (data, secrets, privileged functions), attack surface | add agents, motivation and capability, and assets code cannot show |
| 5. Risk analysis | **not performed by the tool.** It produces the inputs: matrix rows with control status | rate likelihood and impact, choose mitigations, record decisions with `assess` |

## The system model and its diagram

| Black Duck says | Support | code2design |
|---|---|---|
| The base artifact is a simplified diagram of components and connections, including adjacent out-of-scope components | [STRONG S2, S3] | `diagrams/dfd-l1.mmd` is the **L1 component view** (services or packages, stores, external entities). Out-of-scope elements stay drawn, grey and dotted |
| A second layer overlays assets, security controls, threat agents and trust zones to make the "full threat model diagram" | [STRONG S2, S4, S3, S11, S13, S18] | `diagrams/threat-model.mmd`: the L1 view plus threat-agent groups linked to the elements they start at, asset badges (A#) on the elements that hold them, blocking controls (C#) on inbound edges, and the paths that reach an asset with no stopping control marked in text and line weight |
| Relationships between components, assets, agents and controls are part of the model | [STRONG S11, S13, S17, S18] | all are IR elements with explicit references (`held_by`, `entry`, `applies_to`, flow `controls`) |
| Connections carry their protocol; data types and classifications are superimposed on flows | [STRONG S2, S5, S7]; [ONE-SRC S10] | every flow has a protocol and a payload with data classes; edge labels show both |
| Transport protection is judged per hop | [ONE-SRC S10] | every boundary-crossing edge carries `⟨TLS auth:token⟩`-style tags (`?` when unknown); rolled-up edges show the weakest hop |
| Trust zones come from host boundaries and network zones of the deployment model | [STRONG S5, S6, S7] | container boundaries from compose and Kubernetes; compose networks as network-segment zones (a container on one network nests in it, one on several bridges them); an Internet zone around callers of published entry points |
| Components come from the logical model; machines, zones and protocols from the deployment model | [STRONG S5, S7] | detectors read source code for the logical view and compose, Kubernetes, Dockerfiles and Terraform for the deployment view; the report says which files fed which |
| The right abstraction is the whiteboard view of interacting components, not code | [STRONG S10, S3, S5] | L0 context, L1 components, L2 handlers and modules only; functions never become diagram nodes |
| No notation is mandated; BSIMM AA2.2 asks for an agreed format with icons and a way to show data flow | [ONE-SRC S10]; [STRONG S23, S24] | one fixed notation (external entity, process, data store, flow, dashed boundary) with a legend that lists only the notations each diagram uses |

## Assets, threat agents, attack surface and controls

**Assets** are data and functionality the system must protect **[STRONG S7, S8]**, placed where they
are held **[STRONG S4, S2]**. code2design derives data assets from field classification (PII,
financial, health, credentials), secrets from configuration, and privileged functions from
authorization controls: a function is an asset only when an authorization check guards it, never
because of a path name such as `/admin`. Secret detection excludes names that configure a secret
rather than hold one (`*_EXPIRE_MINUTES`, `*_SECRET_NAME`, `AWS_ACCESS_KEY_ID`).

**Threat agents** are defined mainly by access, which ties them to trust zones and entry points
**[STRONG S5, S7, S20]**. Cigital's canonical set is unauthorized external, unauthorized internal,
authorized external and authorized internal **[STRONG S5, S7]**. Agents with equivalent access are
merged **[STRONG S6, S7]**. code2design infers agents from exposure and boundaries and labels each
with its canonical class (`canonical_class`); a compromised third-party service is an extra class
(`third_party_dependency`) with no Cigital equivalent. Equivalent agents stay separate in the IR,
because their starting boundaries differ, but every rendered artifact shows them as one group
(`T3 ... (x13)`). Motivation and capability are recorded only when the team declares them
(`add_threat_agent`), as the datasheet asks **[ONE-SRC S21]**. Extra agents are worth adding only if
they create new matrix rows **[ONE-SRC S5]**; lint flags a declared agent that does not
(`redundant-threat-agent`).

**Attack surface** is the entry points threat agents use **[STRONG S3, S8]**. Each matrix row names
the entry point its path uses, and the matrix lists, per asset, the entry points an unauthenticated
caller can use with no blocking control on the way.

**Controls** are the mechanisms designed and implemented to protect assets **[STRONG S5, S7]**. A
control is **missing** when an asset is reachable with no control on the path, and **weak** when a
control is on the path but the agent can defeat it **[STRONG S5, S3, S2]**. Black Duck documents only
controls known to exist **[ONE-SRC S7]**: controls code cannot show (a gateway policy, a WAF) are
declared with `add_control` and then count like observed ones.

## Traceability matrix

Black Duck's row reads: "A threat agent, trying to compromise some asset, using attack, interacting
via attack surface, in order to achieve attack goal, having impact, mitigated to an acceptable risk
level by control" **[ONE-SRC S6]**; the five pillars page restates it as a paraphrase **[S3]**. Rows
are produced by taking each agent and asset, following the flow-of-control path from the agent's
entry toward the asset, and recording a row when the asset is reached without a control or through
a weak one **[STRONG S3, S2, S5, S6]**. The gap is the unit of record **[STRONG S2, S5, S6]**.

code2design computes this in `code2design/trace.py`:

- **Path tracing follows flow direction.** Flows are followed source to target; the final hop into
  the asset holder may run backwards (reading data back still reaches it); data stores end a path
  and are never passed through; external entities are never passed through; a compromised third
  party enters on the response side of the process that calls it. The path chosen crosses the fewest
  blocking controls the agent does not hold. `--matrix-reach any` restores the undirected walk.
- **Control status** uses Black Duck's vocabulary:

| Status | Meaning | When the tool says it |
|---|---|---|
| MISSING | no control on the path stops this agent | no blocking control the agent lacks; or authentication only, with no authorization, for an authenticated agent |
| WEAK | a stopping control is on the path, but it may be defeated | only with evidence: a detected weakness on the path, or a control registered only under a condition. Whether a control can be bypassed is otherwise a human judgement **[STRONG S3, S5]**, so the tool does not guess |
| UNVERIFIED | a stopping control is on the path, but a link's authentication or encryption is unknown | |
| PRESENT | a stopping control is on the path | whether it halts the agent is the team's call |
| INSIDE HOLDER | the agent starts where the asset is held | listed, not counted as a gap |

- **Columns.** The Markdown view (`traceability-matrix.md`) shows agent group, canonical class,
  asset, attack surface, weakest path, control status, blocking controls, controls the agent already
  passes, mitigating controls, and CWEs of weaknesses on the path. `traceability-matrix.csv` has
  Black Duck's seven core columns and five optional ones **[STRONG S3, S2]**:

| Column | Filled by the tool? |
|---|---|
| Threat agent, Asset, Attack surface, Control (with status), path, weaknesses on path | yes, derived from code |
| Attack goal | from the agent's goals, marked `(default)` for inferred agents |
| Skill, Motivation | only echoes what the team declared |
| Attack, Impact, Attack vector, Discoverability, Probability, judgement, mitigation | **never**; left blank for the team |

- **Stable rows.** Every row has a content-addressed `row_id` and a `path_fingerprint`.
  `traceability-matrix.json` keeps every agent and asset pair; the Markdown view groups equivalent
  agents and collapses unreachable pairs into a list.
- **Team judgements.** `assess` records a closed outcome for a row (`control_halts_agent`,
  `control_bypassable`, `mitigated`, `accepted`, `not_applicable`), never a score. If the path it
  judged changes, the assessment is marked stale and becomes a gap.
- **Lint.** `asset-without-control` warns once per agent group and asset with a MISSING row that the
  team has not assessed.

## Keeping the model current

Black Duck revisits a threat model when assets or controls change, when the attack surface changes,
or when threat agents change **[WEAK S8, S14]**, and adding or removing entry points is a named
trigger **[ONE-SRC S8]**. `code2design diff` answers those three questions first, each with the
elements and lines involved. It then lists traceability rows that got worse or better, and puts
the change's questions to the reviewer under "Questions for the threat model": Black Duck's asset
questions for new assets and newly sensitive stores **[ONE-SRC S8]**, and for the attack surface and
the controls the questions that follow from the same three triggers (a new entry point without
authentication, a login without an authorization check, a removed control, data newly crossing a trust
boundary, a new external system, a new weakness). The wording of those questions is the tool's own; each
is tagged with the trigger it belongs to and tied to one changed element and its line.
`--fail-on-revisit` exits with code 3 when a trigger fires, so CI can require a review. To keep a
reviewed baseline, commit the reviewed `model.ir.json` and diff each change against it.

## Deliberately not aligned

| Point | Black Duck basis | Why code2design does not follow it |
|---|---|---|
| No likelihood, probability, discoverability, skill, motivation, impact or business-impact ranking is computed | optional matrix columns [STRONG S3, S2]; ARA ranks by business impact [STRONG S13, S18, S11] | Code carries no evidence of motivation, discoverability or business impact, and Black Duck assigns these to people. The CSV leaves the columns blank and `assess` records outcomes, never scores. OTM, whose schema requires the fields, gets an impact derived from the weakness severity (a fixed default for STRIDE threats, marked `impactRated: false`) and a null likelihood marked `likelihoodRated: false` |
| `attack` and `attack_vector` are not filled | "Attack vector" is an optional column without a verified definition | Filling it with CVSS-style values would import another framework's precision under a Black Duck label |
| DFD notation is kept, with no UML or Black Duck-specific component notation | no notation mandated [ONE-SRC S10]; AA2.2 asks for data flow [STRONG] | It keeps OTM, Threat Dragon and Microsoft TMT conventions. L1 is labelled the component view and `threat-model.mmd` supplies the security layer |
| L0 stays a single-process context diagram | component diagram of deployable units [STRONG] | The DFD context level is a standards output. The Black Duck component view is L1 plus `threat-model.mmd` |
| Controls are drawn where they are enforced, not next to the asset they protect | placement unconfirmed [WEAK S7] | Code proves the enforcement point, not which asset a control protects |
| The STRIDE-per-element table is kept alongside the matrix | STRIDE is one method [ONE-SRC S4] | Other tools consume it; the matrix is the Black Duck artifact |
| Equivalent threat agents are grouped when rendered, not merged in the IR | merge agents with equivalent access [STRONG] | Their starting boundaries differ, and merging would change IDs |
| No zones are inferred from missing firewalls, network policies or security groups | zones based on controls such as firewalls [WEAK S6] | Absence in the repository is not absence in production; these stay questions and `add_boundary` inputs |
| Outbound SaaS entities are not placed in an Internet zone | zones from the deployment model [STRONG] | No code evidence fixes their zone |
| No IEEE CSD "Top 10 design flaws" mapping | Cigital co-authored it, but the list could not be verified [WEAK] | CWE and STRIDE remain the taxonomy |
| No user-story or backlog export | Agile findings become backlog items [WEAK S14] | SARIF and `traceability-matrix.json` with stable row IDs already serve this |
| No CVE or vulnerability lookup for third-party components | dependency analysis [WEAK S13, S11] | It changes over time and needs the network, which would break byte-identical output; SCA tools do it. The report lists the components and their roles |
| Scope is never decided by the tool | scoping with stakeholders [ONE-SRC S1] | The tool records and renders human `mark_out_of_scope` decisions |
| Business context, readout calls and the acceptable-risk level are not modelled | human steps [ONE-SRC S11, S13] | They are human processes; the status table and the matrix are their inputs |

## BSIMM

BSIMM's Architecture Analysis practice asks for architecture captured in concise diagrams and a
defined review process **[STRONG S23]**. AA2.2 asks for standardized architectural descriptions in an
agreed format that represents data flow and shows how the software itself is structured **[STRONG
S23, S24]**. code2design's fixed notation, generated from code with evidence for every element, is
such a format, and the IR schema (`schema/dfd-ir.schema.json`) makes it machine-readable. AA2.1
(a defined process that also documents business risk) **[WEAK S23, S24]** stays with the team: the
tool supplies the architecture and the gaps, not the business risk.
