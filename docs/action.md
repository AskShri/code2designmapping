# Using the pull request action

The action analyzes the base and the head of a pull request and reports the design delta: what the change
adds to or removes from the data flow design, whether it triggers a threat-model revisit, and the questions
it puts to the threat model. It needs no configuration and no access to anything but the checked-out code.

## Setup

Copy [`examples/workflows/design-delta.yml`](../examples/workflows/design-delta.yml) to
`.github/workflows/design-delta.yml` in your repository:

```yaml
name: design delta
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  design:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: AskShri/code2designmapping@v0.15.0
```

Pin a release tag (`@v0.15.0`) or a full commit SHA. `@main` follows every change to the tool, and a change
to the tool can change the delta for the same code.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to analyze, relative to the repository root. Use it for one service of a monorepo. |
| `name` | repository name | System name shown in the report. |
| `base-ref` | pull request base, else the previous commit | Git ref to compare against. |
| `comment` | `true` | Post the delta as one pull request comment and keep it updated. `false` writes the job summary only. |
| `fail-on-revisit` | `false` | Fail the job when the change triggers a threat-model revisit. |
| `artifact-name` | `code2design-model` | Name of the uploaded artifact. Change it when the action runs more than once in a workflow. |
| `python-version` | `3.12` | Python used to run the tool. |
| `github-token` | `github.token` | Token used to post the comment. |

## Outputs

| Output | Meaning |
|---|---|
| `delta` | Path of the Markdown design delta. |
| `revisit` | `"true"` when a threat-model revisit trigger fired. |

The head model (`model.ir.json`, the diagrams, the report, OTM and SARIF) and the delta are uploaded as an artifact.

## What the comment contains

1. **Threat model revisit**: whether assets or controls, the attack surface, or the threat agents changed.
   These are the three changes for which Black Duck's guidance has a team revisit its threat model.
2. **Control-path changes**: rows of the traceability matrix whose status got worse or better.
3. **Questions for the threat model**: up to twelve questions, most pressing first. Each names the changed
   element or elements it concerns, with their line where there is one; related changes (new routes
   without authentication, routes that became public, routes whose exposure became known, the docs or debug
   pages one library provides, new flows between the app's own processes and stores, routes without input
   validation) are grouped into one question, routes reaching sensitive data named first. A new entry point
   without authentication (asked one rank lower when no deployment descriptor shows its exposure; the same
   for a library's infrastructure pages), a login without an authorization check, a control that was
   removed, a route that became public, data newly crossing a trust boundary, a new external system, a new
   data store, a store that now holds sensitive data, a new weakness. Last, one `[model]` question lists the
   routes whose path the tool newly could not follow to the end, with the first place to check by hand:
   what they reach may be missing from the questions above. Two more ask about route-like code that newly produced
   no entry point, and about routes whose path may now lack a prefix the tool could not resolve. When there are more than twelve, every
   kind of question present at the most pressing rank keeps a place before the rest are filled in.
4. **New, Removed, Changed**: every element of the design that differs, with the file and line.

The questions are derived from the two models only, so the same change always asks the same questions.
They are prompts for a reviewer. The tool does not decide whether a design is acceptable.

## Notes

* `fetch-depth: 0` is recommended. With a shallow checkout the action fetches the base commit itself (the
  named base of a pull request or push, else the parent commit), and it stops with a message only if a named
  base cannot be fetched. When there is no base commit at all (the first commit of a repository), the delta
  says so, everything is reported as new, and `revisit` is not set.
* On pull requests from forks the token is read-only, so the action skips the comment and writes the job
  summary.
* A delta longer than GitHub allows in a comment is cut, with a pointer to the job summary and the artifact.
* Several services in one repository: run the action once per service with different `path` and
  `artifact-name` values. Each run keeps its own section of the job summary. The comment is shared, so set
  `comment: "false"` on all but one, or post the `delta` outputs yourself.
* To gate merges, set `fail-on-revisit: "true"` and make the job a required check. A reviewer then re-runs
  the job after the threat model has been revisited, or the team records its judgement with
  `code2design assess` so that the matrix carries it.
