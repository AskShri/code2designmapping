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
      - uses: AskShri/code2designmapping@v0.12.0
```

Pin a release tag (`@v0.12.0`) or a full commit SHA. `@main` follows every change to the tool, and a change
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
   element or elements it concerns, with their line where there is one; related changes (routes whose
   exposure became known, new flows between the app's own processes and stores, routes without input
   validation) are grouped into one question. A new entry point without authentication (asked one rank
   lower when no deployment descriptor shows its exposure), a login without an authorization check, a
   control that was removed, a route that became public, data newly crossing a trust boundary, a new
   external system, a new data store, a store that now holds sensitive data, a new weakness.
4. **New, Removed, Changed**: every element of the design that differs, with the file and line.

The questions are derived from the two models only, so the same change always asks the same questions.
They are prompts for a reviewer. The tool does not decide whether a design is acceptable.

## Notes

* `fetch-depth: 0` is recommended. With a shallow checkout the action fetches the base commit itself, and it
  stops with a message only if that fetch fails.
* On pull requests from forks the token is read-only, so the action skips the comment and writes the job
  summary.
* A delta longer than GitHub allows in a comment is cut, with a pointer to the job summary and the artifact.
* Several services in one repository: run the action once per service with different `path` and
  `artifact-name` values. Each run keeps its own section of the job summary. The comment is shared, so set
  `comment: "false"` on all but one, or post the `delta` outputs yourself.
* To gate merges, set `fail-on-revisit: "true"` and make the job a required check. A reviewer then re-runs
  the job after the threat model has been revisited, or the team records its judgement with
  `code2design assess` so that the matrix carries it.
