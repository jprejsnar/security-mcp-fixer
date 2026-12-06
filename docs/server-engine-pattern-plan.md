# Server and engine pattern plan

Implemented. `Engine` stays the checkout facade. The synchronous tool table is `tool_commands.py`. Finding decisions are the template in `review/finding_assessment.py`. Maven, Gradle, pnpm, and container review are the closed map in `review/package_resolvers.py`. Download, fix selection, and dismissal are `session/findings.py`, `session/fix_selection.py`, and `session/false_positives.py`. Progress and recovery are `progress/host.py` and `progress/run_recovery.py`.

Before this change, `server.py` was 3,970 lines of code and `engine.py` was 3,605, counted as non-blank, non-comment lines on 5 Dec 2026. The module split had already moved forms, audit delivery, package qualification, and prechecks out. Both files were still the place a new tool or a new finding category had to edit.

Three Gang of Four patterns fit those seams. `Engine` stays the Facade: the checkout session, the lock, the clients, and the state. A closed Command table replaces the special cases in `_run`. A Strategy map replaces the Maven, Gradle, pnpm, and container branches. A Template Method replaces `_decide`, so every finding category passes the same safety gates and then one category step.

This plan does not add a plugin registry, a job-state class, or a second session object. The seven-job order stays in `workflow.py`. `commands.py` stays the only subprocess allowlist.

## What each pattern owns

| Pattern | Lands in | A new feature edits | Stays put |
| --- | --- | --- | --- |
| Facade | `Engine` in `engine.py` | Nothing by itself. Public methods stay one-liners that hold `@_serialized` and call the pattern | One engine per checkout `Path`, injected clients, `close` |
| Command | `gitlab_security_mcp/tool_commands.py` | One record in the closed tool table, plus the existing `@mcp.tool` wrapper in `server.py` | Human-form tools, which await a desktop window or an MCP form |
| Strategy | `gitlab_security_mcp/review/package_resolvers.py` | One resolver for a new package ecosystem, named in one map | `dependencies/manifests.py` file location, the `strategy` string stored on a plan |
| Template Method | `gitlab_security_mcp/review/finding_assessment.py` | One category hook | The shared gates: resolved-on-main, and unknown reachability |

The form in this repository is a function and a tuple or a dict, not a class hierarchy. A new abstract base would be a second framework beside `workflow.py`.

## Leave these shapes as they are

- Job order is the tuple `JOB_LABELS` and the functions `start`, `require`, and `advance` in `workflow.py`. A State class per job would hide `next_tool`. Adding a job remains an edit to that tuple, because the tuple is the safety order.
- Advisory lookup stays OSV, then GitHub, then NVD, in that written order. A Chain of Responsibility would hide the order.
- Desktop windows and MCP elicitation already adapt one approval record in `approval/forms.py`.
- `@_serialized`, `_with_background_progress`, and `_with_audit_activity` are the decorators. They stay on the facade method. A moved body does not take the lock again.
- Progress publishing stays the existing `publish` call. An event bus would be a second progress path.
- There is one engine per checkout path. A process-global Singleton would break the second checkout.

The November 2026 simplification plan rejected a plugin registry because it added call paths. This plan keeps that rule. The command table and the strategy map are tuples written in this repository. Nothing loads them from an entry point.

## Step 1. Command table for `_run`

Landed. `_run` resolves the engine and calls the command table. The old `_TOOL_JOBS` map is gone. The table holds the job gate, the status call, the dependency check before version selection, the approved-fix route, precheck ownership, and the advance after branch creation and finding download.

The dispatch lives in `tool_commands.py`. Each synchronous tool is one frozen record:

- tool name
- jobs `workflow.require` allows, or none
- the call on the engine
- the one follow-up this tool performs: claim the run, verify an unassessed dependency before version selection, route through `run_approved_fix`, start the workflow, advance it, or none

`_run` resolves the engine, finds the record, runs its gate, runs its call, runs its follow-up, and turns an exception into the existing structured error. The `@mcp.tool` functions stay in `server.py` and stay one line. Their names stay, because hosts call them.

Async tools stay functions in `server.py`: `verify_security_finding`, `select_security_fixes`, `review_false_positives`, `submit_false_positive_approvals`, `generate_local_report`, `complete_security_run`, `choose_software_audit_action`. They await a form or a host result. Forcing them into the same record would hide that wait.

Tests: `tests/test_engine.py` for prechecks, branch advance, and tool errors; `tests/test_fix_selection.py` for `run_approved_fix`; the package-version tests that expect an unassessed dependency to be verified first.

Risk: the follow-up has to be a field on that tool's record. A shared after-hook that guesses from the status string would advance the wrong job.

## Step 2. Strategy for package resolution

These bodies still live on `Engine`: `_resolve_maven_package`, `_gradle_dependency_report`, `_resolve_gradle_package`, `_gradle_target_check`, and `_pnpm_target_check`. `_decide` branches on `category == "dependency_scanning"` and `category == "container_scanning"`, and plans already carry a `strategy` string such as `container_package_review`, `config_line`, `override`, and `image_tag`.

`review/package_resolvers.py` holds one resolver per ecosystem that has its own resolve-and-check body today: Maven, Gradle, pnpm, and the container package review. Each resolver exposes the same two operations the engine already calls: resolve the selected target, and check that the build resolved that exact target. `Engine` keeps the lock and calls the resolver named by the plan's existing `strategy` string.

`dependencies/manifests.py` keeps locating files. `session/packages.py` keeps qualification, apply, and the batch. The resolver does not apply an edit and does not open a form.

A new ecosystem is a new resolver plus a `locate_*` function in `dependencies/manifests.py`, and one entry in the map. It does not add a branch to `_decide`.

Tests: `tests/test_engine.py` and `tests/test_qualification.py` for Maven and Gradle resolution, pnpm overrides, and container package identity. A checkpoint round-trip must still see the same `strategy` string.

Risk: the plan dict keys `strategy`, `package`, `installed`, and `target` are what approval identity and checkpoint format 2 store. The resolver reads them. It does not rename them.

## Step 3. Template Method for finding assessment

`_decide` runs from the shared gates through every scanner category in one function, about 650 lines. `_decide_config` is the Dockerfile, nginx, and GitLab CI path and already delegates the line read to `assess_config`.

`review/finding_assessment.py` holds one template, `assess_finding`. It always does these steps in order:

1. Reject a non-main finding whose resolved-on-main evidence does not match this run's pulled main.
2. Record that unknown reachability is not a false positive.
3. Call the one hook for the finding's scanner category.
4. Return the same tuple `_decide` returns today: decision, reason, evidence, optional plan, optional review prompt.

Hooks are functions in a dict keyed by the category strings GitLab already sends. The first hooks are the branches `_decide` already has: `dependency_scanning`, `container_scanning`, `sast`, and `iac_scanning`. Config findings keep calling `assess_config`. A hook that wants a false positive returns its evidence to the template. The template is the only place that may emit that decision, and only after the shared gates.

`Engine.verify_security_finding` and `Engine._decide` become the facade call. The public decision strings stay.

Tests: verification tests, false-positive tests, and container tests. A finding with unknown reachability still cannot come back as a false positive. A resolved-on-main finding still requires the pulled SHA.

Risk: a category hook that returns `FALSE_POSITIVE` on its own would skip the gate. The template checks the decision after the hook and rejects a false positive the gates did not allow.

## Step 4. Leave the facade and the process

After the three patterns, move the remaining large clusters with the same delegate rule as `session/packages.py` and `session/prechecks.py`: the `Engine` method holds the lock, the moved function assumes the caller holds it, and tests that patch `gitlab_security_mcp.engine.getaddrinfo`, `apply_plan`, or `run_validation` still patch those names.

From `engine.py`, behind the facade:

- fix-selection recording and `execute_selected_package_updates`
- false-positive candidate listing and `dismiss_false_positives`
- `list_security_findings` and `verify_security_finding`, calling the template from step 3

From `server.py`, behind the process:

- the progress console, editor publish, and `_progress_middleware`, beside the existing `progress/publish.py`
- the interrupted-run notice, beside the recovery `workflow.py` already owns

`server.py` keeps the MCP server subclass, stderr logging, the stdio lifespan, `_engine_for`, and the `@mcp.tool` wrappers. `engine.py` keeps construction, `close`, the lock, the clients, the state, and the one-line public methods.

## After each step

Run once, from the checkout, with `.venv\Scripts\python.exe`:

```text
-m ruff format gitlab_security_mcp server.py tests
-m ruff check gitlab_security_mcp server.py tests
-m pytest -q
```

Use the warning filters the repository already uses. Update the current-operation diagram in `README.md` in the same change that adds a module. Write dated release notes in `docs/release-history.md`. Do not bump `__version__`. These steps do not change `editor-progress`.

## Leave in place

- One `Engine` per resolved checkout `Path`, and the Git-directory owner lock.
- `workflow.py` job order, `next_tool`, and checkpoint format 2.
- Human checkboxes starting unchecked. The public tool refusing a host-supplied choice.
- `commands.py` as the only subprocess allowlist.
- stdout as the MCP protocol and stderr as the log.
- GraphQL for vulnerability read and dismissal. No second transport.
