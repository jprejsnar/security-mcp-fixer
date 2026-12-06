# Module split plan

Implemented in `gitlab_security_mcp/approval/forms.py`, `audit/delivery.py`, `session/packages.py`, and `session/prechecks.py`. `Engine` methods for those operations are one-line delegates and still hold the checkout lock. The seven-job order stays in `workflow.py`.

The steps below are the split that landed. They do not take the seven-job sequence out of `workflow.py`, and they do not turn `engine.py` into a plugin registry.

Measured before this plan, non-blank lines: `server.py` about 5,500, `engine.py` about 5,100. Those two files are the split. `dependencies/manifests.py`, `commands.py`, `review/qualification.py`, and `util.py` stay where they are until a later change has a failing test that names them.

## Already done, so the split has one place to land

- Session instructions follow `next_tool`. They no longer restate the seven jobs.
- False-positive approval, audit consent, audit choice, and audit item selection mint a form request through `_minted_form` in `approval/forms.py`. `server.py` re-exports it. Desktop windows and the MCP form stay the two adapters. Public tools still refuse a host-supplied choice.
- `checkpoint.json` stores git blob ids. `run-state.json` stays an inspection snapshot.
- `identify_package_review` copies `ecosystem`, `package`, and `target` from the selected plan when the host omits them.
- The MCP server does not install the progress extension. `leave_owning_editor_directory` runs at startup. `Install-GitLabSecurityMcp.ps1` calls `install_progress_extension`.
- Fixed argument lists live in `_EXACT_ARGUMENTS` in `commands.py`. Git, paths, and package-name arguments stay predicates.

## What each new module owns

| Module | Moves out of | Owns | Does not own |
| --- | --- | --- | --- |
| `gitlab_security_mcp/approval/forms.py` | `server.py` | Pending form record, `_minted_form`, `_fix_form_response`, desktop open/finish for fix selection, false-positive approval, and audit consent | The job cursor, GitLab dismissal mutation, package execution |
| `gitlab_security_mcp/audit/delivery.py` | `server.py` | Prompt delivery, coverage receipts, report-ready handoff, audit fix checklist | The audit prompt text (`audit/software_audit.py` keeps that), the human yes/no decision (`approval/forms.py` keeps that) |
| `gitlab_security_mcp/session/packages.py` | `engine.py` | `select_package_version`, `qualify_package_update`, `apply_minimal_fix`, the package batch inside `run_validation_matrix` | Source findings, the workflow gate, report writing |
| `gitlab_security_mcp/session/prechecks.py` | `engine.py` | `run_prechecks`, pull, branch creation, checkout ownership calls into `workflow.py` | Finding download, remediation |

`Engine` remains the checkout session. It keeps the lock, the state, the injected clients, and methods that call the new modules. `server.py` remains the MCP tool registration and the stdio lifespan. Tool functions stay thin: resolve the engine, call one session method, return that result.

## Step 1. Approval

Move the form helpers and the three desktop finishers together. They already share `_minted_form`, `_bound_form_request`, `_checkbox_model`, and `_checked`.

Keep these names stable, because tests and hosts call them: `select_security_fixes`, `submit_false_positive_approvals`, `choose_software_audit_action`. The tools stay in `server.py` and call `approval/forms.py`.

Tests to run before the next step: `tests/test_engine.py` forms and native windows, `tests/test_software_audit.py` consent and fix selection, `tests/test_false_positives.py`. A desktop test must still start with every box unchecked, and a host-supplied `selected_ids` must still return `HUMAN_FORM_REQUIRED`.

Risk: the desktop tasks capture the engine and the request id. Move the task dicts with the finishers so a resumed window still finds its owner.

## Step 2. Audit delivery

Move prompt-once delivery, compact audit results, and the coverage progress receipts. `audit/software_audit.py` already hashes files and scores coverage. The delivery module only decides what the host sees on this call.

Do not change the receipt schema. The host still sends `path` and `assessment`. The server still writes `sha256`.

Tests: `tests/test_software_audit.py` for `AUDIT_INCOMPLETE`, prompt delivery once, and `report_ready`.

Risk: delivery flags live on `state.software_audit`. Resume already drops those keys in `workflow._resumed_audit`. Keep that list in `workflow.py` and import the key names from the delivery module so a new flag cannot survive a resume by accident.

## Step 3. Package session

Move package version selection, qualification, apply, and the package half of validation. `Engine` methods become one-line delegates so existing tests that call `engine.qualify_package_update` keep working.

`identify_package_review` stays in `review/qualification.py`. The session calls it before `review_package`.

Tests: `tests/test_qualification.py`, `tests/test_engine.py` package selection and validation, `tests/test_remediate.py`.

Risk: qualification holds the engine lock through `_serialized`. The decorator stays on the `Engine` method. The moved function assumes the caller already holds that lock. Do not take the lock twice.

## Step 4. Prechecks

Move precheck, pull, and branch creation behind `Engine` delegates. They call `workflow.start`, `workflow.require`, and `workflow.advance`. Those three stay in `workflow.py`.

Tests: `tests/test_engine.py` prechecks and branch reuse, `tests/test_run_recovery.py`.

Risk: a precheck failure must still skip edits and still allow the final report. The gate is `workflow.require`, not a new status enum.

## After each step

Run, from the checkout, with `.venv\Scripts\python.exe`:

```text
-m ruff format gitlab_security_mcp server.py tests
-m ruff check gitlab_security_mcp server.py tests
-m pytest -q
```

Use the warning filters the repository already uses for the suite. This split landed. The suite runs once after the whole change, not after each step or function move.

Update the current-operation text in `README.md` in the same change: the architecture diagram's module names, and the artifact table if a path moves. Write dated release notes in `docs/release-history.md`.

Do not bump `__version__` unless the progress extension bytes change. This split does not change `editor-progress`.

## Leave in place

- One `Engine` per resolved checkout `Path`, and the Git-directory owner lock.
- `workflow.py` job order, `next_tool`, and checkpoint format 2.
- Human checkboxes starting unchecked. The public tool refusing a host-supplied choice.
- `commands.py` as the only subprocess allowlist. New git or package commands add a row to `_EXACT_ARGUMENTS` or a predicate, not a second runner.
- stdout as the MCP protocol and stderr as the log.
- GraphQL for vulnerability read and dismissal. No second transport.
