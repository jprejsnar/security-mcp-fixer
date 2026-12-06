# Runtime and host-handoff plan

Scan date: 2026-12-05. Implemented. The numbered fix below is the change that landed. Do not apply it again. The checked-in 1.0.90 wheel was left in place.

The scan checked call-time lookups on `server` and `engine`, unbound module globals, `next_tool` strings against the registered MCP tools, the audit prompt against the delivery messages, and the checked-in 1.0.90 wheel against `Install-GitLabSecurityMcp.ps1`.

No `mcp_server.<name>` or `engine_module.<name>` lookup is missing. `_resume_desktop_workflow`, `_software_audit_fix`, and `_finish_empty_audit` are assigned on `server.py` and must stay lookups on that module, because tests patch them there. Do not rewrite those calls to local functions. Resume of an interrupted job 3 returning `next_tool` `complete_security_run` is covered by `tests/test_run_recovery.py` and stays.

## What is wrong

### 1. `next_tool` sometimes is not a tool

`server.py` instructions say to follow `next_tool` and that the handoff is the only job procedure. These results put a string in `next_tool` that is not a registered tool:

| Result | Where | Value |
| --- | --- | --- |
| Package batch queued or running | `session/fix_selection.py` lines 34 and 350 | `wait_for_completion` |
| Selection window starting or open | `session/fix_selection.py` lines 237, 314, 358, and 422 | `wait_for_human` |
| Human approved one or more ids on the MCP form | `session/fix_selection.py` lines 314–318 | `qualify_package_update or approved scoped host edits` |

A host that calls that string gets an unknown-tool error. The Windows false-positive window already names the real waiting call, `choose_software_audit_action`, and README says that one call is the wait. The selection-window results disagree with that. `_native_selection_handoff` rewrites `next_tool` only when status is `AWAITING_HUMAN`, so a `REQUESTED` window and a `REMEDIATION_RUNNING` batch still return the fake names. `tests/test_fix_selection.py` asserts `wait_for_human` at line 1349.

`CODE_FIX_RESULTS_REQUIRED` and `SOURCE_FIXES_REQUIRED` correctly have no tool to call until the host edits. They must stay without a fake tool name. The instructions need one sentence that an absent `next_tool` means do the work in `message`, and that a present `next_tool` is always a registered tool.

### 2. The cited window is described as the file

`review/source_findings.py` puts the cited line plus 8 lines before and 7 after into the result (`_CONTEXT_LINES_BEFORE` is 8, `_CONTEXT_LINES_AFTER` is 7). Each context line is cut at 1,000 characters and the cited line at 2,000. `verify_security_finding` then tells the host the cited file is already in `cited_source` and not to open it again. README repeats that at the source-review section and in the `SOURCE_REVIEW_REQUIRED` row.

A caller, the rest of the function, or the input can sit in that same file outside the window. The host is told both to open a caller the result does not include and not to open the cited file. It will judge the finding from the excerpt.

`FINDING_REVIEW_REQUIRED` uses `_FINDING_REVIEW_MESSAGE`, which says the cited file is in that result. The list result only has `finding_ids`, `next_tool`, and `message`. The excerpt arrives on the following `verify_security_finding` call.

### 3. A tool called before the run starts has no handoff

`workflow.require` allows the call when `state.workflow` is missing. `run_prechecks` is what starts the workflow, so `pull_main_twice`, `create_security_branch`, and `list_security_findings` can run first. Their bodies then return `PULL_FAILED` ("Precheck not passed"), `BRANCH_CREATION_FAILED` ("Pulls not succeeded"), or `ERROR` ("Branch not created yet") with no `next_tool`. README says an out-of-order call names the missing precheck step. That is true only after the workflow exists and status is `PRECHECK_PASSED` or `PULLS_SUCCEEDED`.

### 4. The checked-in wheel does not match the installer

`dist/gitlab_security_mcp-1.0.90-py3-none-any.whl` (486,382 bytes) still contains `gitlab_security_mcp/progress_extension.py` and `gitlab_security_mcp/progress.py`. It does not contain `gitlab_security_mcp/progress/extension.py`. `Install-GitLabSecurityMcp.ps1` imports `gitlab_security_mcp.progress.extension`. Installing that wheel and then running the installer fails at the progress step after `pip` succeeds. The current tree packages the moved modules. Do not replace the wheel in the handoff fix. A release that bumps `__version__` and rebuilds the wheel is a separate change.

## Fix

Keep the seven jobs, the command table, the resolver map, and the server re-exports. Name every new string.

1. In `session/fix_selection.py`, a running batch and an open or starting selection window set `next_tool` to the existing server constant for `choose_software_audit_action`. Keep the current "do not poll" text in `message`. An approved package selection in job 3 sets `next_tool` to `qualify_package_update`. An approved source or config selection in job 5 omits `next_tool` and uses the same host-edit wording as `_SOURCE_FIX_HANDOFF_MESSAGE`. Do not leave a sentence in `next_tool`.

2. In `server.py` `INSTRUCTIONS`, state that `next_tool`, when present, is one registered tool, and that a missing `next_tool` means the host does the work named by `status` and `message`. Change `_FINDING_REVIEW_MESSAGE` so the id list does not claim to contain the cited file. The verify result's own reason keeps the excerpt.

3. In `review/source_findings.py` `assess_source` steps, and in the verify reason in `server.py`, say the result holds the cited line and the 8-before / 7-after window, not the file. Tell the host to open the cited file when the caller, the rest of the enclosing function, or the input is outside that window. Do not start returning the whole file.

4. On the three early refusals in `session/prechecks.py` and `session/findings.py`, set `next_tool` to `run_prechecks` when status is still `NOT_STARTED`, to `pull_main_twice` when the refusal is "Pulls not succeeded" after precheck has passed, and leave a later job's `JOB_ORDER_REQUIRED` path as it is.

5. Update the current-operation sentences in `README.md`: the out-of-order paragraph near the job-1 handoff, the approval-window paragraph that already names `choose_software_audit_action`, and the source-review paragraph plus the `SOURCE_REVIEW_REQUIRED` table row. Write dated release notes in `docs/release-history.md`.

6. Update `tests/test_fix_selection.py` line 1349 to expect `choose_software_audit_action`. Add assertions that an approved package id returns `qualify_package_update`, an approved source id has no `next_tool`, a pre-run list returns `next_tool` `run_prechecks`, and the verify reason names the window rather than the whole file.

Run the suite once at the end with the checkout `.venv`: ruff format, ruff check, then pytest. Do not bump `__version__` and do not replace `dist/gitlab_security_mcp-1.0.90-py3-none-any.whl` in this change.
