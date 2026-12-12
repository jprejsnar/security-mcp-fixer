# Release history

These notes record older releases. They are not the operating guide. Current operation, diagrams, and artifact tables stay in [the README](../README.md).

## 2026-12-11

GitLab SSO pull failures now give sign-in guidance and omit the sign-in
URL's query and fragment from tool results and logs.

The audit prompt now reuses official documentation and limits redundant page
reads and retries without removing stack or finding-evidence requirements.

New software audits record project AI guidance and version-specific primary
stack documentation before review. Missing online documentation is recorded as
a limitation; changed guidance or version sources require a fresh attestation.

Software audit finding tables now include **Potential Solution**: a concrete
proposed code change and regression check, separate from fix approval.

The Windows workflow starts package selection as part of downloading findings
instead of relying on the chat to start Job 3. Other hosts receive an explicit
next tool. Live status now routes Job 3, and a resumed shortlist uses its
latest evidence request. Human approvals remain required.

Live run status now directs an interrupted host back to the current
false-positive review or source-fix job. Rejected code outcomes distinguish
unapproved IDs from missing reasons and return the exact pending IDs for
correction without reopening approval.

The Windows ZIP instructions now launch the installer with a process-scoped
execution policy. The installer shows a desktop error for a missing or outdated
Python runtime and still exits with a console error in non-interactive use.
The instructions distinguish saved Copilot tool approvals from human decisions
inside a remediation run.

Dev requirements now require Ruff 0.17.7 and pytest-xdist 3.9.0. Those are the
newest stable releases inside the existing bounds that still support Python
3.15.2. The other direct requirements were already at that newest release.

## 2026-12-10

A failed fan-out no longer waits forever for a sibling that is still running.
That sibling is logged, and work that has not started is cancelled. Concurrent
NVD lookups for one CVE share one result, and a leader that fails releases
every waiter. An interrupted evidence archive deletes its temporary zip.

NuGet package remediation now uses the GitLab-cited lockfile to select the
owning project in multi-project checkouts. It restores that project and checks
the resolved version in the lockfile before reporting the update as applied.
The command runner now accepts that project-targeted restore inside the
checkout instead of rejecting it and rolling back the update.
Project-local NuGet pins respect Central Package Management without editing
the shared package versions.
NuGet remediation refreshes dependent project lockfiles before locked
validation.
Package review requests identify findings that still need version selection
and specify the required format for license evidence.

Windows release instructions now name the exact bundled wheel. The installer
tries a normal editor shutdown first, then asks before force-closing remaining
VS Code, VS Code Insiders, and Cursor processes in the current Windows session.

Package approval now allows major updates with unknown runtime or caller
compatibility as disclosed build-only trials. Known incompatibility, required
source changes, and licensing restrictions still block automatic updates.

Package review requests now direct the host to gather exact-version evidence
before native approval. Deferring the entire package job requires a specific
blocker, which remains in the unresolved report.

Release-review retries include the required evidence fields and distinguish
unknown runtime compatibility from documented incompatibility. Out-of-order
calls during the audit point back to the audit tool.

Source false-positive dismissals send the short, human-approved justification
to GitLab GraphQL. Detailed review evidence remains in local reports.

The server keeps checkout ownership through the final archive, rereads recovery
checkpoints only after acquiring ownership, and bounds shared file-lock waits.
Overlapping workflow and audit submissions return busy. Command output readers
no longer wait for editor progress writes.

## 2026-12-09

Audit progress keeps valid receipts when other files fail schema validation.
Candidate-free receipts can use a compact checklist without waiving evidence.
Coverage logs and handoff logs report their costs separately; validation shares
line counts across a batch, and routine draft updates skip temporary creation.
Atomic writes and generated report names leave room for filesystem name limits.

When Windows declines a normal editor close request, the installer waits for
the user to close the editor instead of aborting immediately.

The Windows install guide now includes `-RestartEditors` in the copyable
command. A locked launcher tells users to retry with that option or close
the clients manually.

The Windows installer can close and reopen VS Code and Cursor with
`-RestartEditors`. It waits for a normal exit before replacing the launcher,
then lets the reopened editor start the MCP connection.

A software-audit finding's Problem text now names what the cited code does, the input or caller that reaches it, and the wrong result. The selectable checkbox uses that same text.

The Windows installer now updates Copilot's separate MCP configuration in
addition to VS Code's default profile and Cursor's user registration. This
fixes upgrades where a fresh Copilot session still launched an older server.
The installer no longer force-stops server processes. The install guide shows
how to restart the editor and run the workflow on a repository.

The Windows installer now saves a VS Code agent-host approval for every
`gitlab-security` tool, so a new Copilot chat does not ask before each call.

The Windows installer now retargets a user-level `gitlab-security-mcp.exe`
command to the launcher it just installed. Extension installation reads that
installed package, not a checkout on the process path, so the server and
progress extension stay on the same version.

The Windows installer can now prompt to register the installed MCP launcher
with VS Code and Cursor/Grok Build. It also offers to switch an existing local
registration to the installed launcher so an old server does not keep running
alongside the updated progress extension.

The Windows build now produces one timestamped, versioned release ZIP containing
the installer, the newly built wheel, and a short installation guide for VS Code,
Cursor, and Grok Build, including how to verify matching versions after reload.

Fixed a Task Executor Host audit handoff that rejected the documented preflight
payload when it omitted a progress message. Coverage bookkeeping now indexes
the current inventory once per update instead of scanning the file list for
every retained or submitted receipt.

Rebuilt the Windows installer bundle and wheel with the audit fixes below.
The Study Service archives showed NVD pacing dominating the slowest advisory
batch. Concurrent NVD misses now share bounded requests through `cveIds`,
without changing provider limits or treating failed lookups as clean evidence.
Archives explicitly report whether host model usage was available at completion,
and per-tool logs can attribute usage when only one checkout is open.

Fixed the Windows Job 3 handoff: a shortlist now returns only its required
package reviews to the waiting host instead of stalling after submission.
Reviewed updates require final unchecked approval. Canceling, submitting an
empty shortlist, or deferring incomplete reviews continues to false-positive
review without authorizing package edits.

Shortened static MCP instructions and tool discovery schemas. Routine package
calls now return a single progress line on success, and status previews package
outcomes rather than repeating full review and execution receipts. Live
progress, failure diagnostics and full local evidence remain available.

Successful replies now omit progress already sent live, and status clients can
skip an unchanged snapshot using its revision. Package qualification can reuse
a current receipt without resending the review; changed inputs still require
fresh validation and the normal human approval.

## 2026-12-08

The final remediation report is returned once, as the tool text. Audit tool
results no longer copy the progress transcript. The software-audit prompt
includes a language contract only for a language the inventory contains.

Shortened the README while preserving architecture diagrams and detailed
descriptions of all seven security-remediation jobs.

Native Windows package selection now opens when package reviews are still required.
Human selections are preserved and package execution remains deferred until the
server receives the exact target reviews.

Rebuilt the Windows release artifacts with the patched 2026-12-08 checkout
and refreshed the progress extension fallback package for that release.

Limited default test concurrency and removed repeated directory scans from
isolated test fixtures. Documented a checked local wheel build that reuses
the installed backend while release builds remain isolated.

Added GitLab Duo rules and skills and custom agent files to checkout guardrail receipts, clarified
pre-edit instructions for host-led fixes, and made generated AAA tests
require acknowledgment of additional rules at the actual write destination.

Bound guardrail receipts to reserved approval requests, prevented repeat checkout walks on a failed draft snapshot, and made malformed documentation corrections return review errors. Oversized publisher responses and damaged usage turns no longer produce partial evidence or counts.

Package-selection retries accept field corrections against a rejected review draft. Drafts are scoped to the live run, finding, checkout, guardrails, and release plan; merged evidence must pass the same checks before human approval.

Clarified progress token usage as the latest turn's input-plus-output total, not billing. Copilot receipts no longer advertise a complete total when a call omits input or output, and the progress view rejects undated receipts for a dated workflow.

Preserved mixed line endings in pnpm workspace pin edits, and shared successful exact documentation reads within one approved batch. Reduced discovery and package-review payloads: legacy report calls remain compatible but are not advertised, stable catalogs page older versions, and retries share duplicated errors and documentation URLs.

Shortened package catalog guidance and clarified the exact-target handoff: major upgrades require reviewed API and caller evidence, not build-only trials. Selection retries retain the major flag, and selected plans remind reviewers to cite manager documentation and explain the update strategy.

Fixed a guardrail inventory limit that prevented package approval in checkouts with both editor mirrors. The larger inventory retains per-file limits and adds an aggregate byte budget; the human approval gate is unchanged.

Stopped automatic same-tool routing for guardrail, package and cited-source review requests. Retries now require corrected input or new evidence; audit continuations retain their existing limits.

Routine audit batches and hook-triggered resumes no longer repeat the review contract. The final handoff gives report-writing instructions only, and explicit context recovery remains available.

Shortened the MCP startup instructions and Python host handoffs without changing schemas, approval gates or validation.

pnpm override edits now write generated rationale on standalone lines above the changed selector and move its existing inline comments there without reformatting unrelated entries. Lockfile regeneration and verification are unchanged.

Successful pnpm override edits now return the generated rationale so the host can reconcile advisory citations in merge request descriptions against the actual workspace diff.

## 2026-12-07

The task-executor-host archive exposed false audit receipt rejections for valid CI dotfile citations and unrecognized extensionless Dockerfile citations. Citation validation now preserves leading dots and checks container file lines without reopening the reviewed file or rereading the same source for repeated citations in one receipt.

The completed task-executor-host archive included a previous run's token receipt. Progress snapshots and token logs now omit receipts older than the checkout's run boundary. Final tool progress uses the completion message, and a skipped software audit is labeled as skipped.

The completed task-executor-host run exposed avoidable audit retries. Review handoffs now explain high-risk citations for empty files, a zero-entry phase array is treated as omission rather than a waiver, and report correction gives the explicit zero-findings form. Out-of-stage package deferral points back to the approved audit without changing the job.

Live audit status now names the next audit tool and previews unresolved GitLab findings while the final report is pending. The progress heartbeat identifies missing host preflight instead of only reporting that the approved audit is idle.

Active audit handoffs now route report calls back to the same approved audit and give preflight-only instructions until source review can begin. Opt-in continuation hooks recognize the legacy report alias, count completed preflight as progress, and defer detailed review instructions to the live handoff instead of repeating them.

The screenshot-runners archive showed large numbered-source responses. Audit handoffs now cap inline numbered text at 60,000 UTF-8 bytes, require bounded local reads for oversized files, and refer to unchanged source after partial receipt submissions. An explicit resume can replay the current batch when host context is lost.

Fix selection now discovers checkout-owned AI guardrails, asks the host to review them before human approval, and blocks server-managed edits when the reviewed rules change. Source and audit edit handoffs include a path-only inventory instead of copying rule text into tool results.

The studyservice-core run already showed substantial host prompt-cache reuse. Release-catalog responses now refer to the shared review schema instead of repeating it. Maven and Gradle dependency-tree cache decisions and lock waits are logged, command progress callbacks are released after the command, and engine shutdown clears its release and dependency-report caches.

pnpm override selection now records the npm registry publication timestamp for the exact target and carries it into the pin comment. Missing evidence is reported without inventing a date or changing release-age settings.

Package edits now use recorded advisory facts in generated pin notes, drop recognized stale pnpm publication claims, and report files that actually changed. Host review instructions reconcile pins and lockfiles with the proposed Git diff before describing a commit or merge request.

The task-executor-host archive showed repeated package-review payloads and avoidable retries. Selected-release responses no longer echo saved review receipts. Target mismatches now name the version that needs a fresh review and log a warning without an exception traceback. The local host receipt arrived after the archive closed; billed counts and MCP payload estimates remain distinct.

The patient-web archive showed repeated missing-review checklists during package selection. Identical checklists now appear once per response, and the host instructions distinguish the exact-target fields required by the selection form from the standalone qualification tool. Evidence and approval gates are unchanged.

Cursor's `/c:/...` workspace paths now use the same receipt key as MCP progress on Windows. The progress extension can also recover counts saved under the old duplicate-drive key. Reasoning stays unreported when Cursor omits it.

The con-dev-forms archive showed repeated documentation reads for linked findings and duplicate warnings when source review evidence changed. An unchanged, already-applied dependency edit can now reuse successful receipts for the same CVE/CWE page; new references and physical edits still require fresh reads. Source review refresh checks saved hashes before revalidation so stale evidence is reported once and still invalidates the decision.

The patient-web archive completed cleanly before Cursor supplied its turn token totals. Progress now explains when final counts arrive and does not display receipts timestamped before the workflow started. Cursor did not supply a reasoning count for this run.

## 2026-12-07

Session instructions state each package, container, and audit handoff rule once. The audit reads project AI rules that are not already in the conversation. A fuzzing reproduction reruns its regression test; it does not apply the package-update rollback rules. The software audit uses `coverage.files` and `next_sources` for manifests and container files instead of walking the tree again, and it still opens a caller that the batch text does not include. Every audit handoff repeats the same review contract: a candidate note cites one caller, and a high-risk `"none"` cites a real line. The report is written from `candidate_notes` and `rejected_leads`. The preflight sends generator-configuration text, and the threat model is written from the entry-point batch. The README opens with how the process is constructed, which frameworks it uses, and how it is installed and run. Dated release measurements stay in this file.

## 2026-12-06

Eligible major package updates remain selectable with a severe warning to rebuild production and unit-test projects and rerun the full existing unit suite before keeping the update. Automated package validation and qualification remain unchanged.

The study-service run finished without a model-usage receipt because Cursor ran the hook outside the server's source checkout and Python could not import the package. The hook now loads the package from the running server's location without changing the editor's working directory, and accepts the host's camelCase reasoning count when supplied.

NuGet discovery and edits now agree on the active pin even when XML comments contain examples. Oversized Copilot logs only report a complete turn from the bounded tail. Invalid OSV package-query responses no longer stop fallback lookups, and prior-run cleanup preserves logs with recorded GraphQL errors even when HTTP reports success.

GitLab source-fix handoffs and selected audit fix rules now require the host to follow existing AI guardrails in the target checkout before editing production code.

pnpm workspace overrides and NuGet project and central package pins now follow the Gradle comment rule: update explicit current-pin references, preserving historical versions and unrelated notes. JSON manifests remain comment-free.

Gradle property updates now refresh adjacent comments that explicitly name the current pin. Historical fix versions, unrelated comments, and the file's line endings stay unchanged.

The Windows installer now verifies that each detected editor reports the bundled progress extension version. The progress header flags a version mismatch and always shows the AI token fields. VS Code Copilot SDK stop hooks read the named session's usage events, and the progress view can display a newer checkout-scoped receipt without waiting for another MCP progress update.

The studyservice-core runtime archive showed a DNS precheck blocker that cleared on retry, Gradle deprecations from the audited build, two successful GitLab GraphQL calls, and one expected advisory-record 404. Lock telemetry now measures the wait separately from time spent holding the lock. Resource spans distinguish calling-thread CPU and peak RSS from working-set samples. Command previews label their hash scope; full-log readers report their capture cost and skip the email scan when the marker is absent. Routine status polls omit saved review details while retaining selected IDs and outcomes. Nested HTTP spans keep their own GraphQL errors, and advisory query POST failures are not mistaken for missing records. The archive did not measure child usage or billed model tokens.

The task-executor-host archive completed without logged errors or warnings, but its zero-finding download was followed by a misleading `ASSESSMENT_REQUIRED` false-positive receipt. A complete empty download now reports `NO_FALSE_POSITIVES` without asking for another assessment or approval. Empty results from missing or truncated downloads still require assessment, with an explicit incomplete-download message. The reviewed run's two GraphQL calls succeeded, its final tool token record was archived, sampled process memory peaked near 95 MiB, and no uncollectable GC objects were recorded. Child resource use and billed AI tokens remain unmeasured.

The patient-web runtime archive exposed a precheck refusal with no archived blocker reason and repeated progress dominating estimated tool-token traffic. Workflow blockers now log their status, checkout and reason. Routine successful handoffs and empty selections return one progress line while preserving every live update and full failure diagnostics. Failed statuses such as `PRECHECK_FAILED` set the MCP error flag and failed editor state. The final tool's token record is merged into the same run zip after middleware emits it; refresh failures are explicit and are not cached as success. This run's GraphQL calls succeeded, no fan-out work was needed, measured memory stayed near 100 MB, and GC reported no uncollectable objects. The Windows focus warning was environmental; missing billed token counts and child resource measurements remain unknown.

Runtime archive review found a source-validation bypass: a host-supplied validation string prevented the server production build, leaving no build receipts in the zip. Approved source outcomes now run one server build per submitted batch regardless of that string, retain earlier package checks, and downgrade failed builds. Selected-source handoffs no longer replay scanner descriptions, source workflows, or review bodies; ids, locations and fix targets remain, with full records retained on the server. CPU intervals shorter than 100 ms report an unavailable percentage rather than misleading clock-quantization spikes. Each claimed run logs its server/Python versions and process/child resource scopes inside the archived span. Child resource measurements and missing host token counts are explicitly unmeasured, not zero. The reviewed run's GitLab GraphQL requests and overlapping documentation reads succeeded; its DNS and keyboard-activation warnings were environmental, with no measured uncollectable GC objects or proven runaway server memory/CPU.

The test suite runs on every CPU core through `pytest-xdist` (`-n auto --dist loadgroup` in `pyproject.toml`); pass `-n 0` for a serial run. Real-process timing tests in `tests/test_commands.py` share one worker, and the forced command timeout in the descendant-cleanup test is 5 seconds so a busy machine can start the child first. Software-audit tests bound their server calls with one 10-second limit instead of 1 or 2 seconds, and the documentation fan-out test holds the first mock read until the second arrives instead of sleeping 50 ms. The stdio handshake test puts the checkout on `PYTHONPATH`, so it tests this source even when the project is not installed in `.venv`.

The session instructions give one package-edit sequence. The Windows form qualifies, applies, and validates a selected batch. A manual handoff is qualify, then apply, then one validation. A package-only remediation does not run the server suite. The design and layout plans no longer tell a host to delete the session procedure or to run the suite after every step.

VS Code and Cursor can run this server at the same time. A second window on the same checkout still gets `RUN_ACTIVE_ELSEWHERE`. Different checkouts proceed together. Shared progress mirrors and editor hook files take an OS lock. The model-usage file keeps a separate receipt per checkout, so one editor's token counts are not shown on another repo. A receipt with no workspace path is not stored. A release catalog handed to a caller is a different object from the one kept in the cache. A malformed package.json, an unreadable Copilot usage line, and a helper or progress-console process that cannot be closed are written to the log. The Windows installer replaces an environment older than Python 3.15.2 when `py -3.15` meets that floor and the launcher is unlocked, and it installs the progress extension into each detected VS Code and Cursor. Alpine shutdown waits for an in-flight registry or release read before it closes the HTTP client. Release-catalog updates stay on the engine lock. A helper that fails or times out is killed, reaped with a timeout, and has its pipes closed.

## 2026-12-05

Server logs drop email addresses, phone numbers, US Social Security numbers, labeled patient and member identifiers, and the local home-directory account name. Git SSH URLs that start with `git@` stay. The command result kept for the runner still has the original output. A command-log value that crosses a flush boundary is removed with the earlier text, and its tail is not written again.

Current implementation highlights:
- Each MCP task logs an estimated host-token breakdown by area, including
  the server instructions, the tool catalog, tool arguments, and the result
  fields that dominate context. Billed, cache, and reasoning counts come from
  the editor hook described in [What the server does](../README.md#what-the-server-does),
  and stay unreported until that hook writes them.
- Exception logs include the exception message, cause chain, and traceback.
  Task, fan-out, command-reader, and HTTP records do the same. An exception
  line also adds the current CPU, memory, and GC snapshot, plus the latest
  HTTP call and its GraphQL operation or errors when one exists. GraphQL
  errors are stored on that call's timing record. URL credentials are removed
  from those messages.
- Software audit batches: `next_files` is a batch of related files from one
  folder, at most 25 files and about 60 KB, replacing the fixed 20 paths.
- Software audit source delivery: after the generation preflight, each handoff
  returns `next_sources`, the batch's numbered source, so the host needs no read
  call per file. It still opens callers, tests, and templates outside the batch.
- Generated code exclusion: source is withheld until the host sends
  `progress.generation_preflight_done=true`, and each batch is rechecked before it
  is sent. Detection now also covers `.gitattributes` `linguist-generated` paths,
  more build/cache directories, more generated file names, and more generator
  header wording.
- GitLab CI variables: `DS_EXCLUDED_PATHS` and `SAST_EXCLUDED_PATHS` are read
  from each `.gitlab-ci.yml` and reported in the coverage appendix. They limit
  GitLab's scanners only; those paths stay in the audit.
- Deeper software audit: each file receipt must give every checklist category as
  `"none"` or exact candidate lines, plus rejected leads and phases; a phase needs
  receipts that record it or a not-applicable reason; the last handoff returns
  every candidate as `candidate_notes`. The prompt now says a passing test never
  disproves a visible defect in any category, lets the host open callers the
  evidence section requires, applies prompt sections already in context without
  copying them back, and opens publisher documentation only when a candidate
  depends on it. The host does not re-read a file already returned in
  `next_sources`. An audit item reported `fixed` must include the check that
  failed before the change and passed after it; the server does not fill that
  validation with the source-job production build. An audit false-positive
  checkbox does not dismiss a GitLab finding or reopen job 4.
- Audit prompt consistency: the checklist now defines the `security` and
  `language_quality` receipt keys and names each item's key; phases are applied
  per file because batches arrive by folder; config and test files get clear
  verdict rules; `rejected_leads` must always name a key; the findings tables
  carry ID and Severity, and Conditional rows use `Conditional`; and Dockerfile,
  nginx, CI, and build fixes may be verified by a command that exercises the
  changed line instead of a unit test.
- Audit prompt split: the review prompt the host carries through the audit
  is about 8,600 tokens. The session instructions point at that prompt
  instead of repeating its review procedure. The fix-phase rules
  (`software_audit_fix_rules.md`, about 1,000 tokens) are sent once, as
  `fix_rules`, with the first response that carries the human's selected items.
  The receipt and handoff mechanics the server already repeats in each handoff
  are condensed into one "Audit protocol" section.
- Audit depth: the prompt adds a "Risk triage" step (a short threat model, then
  `risk: "high"` or `"standard"` on every receipt) and worked examples of a
  confirmed finding, a rejected lead, and a Conditional item. On a high-risk
  file the server rejects an unexplained `"none"` for security, concurrency,
  resource lifetime, exception handling, or error handling. ISO 8601 severity now
  follows impact, and an epoch field that the API contract defines is not a
  finding. `Dockerfile.*`, `*.dockerfile`, and `Containerfile` variants are now
  in the audit inventory.
- Audit enforcement: the server forces `risk: "high"` for trust-boundary,
  data-access, shared-state, PHI, container, nginx, CI, and SQL paths (tests,
  mocks, and fixtures are exempt), rejects any cited line or file that does not
  exist, and requires a high-risk `"none"` to cite its guard. The prompt's
  examples now use the real table columns and link format, and the Conditional
  example shows an untraceable caller rather than a proven-absent one.
- Performance from a real run's logs:
  - Commands: each command's child process is resumed with one `NtResumeProcess`
    call instead of scanning every thread on the machine (about 80 ms of CPU per
    command). The documented Tool Help scan remains the fallback. Children still
    start suspended and never run outside their Windows job. Pipe polling reuses
    one `PeekNamedPipe` binding.
  - Editor progress: an update whose only change is its timestamp is not
    rewritten, and rapid message-only updates to a running task are coalesced
    into one write at most every 250 ms. Status changes and final states are
    written at once, and a pending update is written before archiving and when a
    checkout closes. This avoids most Windows "Access is denied" replace retries
    while the editor reads `progress.json`. Expired mirrors are pruned at most
    every 10 minutes instead of on every update.
  - Git: `create_security_branch` reuses the prechecks `ls-remote` answer for the
    same branch from the last 2 minutes, and the second pull starts from the
    first pull's ending commit instead of asking Git again.

Release 1.0.61 keeps one version source and names the report files:
- Package reviews: the `PACKAGE_REVIEW_REQUIRED` reason and server instructions
  no longer tell the AI to call `qualify_package_update` before human selection.
  That call was refused by the approval gate and caused a retry loop.
- Audit continuation: an unrelated tool failure no longer pauses the audit, and
  up to two turns without new receipts are continued before stopping.
- Progress extension: an already-installed version is not reinstalled, and an
  upgrade shows a one-time reload notice with the new version.
- Progress extension: its snapshot size limit, workflow job count, meter width,
  and poll interval are named constants; behavior is unchanged.
- One version file: `__version__` in `gitlab_security_mcp/__init__.py` is the only
  place to change the release number. `pyproject.toml` reads it, and the VSIX
  build stamps it on the progress extension, so both `package.json` copies keep
  the placeholder `0.0.0` and never need editing. No versioned VSIX is kept in
  the checkout; the Windows installer writes
  `gitlab-security-progress-<version>.vsix` into the install directory from the
  installed package for manual fallback.
- Report names start with the GitLab project name and `-`, for example
  `patient-web-unresolved-remediation.md` and
  `patient-web-security-remediation-report-<branch>.md`/`.json`. The progress
  extension opens the newest `*unresolved-remediation.md` in `reports`.
- Code quality: limits, timeouts, HTTP statuses, Windows API codes, and log and
  error messages are named module constants; text and behavior are unchanged.

Release 1.0.60 removes manual nudges and shows versions:
- When the false-positive window opens, the AI makes one waiting
  `choose_software_audit_action` call that returns the next job's work, including
  the audit prompt, after the human answers the windows.
- If the audit prompt is still undelivered, the progress view says
  **Software audit: send a chat message to start** instead of "waiting for the host AI".
- The progress panel and status-bar tooltip show the MCP server and progress
  extension versions (progress extension 1.0.52).
- A blocked package shows `None eligible (blocked; advisory floor <version>)`
  instead of the rejected version as its proposed target.

Release 1.0.59 enforces the audit report format once and links unresolved locations:
- At `report_ready`, a report missing the nine required sections or linked
  selectable locations gets one restructuring request with `format_issues`;
  the next `report_ready` proceeds and records any remaining issues.
- Each location under **Software audit findings not fixed** links to the
  checkout file and line from the unresolved report's folder.

Release 1.0.58 improves the software audit and its final report:
- The audit reads the official documentation for the project's exact stack
  versions first, then applies a per-file checklist to every source file:
  performance, scalability, concurrency and threading, locking and deadlocks,
  unbounded CPU/memory growth, resources not closed, exception and error
  handling, deprecated or unsupported APIs, PHI/PII in logs and errors,
  non-ISO 8601 date-time values, and general defects. The evidence bar is unchanged.
- Confirmed audit findings that were not selected for an AI fix are listed in
  the unresolved report with severity, location, problem, and an audit-report link.
- A release review that excludes every eligible release is accepted in one call
  with honest values, instead of forcing contradictory resubmissions.

Release 1.0.57 fixes a missing log ZIP: a `progress.json` or `run-state.json`
rewrite by background work finishing during job 7 no longer aborts archival.
Only the checkout logs that archival removes must stay unchanged.

Release 1.0.56 fixes issues found in two more real runs:
- Container OS packages (for example Ubuntu `libkrb5-3`) skip GitHub and the
  paced NVD API, and an upstream version range never marks a backported
  distribution build unaffected.
- During pre-checks, an out-of-order call names the missing step
  (`pull_main_twice` or `create_security_branch`).
- Repeated checkout snapshots reuse unchanged file digests, so parallel
  Gradle-backed finding checks no longer queue behind full re-hashing.
- `run-state.json`, the JSON report and the report tool's output record each
  whole-checkout hash map as a file count and digest instead of every file hash.
- The unresolved report prints "None reported" instead of an empty table.

Release 1.0.55 fixes issues from a real run:
- An unchanged Node side library with no lockfile, next to a locked project, is
  skipped instead of failing `npm ci` and rejecting every package fix.
- A registry that rejects the advisory audit endpoint is not queried again for
  that project.
- `PACKAGE_REVIEW_REQUIRED` lists every missing review piece at once.
- Windows `progress.json` replacement retries longer, and a retry that succeeds
  is not a warning.
- New `-ApproveToolsForRepository` option and `gitlab_security_mcp.host_permissions`
  module let VS Code Copilot run this server's tools without prompts, as Cursor
  does. See [Run the tools without approval prompts](../README.md#run-the-tools-without-approval-prompts-like-cursor).
- The installer no longer asks you to install the VSIX by hand. That release still
  installed the progress extension when an editor started the server. The MCP
  server no longer installs the extension; the Windows installer does.

Release 1.0.48 adds a persistent editor tab with a real graphical progress bar,
counts, percentage, current activity and seven-job checklist. **Show Task
Progress** and the status-bar click reveal that view; **Show Progress Log**
opens diagnostic text separately. The graphical view opens automatically for
an active run even if native notifications are muted. Waiting states use a
clock rather than claiming the host AI is actively working.

Automatic progress-extension installation supports both legacy editor layouts
and Windows VS Code's versioned application directories. It reads the owning
editor's installed CLI launcher to select the active version, without running
the wrapper or guessing among old version directories. If no supported editor
CLI is found, the server logs a warning with the manual VSIX installation option.

An unfinished review does not open audit-fix checkboxes. Progress responses
explicitly return `continue_review`, the remaining file count, next paths and
remaining phases. The host must continue after delegated reviews, save the
complete report, and call `report_ready=True`; a partial chat summary is not a
report. Resume a paused audit in its existing agent conversation. Restarting
the MCP discards its in-memory review receipts and is not a resume operation.

Release 1.0.47 fixes audit-stage visibility and host timeouts. Native audit
consent and audit-fix checklists are owned background dialogs, so the opening
tool returns before the human decides. Repeated/cancelled host waits do not
reopen or discard the live window; collect its saved handoff with
`choose_software_audit_action(repo_root=...)`.

During report generation the status bar prioritizes **Software audit** and
its actual reviewed-file count. A separate five-second heartbeat survives
returned tool calls. It reports server liveness and time since the last AI
update, not fictional AI activity or time-based percentages. **Waiting for AI**,
**Waiting for you**, and **No recent updates** are distinct. A canceled consent
request is recorded as interrupted, never left claiming that a scan is running.
Once every selected audit fix has an explicit outcome, including failed fixes,
the audit becomes terminal, its heartbeat stops, and the saved progress no longer
claims it is waiting for AI. Failed and unselected findings remain explicit in
the final report; terminal progress does not mean every finding was fixed.

Release 1.0.46 replaces the earlier automatic audit with explicit human consent.
Per-file hash/assessment receipts and all five audit review phases are
required; partial reviews cannot silently finish. A genuinely complete audit
may still find zero or one defect. Package and source permissions are separate.
The companion extension displays the current **Job N/7** when the finished-job
count is known, plus that count, the current finding or activity, and the full
job checklist. Without a finished-job count it shows the task label. Unknown command
durations remain indeterminate; job progress is not elapsed-time estimation.

Release 1.0.23 makes the earlier **fix selection** precise: each package option
shows its name, current version and evidence source, exact proposed version,
affected files, rationale, major-upgrade risk and production-build acceptance
requirements. An unknown current version is explicitly marked, never invented.
Source choices show file/line and the proposed scoped action instead of raw
dictionaries. Approval binds the displayed package versions and file scope;
changed findings or proposed targets require fresh consent.

Release 1.0.44 fixes scan-then-select when the audit report does not yet exist.
The host AI receives an explicit scan/progress/report-ready continuation before
unchecked audit findings are shown. Background Windows approvals and package
workers retain a separate progress console with current activity, elapsed time,
and completed execution-step counts in both Cursor and VS Code. Unknown totals
remain indeterminate; an ended tool request is not a completed audit.

Release 1.0.43 automatically offers the software-audit choice at completion and
after Windows false-positive approvals close. Documented no-safe-release outcomes
continue to reporting instead of repeating package review. Gradle and advisory
comparisons now recognize Maven's stable Final/RELEASE/GA suffixes.

Release 1.0.42 adds clickable file-and-line links to software audit reports and
requires reachable-path evidence, ordered review, calibrated severity, and
separate unfinished-work and rejected-lead sections in the audit prompt.
Only findings from sections 2 and 3 are selectable for fixes.

Release 1.0.41 ignores withdrawn advisories, fills missing NVD version bounds
from package-matched CVE CNA records, keeps concise false-positive reasons
separate from full GitLab audit comments, registers
`choose_software_audit_action`, and requires explicit text encodings so
Python 3.11 and 3.15 decode identically.

Release 1.0.40 takes the Alpine release for apk pins from the Docker image itself.
The `study-config-service` run on 1.0.39 left the KICS busybox finding on manual
review: one brief `ConnectError` from `dl-cdn.alpinelinux.org` (the three index
downloads failed within 120 ms) aborted the plan, which had to read every
supported branch to infer the release from other pins. The server now reads the
stage image's linux/amd64 metadata from its public registry
(`mcr.microsoft.com/dotnet/sdk:10.0-alpine` reports `alpine-minirootfs-3.24.4`),
so the pin is the latest version compatible with that image —
`busybox=1.37.0-r31` from Alpine v3.24 — even when GitLab supplies no version and
no other package is pinned. That needs one package index instead of up to six.
Existing pins remain the fallback for private registries. Transient connection
errors, timeouts, 429 and 5xx responses are retried four times with backoff, and
the underlying error text is logged.

Release 1.0.39 fixes approved configuration fixes stalling after the Windows
selection window. In `study-config-service`, the KICS busybox pin was approved
(`fix_selection.status = APPROVED`) but nothing was edited: the window starts
server-owned execution only for package updates, while the host AI had already
been told to stop. Approved Dockerfile, nginx and GitLab CI line fixes are now
applied by the server after submission, one at a time, each with a fresh read of
the required documentation, the source-review hash check, an exact-line match and
a validation run. The run then saves reports and offers false-positive approvals
when no other host-led source fixes remain. Approval now binds the exact displayed
edit (file, lines, replacement and target version), so a re-planned edit cannot
be applied under earlier consent. Host-form (non-Windows) selections are unchanged.

Release 1.0.38 automatically pins KICS **Unpinned Package Version in Apk Add**
findings in Dockerfiles to the current Alpine package version, even when no
version is named in the finding or the file. In `study-config-service`, the
`mig-build` stage's existing pins (`git=2.54.1-r0`, `icu-libs`/`icu-data-full=78.1-r0`)
are published only by Alpine v3.24, so `busybox` is planned as
`busybox=1.37.0-r31`. Previously every Dockerfile KICS line stayed manual review.
The plan reads the KICS rule, Docker's version-pinning guidance and Alpine's
release page, plus the Dockerfile reference, before assessment and again before
the write. Configuration plans can now edit several lines of one instruction,
all or nothing. See [Safety boundaries](../README.md#safety-boundaries) for the evidence rules.

Release 1.0.37 keeps tracebacks for programming-error types that a handler
turns into a result. Previously, advisory reads (OSV, GitHub, NVD), report
retrieval, prechecks, pulls, branch preparation, finding verification, package
qualification/application, batch validation and isolation, the validation matrix,
source-review validation and AAA generation saved only the exception message
(for example `'NoneType' object has no attribute 'get'`), without its file and
line. A `TypeError`, `AttributeError`, `KeyError` or other unexpected type now
logs `Converted <type> into a failed result during <context>; traceback follows`
at WARNING. Expected OSError, ValueError, RuntimeError, subprocess and HTTP
failures remain recorded in the result only. Saved results, statuses and
approval behavior are unchanged; a package-validation freshness failure is
no longer silent.

Release 1.0.36 forwards Windows approval-window diagnostics to the server log.
Previously, a dialog that opened successfully discarded its PowerShell stderr,
including the "using the active monitor" placement fallback. That text is now
logged as a warning with the dialog's process ID. Window start, visibility,
close action and forced close are logged. Unreadable dialog output reports the
process ID, byte count and exit code instead of only a JSON parser message.
Approval semantics are unchanged: nothing is selected or dismissed by logging.

Release 1.0.35 closes approval pipes even when process termination fails, records
unexpected background approval failures without authorizing edits/dismissals,
and observes cleanup-task exceptions with checkout/request context. Command
cleanup no longer silently accepts an unreaped child; spawn/reader failures
retain diagnostic tracebacks, and failed remote-branch reads no longer mean
"branch absent." Cancellation is identified in HTTP and parallel-worker spans.
Stderr records include UTC time and thread names and redact known server
environment credentials, including encoded values and tracebacks. This is not
a general-purpose scrubber for arbitrary secrets in application output.
Reliability lint rules and existing formatting/documentation standards are
enforced while retaining Python 3.11 support.

Release 1.0.34 fixes transitive Gradle overrides in builds that explicitly use
`enforcedPlatform(...)`. A strict constraint can conflict with the enforced BOM.
For these overrides, the reviewed plan instead discloses a coordinate-specific
`configurations.configureEach { resolutionStrategy.force(...) }`, backed by the
existing centralized security-version property. The BOM and other coordinates
are not edited. Comments and quoted examples do not enable this strategy.
Non-runtime scoped overrides and ordinary non-enforced constraints are unchanged.
Production builds and exact resolution in the originally observed configurations
remain mandatory; this is not proof of runtime compatibility with the platform.
Start a fresh run and review the new plan rather than reusing an older approval.

Failed-batch isolation now groups findings with identical qualified plans and
policy hashes. One shared dependency update is tested as a unit, avoiding
redundant builds for duplicate findings while retaining per-finding qualification,
resolution checks, outcomes and guarded rollback.

Release 1.0.33 processes independently approved false-positive dismissals with at
most eight workers instead of serializing the entire batch. Each target still
requires an identity check, a single non-retried mutation and independent
read-back proof. Concurrent calls for the same target are serialized, and client
shutdown waits for admitted requests. Pending intents are saved before dispatch;
completed outcomes are persisted on the calling thread as they arrive, while
returned results retain selection order. Partial failures remain explicit.
Reports now distinguish MCP-managed edits/tests from host/developer activity:
an empty managed-change list does not mean the working tree is unchanged, and
missing MCP test evidence does not establish whether someone ran tests separately.

Release 1.0.32 positions both Windows checkbox dialogs on the MCP host/editor's
monitor instead of the default screen. It follows the server's parent processes,
prefers an active host window, and otherwise uses the nearest ancestor with a
main window. The dialog is centered and sized to that monitor's working area,
including monitors to the left/above the primary screen. If the host window
cannot be found, it uses the active monitor and logs that diagnostic as a server
warning with the dialog's process ID (1.0.36 and later).
Selection and submission still require explicit human input.

Release 1.0.31 corrects container assessment reporting. When an advisory supplies
a fixed package version but the server has no supported automatic container edit,
the finding requires manual review; it is not listed as having no safe fix.
The explanation requests a reviewed package/base-image update followed by a
rebuild and rescan, never an unrelated image tag guessed from a package version.
NVD false-positive explanations now identify the installed version and affected
ranges, rather than only naming the fixed-version bound. Existing request
deduplication, bounded concurrency and NVD rate limiting are unchanged.

Release 1.0.30 adds a version-alignment exception to package qualification.
Existing in-checkout linked paths to an approved file are treated as the same
edit, not extra unauthorized changes. Existing AI Markdown/rules documents may
also synchronize exact reviewed current-to-target versions, without changing
any other text. Supported locations include `.github/instructions`, skills and
prompts; Cursor, Claude, Windsurf and `.agents` rules/skills; `AGENTS.md`,
`CLAUDE.md`, `GEMINI.md`, legacy Cursor/Windsurf rule files and GitHub version/
Copilot instruction documents. Executable skill files, new/deleted documents,
unknown or ambiguous package versions and unrelated instruction edits still
require review. Production/test code and build/check scripts remain protected.

The exception permits existing host/rule-driven synchronization; it does not
execute repository AI instructions. Start a fresh run so qualification can
capture the original documents. Accepted version-only edits are recorded in the
report. If a batch fails, selective rollback restores those edits and replays
only the documented versions for retained packages; later unrelated edits are
preserved for manual review. Production builds and exact Gradle resolution remain
mandatory. This does not bypass enforced-platform conflicts.

Release 1.0.29 adds Gradle security resolution overrides for dependencies outside
`runtimeClasspath`. After a scoped miss, the server inspects all configurations
in the owning project with `dependencies`, sharing that report across findings.
The approval describes the current/target versions and actual affected
configurations. After approval, Groovy/Kotlin build files receive scoped
`configurations.named(...).resolutionStrategy.force(...)` rules backed by the
central security-version property. A production build and exact target resolution
in **every originally observed configuration** are required; a dependency that
disappears from one of those configurations fails validation. Existing selective
rollback retains passing updates. No application tests are run.

Release 1.0.28 clarified unresolved Gradle update descriptions: they identify the
limited lookup, distinguish it from an unavailable/incompatible version, and
give the next investigation step. This wording change does not add configuration
discovery or authorize an unverified dependency edit.

Release 1.0.27 fixes a misleading approval path: packages with `blocked_reason`
are disabled, not selectable promises of an update. A forged selection of a
disabled package invalidates the response before any edit. An entirely blocked
batch returns `PACKAGE_REVIEW_REQUIRED` instead of opening unusable checkboxes.

Non-major upgrades with uncertain transitive caller behavior can now use an
explicit **BUILD-ONLY TRIAL**. The host must still read current documentation,
review frameworks and license terms, declare no known incompatibilities, and
disclose what remains unverified before approval. Production builds, exact Gradle
version proof and existing selective rollback decide retention; runtime/test
compatibility is not claimed. Known incompatibilities, required source changes
and major upgrades cannot use this mode. Separate advisories on the same package
are assessed independently: a documentation-only fix for one issue must not block
a real version fix for another, nor be reported as fixing the code-dependent issue.

Release 1.0.26 supersedes earlier test-running policies: remediation performs
production builds and necessary dependency checks, **not unit or integration
tests**, including during selective rollback and restored-baseline validation.
It also removes eager pnpm clean/install and pre-edit informational lint.
Installation disables Node lifecycle scripts; build scripts are checked for
known test runners and nested test scripts. An owned Gradle initialization script
suppresses Gradle `Test` tasks, including integration-test tasks attached to builds.
Repository build code remains trusted executable code, not a sandbox.

Every Gradle coordinate update requires an observed dependency before planning
and the **exact target** in the approved configuration(s) after the build.
The initial configuration is scanner-supplied or defaults to `runtimeClasspath`;
a miss now triggers an all-configuration report for that same project.
A literal `force` line alone proves neither presence nor remediation.
A module absent from that report remains manual review: inspect other subprojects,
the buildscript classpath or the scanned artifact rather than introducing a
dependency to make the finding match. Normal runtime/compile transitive floors
use strict dependency constraints; discovered non-runtime/custom classpaths use
scoped resolution rules instead of guessing an `implementation` constraint bucket.
Both approaches use
a collision-checked `securityMcp.<group>.<artifact>.version` property in
`gradle.properties`, and the existing `.github/versions.md` pins table when present.
Existing explicit property/catalog references are preserved; ambiguous mappings
require review. Constraints do not add dependencies.

An unresolved Gradle update description names the package, initial configuration
and all-configuration lookup already attempted. It distinguishes missing graph
evidence from a version-availability or compatibility rejection and explains what
to investigate next. It explicitly states that no update was applied; the blocker
is not a false-positive assessment. Resolution rules, like constraints, do not add
a missing dependency.

Manager-specific current official documentation is mandatory: Gradle constraints,
resolution, inspection and properties; Microsoft TypeScript and pnpm settings
plus the selected Node manager; VS Code/Rider NuGet workflows and Microsoft
PackageReference/central package management. The host review must cite these
pages and explain the actual strategy; the server independently fetches current
pages before editing. Fetching pages alone is not an API/compatibility assessment.
pnpm overrides target root `pnpm-workspace.yaml`, preserving prior pins.
Modern Yarn recursive lockfile-only refresh is blocked because its documented
command cannot guarantee suppression of install hooks; supported manifest and
resolution refresh paths remain available.

Release 1.0.25 introduced validation latency reporting.
Reports now record approval-execution phase durations and dependency-edit/
lockfile-refresh durations separately. Pre-edit Checkstyle can compile sources;
compilation and dependency resolution are not file-writing time.
Tool-discovery descriptions remain within the existing context budget without
removing tools, required review fields or human-approval safeguards.

Release 1.0.24 fixes a continuation gap in 1.0.23: checking packages recorded
approval but did not execute updates until the host received another request.
The host now supplies exact-target documentation/API/framework/license reviews
before opening the Windows form. Missing evidence returns
`PACKAGE_REVIEW_REQUIRED`, not an approval window that cannot proceed. An
explicit `blocked_reason` can identify an unqualifiable target without inventing
evidence or preventing other updates; the window labels that choice **BLOCKED**.
On human submission, the server qualifies and applies only selected eligible
packages, shares identical dependency edits, and validates the whole batch once.
Failures use the existing selective rollback path. Reports record execution
steps and blockers; approval alone is never reported as an applied update.
The server then offers the separate false-positive approval flow.

On **Windows, both VS Code/Copilot and Cursor** now use a separate unchecked
fix-selection window with **no human-review timeout**, even without in-chat form
support. The tool returns `AWAITING_HUMAN` after the window opens; the IDE's timed
request does not stay open. Read as long as needed, then click **Approve checked
fixes**. Selected, reviewed package updates now execute automatically; **no second
"continue" request is needed for packages**. Only selected source-code fixes still
need the host AI to continue its scoped work. Keep the MCP server running.
Cancelling/closing before submission authorizes nothing. After submission, shutdown
signals the owned worker and waits for its in-flight bounded step; interrupted,
unvalidated edits are not accepted and require review. The native window is closed
before package commands begin. Duplicate edits, completion and new runs are blocked
while the owned package batch is queued/running. Other operating
systems retain the host form, whose IDE-controlled deadline cannot be removed
by this server. False-positive dismissal still requires separate consent.

On Windows, release 1.0.11 opens a separate local checkbox window and returns
`AWAITING_HUMAN` as soon as the window is shown. Human review has **no timeout**:
it does not wait inside Cursor's or VS Code's MCP tool request. Only clicking
**Dismiss checked items** submits checked findings; Cancel or closing the window
changes nothing. Keep the MCP server running while reviewing. Saved reports update
after the window closes; the host must not poll or repeat completion while waiting.
Server shutdown closes its own approval window without authorizing new dismissals.

Release 1.0.13 wraps the text in both approval columns, **Issue** and **Why this
is a false positive**. Rows grow to fit their contents and reflow when the window
is resized; long lists scroll vertically. The duplicate lower description pane
has been removed. Source explanations still cite the reviewed file/line. Full
audit comments remain in the saved reports and are retained for GitLab submission.

Release 1.0.14 preserves typed numeric GitLab CWE identifiers, so `601` tagged as
`cwe` becomes `CWE-601` and its actual record page is checked. Source false positives
require successful receipts for every named CVE/CWE record URL: missing receipts,
catalog home pages and references omitted by the bounded fetch limit cannot pass.
Concurrent approval requests reserve one native window per checkout before startup;
cancelled startup is recorded explicitly, and stale startup responses cannot replace
a newer run's receipt. Rejected startup windows are closed and reaped.

Release 1.0.22 introduced batch isolation; its unit-test requirement is superseded
by 1.0.26. Approved updates are retained after production builds, dependency checks
and applicable test-free policy checks pass. A failed batch is diagnosed using guarded
dependency-file restores and reviewed subset reapplication; the final checkout
retains passing updates and reverts offending updates, without overwriting later
user edits. If the restored baseline also fails, the run remains blocked.
Known fixed transitive Java dependencies can now receive a coordinate-specific
Gradle strict constraint or Maven dependency-management entry, subject to documentation,
license and resolved-version verification. BOM versions and application/test
source stay unchanged. No commits, pushes or unrelated GitLab writes are added.

Release 1.0.21 independently reads GitLab after each approved dismissal and
requires persisted `DISMISSED` state with `FALSE_POSITIVE` reason before reporting
success. Already-dismissed findings can be confirmed without another mutation.
Legacy acknowledgement-only receipts remain unverified. Per-selection progress,
confirmation counts, timing and safe GraphQL operation names make partial failures
visible; uncertain writes are never automatically retried. Direct API requests
reject unrelated mutations, including project tags, notes, labels and remote
branches. The approved dismissal still records its reason in vulnerability activity.
See [dismissal verification](../README.md#dismissal-verification-and-troubleshooting) before
interpreting scanner flags or historical pipeline reports as human dismissal state.

Release 1.0.20 fixes nested Gradle and Maven validation. Build, dependency and
corporate checks use the owning Java component or reactor, including Gradle
version-catalog edits. The nearest wrapper inside the checkout is preferred.
Declared Maven modules and Gradle settings-based subprojects build together,
while independent builds are still checked separately. JDK 17+ is accepted;
the actual wrapper, compiler and project toolchain must still build successfully.
That release used `assemble` and Maven `clean package -Dmaven.test.skip=true`
without unit tests; **1.0.26 again uses build-only validation**.
Java source false-positive review retains
the same cited-source evidence and human-dismissal approval requirements.

Release 1.0.19 fixes NuGet lockfile refreshes in split repositories such as
`frontend/` (Node.js) and `backend/` (.NET 10/C#). Restore runs in the owning
backend project's directory, including nested projects, rather than assuming a
project at the checkout root. Package discovery, builds and source-backed
false-positive review support both components in one run. Configure `REPO_ROOT`
to the common Git checkout root, not either component directory. GitLab
false-positive dismissal still requires human approval.

Historically, release 1.0.18 disabled application unit-test execution during security remediation.
**Release 1.0.26 restores the following no-test execution policy.**
Production builds and non-test checks remain required. Reports explicitly state
**Test compatibility was not verified**; a green build is not a tested-compatibility
claim. This also applies to batch isolation, restored-baseline checks and host-led
source fixes. Missing Node test scripts no longer block package qualification.
If an independently configured corporate policy requires unit tests or a lifecycle
that runs them, remediation reports a blocker: it neither runs nor silently
waives those checks. Only the policy owner may resolve that conflict.
Plugin developer regression tests remain separate; wheel installation does not
run them or application tests.

Release 1.0.17 removes unused helper inputs, throwaway validation objects,
unsupported pre-3.11 TOML fallbacks and obsolete sampling test scaffolding.
All fifteen MCP tool schemas and workflow instructions are unchanged. Cleanup
validation completed with **880 passed, 3 skipped**, with native Windows tests
enabled and strict lifecycle warnings; lint and formatting passed.

Release 1.0.16 supports code-fix selection on modern MCP hosts without a
server-request back-channel. MCP 2026-07-28 and newer use `input_required` and
the client's form/retry flow; older hosts retain `elicitation/create`. All
checkboxes remain unchecked, and no AI approval arguments are added. Retried
answers must match the original live question and candidate snapshot; changed
findings, a replaced question or a fresh run cannot inherit old approval.

Read-only source assessments now share a bounded 128-entry documentation-receipt
cache within the current live run. Concurrent assessments do not refetch the
same successful pages, and cache hits do not create HTTP worker tasks. Reused
receipts are marked `reused`; no response bodies or finding verdicts are cached.
Failed required pages and named CVE/CWE records remain retryable. Unavailable
informational catalog pages are retained honestly instead of being requested
for every finding. A new run cannot reuse an old run's receipts, and actual
pre-edit publisher/rule reads still bypass this cache entirely.

An offline replay of 157 archived Java finding-reference sets required
**24 transfers for 24 URLs**. The supplied run had 2,762 documentation transfers,
including repeat assessments, and 159 informational NSA HTTP 403 responses;
the replay required one NSA attempt. This measures duplicate-request removal,
not total AI reasoning time or a promised wall-clock speedup. No application
verdicts were reassessed by that replay.

The legacy `generate_local_report` MCP tool also routes through
the same saved-report and human-approval flow. Neither finishing tool silently
leaves eligible dismissals without a form attempt. Cancellation is still respected.
The running server version is recorded in `get_run_status`, run snapshots and reports.

Start with [installation](../README.md#installing-the-local-mcp-server), choose your
[host configuration](../README.md#mcp-configuration), then follow the
[VS Code/Copilot run guide](../README.md#running-within-vs-code-and-github-copilot) or
[Cursor run guide](../README.md#running-within-cursor). Existing users should follow
[the upgrade guide](../README.md#updating-the-mcp-server-in-vs-code-and-cursor).
