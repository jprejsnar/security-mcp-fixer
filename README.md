# GitLab Security MCP

## Prologue

GitLab Security MCP helps you review and fix GitLab security findings from
VS Code or Cursor. It reads the findings for your repository, checks which
package updates are compatible, and works with your editor's AI to review
source and configuration findings. You decide which fixes to apply and which
false positives to dismiss. You can also choose to run a deeper software audit.

At the end of the run, the server writes a local report and an evidence ZIP so
you can see what changed, what was checked, and what still needs attention.
The server runs locally over standard input and output, with no HTTP listener.
It does not commit, push, open merge requests, or publish code.

## Quick start

Start an audit from a VS Code or Cursor Agent chat:

```text
run gitlab-security on this repo
```

The workflow is sequential:

1. Pre-check the checkout and prepare today's security branch.
2. Download GitLab findings.
3. Show an unchecked package-update form.
4. Show unchecked false-positive approvals.
5. Show an unchecked source/config-fix form.
6. Ask whether to run an optional deep-dive software audit.
7. Generate the unresolved report and evidence ZIP.

All selections are human-owned. Canceling or declining authorizes no edits.
Blocked or failed work remains unresolved; it is not treated as remediation
success.

## What the server does

```mermaid
flowchart LR
  Human["Human approver"] -->|Unchecked selections| Server
  Host["VS Code or Cursor host AI"] -->|MCP tool calls| Server
  Server -->|Findings and next job| Host
  Server -->|Read findings and approved dismissals| GitLab
  Server -->|Package edits and supported line fixes| Checkout
  Host -->|Human-selected source fixes| Checkout
  Server -->|Reports and evidence ZIP| Reports["Local reports"]
```

The server owns the evidence, run state, package qualification, validation, and
reports. The host AI reads code and performs only human-selected source fixes.
The human approves package and source selections through native Windows dialogs
or the host elicitation form.

For source findings verified as false positives, the AI keeps a clear existing
justification or writes a short, plain-language explanation grounded in the
code. The explanation shown for approval is the comment sent through GitLab
GraphQL. The detailed review and supporting evidence stay in the local report.
Confirmed or uncertain findings are not eligible for false-positive dismissal.

For multi-checkout use, pass `repo_root` to tools when more than one checkout is
active. The server keys run state and progress by the resolved checkout path.
When two IDE windows target the same checkout, the run owner keeps its lock
through final report and archive publication. Overlapping audit submissions
and workflow advances return a busy response instead of queueing. Shared
diagnostics file locks have bounded waits, and editor progress delivery does
not block command output readers.

## Workflow

The workflow cannot skip required jobs.

```mermaid
flowchart TD
  Start["Human: run gitlab-security on this repo"] --> J1
  J1["1. Pre-checks"] --> J2["2. Download findings"]
  J2 --> J3["3. Package updates"]
  J3 --> J4["4. False-positive review"]
  J4 --> J5["5. Source and config fixes"]
  J5 --> J6{"6. Run deep-dive audit?"}
  J6 -->|Yes| Audit["Coverage report and unchecked audit fixes"]
  J6 -->|No| J7["7. Unresolved report and evidence ZIP"]
  Audit --> J7
  J1 -. Blocked or interrupted .-> J7
```

### Job descriptions

| Job | Description | Human/host/server responsibility |
|---|---|---|
| **1. Pre-checks** | Verifies Git safety, the checkout, the configured branch, and required tools before any remediation starts. Creates or reuses today's `security-fixes-YYYY-MM-DD` branch when appropriate. | Server performs checks and branch preparation. A dirty or unsafe worktree blocks edits until it is resolved. |
| **2. Download findings** | Retrieves active GitLab vulnerability findings, normalizes them, and separates package findings from source/config findings. | Server reads GitLab and retains full finding records locally. The human or host does not invent findings. |
| **3. Package updates** | Shows eligible updates for unchecked approval after exact-target review. If Windows needs more review evidence, it opens a shortlist first. | Host follows `version_selection_tool` when present, then reviews the selected targets. Human approves reviewed updates. Server edits, resolves dependencies, and validates the approved batch without running unit or integration tests. A GitLab-cited NuGet lockfile scopes the edit to its owning project; ambiguous ownership blocks the edit. The restore must resolve the approved version in that lockfile. |
| **4. False-positive review** | Groups candidate false positives and asks for independent, evidence-backed approval. | Human checks only findings to dismiss. Server submits only checked entries and verifies persisted GitLab `DISMISSED` / `FALSE_POSITIVE` state. |
| **5. Source and config fixes** | Shows unchecked GitLab source/config findings after package and false-positive work. | Human selects findings. Host AI applies selected source patches. Server records outcomes, validation, and unresolved work. |
| **6. Optional deep-dive audit** | Asks Yes/No before scanning additional source. A Yes run generates a coverage-checked report, then an unchecked finding-fix form. | Human consents and selects audit fixes. Host AI supplies reproduced defects and tests/checks. Server keeps report and coverage evidence. |
| **7. Final unresolved report** | Writes package blockers, unsuccessful code attempts, unselected audit findings, and report links, then creates the evidence ZIP. | Server generates the report and archive. The report can be shown even after an earlier blocker or partial failure. |

A job is not complete until its result receipt is saved. Canceling a selection
does not imply consent, but it permits the workflow to continue to the next job
unless that job is blocked by a real prerequisite.

The command runner allows a project-targeted NuGet restore only for an
absolute project path inside the checkout, without extra restore options.
For projects with Central Package Management enabled in the project or its
nearest `Directory.Packages.props`, a new transitive pin uses a project-local
`VersionOverride` rather than changing the shared file.
The update plan also lists existing lockfiles of projects that depend on the
owner through literal project references. Those lockfiles are refreshed before
locked validation, without running tests.

The newest eligible stable release is preferred, including major updates.
Known framework/runtime incompatibility, required source or test edits, and
licensing restrictions block an automatic package update. Unknown compatibility
does not: the update can reach human approval as a build-only trial. Exact-target
release, manager, and license review still apply. Release review responses include
the evidence fields and explain how to disclose unknown runtime compatibility.
Approved updates must pass
production build and exact-version resolution checks; those checks do not prove
runtime or test compatibility. Source findings require a cited source window and
an explicit host review.

## Native Windows selection

The native dialog implementation is in
[gitlab_security_mcp/approval/windows.py](gitlab_security_mcp/approval/windows.py).
Selection handoffs are in
[gitlab_security_mcp/approval/forms.py](gitlab_security_mcp/approval/forms.py).

Every checkbox starts unchecked, and the dialogs have no selection deadline.
After downloading findings, the server starts Job 3 selection on Windows.
If the checkout requires project rules to be read first, the response directs
the host to do that and open selection in the same turn. On hosts without
native dialogs, the download returns `select_security_fixes` as the next step.
Submitting a shortlist authorizes no edits. The host follows `next_tool` in
the same turn and receives evidence requests for just those choices. The host
reviews upstream release and license
documentation for each exact target and reports known blockers. Missing
runtime or caller evidence is disclosed before approval rather than treated
as a blocker, even for a major or transitive update.

The submitted reviews open final approval without authorizing edits. Canceling
or leaving the shortlist empty moves on to false-positive review without
package edits. If the entire package job cannot proceed, `complete_security_run`
requires `package_deferral_reason` with `defer_package_updates=true` and records
the blocker in the unresolved report.

Final approval shows the reviewed risks before authorizing server-owned package
or configuration work. Source fixes remain for the host AI. If the chat turn
is interrupted during package selection, false-positive review, or source work, `get_run_status`
can return the next tool for the same checkout; follow it without restarting
the run. A pending package review resumes from its latest evidence request.
If a code outcome submission is rejected, use the exact IDs in
`pending_ids` to correct it in the same turn without repeating edits or
approval. Native startup failures are saved to run state and do not authorize
edits.

## Architecture

| Area | Responsibility |
|---|---|
| `gitlab_security_mcp/server.py` | MCP tools, host handoffs, stdio process |
| `gitlab_security_mcp/engine.py` | Checkout-scoped run coordination |
| `gitlab_security_mcp/workflow.py` | Ordered workflow and handoffs |
| `gitlab_security_mcp/state.py` | Run snapshots and recovery state |
| `gitlab_security_mcp/approval/` | Windows dialogs and MCP elicitation |
| `gitlab_security_mcp/dependencies/` | Package manifests, catalogs, qualification, edits |
| `gitlab_security_mcp/review/` | Findings, false positives, official docs, guardrails |
| `gitlab_security_mcp/audit/` | Deep-dive software audit |
| `gitlab_security_mcp/progress/` | Status model and editor progress extension |
| `gitlab_security_mcp/gitlab/` | GitLab API and artifacts |

One MCP process serves multiple checkout engines, but each engine owns its own
HTTP clients, run state, progress task, and in-memory snapshot. The resolved
checkout path is the engine key. The software-audit prompt includes a language
contract only when the inventory contains that language. Completing generation
preflight unlocks source delivery and does not require a separate progress
message; other audit progress updates still require one. Coverage checks index
the current inventory by path and share cited-file line counts within a batch.
An invalid file receipt does not discard valid receipts in the same submission;
the response identifies the receipts that need correction.
An audit tool result does not copy its progress transcript. The final remediation
report is the tool text, and the structured result does not repeat that Markdown.

```mermaid
flowchart TB
  subgraph Host["Editor host"]
    Human["Human"]
    AI["VS Code/Cursor AI"]
  end

  subgraph MCP["GitLab Security MCP process"]
    Server["MCP stdio server"]
    Engine["Checkout Engine"]
    Workflow["Ordered workflow"]
    Approval["Native dialogs and elicitation"]
    Packages["Package qualification and edits"]
    Review["Finding, false-positive, and guardrail review"]
    Audit["Software audit"]
    State["Run and checkout state"]
    Reports["Report and evidence delivery"]
  end

  subgraph External["External systems"]
    GitLab["GitLab API"]
    Adapters["Advisory and publisher sources"]
    Checkout["Local Git/checkout"]
  end

  Human --> Approval
  AI -->|MCP tools| Server
  Approval --> Engine
  Server --> Engine
  Engine --> Workflow
  Engine --> State
  Workflow --> Packages
  Workflow --> Review
  Workflow --> Audit
  Packages --> Checkout
  Review --> GitLab
  Audit --> Checkout
  Packages --> Adapters
  Engine --> Reports
  Checkout --> Engine
```

## Installation

Choose one deployment per MCP connection.

| Method | Launcher | Use |
|---|---|---|
| Windows release ZIP | Installed `gitlab-security-mcp.exe` | Normal Windows deployment |
| Source checkout | `.venv\Scripts\python.exe server.py` | Development and source-only changes |
| macOS/Linux wheel | Dedicated virtualenv entry point | Non-Windows deployment |

### Windows

Requirements:

- Python 3.15.2 or newer
- Python `py` launcher
- Git
- PowerShell 7
- VS Code/Copilot or Cursor, when installing the progress extension

Extract `security-mcp-fixer_<UTC timestamp>_<version>.zip` and follow
[`installer.txt`](installer.txt) from the extracted folder. Finish active MCP
runs and close standalone Grok Build terminal sessions manually. Run step 2
from a standalone PowerShell 7 window; the ZIP's instructions contain the
exact wheel filename. `-RestartEditors` first attempts a normal close of VS
Code, VS Code Insiders, and Cursor, including Cursor-hosted Grok Build. If
editor processes remain in your Windows session, it asks before force-closing
them. Save your work first; declining stops the upgrade. The installer reopens
editors that had windows after a successful upgrade. Omit the option if the
editors are already closed.

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File ".\Install-GitLabSecurityMcp.ps1" -WheelPath ".\gitlab_security_mcp-<version>-py3-none-any.whl" -ConfigureEditors -RestartEditors
```

`-ExecutionPolicy Bypass` applies to this PowerShell process only; use it with a
trusted release ZIP. If Python 3.15.2 or a later 3.15 patch is unavailable, the
interactive Windows installer shows an error dialog and stops before changing
the installation. With `-NonInteractive` it reports the error in the console.

The installer checks prerequisites, pip dependencies, launcher locks, and editor
progress versions. Existing `gitlab-security-mcp.exe` entries in VS Code's
default profile, Copilot's separate `mcp-config.json` (`COPILOT_HOME` or
`~/.copilot`), and Cursor's user config are switched to the installed launcher.
`-ConfigureEditors` prompts
before adding a user-level MCP entry for VS Code's default profile or
Cursor/Grok Build, or switching a different local command to the installed
launcher. An approved switch replaces the command and removes old launch
arguments while preserving other settings.
Declined updates, remote entries, and entries already pointing to the
installed launcher are left unchanged. Use manual setup for another profile
or if registration is blocked by a non-JSON configuration. The installer saves
a VS Code agent-host approval for every `gitlab-security` tool. Start a new
chat after install to load it. If prompts remain, run **Chat: Manage Tool
Approval** and check the approval in the target repository. Use a
repository- or session-scoped approval where offered instead of **Allow
Once** on repeated calls. Non-MCP tools and result review can prompt separately.
Package, source, false-positive, and optional audit decisions still require
human approval. The installer also
writes a versioned VSIX fallback in the installed environment. In VS Code or Cursor, press
**Ctrl+Shift+P** and run
**Developer: Reload Window** after installation.
If an old server is still running, fully exit and reopen the editor. Open the
target repository and ask in Agent chat: **Run gitlab-security on this repo.**

### Source checkout

Windows:

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

macOS/Linux:

```bash
python3.15 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

Configure the editor to launch the absolute checkout `server.py` with its
checkout virtualenv Python. An absolute command is required. stdout is reserved
for the MCP protocol; logs are written to stderr.

## Editor configuration

### VS Code

VS Code supports the following MCP configuration shapes:

- Native Copilot: `mcpServers` in user `mcp-config.json`
- Editor-managed: `servers` in `.vscode/mcp.json`
- Workspace: `.mcp.json`

Use the Chat Customizations MCP view to verify discovery and tool approvals.
`host_permissions.py` can save a repository approval for the MCP server.

Example source launcher:

```json
{
  "servers": {
    "gitlab-security": {
      "type": "stdio",
      "command": "C:\\Users\\Example\\source\\gitlab-security-mcp\\.venv\\Scripts\\python.exe",
      "args": [
        "C:\\Users\\Example\\source\\gitlab-security-mcp\\server.py"
      ]
    }
  }
}
```

### Cursor and Grok Build

For the Windows release, use the installed launcher as an absolute stdio command.
[`installer.txt`](installer.txt) shows the shared Cursor/Grok Build local
configuration and the alternative Grok Build terminal registration. For a source
checkout, configure the absolute Python executable and absolute
[server.py](server.py) path instead. Restart the MCP connection after source or
wheel changes.

## Updating

For a source checkout, update the source and changed requirements, then restart
the MCP connection. No reinstall is needed for source-only changes.

For a wheel:

1. Stop editor MCP connections.
2. Close the clients, extract the new ZIP, and run the included installer.
3. In VS Code and Cursor, run **Developer: Reload Window**. Restart the MCP
   connection in each client you use.
4. Compare the MCP output startup version, the installed **GitLab Security
   Progress** extension version in each editor, and the ZIP version.

Do not install a wheel from this checkout over a running
`gitlab-security-mcp.exe`; Windows may lock it.

## Progress and reports

Live progress is written to `.security-mcp/progress.json` and mirrored in
`~/.cache/gitlab-security-mcp/progress/` by checkout. The bundled editor
extension is under [editor-progress/](editor-progress/).

Final reports and logs are retained under `.security-mcp/` and included in an
archive under `~/softwareSecurityAuditReports/`. Typical files:

| Artifact | Purpose |
|---|---|
| `<project>-security-remediation-report-<branch>.md` | Human-readable security report |
| `<project>-security-remediation-report-<branch>.json` | Structured report and findings |
| `<project>-unresolved-remediation.md` | Package blockers and incomplete fixes |
| `audit.jsonl` | Audit and handoff evidence |
| `http-timings.jsonl` | HTTP timing and error spans |
| `server.log` | Redacted server receipt |
| `command-logs/` | Captured command stdout and stderr |
| `lint-issues.json` | Lint findings |
| `run-state.json` | Final run state |

Concurrent NVD lookups share a small batch. A repeated CVE waits on the
in-flight result, and a leader that fails releases every waiter. Batches
preserve per-CVE evidence, the shared API rate limit, and retry cooldowns. HTTP timing records identify
NVD requests, and server diagnostics record the batch size, separately from
the network duration. CPU, memory, and GC samples describe the server process,
not compiler or build subprocesses.
Audit coverage and handoffs have separate task-performance records. Long
project names are shortened with a stable digest in report and archive names;
atomic writes use short temporary names independent of the destination name.
If GitLab rejects a pull because its SSO session is invalid, the run stops
and tells you to sign in again. Pull results and command logs retain the
sign-in URL's path but omit its query and fragment.

The optional software audit report adds a **Potential Solution** column to
each finding. Alongside the short **Solution** summary, it describes the
specific code change the AI would make and a focused regression check.
Conditional findings name what must be verified first. These are proposals,
not applied fixes; selecting fixes still requires separate human approval.

For new audits, the server discovers project AI instruction, rule, agent, and
skill files and asks the host to record their applicability before source
review. The host also records version-specific official documentation for the
primary stack, or an explicit limitation when it cannot be reviewed. It reuses
pages already read and opens additional pages only when a contract needs them.
This reduces repeated context but does not impose a fixed token budget. The server
checks the guidance list and hashes its files and the cited version sources; it
appends the host's documentation receipts and limitations to the report. These
are host attestations: the server cannot prove the AI read a page, identify
every framework, or guarantee identical findings across AI runs.

### AI context size

Tool discovery advertises only the supported workflow, including recovery and
approval tools. The legacy report endpoint still works by name but stays hidden.
The server sends static instructions on initialization and keeps discovery
schemas compact. Prompt caching is controlled by the editor and model provider;
repeated tool listings are not evidence of cache hits.
The final server log records the latest attributed host-turn usage or explicitly
says the host receipt was unavailable at archive time. A receipt written after
the archive closes remains in the editor's local usage store. Neither a missing
receipt nor the server's payload estimates say what was billed.

The local stdio server compacts JSON text without a proxy. Successful replies
don't repeat progress already sent as notifications. If the editor didn't
request notifications, routine package steps return their final line. Missed
notifications and failure diagnostics remain available in the bounded transcript.

Status shows recent package outcomes and a total. A client holding a status
snapshot can pass its `status_revision` as `previous_revision` to get an
`UNCHANGED` reply instead of another copy. Follow `next_tool` for outstanding
work; request full audit context only to recover a lost audit.

During manual package execution, omit `review` from `qualify_package_update`
only to reuse an existing exact-target qualification. A changed checkout,
target, or policy requires fresh evidence. New review input is validated in
full. Reuse never grants human approval or replaces build and resolution checks.
Full receipts remain in local run state and reports.
For a file with no candidates in any checked category, an audit receipt can
use `"checklist": "all_none"` instead of spelling out every `"none"`. The
server saves the full checklist and still requires the same evidence.

## Building and releasing

### Windows release ZIP

With PowerShell 7 and the checkout `.venv` ready, run:

```powershell
.\Build-SecurityMcpFixer.ps1
```

The build writes `dist/security-mcp-fixer_<YYYYMMDDTHHMMSSZ>_<version>.zip`
with the Windows installer, the freshly built wheel, and `installer.txt` at the
archive root. The timestamp is UTC and the version is taken from the built wheel.
The installer generates the matching progress VSIX from that wheel; no separate
VSIX download is needed. The build uses isolation by default. For local builds
with the required build backend already installed, `-NoBuildIsolation` reuses it.

In editor chat, **rebuild** creates this ZIP at the current version. **Increment
version and rebuild** bumps the patch version first, unless you specify another
version, then creates the ZIP with that version.

### Standalone wheel (macOS/Linux)

```bash
.venv/bin/python -m pip wheel --no-deps --wheel-dir dist .
```

The wheel name is
`dist/gitlab_security_mcp-<version>-py3-none-any.whl`.

### Version

Change only `__version__` in
[gitlab_security_mcp/__init__.py](gitlab_security_mcp/__init__.py):

```python
__version__ = "<version>"
```

The version drives wheel metadata, server reports, progress, and the progress
VSIX. The two `package.json` copies keep placeholder `"0.0.0"` and must not be
versioned manually.

The Windows installer writes
`gitlab-security-progress-<version>.vsix` in the install environment for manual
fallback.

## Development checks

Run the repository checks once after code changes:

```powershell
.\.venv\Scripts\python.exe -m ruff format gitlab_security_mcp server.py tests
.\.venv\Scripts\python.exe -m ruff check gitlab_security_mcp server.py tests
.\.venv\Scripts\python.exe -m pytest -q
```

After an `editor-progress` change, also run:

```powershell
Set-Location editor-progress
node --test test/
```

The test suite uses pytest parallelism and Python 3.15.2.

## Safety boundaries

- Never approve or infer a human selection.
- Never commit, push, open a merge request, or mutate release tags.
- Never dismiss a false positive without independent persisted read-back.
- Never invent a package target, API version, license term, or caller evidence.
- Never disable package supply-chain checks or regenerate a lockfile to discard
  provenance rejection.
- Never rerun or complete a selection after a native window is already pending.
- Never treat a build or HTTP success as proof that an advisory is resolved.
- Keep source edits, package edits, false-positive approvals, and audit findings
  in their own human-gated stages.

## Troubleshooting

| Symptom | Action |
|---|---|
| No package/source form appears | Verify native Windows desktop availability and MCP host form support. Inspect `server.log` for dialog startup or pipe errors. |
| Dialog opens on another monitor | Inspect `Approval window pid=... reported diagnostics`; the server falls back to the active monitor. |
| Dialog process fails | Use the process ID and exit code in `server.log`. No selection is authorized when startup or response parsing fails. |
| Package review is required | Supply exact-target release, license, and manager evidence in `package_reviews`; report known blockers and disclose compatibility unknowns. |
| `SOURCE_REVIEW_REQUIRED` | Call `verify_security_finding` and submit a cited source review. |
| False-positive remains unchanged | Compare local evidence with independent GitLab read-back for `DISMISSED` / `FALSE_POSITIVE`. |
| NVD returns 429/503 or times out | Review pacing and retry spans. Do not bypass rate limits or infer safety. |
| Cursor task cannot resume | Inspect Cursor Agent Host logs and switch models/start a new conversation if an agent loop is detected. |
| MCP tool list is stale | Restart only the correct MCP connection and reload the editor if discovery remains stale. |
| Launcher is locked | Close all VS Code/Cursor windows before reinstalling or upgrading the wheel. |

## Related documentation

- [Release history](docs/release-history.md)
- [Progress extension](editor-progress/README.md)
- [AI guardrails](ai/guardrails.md)
- [Quality sources](ai/quality-sources.md)
- [Design simplification](docs/design-simplification-plan.md)
- [Server engine pattern](docs/server-engine-pattern-plan.md)
- [Runtime AI handoff](docs/runtime-ai-handoff-plan.md)
