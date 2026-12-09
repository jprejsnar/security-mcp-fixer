# GitLab Security MCP

This repository contains a local Python MCP server for evidence-based GitLab
security remediation. It reads active findings, verifies package and advisory
evidence, prepares supported edits, and writes local reports. It runs over stdio;
it has no HTTP listener.

The server does not commit, push, open merge requests, or publish code. GitLab
findings are read-only except for human-approved false-positive dismissals.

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

For multi-checkout use, pass `repo_root` to tools when more than one checkout is
active. The server keys run state and progress by the resolved checkout path.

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
| **3. Package updates** | Shows eligible updates for unchecked approval after exact-target review. If Windows needs more review evidence, it opens a shortlist first. | Host reviews requested targets. Human approves reviewed updates. Server edits, resolves dependencies, and validates the approved batch without running unit or integration tests. |
| **4. False-positive review** | Groups candidate false positives and asks for independent, evidence-backed approval. | Human checks only findings to dismiss. Server submits only checked entries and verifies persisted GitLab `DISMISSED` / `FALSE_POSITIVE` state. |
| **5. Source and config fixes** | Shows unchecked GitLab source/config findings after package and false-positive work. | Human selects findings. Host AI applies selected source patches. Server records outcomes, validation, and unresolved work. |
| **6. Optional deep-dive audit** | Asks Yes/No before scanning additional source. A Yes run generates a coverage-checked report, then an unchecked finding-fix form. | Human consents and selects audit fixes. Host AI supplies reproduced defects and tests/checks. Server keeps report and coverage evidence. |
| **7. Final unresolved report** | Writes package blockers, unsuccessful code attempts, unselected audit findings, and report links, then creates the evidence ZIP. | Server generates the report and archive. The report can be shown even after an earlier blocker or partial failure. |

A job is not complete until its result receipt is saved. Canceling a selection
does not imply consent, but it permits the workflow to continue to the next job
unless that job is blocked by a real prerequisite.

Package findings require exact-target compatibility, runtime, license, and
manager evidence. Major updates require caller/API review. Unit and integration
tests are not substituted for package build and resolution validation. Source
findings require a cited source window and an explicit host review.

## Native Windows selection

The native dialog implementation is in
[gitlab_security_mcp/approval/windows.py](gitlab_security_mcp/approval/windows.py).
Selection handoffs are in
[gitlab_security_mcp/approval/forms.py](gitlab_security_mcp/approval/forms.py).

Every checkbox starts unchecked, and the dialogs have no selection deadline.
If Job 3 starts with a shortlist, submitting it authorizes no edits. The host
waits on the returned `next_tool` and receives the missing reviews for just
those choices in the same turn. It then submits those reviews to open final
approval; no chat message is needed between dialogs. Canceling or leaving the
shortlist empty moves on to false-positive review without package edits. The
host can also defer the shortlist if it cannot complete the reviews.

Final approval shows the reviewed risks before authorizing server-owned package
or configuration work. Source fixes remain for the host AI. Native startup
failures are saved to run state and do not authorize edits.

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
contract only when the inventory contains that language. An audit tool result
does not copy its progress transcript. The final remediation report is the tool
text, and the structured result does not repeat that Markdown.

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
| Windows wheel + installer | Installed `gitlab-security-mcp.exe` | Normal Windows deployment |
| Source checkout | `.venv\Scripts\python.exe server.py` | Development and source-only changes |
| macOS/Linux wheel | Dedicated virtualenv entry point | Non-Windows deployment |

### Windows

Requirements:

- Python 3.15.2 or newer
- Python `py` launcher
- Git
- PowerShell 7
- VS Code/Copilot or Cursor, when installing the progress extension

Close VS Code and Cursor before upgrading a wheel installation.

```powershell
.\Install-GitLabSecurityMcp.ps1 -WheelPath ".\dist\gitlab_security_mcp-<version>-py3-none-any.whl"
```

The installer checks prerequisites, pip dependencies, launcher locks, and editor
progress versions. It also writes a versioned VSIX fallback in the installed
environment. Reload open editor windows after installation.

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

### Cursor

Configure an stdio MCP server in Cursor settings with the absolute Python
executable and absolute [server.py](server.py) path. Restart the MCP connection
after source or wheel changes.

## Updating

For a source checkout, update the source and changed requirements, then restart
the MCP connection. No reinstall is needed for source-only changes.

For a wheel:

1. Stop editor MCP connections.
2. Close all VS Code and Cursor windows.
3. Run the Windows installer with the new wheel.
4. Check `gitlab-security-mcp --version` or server progress for the new version.
5. Reload/restart the editor connection.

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

Concurrent NVD lookups share a small batch. Batches preserve per-CVE evidence,
the shared API rate limit, and retry cooldowns. HTTP timing records identify
NVD requests, and server diagnostics record the batch size, separately from
the network duration. CPU, memory, and GC samples describe the server process,
not compiler or build subprocesses.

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

## Building and releasing

### Wheel

Windows:

```powershell
.\.venv\Scripts\python.exe -m pip wheel --no-deps --wheel-dir dist .
```

macOS/Linux:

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
| Package review is required | Supply exact-target, runtime, compatibility, license, and manager evidence in `package_reviews`. |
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
