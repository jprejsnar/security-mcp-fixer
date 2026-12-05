# Package layout plan

Implemented. The job folders are `session/`, `review/`, `approval/`, `progress/`, `audit/`, `gitlab/`, and `dependencies/`. `server.py`, `engine.py`, `workflow.py`, `tool_commands.py`, and `commands.py` stayed at the package root.

Names that repeated the folder were shortened when the file moved: `findings_session.py` is `session/findings.py`, `false_positive_session.py` is `session/false_positives.py`, `package_session.py` is `session/packages.py`, `progress.py` is `progress/publish.py`, `progress_host.py` is `progress/host.py`, `progress_extension.py` is `progress/extension.py`, `audit_delivery.py` is `audit/delivery.py`, `audit_host.py` is `audit/host.py`, `package_releases.py` is `dependencies/releases.py`, and `alpine_packages.py` is `dependencies/alpine.py`. `approval.py` is `approval/forms.py`, `desktop_approval.py` is `approval/windows.py`, `gitlab_client.py` is `gitlab/client.py`, and `security_artifacts.py` is `gitlab/artifacts.py`.

The flat `gitlab_security_mcp/` package was 42 modules. A person opening it saw the process, the seven jobs, the finding decision, and the package catalogs as one alphabetical list. Grouping the existing modules into job folders makes that layout match the architecture diagram.

Folder names are the job: `session`, `review`, `approval`, `progress`, `audit`, `gitlab`, and `dependencies`. The Gang of Four names stay in the README diagrams. A `facade/` or `strategy/` folder would put one file in a pattern name and hide the work.

This plan moves files and updates imports. It does not add a plugin registry, an entry point per folder, a second session object, or a class hierarchy. `Engine` stays the checkout facade. The seven-job order stays in `workflow.py`. `commands.py` stays the only subprocess allowlist.

## What stays at the package root

These paths are the process, the safety order, and the names tests patch. Moving them would change the console script or the patch target without making the layout clearer.

| Path | Why it stays |
| --- | --- |
| `server.py` | Console script `gitlab_security_mcp.server:main`, tool registration, stdio |
| `engine.py` | `Engine`, the checkout lock, and the names tests patch on `gitlab_security_mcp.engine` |
| `workflow.py` | The seven jobs, `next_tool`, and checkpoint format 2, in one module |
| `tool_commands.py` | The closed synchronous-tool table `server.py` dispatches |
| `commands.py` | The subprocess allowlist |
| `state.py` | The in-memory run state |
| `util.py` | Shared path, redaction, and text helpers |
| `fanout.py` | The shared ordered worker pool |
| `git_ops.py` | Fail-closed local git |
| `report.py` | The job 7 human and JSON report |
| `host_permissions.py` | The editor's per-repository MCP approval |
| `editor_progress/` | Packaged extension bytes. Tests and the guardrail name this path |

`engine.py` keeps `_DELEGATED_IMPORTS`. `server.py` keeps `_SERVER_BRIDGE`. A name that moved modules still has to be imported on those modules when a test reads it there.

## Folders

Each new folder gets an empty `__init__.py`. The folder does not import `engine` or `server` at package import time. Callers import the module they need.

| Folder | Modules | A person looks here for |
| --- | --- | --- |
| `session/` | `prechecks.py`, `findings.py`, `fix_selection.py`, `false_positives.py`, `packages.py` | Checkout work behind an `Engine` method: prechecks, download, selection, dismissal, package batch |
| `review/` | `finding_assessment.py`, `package_resolvers.py`, `qualification.py`, `source_findings.py`, `config_findings.py`, `advisory.py`, `official_docs.py` | One finding decision, one ecosystem resolver, qualification evidence, cited source, config lines, advisories, publisher pages |
| `approval/` | `forms.py`, `windows.py` | The unchecked human boxes and the owned Windows dialogs |
| `progress/` | `publish.py`, `host.py`, `extension.py`, `run_recovery.py` | Editor progress, the request middleware, extension install, and the interrupted-run notice |
| `audit/` | `delivery.py`, `host.py`, `software_audit.py`, `software_audit_prompt.md`, `software_audit_fix_rules.md` | Prompt delivery, coverage receipts, continuation hooks, and the shipped prompt files |
| `gitlab/` | `client.py`, `artifacts.py` | GitLab GraphQL reads and dismissal, and local security-log cleanup |
| `dependencies/` | `manifests.py`, `releases.py`, `alpine.py`, `remediate.py`, `validate.py`, `versions.py`, `aaa.py` | Manifest location and edits, release catalogs, Alpine pins, the smallest fix, production validation, version checks, and the generated Arrange-Act-Assert test |

`review/package_resolvers.py` still does not import `finding_assessment`. `finding_assessment` still imports `review_container_package` from the resolvers. `workflow.py` still imports `Engine` inside the function that needs it. `progress/` and `run_recovery.py` still import `server` inside functions.

## Import rule for the move

The new path is the only path. Do not leave a module at the old flat path that re-exports the new one. A leftover shim puts the file back in the flat list, and a test patch can hit the shim while the caller uses the new module.

`approval` and `gitlab` become packages, so `import gitlab_security_mcp.approval` is the package. Public names are imported from `gitlab_security_mcp.approval.forms` and `gitlab_security_mcp.approval.windows`. Update every import and every `monkeypatch` or `patch` string in the same step that moves the file. `conftest.py` patches `gitlab_security_mcp.desktop_approval.available`; that string becomes `gitlab_security_mcp.approval.windows.available`.

Names patched on `gitlab_security_mcp.engine` stay patched there. The engine re-export is the patch target. Do not point those tests at the new home module unless the test is checking the home module itself.

## Packaging

`pyproject.toml` currently lists only the top package:

```text
packages = ["gitlab_security_mcp"]
```

Setuptools does not install a subpackage from that list. Replace it with package discovery before the first move:

```text
[tool.setuptools.packages.find]
include = ["gitlab_security_mcp*"]
```

`software_audit.py` reads the two prompt files with `files("gitlab_security_mcp")`. When those files move into `audit/`, that call becomes `files("gitlab_security_mcp.audit")`, and `[tool.setuptools.package-data]` lists them on `gitlab_security_mcp.audit`. `editor_progress/*` stays on `gitlab_security_mcp`.

## Steps

Do the steps in this order. Each step is one folder. Finish its imports, then run the suite once for that step. Stop if the suite fails.

1. Switch `pyproject.toml` to package discovery. Move nothing. Confirm `editor_progress` is still package data.
2. Move `session/`. `Engine` methods stay one-line delegates and keep `@_serialized`.
3. Move `review/`. The category-hook map and the resolver map stay closed dicts in their current files.
4. Move `approval/` and rename the two modules to `forms.py` and `windows.py`. Desktop task dicts move with the finishers. `server.py` still registers the MCP tools and still wraps the finishers with `_with_background_progress` and `_with_audit_activity` after those functions are defined.
5. Move `progress/`. Startup still only leaves the editor installation directory. The server still does not install the extension.
6. Move `audit/` and the two markdown files. Update the `files(...)` calls and package data.
7. Move `gitlab/`. GraphQL stays the vulnerability read and dismissal path.
8. Move `dependencies/`. `commands.py` stays the allowlist those modules call.
9. Update the README architecture flowchart, class diagrams, and artifact paths to the new module paths. Leave the dated December 1, 2026 notes as history.

After each step, from the checkout, with `.venv\Scripts\python.exe`:

```text
-m ruff format gitlab_security_mcp server.py tests
-m ruff check gitlab_security_mcp server.py tests
-m pytest -q
```

Use the warning filters the repository already uses for the suite.

## Leave in place

- One `Engine` per resolved checkout `Path`, and the Git-directory owner lock.
- Public MCP tool names. Hosts call `run_prechecks`, `list_security_findings`, and the other registered names.
- Human checkboxes starting unchecked. The public tool refusing a host-supplied choice.
- stdout as the MCP protocol and stderr as the log.
- The progress-extension byte comparison. This layout change does not edit `editor-progress`, so `__version__` stays.
- Advisory order: OSV, then GitHub, then NVD, written in `advisory.py`.
