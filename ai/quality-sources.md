# Quality sources

This file lists the public sources behind the startup guardrail. Cursor and VS Code do not load it. Follow the live page when it disagrees with that guardrail.

## Python

Sites: https://www.python.org/ and https://docs.python.org/

- Prefer the obvious, readable form. Explicit is better than implicit. Simple is better than nested. An error may stay out of the log only when the startup guardrail already records it in the result or in a warning. If a fact is ambiguous, look it up instead of guessing. That is PEP 20: https://peps.python.org/pep-0020/
- Match this repository's Ruff settings. Do not restyle unrelated code to satisfy a general style page. PEP 8 is the public baseline: https://peps.python.org/pep-0008/
- Use the standard library and current language docs for the module you touch. Check the versionchanged notes. Do not adopt syntax or APIs that need a newer interpreter than 3.15.2.
- Name exceptions you handle. Close files you open. Pass `encoding` for text. Keep public behavior stable when a cleanup is possible without a rewrite.
- Do not call a deprecated or scheduled-for-removal Python API. Use the current replacement on https://docs.python.org.
- Write dates and times as ISO 8601. `date.isoformat()` and timezone-aware `datetime.isoformat()` are the normal forms. A file or branch name may use `YYYY-MM-DD` or the basic form `YYYY-MM-DDTHHMMSSZ` when a colon is not legal.

## MCP servers

Site: https://py.sdk.modelcontextprotocol.io/

- An MCP server exposes tools, and may expose resources and prompts. This repository's product is its Python tools.
- A tool needs a stable name, a description of what it returns, validated inputs, and a structured error. Do not catch an error and return success.
- The client launches the server with an absolute command. stdio traffic stays on stdout. Diagnostics stay on stderr. `mcp.run()` serves stdio when no transport is given. Do not add Streamable HTTP, and do not build on the superseded SSE transport.
- Do not call a deprecated or scheduled-for-removal MCP API. Use `MCPServer` from `mcp.server`. Importing `FastMCP` raises `ModuleNotFoundError`.
- A TypeScript or LiteMCP sample is not this server. Do not port it to Node or replace the Python SDK.

## GitLab

Site: https://docs.gitlab.com/

- Read findings and dismiss false positives through the current GraphQL vulnerability API. Do not call the deprecated vulnerability REST API or a removed dismissal mutation.

## Cursor plugins and Copilot

Sites: https://cursor.com/docs/plugins and https://cursor.com/docs/reference/plugins

- The startup guardrail includes `ai/common.md` once. That block names the generated Cursor rule, the Copilot file, and why a root `AGENTS.md` is not added.
- A plugin may bundle rules, skills, agents, commands, and MCP servers. Declare names only, and let the user supply values.
