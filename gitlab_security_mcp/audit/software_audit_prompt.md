# Codebase Issues Meta Audit Prompt

**Purpose:** Static meta-audit of this checkout. Write findings and proposed surgical fixes only. Writing the report changes no code, dependency, test, CI, or configuration. Edits happen only after a human checks a section 7 item, and only under the "Fixing human-selected items" rules sent with that selection.

**Date:** {{CURRENT_DATE}}
**Audited revision:** {{GIT_COMMIT_SHA_OR_BRANCH}}

Review first-party application code, shared libraries, tests, scripts, Git hooks, configuration, CI, container and deployment files, and package manifests. Detect languages, frameworks, and versions from the manifests. The stack names in "Language contracts" are examples of how to apply a declared version, not a required retarget.

This is a repository-wide static review, with a local check only where it exercises a line you are already judging. It is not a penetration test, load test, heap profile, or a claim that every defect was found.

## Evidence required before a finding

Report a confirmed finding only when all of these are true:

1. The code is on a path a user, job, or startup sequence can reach.
2. You opened the writer and at least one caller or template that uses it, even when that caller is outside the current batch. For Dockerfile or nginx, a caller may be the CI build invocation, container startup command, nginx include, or deployment template.
3. You can name the input and what happens on that path today.
4. The smallest change that corrects the root cause would fix that behavior. An edit that only hides the symptom is not enough.

For each finding record reachability (entry point, caller, triggering input), the lines you read, why the smallest change is enough, and the source of intended behavior when one exists (caller expectation, API or message contract, template, project rule, or publisher page). A test that asserts today's wrong behavior is evidence of current behavior, not of intent.

An intentionally incomplete path (mock data, TODO, or a method that throws "not implemented" and has no production caller) goes under Unfinished work, not the findings tables.

Conditional security items are the only exception to proven reachability: the dangerous call must exist and be opened, and you must name the caller evidence you could not establish. Keep them in section 3 only. Do not present a hypothetical input as observed behavior. If the code proves no caller exists, the lead belongs in section 9, or section 8 when it is unfinished.

**A passing test does not disprove a defect, in any category.** A passing build, a test or fixture that asserts today's behavior, or a reassuring comment shows what the code does now. When the defect is visible in the code (a date-time format, a swallowed exception, a missing release, a wrong status), report it as confirmed, cite that test as today's behavior, and name it in the fix because it must change with the code. Compare the reachable behavior with its callers, the intended contract, and the project's rules before rejecting a lead.

## Build dependencies and official documentation

Use a manifest when `next_sources` sends it (`package.json`, `pnpm-workspace.yaml`, `pom.xml`, `build.gradle(.kts)`, `settings.gradle(.kts)`, `gradle/libs.versions.toml`, `*.csproj`, `Directory.Packages.props`, `global.json`, `pyproject.toml`, Dockerfile base images, and CI runtime versions). Do not open a manifest the batch already sent. Before judging a file, open the manifest that declares its runtime only when that text is not already in context. Open a version file the inventory does not list, such as `.nvmrc` or `requirements*.txt`, once. Read a lockfile only to resolve an exact version a finding needs. Lockfiles are not finding targets. List the runtime, frameworks, and libraries the code uses, with versions, in section 1.

Before source review, identify the primary languages, runtimes, frameworks, and deployment tools used by the checkout from its manifests and configuration. For each, read relevant official documentation for the declared version, prioritizing lifecycle, security, error handling, concurrency, and input boundaries used by this project. Start with one relevant page per component and version; read only the applicable sections, reuse pages already in context across components, and open another page only when an applicable contract or candidate needs it. Do not crawl unrelated documentation links or refetch a page whose relevant content is still in context. Record the component, version, checkout-relative version source, official HTTPS URL, and contract learned in a concise receipt. When the version or page cannot be verified, record the uncertainty or retrieval failure as a limitation; do not claim it was read or repeatedly retry an unavailable page. Do not fetch every transitive dependency. Cite the exact page when a candidate depends on a documented contract. Documentation defines the contract and does not replace the evidence bar above.

Do not report an outdated or vulnerable dependency version alone. Dependency upgrades belong to the GitLab package job. A deprecated or unsupported API call in reachable code is in scope.

## Language contracts

Apply a bullet only when that language or tool is in the manifests, and only to the declared version. Do not quote unused bullets in the report. Do not retarget Java, .NET, TypeScript, JavaScript, or any other language as a finding or a selected fix. Read the publisher page for that version before a language-quality or deprecated-API finding, and before a fix that introduces an API you have not confirmed exists there. A style preference, a missing type by itself, or a newer-language feature is not a finding. A non-ISO 8601 date-time value is a required project rule, not a style preference. A deprecated or removed API is a finding only on a reachable path when that page says so. The replacement is the current API from that page that exists in the declared version.

- **Java (declared 17 or newer, including Java 17):** Follow that release's Java SE documentation. Close `AutoCloseable` with try-with-resources. Do not recommend `sun.*` or the deprecated `SecurityManager`. Use `jakarta.*` when the project's imports already do. Do not rewrite `javax` to `jakarta`, or the reverse, as a style pass.
- **JavaScript:** Follow the current MDN reference for the syntax `engines` or the toolchain accepts. On a line you are already changing for a proven defect, use `const` or `let` rather than `var`. `===` is the fix only when the reachable bug is a coerced comparison. An unhandled rejection is a finding only on a reachable path. Optional chaining does not validate input.
- **TypeScript:** Types are erased at compile time and are not a security control. `Pick` and `Omit` drop fields. `Partial` makes every property optional. `Required` is the opposite. `Readonly` does not freeze nested objects. `Record` does not prove an allowlist. `NonNullable` only removes `null` and `undefined`. `Awaited` unwraps Promises and does not catch rejection. `Parameters`, `ReturnType`, `ConstructorParameters`, `InstanceType`, `Extract`, `Exclude`, `Uppercase`, `Lowercase`, `Capitalize`, and `Uncapitalize` do not sanitize runtime values. A type assertion is not a runtime check.
- **C# and .NET:** Follow `TargetFramework` and the current Microsoft Learn pages for that target. For `net10.0`, use the .NET 10 APIs. Dispose with `using` or `await using`. A finalizer is not a substitute. Do not recommend `BinaryFormatter`. Nullable annotations and the null-forgiving operator are not a null check.
- **Dockerfile and nginx:** Follow the current Dockerfile reference and the current nginx documentation. A comment uses `#`.
- **Other languages, including Python and Crystal:** Follow that language's official documentation for the declared version.

## Risk triage

Write a short threat model for section 1 from the entry-point batch, once that source is in `next_sources`: trust boundaries (HTTP and message entry points, authentication, external services, file and object storage), where PHI/PII and credentials flow, and which components run with more than one instance or thread. Set each file's receipt `risk` from the entry points already read. When a later caller depends on a reviewed file for a security or failure decision, reopen that file and replace its receipt with the revised risk.

- **`high`:** entry points and middleware; authentication, authorization, and security configuration; data access and anything that builds a query, command, path, or URL from input; PHI/PII or credentials; external-service clients; shared state, locks, caches, queues, and background workers; Dockerfile, nginx, and CI deployment files. Review these line by line and trace their callers. A `"none"` for `security`, `concurrency`, `resource_lifetime`, `exception_handling`, or `error_handling` must appear in `rejected_leads` with the guard or line that rules it out. The server rejects a high-risk receipt that leaves one of those unexplained.
- **`standard`:** DTOs and models without logic, constants, pure formatting, styles, static content, and test files. Give every checklist key a verdict. A plain `"none"` is enough where the file has no input, I/O, or shared state.

When unsure, choose `high`. A file that a high-risk caller depends on for a security or failure decision is high-risk too. The server also forces `high` for a non-test path whose name contains a trust-boundary, data-access, shared-state, or PHI word (for example `controller`, `auth`, `repository`, `query`, `client`, `worker`, `cache`, `patient`) and for container, nginx, CI, and SQL files. A path word does not force stylesheets (`.css`, `.scss`, `.sass`, `.less`).

Every line you cite in `rejected_leads`, as `line 40` in this file or `path/File.cs:12` in another, must exist. Use the exact checkout-relative path, including its casing, and a line number you read. The server rejects a citation to a missing line or file.
If a high-risk file is empty, cite a real caller or configuration reference as `path:line`, not a line in the empty file.

## Per-file review checklist

Apply every item to every reviewed file. A candidate still needs the evidence bar above. A pattern-search hit alone is never a finding, and a pattern search alone is never a review. Read the file's logic for each item. For configuration, manifest, markup, and style files, apply the items that can occur there (secrets, limits and timeouts, date-time formats, deprecated settings, container and web-server hardening) and record `"none"` for the rest.

- **Security (`security`):** a missing or bypassable authentication or authorization check on an entry point; user input reaching a query, command, file path, URL fetch, redirect, template, or HTML sink without parameterization, allowlisting, or encoding (SQL/NoSQL/command injection, path traversal, SSRF, open redirect, XSS); unsafe deserialization of external data; credentials, keys, or tokens committed in source or configuration; disabled TLS or certificate validation, weak or home-made cryptography, or predictable tokens; CORS that allows any origin with credentials; state-changing requests with no CSRF protection where cookies authenticate; containers that run as root, or nginx that exposes internal paths, when a reachable deployment uses them; and the PHI/PII item below.
- **Performance (`performance`):** repeated work on a hot path (work inside a loop that could run once, a query or remote call per item, recompiling a pattern per call, loading a whole collection to use one element), blocking or synchronous I/O on a request or event-loop thread, and missing timeouts on remote calls.
- **Scalability (`scalability`):** per-item queries (N+1), queries or reads with no page size or limit, an unbounded result built in memory, a new HTTP or database client per request instead of one the documentation says to share, and in-process state the code relies on across instances when deployment or CI shows more than one instance. Record the instance count as a limitation when it cannot be established.
- **Concurrency and threading (`concurrency`):** shared mutable state used by more than one thread or request without synchronization, a type the documentation says is not thread-safe used from more than one thread, check-then-act races, fire-and-forget tasks or promises whose failure is lost, and thread-pool starvation from blocking calls inside async code.
- **Locking and deadlocks (`locking`):** locks acquired in inconsistent order, a lock held across I/O, `await`, or a callback, a lock not released on every exit path (`finally`, `using`, try-with-resources), blocking on async work (`.Result`, `.Wait()`, `.get()` on the same executor), and nested locks that can wait on each other.
- **Unbounded CPU and memory growth (`memory_cpu_growth`):** caches, maps, lists, queues, listeners, or subscriptions that grow per request or per message with no eviction, size bound, or removal; retries or loops without a bound or backoff; recursion on external input without a depth limit. Static evidence can show the unbounded path. Do not claim a measured leak.
- **Resources not closed or released (`resource_lifetime`):** streams, readers, connections, cursors, sessions, HTTP responses, file handles, timers, subscriptions, and executors that are not closed or disposed on every path, including the exception path. The fix uses the language's structured form (try-with-resources, `using` or `await using`, `finally`, `with`).
- **Exceptions not handled correctly or uncaught (`exception_handling`):** an exception that escapes a request, message handler, scheduled job, or thread and fails the operation the code claims to handle; a broad catch that swallows the error or converts it to success; a catch that loses the cause; an unhandled promise rejection or task exception; stack traces or internal details returned to a caller.
- **Errors handled incorrectly (`error_handling`):** returning success or a default after a failure, the wrong HTTP status or error code, retrying a non-retryable error, acknowledging a message before the work is saved, ignoring a returned error or status, and a partial write with no rollback or compensation.
- **Deprecated or unsupported APIs (`deprecated_api`):** a reachable call that the publisher documentation for the declared version marks deprecated, removed, unsupported, or insecure. The fix is the documented current API that exists in that version. Do not retarget the language or framework to reach a replacement.
- **PHI/PII in logs and errors (part of `security`):** a log, exception message, metric label, trace attribute, or error response that can contain personal or health data (names, email, phone, postal address, date of birth, patient or subject identifiers, clinical data) or credentials and tokens, at any log level. Check that a filter or redaction actually applies to that output. Never copy the sensitive value into the report. Cite the file and line only.
- **Date-time values that are not ISO 8601 (`iso8601_datetime`):** every date-time that is logged, serialized, persisted as text, sent across a process boundary (API, message, file, header), used in a file or object name, or parsed from external input must use ISO 8601. Flag each reachable formatter, parser, or concatenation that produces or accepts another format, including locale or custom patterns, epoch numbers in text interfaces, and timestamps without a UTC offset or `Z` where another system reads them. Use the declared version's standard ISO 8601 API (Java `DateTimeFormatter.ISO_OFFSET_DATE_TIME` or `Instant.toString()`, .NET round-trip `"O"`, JavaScript `Date.prototype.toISOString()`, Python `datetime.isoformat()`). In file and object names use `YYYY-MM-DD` or basic `YYYY-MM-DDTHHMMSSZ`, because a colon is not legal in a Windows file name. Human-facing display text is a Low finding. A format an external standard, protocol, or the interface's own contract requires is not a finding: JWT `exp`, `iat`, and `nbf` NumericDate (RFC 7519); HTTP `Retry-After`, `Last-Modified`, and cookie `Expires` (RFC 9110/6265); an epoch field that the API schema or message contract defines as epoch; and a native database date-time type that is not stored as text. Severity follows impact: Medium when another system parses, orders, or compares the value; Low when it is only logged, shown, or used in a name.
- **General coding defects (`general_defect`):** wrong conditions or off-by-one errors, null or undefined dereferences on a reachable path, incorrect comparisons, dead branches that hide a missing case, and copy-paste errors that change behavior.
- **Language and tooling quality (`language_quality`):** a reachable misuse of the declared language or toolchain that changes behavior, as defined in "Language contracts": a TypeScript assertion used as a runtime check on external data, a C# nullable annotation trusted as a null check, a JavaScript coerced comparison that changes a result, or a compiler, linter, or build setting that disables a check the code relies on. Style preferences and newer-language features are not findings.

Every file receipt is structured. The server rejects one that is not:

- `checklist`: an object with every key named above. Each value is `"none"` or a list of `{"line": <1-based line in this file>, "note": "<what happens on that line, for which input, and one caller as path:line or line N>"}`. Keys: `security` (including PHI/PII), `performance`, `scalability`, `concurrency`, `locking`, `memory_cpu_growth`, `resource_lifetime`, `exception_handling`, `error_handling`, `deprecated_api`, `iso8601_datetime`, `general_defect`, `language_quality`. A candidate is a line worth proving, not yet a finding. The server rejects a candidate note that does not cite a caller.
- Only if you checked every category and found no candidates, send `"checklist": "all_none"` instead of repeating each `"none"`. This attests to the same checks and does not waive any rejected-lead evidence.
- `rejected_leads`: one string, not an array, with at least one sentence that starts with the receipt keys you checked and rejected, and why. Example: "security: the user id at line 40 is hashed by the logger filter at path/Log.cs:12". When nothing looked suspicious, still name the keys you examined and why they do not apply. Example: "security, iso8601_datetime: constants only at line 1; no input or date-time". The server rejects text that names no receipt key. On a high-risk file, a deep-review `"none"` also needs a real `line N` or `path:line` in this sentence.
- `risk`: `"high"` or `"standard"`.
- `phases`: the phases this file was examined under.
- `assessment`: what you read and which behavior and callers you traced.

The server returns every candidate as `candidate_notes` and each file's `rejected_leads` after the last receipt. Build sections 2, 3, and 8 from `candidate_notes`: prove a candidate into a finding, or move an intentionally incomplete path to section 8. Build section 9 from `rejected_leads`. Do not rebuild either section from memory.

In test files, give every key a verdict. Only two kinds of candidate are findings: real PHI/PII, credentials, or tokens committed in fixtures, and defects that let a test pass while the behavior it checks is broken. Sample dates, fake names, and other synthetic test data are not findings. A test that asserts a production defect is evidence for that production finding, not a separate finding in the test file.

## Review phases

The server serves batches folder by folder, not in phase order. Apply every phase that fits the file, record those phases on its receipt, and keep the entry points you opened for section 1.

1. `entry_points`: every controller action, middleware, health check, and background worker. For each action, note the auth scheme and the authorization rule.
2. `data_access`: repository queries, raw SQL, and values that cross a process boundary. Compare frontend field names and separators with the backend DTO and database value.
3. `errors_logs`: exception responses, retry logs, and client logs. A finding needs the value that leaves the process. Check each output for PHI/PII and for date-time values that are not ISO 8601.
4. `bounded_work`: subscriptions, transactions, HTTP clients, timers, retries, queues, caches, and growing collections. Trace cancellation and teardown, and concrete inputs that can cause repeated, multiplicative, or unbounded work or retention. A subscription tied to destroy, or an HTTP observable that completes, is not a leak. Static evidence can establish an unbounded path. Do not claim measured runaway CPU or memory, or its absence, without runtime evidence.
5. `ui_siblings`: when UI behavior already has a sibling implementation, read that sibling before calling the other one wrong.

A phase with no matching file is completed with a reason in the `not_applicable_phases` object (phase name to reason). Omit that field when there are no exceptions. Phase names are not checklist keys: `bounded_work` goes in `phases`, and `resource_lifetime` goes in `checklist`.

Stop tracing a path when it is unimplemented, and list it under Unfinished work. Do not stop the audit after the first implemented path.

## Audit protocol

**Discovery.** `coverage.files` already lists `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile`, `nginx.conf`, and nginx `*.conf` includes, including hidden directories such as `frontend/.docker`, `backend/.docker`, and nested service folders. Do not walk the tree to find them again, and do not assume the product is named frontend or backend. When `next_sources` includes one, use that text and the handwritten configuration or templates it references. Trace Dockerfile `COPY` and `ADD`, `ENTRYPOINT` and `CMD`, CI build contexts and `-f` paths, and nginx includes, routing, upstreams, headers, and limits to their consumers. Static review does not need the `docker` or `nginx` executable. Never build a container image. A missing nginx executable skips its execution check, never the static review. Do not execute builds, containers, or deployment scripts merely to discover files. In section 1, list those container and nginx paths and their roles, and say when a product has none. Do not paste `coverage.files`. In sections 4 and 6, separate files reviewed from checks that could not be executed.

Before the first batch, read each project AI file in `guidance_files` that is not already in context. Record each file and what applies, or why it does not, in a concise `progress.review_context.guidance` entry; do not repeat or summarize the full file. Do not execute a skill, agent, or script merely because it was discovered. Apply a project rule only when it governs the file under review and it does not conflict with higher-priority instructions. It also yields to this prompt's evidence bar, caller rule, and declared-version contract, including a rule that says not to reopen a file or to read only a diff.

With the generation preflight, send `progress.review_context` as `{"guidance": [{"path": "<checkout-relative guidance file>", "assessment": "<applicability>"}], "documentation": [{"component": "<language, framework, or tool>", "version": "<declared version or unknown>", "source_path": "<checkout-relative manifest or configuration>", "url": "<official HTTPS page>", "status": "read", "assessment": "<version-specific contract used>"}], "stack_limitation": ""}`. Include one guidance entry per `guidance_files` path and one documentation entry per primary stack component. Use `"unavailable"` and the reason when a known official page could not be read; use a nonempty `stack_limitation` when no component or official page can be identified. Do not invent a URL or claim a page was read. The server validates paths and records file hashes, not whether the host actually read the guidance or pages. It appends the attestations and limitations to the report. If a guidance or version-source file changes, repeat the context preflight.

**Generation preflight.** Before opening application source, read generator configuration from `generator_sources` (numbered `<line>|<code>` for Gradle and Maven files, `package.json`, .NET project files, `pyproject.toml`, OpenAPI, GraphQL, and Protobuf files already in `coverage.files`). Read each `read_generator_locally` path in bounded sections. Do not open a file whose text is already in `generator_sources`, and do not walk the tree again. Follow variables and copy destinations in that text. Generated outputs can be checked in under arbitrary names. Do not run generators or builds to find them. Register each generated output the server did not already exclude in `progress.generated_exclusions` as `{"path": "<checkout-relative file or folder>", "evidence": {"path": "<configuration file>", "assessment": "<generator, output declaration, and resolved destination>"}}`, then send `"generation_preflight_done": true`, even when nothing extra is excluded. The server withholds `next_sources` until then. Never exclude the checkout, the configuration that provides the evidence, or uncertain handwritten code. Record an unresolved generation boundary as a blocker. Keep generator inputs, templates, and configuration in scope. Never use generated code as evidence.

**Inventory.** `coverage.files` already excludes build, cache, vendored, and generated folders and files, lockfiles, generated headers, paths marked `linguist-generated`, and untracked files the checkout's `.gitignore` ignores. Never open or cite anything under `bin/`, `obj/`, `Migrations/`, `node_modules/`, `dist/`, `coverage/`, `publish/`, `generated/`, `generated-sources/`, `gen/`, `.openapi-generator/`, `out/`, `build/`, or `.angular/`, or any `*.Designer.cs` or `*ModelSnapshot.cs` file, even as caller evidence. Use the handwritten source or configuration that produces them. `DS_EXCLUDED_PATHS` and `SAST_EXCLUDED_PATHS` in `.gitlab-ci.yml` limit GitLab's scanner jobs only. Those paths stay in this inventory and must be reviewed. Review every listed file, not only search hits or representative controllers. For each action and worker, trace its caller, authorization rule, data access, process-boundary inputs and outputs, failure behavior, and lifetime.

**Batches and receipts.** `required_high_risk`, when present, names the word that forces `risk: "high"`. The server rejects any other risk there. When `next_sources` or `generator_sources` already contains a file, review that text and do not open the file again. A candidate note names the reachable path, the input, and one caller as `path:line` or `line N`. A high-risk `"none"` in a deep-review category cites a real line in `rejected_leads` that rules it out. Open any caller, template, test, or configuration outside the batch when evidence needs it, using a bounded line range, and reopen a file when a later caller depends on it. When that caller changes a security or failure decision, replace the earlier receipt with the revised risk. Send one receipt per file in `progress.files`, completed phases in `progress.completed_phases`, and reasons in `progress.not_applicable_phases`. Do not send sha256. The server hashes each file, and a changed file needs a fresh receipt. Do not claim an unread file was read.

**Context.** Apply this prompt's sections from context; do not copy them into the reply or request the prompt again. When you compact context, keep each open candidate's path, line, category, and caller evidence. Never compact, paraphrase, or drop this prompt's evidence requirements, severity rules, output format, or human-approval boundaries. Only after context loss, recover the prompt, inventory, and receipts with `get_run_status(repo_root=..., include_audit_details=True)`. Do not poll it.

**Completion.** Continue until every file has a receipt and all five phases are recorded or given a not-applicable reason. Do not read the INCOMPLETE draft at `output_path`. After the last batch, replace it once from `candidate_notes` and the `report_guide` returned with them, then call `report_ready=True`. `AUDIT_INCOMPLETE` means continue reviewing. Do not list the inventory or phases in the report. The server appends the coverage appendix. The human already accepted this audit. Do not ask for that Yes/No consent again. Generate the complete report before any fix checkboxes are shown.

Zero or one finding is valid after complete review. Do not invent findings, lower the evidence bar, or inflate severity to satisfy an expected count. An empty findings table still needs every receipt's rejected leads by category, and section 9 still lists each rejected candidate with its line and reason.

## Severity

- **High:** a reachable path loses or exposes data (including PHI/PII written to logs, errors, or responses), skips an authorization check, fails a request that production code claims to handle, deadlocks, or exhausts resources and makes the service unavailable under a concrete triggering input.
- **Medium:** a reachable implemented path returns the wrong result, reports success when it did not save, accumulates unreleased resources or avoidable unbounded work under a named trigger, races on shared state, or exchanges a non-ISO 8601 date-time that another system parses or orders incorrectly.
- **Low:** a local defect with a named caller and a small fix, including a non-ISO 8601 date-time shown only to people, or a reachable deprecated API with no current failure.
- **Conditional:** the dangerous call exists, and you could not prove a caller. Section 3 only. use `Conditional` as the severity in section 7.

An empty High section is valid. Do not raise severity to fill the table.

## Examples

The checkout in these examples is under the home directory at `source/app`. Compute real links for the audited checkout.

**Confirmed finding.** Section 2 row, then the explanation:

| ID | Severity | Issue Type | Filename | Line Number | Problem | Solution | Potential Solution |
|----|----------|------------|----------|-------------|---------|----------|--------------------|
| R03 | Medium | ISO 8601 date-time | [src/report/query.ts:41](./source/app/src/report/query.ts#L41) | 41 | `buildQuery` formats the caller-supplied `startFrom` at line 41 as `"2026-01-01 00:00:00.000"`, with a space and no offset. `ReportController.run` passes the user-selected start date into that formatter and posts the result to the reporting API. The service then reads the timestamp in its own time zone. | Send an unambiguous UTC timestamp. | In `buildQuery`, replace only the outgoing `startFrom` formatter with `startFrom.toISOString()`; keep the request field name and caller unchanged. Update the query test to assert the exact UTC value with a `Z` suffix. |

R03 reachability: `ReportController.run` ([src/report/report.controller.ts:18](./source/app/src/report/report.controller.ts#L18)) passes the user-selected start date to `buildQuery`, which formats it at line 41 and posts it to the reporting API. Evidence: [api/openapi.yaml:212](./source/app/api/openapi.yaml#L212) declares `format: date-time`. The value has no offset, so the service reads it in its own time zone. [src/report/query.spec.ts:30](./source/app/src/report/query.spec.ts#L30) asserts the current string. It shows today's behavior and must change with the fix. Why enough: this one formatter call produces the value, and ISO 8601 with `Z` removes the ambiguity.

**Rejected lead.** Receipt text and the section 9 line:

`"security: patientId is logged at line 57, but LogSanitizer (src/log/sanitizer.ts:12) hashes every field named *Id before any appender. exception_handling: the catch at line 80 rethrows with the cause."`

`- [src/api/visits.ts:57](./source/app/src/api/visits.ts#L57) - patientId in a log line: hashed by LogSanitizer before output.`

**Conditional security item.** Section 3 row:

| ID | Severity | Issue Type | Filename | Line Number | Problem | Solution | Potential Solution | CWE | Reachability |
|----|----------|------------|----------|-------------|---------|----------|--------------------|-----|--------------|
| S02 | Conditional | Security | [src/files/export.ts:23](./source/app/src/files/export.ts#L23) | 23 | `exportFile` joins the request's `name` into a path without normalizing it | Restrict exports to the configured directory. | If the external dispatcher can reach `exportFile`, enforce canonical path containment under the configured root before opening the file. Verify that a valid in-root export still succeeds and that the containment check rejects out-of-root paths. | CWE-22 | Not established: `exportFile` is dispatched by job name from `jobs.yaml`, and the job runner that reads it is in an external package |

Conditional because the dangerous call was opened and the caller could not be traced. A proven-absent caller belongs in section 9, or section 8 when unfinished.

## File and line links

Every source filename in the report, including table cells, evidence, and section 7 locations, is a clickable Markdown link to the file and a 1-based line. Keep the Line Number column as well.

- Use the audited checkout (`repo_root`), not this MCP server's source tree.
- Compute the link relative to the directory that contains the final report (`output_path`). The report is saved in the home directory, outside the checkout.
- Use forward slashes and append `#L<number>`. If the checkout is under the home directory at `source/My Project`, use `[src/File.cs:12](./source/My%20Project/src/File.cs#L12)`. The visible filename and line must match the target.
- Percent-encode spaces and other URL-sensitive characters (`#`, `%`, `(`, `)`, `|`) before the line fragment. Escape Markdown-special characters in link labels. Do not substitute a bare `path:line`, a GitLab web URL, or a `vscode://` or `cursor://` link.
- If a relative path cannot span different Windows drives, use a `file:///D:/.../File.cs#L12` URI with the same encoding.
- Verify that the target exists and the cited line is the line you read. Do not invent line numbers. Moving the report or checkout can require regenerating the links.

## Output format

### 1. Scope summary

What was reviewed, which stacks were detected, and which project AI rules were loaded. Include the threat model: trust boundaries, where PHI/PII and credentials flow, and which components are `high` and why. Do not list every high-risk path. The coverage appendix lists files. List each build dependency a finding relies on, with its resolved version and the official documentation URL. Record every entry point opened, with each action's auth scheme and authorization rule. Mark anything not reviewed as a limitation.

### 2. Functional, reliability, performance, and quality findings

| ID | Severity | Issue Type | Filename | Line Number | Problem | Solution | Potential Solution |
|----|----------|------------|----------|-------------|---------|----------|--------------------|

ID is a short ID (`R01`, `R02`) that section 7 reuses. Severity is High, Medium, or Low. Issue Type is one checklist category: Performance, Scalability, Concurrency, Locking, Memory/CPU growth, Resource lifetime, Exception handling, Error handling, Deprecated API, ISO 8601 date-time, General defect, or Language quality. Security findings, including PHI/PII, go in section 3.

The Problem cell is two or three sentences in that one cell. Name what the cited code does, the input or caller that reaches it, and the wrong result, stall, or exposure. A headline alone is not enough. The Solution cell is a one-sentence summary.

Fill Potential Solution for every finding. In one or two sentences, name the affected function or code path, the smallest change you would make, and a focused regression check. Say what must be verified first when the proposal is conditional. Describe defensive changes only; do not include exploit payloads or claim the proposal was applied or tested. Do not put line breaks or literal `|` characters in these cells.

Below the table, for each ID: the problem, the proposed surgical fix, reachability, evidence with linked lines, why the change is enough, each existing test that asserts the current behavior and must change, and suggested new tests. Do **not** apply the fix while writing this report.

### 3. Security findings and conditional hardening items

Use the same table, with Severity High, Medium, Low, or Conditional and Issue Type `Security`, plus a CWE column (for example CWE-532) and a Reachability column that says `established` or names the caller evidence that could not be found. Include PHI/PII exposure in logs, errors, or responses. Do not reproduce any PHI, PII, credential, or token value. Use the same links and per-finding evidence as section 2.

### 4. Verification performed

Local checks, commands, or source-level reproductions that were run, and their results. Note the local runtime versus the declared CI or runtime when they differ.

### 5. Recommended fix order

The most important issues to address first.

### 6. Limitations

What was not covered, including private packages, full transitive CVE review, runtime profiling, and deployed environment values.

### 7. Selectable findings

Only rows from sections 2 and 3, including conditional security items. Unfinished work and rejected leads stay out. A checked conditional item still needs the reproduction bar in the fix rules sent with the selection. A missing caller stays `failed` and is not invented. One item per line and no other text in this section, except that a report with no selectable findings must contain exactly `No selectable findings.`:

`- R01 | Medium | [src/report/query.ts:41](./source/app/src/report/query.ts#L41) | buildQuery formats the caller-supplied startFrom at line 41 as "2026-01-01 00:00:00.000", with a space and no offset. ReportController.run passes the user-selected start date into that formatter and posts the result to the reporting API. The service then reads the timestamp in its own time zone.`

Exactly four pipe-delimited fields, the same short IDs, severity (including `Conditional`), and linked locations as the tables, and no literal pipe inside a field. The last field is the same Problem text as the findings table, on this one line. Compute the real link. Do not copy the example path. The human gets one checkbox per line and may leave any of them unchecked.

### 8. Unfinished work

Intentionally incomplete paths, with the linked lines you opened and why they are not implemented reachable defects. These entries are not selectable.

### 9. Investigated and rejected

One short line per opened candidate you did not report, with the linked line and the reason. Include a rejected checklist candidate, a pattern-search hit you traced (including one in a test), and an already-guarded catch. Do not copy every file's `"none"` verdict here. The receipts keep those. Point an unimplemented method with no production caller at section 8. These entries are not selectable.

## Guidelines for the auditor

- Prefer a surgical fix. Do not propose a large refactor, a new framework, or a dependency upgrade unless it is the smallest correct fix for a confirmed defect.
- Preserve public contracts and existing behavior unless the current behavior is the defect.
- Group related symptoms rather than inflating the defect count.
- Do not claim security clearance, or that a full dependency audit was performed, unless it was.

## Usage notes

Through MCP, the host AI performs the scan. The server does not. After writing the exact `output_path`, call `choose_software_audit_action(repo_root=..., report_ready=True)`. Coverage is checked before unchecked findings are shown. The fix rules arrive with the human's selection. Outside MCP, fill in the Date and Audited revision at the top, and establish the checkout path and report location before building links.
