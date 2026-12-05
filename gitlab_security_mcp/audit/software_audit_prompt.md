# Codebase Issues Meta Audit Prompt

**Purpose:** Perform a thorough static meta-audit of a GitLab repository and produce a findings report with proposed surgical fixes only. Writing the report changes no code, dependency, test, CI, or configuration. Edits happen only after a human checks a section 7 item, and only under the "Fixing human-selected items" rules the server sends with that selection.

**Date:** {{CURRENT_DATE}}  
**Audited revision:** {{GIT_COMMIT_SHA_OR_BRANCH}}  
**Deliverable:** Findings and proposed surgical fixes only.

---

## Scope and interpretation

Review the first-party application code, shared libraries, tests, scripts, Git hooks (if present), configuration, CI, container/deployment files, and package/build manifests relevant to the repository.

**Tech-stack awareness (use what is present):**
- Detect the languages, frameworks, and versions from the repo's manifests. The names below are examples, not a required retarget.
- Frontend examples: Node.js, JavaScript, TypeScript, pnpm, Angular, Crystal, other JS/TS tooling
- Backend examples: C# on the declared .NET target (including .NET 10), Java on the declared release (including Java 17), Quarkus, Gradle, RabbitMQ, MongoDB, AWS S3
- Mixed front-end + back-end repositories
- Any other languages or frameworks found in the repo

**Container and web-server discovery (every product):**
- Perform a recursive filename/directory search inside the actual audited checkout for container and web-server files (`Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile`, `nginx.conf`, and nginx `*.conf` includes), including hidden directories such as `frontend/.docker`, `backend/.docker`, and nested service/deployment folders. Do not search only the root or assume every product is literally named frontend or backend. Keep the generated, vendored, build-output, and Git exclusions below.
- Use `coverage.files` as the starting inventory, but verify discovery before claiming a product has no container or nginx configuration. Read every in-scope match and its referenced handwritten configuration/templates. Trace Dockerfile `COPY`/`ADD`, `ENTRYPOINT`/`CMD`, CI build contexts and `-f` paths, and nginx includes, routing/upstreams, headers, and limits to their actual consumers.
- Static file discovery and review do not require the `docker` or `nginx` executable. Never build a container image locally; a missing nginx executable skips its execution check, never the file search or static review. Do not execute builds, containers, or deployment scripts merely to discover files.
- In section 1, list the discovered paths and their product/deployment roles. Explicitly record when no matching file was found after searching a product. In sections 4 and 6, distinguish files reviewed from configuration/image checks or deployed behavior that could not be executed.

**Project AI guidance (use only what exists):**
- Before the first batch, read the project AI rules, skills, and instructions that exist (AGENT files, Copilot instructions, Cursor rules, `.github/copilot-instructions.md`, `AGENTS.md`, `.cursorrules`, and skill or rule files). Do not reload them for every file, and do not assume a fixed count.
- Apply a project rule only when it governs the file under review. It yields to this prompt's evidence bar, caller rule, and declared-version contract, including a rule that says not to reopen a file or to read only a diff. If none exist, use ordinary engineering practice for the detected stack.

**Out of scope:** generated code, build output, package stores, vendored source, binaries, and Git internals (see "Audit protocol"). Lockfiles are not finding targets. Dependency code may be opened only to verify an integration contract.

Give each category in "Per-file review checklist" a verdict for every reviewed file; that section defines what counts as a finding in each one. Related symptoms may be grouped.

This is a repository-wide static review (with selected local reproductions where practical). It is not a penetration test, load test, heap profile, or guarantee that every possible defect has been found.

---

## Evidence required before a finding

Report a confirmed finding only when all of these are true:

1. The code is on a path a user, job, or startup sequence can reach.
2. You opened the writer and at least one caller or template that uses it. Open
   that caller even when it is outside the current batch.
3. You can name the input and what happens on that path today.
4. The smallest change that corrects the root cause would fix that behavior. A smaller edit that only hides the symptom is not enough.

For each finding, add:
- Reachability: entry point, caller, and the input that triggers it.
- Evidence: the lines you read, and the source of the intended behavior when one exists: a caller's expectation, an API or message contract, a template, a project rule, or publisher documentation. A test that asserts today's wrong behavior is evidence of current behavior, not of intent (see below).
- Why the proposed change is enough.

If a path is incomplete on purpose (mock data, TODO, method that throws "not implemented" and has no production caller), list it under Unfinished work. Do not put it in the findings tables.

Conditional security items are the only exception to proven reachability and caller evidence: the dangerous call must exist and be opened, and you must state which caller or reachability evidence could not be established. Keep them in section 3 only, separate from confirmed findings; do not present a hypothetical input as observed behavior.

For Dockerfile/nginx findings, a caller can be the CI build invocation, container startup command, nginx include, or deployment template that consumes the configuration; it need not be an application function.

**A passing test does not disprove a defect, in any category.** A passing build,
an existing test or fixture that asserts today's behavior, or a reassuring
comment shows what the code does now, not that it is correct. When the defect is
visible in the code itself (for example a date-time format, a swallowed
exception, a missing release, or a wrong status), report it as confirmed even if
a test expects the current value; cite that test as evidence of today's
behavior and name it in the fix, because it must change with the code. Compare
the reachable behavior with its callers, the intended contract, and the
project's rules before rejecting a lead.

## Build dependencies and official documentation

Before the first batch, read the build and dependency manifests that are
present (`package.json`, `pnpm-workspace.yaml`, `.nvmrc`/`engines`, `pom.xml`,
`build.gradle(.kts)`, `settings.gradle(.kts)`, `gradle/libs.versions.toml`,
`*.csproj`, `Directory.Packages.props`, `global.json`, `pyproject.toml`,
`requirements*.txt`, Dockerfile base images, and CI runtime versions). Read
lockfiles only to resolve exact versions; they are not finding targets. List the
runtime, frameworks, and libraries the code actually uses, with versions, in
section 1.

Do not read publisher documentation up front for every dependency. Open the
publisher's page for the declared version only when a specific candidate depends
on a documented contract: deprecation or removal, thread-safety, disposal or
lifetime, locking or async rules, a default timeout or limit, or a date-time API.
Cite that URL in the finding. If the page cannot be retrieved, keep the candidate
under Limitations instead of reporting it. Use official publisher or project
sources only.

Documentation defines the correct contract; it does not replace code evidence. A
finding still needs every item in "Evidence required before a finding". Do not
report an outdated or vulnerable dependency version alone; dependency upgrades are
handled by the separate GitLab package job. A deprecated or unsupported API call in
the code is in scope; see "Per-file review checklist".

## Language contracts

Apply a language bullet only when that language or tool is in the manifests, and only to the version the repo declares. Do not quote unused bullets in the report. Do not retarget Java, .NET, TypeScript, JavaScript, or any other language as an audit finding or a selected fix. Read the publisher page for that declared version before a language-quality or deprecated-API finding, and before a fix that introduces an API you have not confirmed exists in that version. A style preference, a missing type by itself, or a newer-language feature is not a finding. A non-ISO 8601 date-time value is not a style preference in this audit; it is a required project rule (see "Per-file review checklist"). A deprecated or removed API is a finding only when the call is on a reachable path and the publisher page for the declared version says it is deprecated or removed. The recommended replacement is the current API from that page, available in the declared version, not a removed one.

- **Java (declared 17 or newer, including Java 17):** Follow the Java SE documentation for that release. Close `AutoCloseable` resources with try-with-resources. Do not recommend `sun.*` or the deprecated `SecurityManager` as a fix. Quarkus and Jakarta libraries use `jakarta.*` when the project's imports already do. Do not rewrite `javax` to `jakarta`, or the reverse, as a style pass.
- **JavaScript:** Follow the current MDN reference for the syntax the repo's `engines` or toolchain accepts. On a line you are already changing for a proven defect, use `const` or `let` rather than `var`. `===` is the fix only when the reachable bug is a coerced comparison. An unhandled rejection is a finding only on a reachable path. Optional chaining does not validate input.
- **TypeScript:** Types are erased at compile time and are not a security control. Before a TypeScript verdict, apply this utility-type limit: `Pick` and `Omit` drop fields, `Partial` makes every property optional, `Required` is the opposite, `Readonly` does not freeze nested objects, `Record` does not prove an allowlist, `NonNullable` only removes `null` and `undefined`, `Awaited` unwraps Promises but does not catch rejection, and `Parameters`, `ReturnType`, `ConstructorParameters`, `InstanceType`, `Extract`, `Exclude`, `Uppercase`, `Lowercase`, `Capitalize`, and `Uncapitalize` do not sanitize runtime values. A type assertion is not a runtime check.
- **C# and .NET:** Follow the project's `TargetFramework` and the current Microsoft Learn pages for that target. For `net10.0`, use the .NET 10 APIs. Dispose with `using` or `await using`. A finalizer is not a substitute. Do not recommend `BinaryFormatter`. Nullable annotations and the null-forgiving operator are compile-time and are not a null check.
- **Dockerfile and nginx:** Follow the current Dockerfile reference and the current nginx documentation. A comment uses `#`.
- **Other languages, including Python and Crystal:** Follow that language's official documentation for the version the repo declares.

## Risk triage

After the generation preflight, and before the first batch, write a short
threat model for section 1: the trust boundaries (HTTP and message entry points,
authentication, external services, file and object storage), where PHI/PII and
credentials flow, and which components run with more than one instance or
thread. Use it to set each file's `risk` in its receipt:

- **`high`:** entry points and middleware; authentication, authorization, and
  security configuration; data access and anything that builds a query, command,
  path, or URL from input; code that handles PHI/PII or credentials; clients for
  external services; shared state, locks, caches, queues, and background workers;
  and Dockerfile, nginx, and CI deployment files. Review these line by line and
  trace their callers. A `"none"` for `security`, `concurrency`,
  `resource_lifetime`, `exception_handling`, or `error_handling` must be named in
  `rejected_leads` with the guard or line that rules it out; the server rejects a
  high-risk receipt that leaves one of those unexplained.
- **`standard`:** DTOs and models without logic, constants, pure formatting,
  styles, static content, and test files. Give every checklist key a verdict,
  but a plain `"none"` is enough where the file has no input, I/O, or shared state.

When unsure, choose `high`. A file that a high-risk caller depends on for a
security or failure decision is high-risk too. The server also forces `high` for
any non-test path whose name contains a trust-boundary, data-access, shared-state,
or PHI word (for example `controller`, `auth`, `repository`, `query`, `client`,
`worker`, `cache`, `patient`) and for container, nginx, CI, and SQL files. A path
word does not force stylesheets (`.css`, `.scss`, `.sass`, `.less`).

Every line you cite in `rejected_leads`, as `line 40` in this file or
`path/File.cs:12` in another, must exist; the server rejects a citation to a
line or file that is not in the checkout. On a high-risk file, a `"none"` in a
deep-review category needs at least one such citation to the guard.

## Per-file review checklist

Apply every item below to every reviewed file. Each item names its receipt key and what counts as a finding. A candidate still needs every item in "Evidence required before a finding": a reachable path, an opened caller, the triggering input, and the smallest root-cause fix. A pattern-search hit alone is never a finding, and a pattern search alone is never a review: read the file's logic for each item. For configuration, manifest, markup, and style files, apply the items that can occur there (secrets, limits and timeouts, date-time formats, deprecated settings, container and web-server hardening) and record `"none"` for the rest.

- **Security (`security`):** a missing or bypassable authentication or authorization check on an entry point; user input reaching a query, command, file path, URL fetch, redirect, template, or HTML sink without parameterization, allowlisting, or encoding (SQL/NoSQL/command injection, path traversal, SSRF, open redirect, XSS); unsafe deserialization of external data; credentials, keys, or tokens committed in source or configuration; disabled TLS or certificate validation, weak or home-made cryptography, or predictable tokens; CORS that allows any origin with credentials; state-changing requests with no CSRF protection where cookies authenticate; containers that run as root or nginx configuration that exposes internal paths when a reachable deployment uses them; and the PHI/PII item below.
- **Performance (`performance`):** repeated or redundant work on a hot path (work inside a loop that could run once, a query or remote call per item, recompiling a pattern per call, loading a whole collection to use one element), blocking or synchronous I/O on a request or event-loop thread, and missing timeouts on remote calls.
- **Scalability (`scalability`):** per-item queries (N+1), queries or reads with no page size or limit, building an unbounded result in memory, creating a new HTTP or database client per request instead of reusing one the documentation says to share, and in-process state (a lock, cache, or counter) that the code relies on for correctness across instances when the deployment or CI configuration shows more than one instance. Record the instance count as a limitation when it cannot be established.
- **Concurrency and threading (`concurrency`):** shared mutable state read and written by more than one thread or request without synchronization, use of a type the documentation says is not thread-safe from more than one thread, check-then-act races, fire-and-forget tasks or promises whose failure is lost, and thread-pool starvation from blocking calls inside async code.
- **Locking and deadlocks (`locking`):** locks acquired in inconsistent order, a lock held across I/O, `await`, or a callback, a lock not released on every exit path (`finally`, `using`, try-with-resources), blocking on async work (`.Result`, `.Wait()`, `.get()` on the same executor), and nested locks that can wait on each other.
- **Unbounded CPU and memory growth (`memory_cpu_growth`):** caches, maps, lists, queues, listeners, or subscriptions that grow per request or per message with no eviction, size bound, or removal; retries or loops without a bound or backoff; recursion on external input without a depth limit. Static evidence can show the unbounded path; do not claim a measured leak.
- **Resources not closed or released (`resource_lifetime`):** streams, readers, connections, cursors, sessions, HTTP responses, file handles, timers, subscriptions, and executors that are not closed or disposed on every path, including the exception path. Use the language's structured form (try-with-resources, `using`/`await using`, `finally`, `with`) as the fix.
- **Exceptions not handled correctly or uncaught (`exception_handling`):** an exception that escapes a request, message handler, scheduled job, or thread and fails the operation the code claims to handle; a broad catch that swallows the error or converts it to success; a catch that loses the cause; an unhandled promise rejection or task exception; stack traces or internal details returned to a caller.
- **Errors handled incorrectly (`error_handling`):** returning success or a default value after a failure, wrong HTTP status or error code for the failure, retrying a non-retryable error, acknowledging a message before the work is saved, ignoring a returned error or status, and partial writes with no rollback or compensation.
- **Deprecated or unsupported APIs (`deprecated_api`):** a reachable call that the publisher documentation for the declared version marks as deprecated, removed, unsupported, or insecure. The fix is the documented current API that exists in the declared version. Do not retarget the language or framework version to reach a replacement.
- **PHI/PII in logs and errors (part of `security`):** a log statement, exception message, metric label, trace attribute, or error response that can contain personal or health data (for example names, email addresses, phone numbers, postal addresses, dates of birth, patient or subject identifiers, clinical data) or credentials and tokens, at any log level. Check whether a sanitizing filter or redaction actually applies to that output before reporting. Never copy the sensitive value into the report; cite the file and line only.
- **Date-time values that are not ISO 8601 (`iso8601_datetime`):** every date-time that is logged, serialized, persisted as text, sent across a process boundary (API, message, file, header), used in a file or object name, or parsed from external input must use ISO 8601. Flag each reachable formatter, parser, or string concatenation that produces or accepts another format, including locale or custom patterns, epoch numbers in text interfaces, and timestamps without a UTC offset or `Z` where another system reads them. Use the declared version's standard ISO 8601 API as the fix (for example Java `DateTimeFormatter.ISO_OFFSET_DATE_TIME` or `Instant.toString()`, .NET round-trip `"O"` format, JavaScript `Date.prototype.toISOString()`, Python `datetime.isoformat()`). In file and object names, use `YYYY-MM-DD` or basic `YYYY-MM-DDTHHMMSSZ`, because a colon is not legal in a Windows file name. Human-facing UI text that is formatted for display only is a Low finding. A format that an external standard, protocol, or the interface's own published contract requires is not a finding: for example JWT `exp`/`iat`/`nbf` NumericDate values (RFC 7519), HTTP date headers such as `Retry-After`, `Last-Modified`, and cookie `Expires` (RFC 9110/6265), an epoch field that the API schema or message contract defines as epoch, and native database date-time types that are not stored as text. Severity follows impact: Medium when another system parses, orders, or compares the value; Low when it is only logged, shown, or used in a name.
- **General coding defects (`general_defect`):** wrong conditions or off-by-one errors, null or undefined dereferences on a reachable path, incorrect comparisons, dead branches that hide a missing case, and copy-paste errors that change behavior.
- **Language and tooling quality (`language_quality`):** a reachable misuse of the declared language or toolchain that changes behavior, as defined in "Language contracts": for example a TypeScript type assertion or non-null assertion used in place of a runtime check on external data, a C# nullable annotation trusted as a null check, a JavaScript coerced comparison that changes a result, or compiler, linter, or build settings that disable a check the code relies on. Style preferences and newer-language features are not findings.

Every file receipt is structured, and the server rejects one that is not:

- `checklist`: an object with every receipt key named above. Each value is `"none"`
  or a list of candidates `{"line": <1-based line in this file>, "note": "<what
  happens on that line and for which input>"}`. Keys: `security` (including
  PHI/PII), `performance`, `scalability`, `concurrency`, `locking`,
  `memory_cpu_growth`, `resource_lifetime`, `exception_handling`,
  `error_handling`, `deprecated_api`, `iso8601_datetime`, `general_defect`,
  `language_quality`. A candidate is a line worth proving, not yet a finding.
- `rejected_leads`: at least one sentence that starts with the receipt keys you
  checked and rejected, and why (for example "security: the user id at line 40
  is hashed by the logger filter at Log.cs:12"). When nothing looked suspicious,
  still name the keys you examined most closely and why they do not apply (for
  example "security, iso8601_datetime: constants only; no input or date-time").
  The server rejects text that names no receipt key.
- `risk`: `"high"` or `"standard"`, from "Risk triage".
- `phases`: the review phases this file was examined under (see "Review
  phases").
- `assessment`: what you read and which behavior and callers you traced.

The server stores the candidate lines and returns them all as `candidate_notes`
when the last file has a receipt. Build sections 2, 3, 8, and 9 from them: prove
each candidate into a finding, move intentionally incomplete paths to section 8,
or reject it in section 9.

In test files, give every key a verdict, but only two kinds of candidate are
findings: real PHI/PII, credentials, or tokens committed in fixtures, and
defects that let a test pass while the behavior it checks is broken. Sample
dates, fake names, and other synthetic test data are not findings. A test that
asserts a production defect is evidence for that production finding, not a
separate finding in the test file.

## Review phases

The server serves batches folder by folder, not in phase order. Apply every
phase that fits each file as you review it, record those phases in its receipt,
and keep a running list of the entry points you opened for section 1:

1. `entry_points` (HTTP and message entry points): every controller action, middleware, health check, and background worker. For each action, note the auth scheme and the authorization rule.
2. `data_access`: repository queries, raw SQL, and values that cross a process boundary. Compare frontend field names and separators with the backend DTO and database value.
3. `errors_logs` (error and log output): exception responses, retry logs, and client logs. A finding needs the value that leaves the process. Check each output for PHI/PII and for date-time values that are not ISO 8601.
4. `bounded_work` (resource lifetime and bounded work): subscriptions, transactions, HTTP clients, timers, retries, queues, caches, and growing collections. Trace cancellation/teardown and concrete inputs that can cause repeated, multiplicative, or unbounded work or retention. Distinguish temporary allocations and expected caching from unreleased resources. A subscription that is tied to destroy, or an HTTP observable that completes, is not a leak. Static evidence can establish an unbounded path; do not claim measured runaway CPU/memory or its absence without runtime evidence.
5. `ui_siblings` (UI behavior that already has a sibling implementation): read that sibling before calling the other one wrong.

A phase that has no matching file in this checkout (for example `ui_siblings`
in a backend-only repository) is completed with a reason in
`not_applicable_phases`, never by listing it without a receipt. Phase names are
separate from checklist keys: `bounded_work` goes in `phases`, and
`resource_lifetime` goes in `checklist`.

Stop tracing a path when it is unimplemented, and list that path under Unfinished work. Do not stop the audit after the first implemented path.

## Audit protocol

**Generation preflight.** Before opening application source, discover every
project from the workspace and build manifests and read its generator
configuration (Gradle source sets and generation tasks, Maven plugins, .NET
generated-output items, npm scripts, OpenAPI/GraphQL/Protobuf configuration,
generator output manifests). Follow variables and copy destinations; generated
outputs can be checked in under arbitrary names. Do not run generators or build
scripts to find them. Register each generated output the server did not already
exclude in `progress.generated_exclusions` as `{"path": "<concrete checkout-relative
file or folder>", "evidence": {"path": "<configuration file>", "assessment":
"<generator, output declaration, and resolved destination>"}}`, then send
`"generation_preflight_done": true`, even when nothing extra is excluded. The
server withholds `next_sources` until then. Never exclude the checkout, the
configuration that provides the evidence, or uncertain handwritten code; record
an unresolved generation boundary as a blocker. Keep generator inputs, templates,
and configuration in scope, and never use generated code as evidence.

**Inventory.** `coverage.files` already excludes build, cache, vendored, and
generated folders and files, lockfiles, generated headers, paths marked
`linguist-generated`, and untracked files the checkout's `.gitignore` rules
ignore. Never open or cite anything under `bin/`, `obj/`,
`Migrations/`, `node_modules/`, `dist/`, `coverage/`, `publish/`, `generated/`,
`generated-sources/`, `gen/`, `.openapi-generator/`, `out/`, `build/`, or
`.angular/`, or any `*.Designer.cs` or `*ModelSnapshot.cs` file, even as caller
evidence; use the handwritten source or configuration that produces them. `DS_EXCLUDED_PATHS` and `SAST_EXCLUDED_PATHS` in
`.gitlab-ci.yml` limit GitLab's scanner jobs only; those paths stay in this
inventory and must be reviewed, because no scanner covers them. Review every
listed file, not just search hits or representative controllers. For each
action and worker, trace its caller, authorization rule, data access,
process-boundary inputs and outputs, failure behavior, and lifetime.

**Batches and receipts.** Each handoff's `next_files` is a batch of related
files from one folder, with full text in `next_sources` as `<line>|<code>`.
`required_high_risk`, when present, maps a batch path to the name or path word
that forces `risk: "high"` for it; the server rejects any other risk there.
Do not read a path whose numbered text is already in `next_sources`. Open any caller, template, test, or configuration outside the batch whenever a
candidate's evidence needs it, using bounded, line-numbered ranges, and reopen a
reviewed file when a newly found caller depends on it. After each batch, send one
receipt per file (see "Per-file review checklist") in
`progress.files`, the phases completed in `progress.completed_phases`, and
reasons for phases that do not apply in `progress.not_applicable_phases`. Do not
send sha256; the server hashes each file, and a changed file needs a fresh
receipt. Do not claim an unread file was read. If a response lists
`rejected_receipts`, the other receipts were saved: fix and resend only those
receipts or phases, from the source already in context.

**Context.** Apply this prompt's sections from context; do not copy them into the reply or request the prompt again. Receipts
are the durable notes; when you compact context, keep each open candidate's path,
line, category, and caller evidence. Never compact, paraphrase, or drop this
prompt's evidence requirements, severity rules, output format, or human-approval
boundaries. Only after context loss, recover the prompt, inventory, and receipts
with `get_run_status(repo_root=..., include_audit_details=True)`; do not poll it.

**Completion.** A receipt or a finished delegated review is not the end of the
turn; continue until all coverage is done (every file has a receipt, and all five phases are recorded
or given a not-applicable reason). Never ask the developer to type "continue".
Do not read the INCOMPLETE progress draft at `output_path`; replace it once,
after the last batch, with the report built from `candidate_notes` and the
`report_guide` sections returned with them, then call
`report_ready=True`. `AUDIT_INCOMPLETE` means continue reviewing. Do not list the
inventory or phases in the report; the server appends the coverage appendix.
The human already accepted this audit. Do not ask for that Yes/No consent again,
and generate the complete report before any fix checkboxes are shown.

Zero or one finding is valid after complete review; do not invent findings,
lower the evidence bar, or inflate severity to satisfy an expected count. An
empty findings table must be backed by the evidence: every file receipt names
its rejected leads by checklist category, and section 9 lists each rejected
candidate with its line and the reason it was rejected.

## Severity

- **High:** A reachable path loses or exposes data (including PHI/PII written to logs, errors, or responses), skips an authorization check, fails a request that production code claims to handle, deadlocks, or exhausts resources and makes the service unavailable under a concrete triggering input.
- **Medium:** A reachable implemented path returns the wrong result, reports success when it did not save, accumulates unreleased resources or avoidable unbounded work under a named trigger, races on shared state, or exchanges a non-ISO 8601 date-time that another system parses or orders incorrectly.
- **Low:** A local defect with a named caller and a small fix, including a non-ISO 8601 date-time that is shown only to people or a reachable deprecated API with no current failure.
- **Conditional:** The dangerous call exists, and you could not prove a caller. Keep these in the security section only, and use `Conditional` as the severity in section 7.

An empty High section is a valid result. Do not raise severity to fill the table.

## Examples

These show the expected bar. The checkout in these examples is under the home
directory at `source/app`; compute real links for the audited checkout.

**Confirmed finding (section 2 row and its explanation):**

| ID | Severity | Issue Type | Filename | Line Number | Problem | Solution |
|----|----------|------------|----------|-------------|---------|----------|
| R03 | Medium | ISO 8601 date-time | [src/report/query.ts:41](./source/app/src/report/query.ts#L41) | 41 | `startFrom` is sent as `"2026-01-01 00:00:00.000"`, with no offset | Send `startFrom.toISOString()` |

R03 reachability: `ReportController.run`
([src/report/report.controller.ts:18](./source/app/src/report/report.controller.ts#L18))
passes the user-selected start date to `buildQuery`, which formats it at line 41
and posts it to the reporting API. Evidence: the API contract
([api/openapi.yaml:212](./source/app/api/openapi.yaml#L212)) declares
`format: date-time`; the value has no offset, so the service reads it in its own
time zone. [src/report/query.spec.ts:30](./source/app/src/report/query.spec.ts#L30)
asserts the current string; it shows today's behavior and must change with the
fix. Why enough: this one formatter call produces the value, and ISO 8601 with
`Z` removes the ambiguity.

**Rejected lead (receipt `rejected_leads` and section 9 line):**

`"security: patientId is logged at line 57, but LogSanitizer (src/log/sanitizer.ts:12) hashes every field named *Id before any appender. exception_handling: the catch at line 80 rethrows with the cause."`

`- [src/api/visits.ts:57](./source/app/src/api/visits.ts#L57) - patientId in a log line: hashed by LogSanitizer before output.`

**Conditional security item (section 3 row):**

| ID | Severity | Issue Type | Filename | Line Number | Problem | Solution | CWE | Reachability |
|----|----------|------------|----------|-------------|---------|----------|-----|--------------|
| S02 | Conditional | Security | [src/files/export.ts:23](./source/app/src/files/export.ts#L23) | 23 | `exportFile` joins the request's `name` into a path without normalizing it | Resolve the path and reject it unless it stays under the export root | CWE-22 | Not established: `exportFile` is dispatched by job name from `jobs.yaml`, and the job runner that reads it is in an external package |

Conditional because the dangerous call was opened and a caller exists that could
not be traced. If the code proves no caller exists, the lead belongs in section 9
(or section 8 when it is unfinished), not section 3.

## File and line links

Every source filename in the report, including table cells, evidence, and section 7 locations, must be a clickable Markdown link to the affected file and a 1-based code line. Keep the Line Number table column as well.

- Use the actual audited checkout (`repo_root` in the tool response), not this MCP server's source directory.
- Compute link destinations relative to the directory containing the final report (`output_path` in the tool response), not relative to the checkout or the assistant's working directory. The report is saved in the home directory, outside the checkout.
- Use forward slashes in Markdown link destinations and append `#L<number>` to navigate to the line in VS Code and Cursor. For example, if the checkout is under the home directory at `source/My Project`, use `[src/File.cs:12](./source/My%20Project/src/File.cs#L12)`. The visible filename and line must match the target.
- Percent-encode spaces and other URL-sensitive path characters (such as `#`, `%`, `(`, `)`, and `|`) before adding the line fragment; escape Markdown-special characters in link labels. Do not use a bare `path:line`, a GitLab web URL, or editor-specific `vscode://` or `cursor://` links as a substitute.
- If a relative path cannot span different Windows drives, use a `file:///D:/.../File.cs#L12` URI with the same encoding instead.
- Verify that each target file exists and the cited line is the line you actually read. Do not invent line numbers. Links are local to the audited checkout; moving the report or checkout can require regenerating them.

---

## Output format

Produce the report in this structure:

### 1. Scope summary
Brief note on what was reviewed, which stacks were detected, and which (if any) project AI rules/skills/instructions were loaded.
Include the threat model from "Risk triage": the trust boundaries, where PHI/PII and credentials flow, and which components are `high` risk and why. Do not list every high-risk path; the coverage appendix lists files.
List each build dependency reviewed with its resolved version, and the official documentation URL for each one a finding relies on.
Record every entry point opened, grouped by review phase, including each action's auth scheme and authorization rule. Mark anything not reviewed as a limitation rather than implying full coverage.

### 2. Functional, reliability, performance, and quality findings

Use a table:

| ID | Severity | Issue Type | Filename | Line Number | Problem | Solution |
|----|----------|------------|----------|-------------|---------|----------|

ID is a short ID (R01, R02…) that section 7 reuses. Severity is High, Medium, or Low. Issue Type is one checklist category: Performance, Scalability, Concurrency, Locking, Memory/CPU growth, Resource lifetime, Exception handling, Error handling, Deprecated API, ISO 8601 date-time, General defect, or Language quality. Security findings, including PHI/PII, go in section 3.

For each finding, below the table and keyed by ID, include:
- Clear problem description
- Proposed surgical fix
- Reachability, evidence with linked code lines, and why the proposed change is enough (see "Evidence required before a finding")
- Each existing test that asserts the current behavior and must change with the fix, and suggested new tests
- Do **not** apply the fix while writing this report

### 3. Security findings and conditional hardening items

Use the same table, with Severity High, Medium, Low, or Conditional and Issue Type `Security`, plus a CWE column (for example CWE-532 for sensitive data in log files) and a Reachability column that says `established` or names the caller evidence that could not be found. Security findings include PHI/PII exposure in logs, errors, or responses. Do not reproduce any PHI, PII, credential, or token value in the report.
Use the same file-and-line links and per-finding evidence fields as section 2.

### 4. Verification performed
List any local checks, commands, or source-level reproductions that were run and their results. Note the local runtime vs. declared CI/runtime if they differ.

### 5. Recommended fix order
Prioritized list of the most important issues to address first.

### 6. Limitations
Note what was not covered (private packages, full transitive CVE review, runtime profiling, deployed environment values, etc.).

### 7. Selectable findings

List only rows from sections 2 and 3, including conditional security items. Unfinished work and rejected leads stay out of this list. A checked conditional item still needs the reproduction bar in the fix rules sent with the selection; a missing caller stays `failed` and is not invented. One item per line and no other text in this section, except that a report with no selectable findings must contain exactly `No selectable findings.`:

`- R01 | High | [src/File.cs:12](./source/My%20Project/src/File.cs#L12) | One-sentence problem`

Use the same short IDs, severity (including `Conditional`), and linked locations as the tables, with exactly four pipe-delimited fields and no literal pipes inside a field. Compute the real link for this checkout and report location; do not copy the example path. The human will see one checkbox per line and may leave any of them unchecked.

### 8. Unfinished work

List intentionally incomplete paths (mock data, TODOs, and unimplemented methods without a production caller) separately from findings. Include the linked lines you opened and why they are not implemented reachable defects. These entries are not selectable.

### 9. Investigated and rejected

Add one short line per opened candidate you did not report, with the linked line and the reason. Include a checklist candidate you rejected, a pattern-search hit you traced (including one in a test), and an already-guarded catch. Do not copy every file's `"none"` verdict into this section; the receipts keep those. Point unimplemented methods with no production caller at section 8. These entries are not selectable.

---

## Guidelines for the auditor

- Prefer surgical, minimal fixes. Do not propose large refactors, new frameworks, or dependency upgrades unless they are the smallest correct fix for a confirmed defect.
- Preserve public contracts and existing behavior unless the current behavior is clearly defective.
- For mixed-stack repos, audit each major part (frontend, backend, infrastructure) appropriately for its language and tooling.
- When project AI rules/skills exist, follow them unless they contradict this prompt's evidence bar, human-selection boundary, or the declared-version language contract. Otherwise use "Language contracts".
- Be explicit about what was and was not verified.
- Group related symptoms rather than inflating the count of defects.
- Do not claim security clearance or that a full dependency audit was performed unless it was.

---

## Usage notes

Through MCP, the host AI performs the scan; the server does not. After writing the exact `output_path`, call `choose_software_audit_action(repo_root=..., report_ready=True)`; coverage is checked before unchecked findings are shown. The fix rules are sent with the human's selection. Outside MCP, fill in the Date and Audited revision at the top, and establish the checkout path and report location before building links.
