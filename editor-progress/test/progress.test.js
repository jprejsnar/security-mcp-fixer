"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const { parseSnapshot, taskText } = require("../progress-model");
const { activate, createPresenter, newestPerRepository, snapshotsForWindow } = require("../extension");

function snapshot(overrides = {}) {
  return {
    repo_root: "C:\\repo",
    updated_at: new Date().toISOString(),
    tasks: [{
      id: "audit", label: "Software audit", status: "WAITING_FOR_AI",
      message: "Reading controllers", completed: 2, total: 4,
      updated_at: new Date().toISOString(), ...overrides
    }]
  };
}

function harness(delayed = false) {
  const reports = [], pending = [], bars = [], lines = [], panels = [];
  let closed = 0;
  let logsShown = 0;
  const vscode = {
    StatusBarAlignment: { Left: 1 }, ProgressLocation: { Notification: 15 }, ViewColumn: { Active: -1 },
    window: {
      createOutputChannel: () => ({ appendLine: line => lines.push(line), show() { logsShown++; }, dispose() {} }),
      createWebviewPanel: (_id, _title, options) => {
        let disposed;
        const panel = {
          options, webview: { html: "" }, reveals: 0,
          reveal() { this.reveals++; },
          onDidDispose(callback) { disposed = callback; },
          dispose() { disposed?.(); }
        };
        panels.push(panel);
        return panel;
      },
      createStatusBarItem: () => {
        const bar = { show() {}, hide() {}, dispose() {} }; bars.push(bar); return bar;
      },
      withProgress: (_options, run) => {
        const execute = () => run({ report: value => reports.push(value) }).then(() => { closed++; });
        if (delayed) {
          return new Promise(resolve => pending.push(() => execute().then(resolve)));
        }
        return execute();
      }
    }
  };
  return { presenter: createPresenter(vscode), vscode, reports, pending, bars, lines, panels, closed: () => closed, logsShown: () => logsShown };
}

test("in-editor status and progress follow real audit counts, then close", async () => {
  const ui = harness();
  ui.presenter.update([parseSnapshot(JSON.stringify(snapshot()))]);
  assert.match(ui.bars[0].text, /50%.*Waiting for AI/);
  assert.equal(ui.reports[0].increment, 50);
  ui.presenter.update([snapshot({ completed: 3 })]);
  assert.equal(ui.reports[1].increment, 25);
  ui.presenter.update([snapshot({ status: "DONE", completed: 4 })]);
  await Promise.resolve();
  assert.equal(ui.closed(), 1);
  assert.match(ui.bars[0].text, /DONE/);
  ui.presenter.dispose();
});

test("silent commands are indeterminate and stale updates are explicit", () => {
  const ui = harness();
  ui.presenter.update([snapshot({ completed: null, total: null })]);
  assert.equal(ui.reports[0].increment, undefined);
  assert.match(taskText(snapshot().tasks[0], Date.now() + 60000), /awaiting update/);
  ui.presenter.dispose();
});

test("notification startup can be asynchronous without losing actual progress", async () => {
  const ui = harness(true);
  ui.presenter.update([snapshot()]);
  ui.presenter.update([snapshot({ completed: 3 })]);
  ui.pending[0]();
  assert.equal(ui.reports[0].increment, 75);
  ui.presenter.dispose();
  await Promise.resolve();
});

test("malformed file counts are rejected, not rendered as success", () => {
  assert.throws(() => parseSnapshot(JSON.stringify(snapshot({ completed: 8 }))), /counts/);
  assert.throws(() => parseSnapshot('{"tasks":[null]}'), /Invalid/);
});

test("ignored progress files are discovered even without search or watcher events", async () => {
  const ui = harness();
  let reads = 0;
  const uri = { toString: () => "file:///repo/.security-mcp/progress.json" };
  const disposable = { dispose() {} };
  ui.vscode.Uri = { joinPath: () => uri };
  ui.vscode.commands = { registerCommand: () => disposable };
  ui.vscode.workspace = {
    workspaceFolders: [{ uri: { fsPath: "C:\\repo" } }],
    getWorkspaceFolder: () => ({}),
    findFiles: async () => [],
    createFileSystemWatcher: () => ({
      ...disposable, onDidCreate: () => disposable,
      onDidChange: () => disposable, onDidDelete: () => disposable
    }),
    fs: {
      stat: async () => ({ size: 1000 }),
      readFile: async () => { reads++; return Buffer.from(JSON.stringify(snapshot())); }
    }
  };
  const context = { subscriptions: [] };
  await activate(context, ui.vscode);
  assert.equal(reads, 1);
  assert.match(ui.bars.at(-1).text, /50%.*Waiting for AI/);
  for (const subscription of context.subscriptions) subscription.dispose();
});

test("the panel and tooltip show the MCP server and extension versions", () => {
  const ui = harness();
  const extensionVersion = require("../package.json").version;
  const previous = process.env.GITLAB_SECURITY_MODEL_USAGE;
  process.env.GITLAB_SECURITY_MODEL_USAGE = require("path").join(
    require("os").tmpdir(), "missing-gitlab-security-model-usage.json"
  );
  try {
    ui.presenter.update([{ ...snapshot(), server_version: "1.0.59" }]);
    ui.presenter.show();
    const expected = `MCP server v1.0.59 | Progress extension v${extensionVersion} | AI tokens (latest turn): total not reported | reasoning not reported`;
    assert.ok(ui.bars[0].tooltip.startsWith(expected));
    assert.match(ui.bars[0].tooltip, /Versions differ: .*reload the window/);
    assert.ok(ui.panels[0].webview.html.includes(expected));
    ui.presenter.update([snapshot({ completed: 3 })]);
    assert.match(ui.bars[0].tooltip, /^MCP server vunknown/);
  } finally {
    if (previous === undefined) delete process.env.GITLAB_SECURITY_MODEL_USAGE;
    else process.env.GITLAB_SECURITY_MODEL_USAGE = previous;
  }
  ui.presenter.dispose();
});

test("the version line shows the latest input plus output, without adding cache or reasoning", () => {
  const ui = harness();
  const usage = {
    input_tokens: 1000,
    output_tokens: 40,
    billed_tokens: 140,
    reasoning_tokens: 12,
    cache_read_tokens: 800,
    cache_write_tokens: 100
  };
  ui.presenter.update([{
    ...snapshot(), server_version: "1.0.91", model_usage: usage
  }]);
  const line = ui.bars[0].tooltip.split("\n")[0];
  assert.match(line, /MCP server v1\.0\.91 \| Progress extension v.+ \| AI tokens \(latest turn\): total 1040 \| reasoning 12 \| cache read 800 \| cache write 100/);
  ui.presenter.update([{ ...snapshot(), model_usage: { input_tokens: 1000 } }]);
  assert.match(ui.bars[0].tooltip, /total not reported/);
  ui.presenter.dispose();
});

test("a newer stop-hook receipt updates the version line for its checkout only", t => {
  const os = require("os"), path = require("path");
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "gitlab-usage-"));
  const receipt = path.join(directory, "model-usage.json");
  const root = path.join(directory, "repo");
  const key = process.platform === "linux" ? root : root.toLowerCase();
  const ui = harness();
  const previous = process.env.GITLAB_SECURITY_MODEL_USAGE;
  process.env.GITLAB_SECURITY_MODEL_USAGE = receipt;
  t.after(() => {
    if (previous === undefined) delete process.env.GITLAB_SECURITY_MODEL_USAGE;
    else process.env.GITLAB_SECURITY_MODEL_USAGE = previous;
    ui.presenter.dispose();
    fs.unlinkSync(receipt);
    fs.rmdirSync(directory);
  });
  const snapshotWithUsage = {
    ...snapshot(), repo_root: root, server_version: require("../package.json").version,
    model_usage: { billed_tokens: 10, recorded_at: "2026-12-06T20:00:00Z" }
  };
  ui.presenter.update([snapshotWithUsage]);
  assert.match(ui.bars[0].tooltip, /total 10/);
  const finished = {
    ...snapshotWithUsage,
    tasks: [{
      ...snapshotWithUsage.tasks[0], id: "workflow", status: "FINISHED",
      started_at: "2026-12-06T20:00:30Z"
    }]
  };
  fs.writeFileSync(receipt, JSON.stringify({ checkouts: { [key]: snapshotWithUsage.model_usage } }));
  ui.presenter.update([finished]);
  assert.match(ui.bars[0].tooltip, /total not reported.*after the agent turn ends/);
  fs.writeFileSync(receipt, JSON.stringify({ checkouts: {
    [key]: { billed_tokens: 99, recorded_at: "invalid" }
  } }));
  ui.presenter.update([finished]);
  assert.match(ui.bars[0].tooltip, /total not reported/);
  if (process.platform === "win32") {
    const oldKey = key.slice(0, 3) + key;
    fs.writeFileSync(receipt, JSON.stringify({ checkouts: {
      [oldKey]: { billed_tokens: 41, recorded_at: "2026-12-06T20:01:00Z" }
    } }));
    ui.presenter.update([finished]);
    assert.match(ui.bars[0].tooltip, /total 41 \| reasoning not reported/);
    ui.presenter.update([{ ...finished, repo_root: path.join(directory, "other") }]);
    assert.match(ui.bars[0].tooltip, /total not reported/);
  }
  fs.writeFileSync(receipt, JSON.stringify({ checkouts: {
    [key]: { billed_tokens: 42, recorded_at: "2026-12-06T20:01:00Z" }
  } }));
  ui.presenter.update([finished]);
  assert.match(ui.bars[0].tooltip, /total 42 \| reasoning not reported/);
  assert.doesNotMatch(ui.bars[0].tooltip, /after the agent turn ends/);
  assert.ok(ui.panels[0].webview.html.includes("total 42 | reasoning not reported"));
  assert.doesNotMatch(ui.bars[0].tooltip, /Versions differ/);
  ui.presenter.update([{ ...snapshot(), repo_root: path.join(directory, "other") }]);
  assert.match(ui.bars[0].tooltip, /total not reported/);
});

test("the seven-job bar stays visible while command and worker receipts change", () => {
  const ui = harness();
  const workflow = {
    id: "workflow", label: "Job 3/7: Select and apply package updates",
    status: "RUNNING", message: "Updating backend library: 1.0 -> 2.0",
    completed: 2, total: 7, unit: "jobs finished",
    updated_at: new Date().toISOString(),
    jobs: [
      { number: 1, label: "Pre-checks", status: "FINISHED" },
      { number: 2, label: "Download findings", status: "FINISHED" },
      { number: 3, label: "Package updates", status: "RUNNING" },
      { number: 4, label: "False positives", status: "PENDING" }
    ]
  };
  ui.presenter.update([{ repo_root: "C:\\repo", tasks: [workflow, snapshot().tasks[0]] }]);
  assert.match(ui.bars[0].text, /Job 3\/7/);
  assert.equal(ui.reports[0].increment, 28);
  assert.match(ui.reports[0].message, /2\/7 jobs finished/);
  assert.match(ui.reports[0].message, /backend library/);
  assert.match(ui.bars[0].tooltip, /False positives: PENDING/);
  ui.presenter.dispose();
});

test("the status bar uses the running job, not one past the last job", () => {
  const ui = harness();
  ui.presenter.update([{
    repo_root: "C:\\repo",
    tasks: [{
      id: "workflow", label: "Job 4/7: Review and upload false positives",
      status: "RUNNING", message: "The earlier job failed.",
      completed: 7, total: 7, unit: "jobs finished",
      updated_at: new Date().toISOString(),
      jobs: [
        { number: 3, label: "Package updates", status: "FAILED" },
        { number: 4, label: "False positives", status: "RUNNING" }
      ]
    }]
  }]);
  assert.match(ui.bars[0].text, /Job 4\/7/);
  assert.doesNotMatch(ui.bars[0].text, /Job 8\/7/);
  ui.presenter.dispose();
});

test("a workflow without counts does not claim job 1", () => {
  const ui = harness();
  ui.presenter.update([{
    repo_root: "C:\\repo",
    tasks: [{
      id: "workflow", label: "Workflow", status: "RUNNING",
      message: "Waiting for the first job count.",
      completed: null, total: null, updated_at: new Date().toISOString()
    }]
  }]);
  assert.doesNotMatch(ui.bars[0].text, /Job 1\/7/);
  assert.match(ui.bars[0].text, /Workflow/);
  ui.presenter.dispose();
});

test("audit activity is visible in the status bar rather than hidden by workflow or tools", () => {
  const ui = harness();
  const data = snapshot({
    id: "software-audit", label: "Software audit: reviewing",
    message: "Reading controller callers. Last AI update 2s ago; MCP server responsive."
  });
  data.tasks.push({
    ...snapshot().tasks[0], id: "workflow", label: "Job 6/7",
    completed: 5, total: 7, unit: "jobs finished"
  });
  ui.presenter.update([data]);
  assert.match(ui.bars[0].text, /Software audit: reviewing.*50%.*2\/4.*Waiting for AI/);
  assert.equal(ui.reports[0].increment, 50);
  assert.match(ui.reports[0].message, /Reading controller callers/);
  ui.presenter.dispose();
});

test("the progress command reveals a real persistent meter, not the output log", () => {
  const ui = harness();
  ui.presenter.update([snapshot({
    id: "software-audit", label: "Software audit: reviewing",
    completed: 111, total: 495, unit: "files reviewed",
    message: "Reading <controller> & caller"
  })]);
  assert.equal(ui.panels.length, 1);
  assert.equal(ui.panels[0].options.preserveFocus, true);
  assert.match(ui.panels[0].webview.html, /<progress[^>]*max="495" value="111"/);
  assert.match(ui.panels[0].webview.html, /111 of 495 files reviewed \(22%\)/);
  assert.match(ui.panels[0].webview.html, /fix-selection window opens after/);
  assert.match(ui.panels[0].webview.html, /Reading &lt;controller&gt; &amp; caller/);
  assert.doesNotMatch(ui.panels[0].webview.html, /<controller>/);
  ui.presenter.show();
  assert.equal(ui.panels[0].reveals, 1);
  assert.equal(ui.logsShown(), 0);
  ui.presenter.showLog();
  assert.equal(ui.logsShown(), 1);
  ui.panels[0].dispose();
  ui.presenter.update([snapshot({ id: "software-audit", label: "Software audit: reviewing" })]);
  assert.equal(ui.panels.length, 1, "do not reopen a panel the human closed");
  ui.presenter.show();
  assert.equal(ui.panels.length, 2);
  ui.presenter.dispose();
});

test("an abandoned snapshot is not presented as actively running", () => {
  const ui = harness();
  ui.presenter.update([snapshot({
    status: "RUNNING", updated_at: new Date(Date.now() - 60000).toISOString()
  })]);
  assert.match(ui.bars[0].text, /clock/);
  assert.match(ui.bars[0].text, /No recent updates/);
  assert.doesNotMatch(ui.bars[0].text, /sync~spin/);
  ui.presenter.dispose();
});

test("audit fix approval resets the completed review notification", async () => {
  const ui = harness();
  ui.presenter.update([snapshot({
    id: "software-audit", label: "Software audit: reviewing", completed: 4
  })]);
  ui.presenter.update([snapshot({
    id: "software-audit", label: "Software audit: approval",
    completed: null, total: null, status: "WAITING_FOR_HUMAN"
  })]);
  await Promise.resolve();
  assert.equal(ui.closed(), 1);
  assert.equal(ui.reports.at(-1).increment, undefined);
  assert.match(ui.bars[0].text, /Waiting for you/);
  ui.presenter.dispose();
});

for (const trusted of [true, false]) {
  test(`final Markdown preview opens once only in a trusted workspace (trusted=${trusted})`, async () => {
    const ui = harness();
    const opened = [];
    let changed;
    const progressUri = { fsPath: "C:\\repo\\.security-mcp\\progress.json", toString: () => "file:///repo/.security-mcp/progress.json" };
    const reportUri = { fsPath: "C:\\repo\\.security-mcp\\reports\\study-service-unresolved-remediation.md" };
    const disposable = { dispose() {} };
    ui.vscode.FileType = { File: 1 };
    ui.vscode.Uri = { joinPath: (base, ...parts) => parts.includes("study-service-unresolved-remediation.md") ? reportUri : progressUri };
    ui.vscode.commands = {
      registerCommand: () => disposable,
      executeCommand: async (...args) => opened.push(args)
    };
    ui.vscode.workspace = {
      isTrusted: trusted, workspaceFolders: [{ uri: {} }],
      getWorkspaceFolder: () => ({ uri: {} }),
      findFiles: async () => [],
      createFileSystemWatcher: () => ({
        ...disposable, onDidCreate: () => disposable,
        onDidChange: callback => { changed = callback; return disposable; },
        onDidDelete: () => disposable
      }),
      fs: {
        readDirectory: async () => [["notes.md", 1], ["study-service-unresolved-remediation.md", 1]],
        stat: async () => ({ size: 1000 }),
        readFile: async () => Buffer.from(JSON.stringify(snapshot({
          id: "workflow", status: "FINISHED", started_at: "2026-11-19T12:00:00Z",
          completed: 7, total: 7, final_report: true
        })))
      }
    };
    const context = { subscriptions: [] };
    await activate(context, ui.vscode);
    await changed(progressUri);
    assert.equal(opened.length, trusted ? 1 : 0);
    if (trusted) assert.deepEqual(opened[0], ["markdown.showPreview", reportUri]);
    for (const subscription of context.subscriptions) subscription.dispose();
  });
}

test("a run in a checkout that is not open still shows the graphical bar", async () => {
  // Arrange
  const ui = harness();
  const disposable = { dispose() {} };
  const uri = name => ({ name, toString: () => `file:///mirror/${name}` });
  ui.vscode.FileType = { File: 1 };
  ui.vscode.Uri = { file: () => uri(""), joinPath: (_base, name) => uri(name) };
  ui.vscode.commands = { registerCommand: () => disposable };
  ui.vscode.workspace = {
    workspaceFolders: [],
    getWorkspaceFolder: () => undefined,
    findFiles: async () => [],
    createFileSystemWatcher: () => ({
      ...disposable, onDidCreate: () => disposable,
      onDidChange: () => disposable, onDidDelete: () => disposable
    }),
    fs: {
      readDirectory: async () => [["run.json", 1], ["notes.txt", 1]],
      stat: async () => ({ size: 1000 }),
      readFile: async () => Buffer.from(JSON.stringify(snapshot()))
    }
  };
  const context = { subscriptions: [] };

  // Act
  await activate(context, ui.vscode);

  // Assert
  assert.match(ui.bars.at(-1).text, /50%.*Waiting for AI/);
  assert.equal(ui.panels.length, 1);
  for (const subscription of context.subscriptions) subscription.dispose();
});

test("a failed final report preview warns once", async () => {
  const ui = harness();
  const warnings = [];
  const disposable = { dispose() {} };
  let changed;
  const progressUri = {
    fsPath: "C:\\repo\\.security-mcp\\progress.json",
    toString: () => "file:///repo/.security-mcp/progress.json"
  };
  ui.vscode.window.showWarningMessage = message => warnings.push(message);
  ui.vscode.Uri = {
    joinPath: (_base, ...parts) => parts.includes("study-service-unresolved-remediation.md")
      ? { fsPath: "C:\\repo\\.security-mcp\\reports\\study-service-unresolved-remediation.md" }
      : progressUri
  };
  ui.vscode.FileType = { File: 1 };
  ui.vscode.commands = {
    registerCommand: () => disposable,
    executeCommand: async () => { throw new Error("permission denied"); }
  };
  ui.vscode.workspace = {
    isTrusted: true,
    workspaceFolders: [{ uri: {} }],
    getWorkspaceFolder: () => ({ uri: {} }),
    findFiles: async () => [],
    createFileSystemWatcher: () => ({
      ...disposable, onDidCreate: () => disposable,
      onDidChange: callback => { changed = callback; return disposable; },
      onDidDelete: () => disposable
    }),
    fs: {
      readDirectory: async () => [["study-service-unresolved-remediation.md", 1]],
      stat: async () => ({ size: 1000 }),
      readFile: async () => Buffer.from(JSON.stringify(snapshot({
        id: "workflow", status: "FINISHED", started_at: "2026-11-19T12:00:00Z",
        completed: 7, total: 7, final_report: true
      })))
    }
  };
  const context = { subscriptions: [] };

  await activate(context, ui.vscode);
  await changed(progressUri);
  await changed(progressUri);

  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /permission denied/);
  for (const subscription of context.subscriptions) subscription.dispose();
});

test("a mirrored final report opens from the checkout path", async () => {
  const ui = harness();
  const disposable = { dispose() {} };
  const opened = [];
  const report = { fsPath: "C:\\repo\\.security-mcp\\reports\\study-service-unresolved-remediation.md" };
  ui.vscode.FileType = { File: 1 };
  ui.vscode.Uri = {
    file: root => ({ root }),
    joinPath: (base, ...parts) => parts.at(-1) === "study-service-unresolved-remediation.md" ? report : { base, parts }
  };
  ui.vscode.commands = {
    registerCommand: () => disposable,
    executeCommand: async (...args) => opened.push(args)
  };
  ui.vscode.workspace = {
    isTrusted: true,
    workspaceFolders: [],
    getWorkspaceFolder: () => undefined,
    findFiles: async () => [],
    createFileSystemWatcher: () => ({
      ...disposable, onDidCreate: () => disposable,
      onDidChange: () => disposable, onDidDelete: () => disposable
    }),
    fs: {
      readDirectory: async directory => directory.parts?.at(-1) === "reports"
        ? [["study-service-unresolved-remediation.md", 1]]
        : [["run.json", 1]],
      stat: async () => ({ size: 1000, mtime: Date.now() }),
      readFile: async () => Buffer.from(JSON.stringify(snapshot({
        id: "workflow", status: "FINISHED", started_at: "2026-11-19T12:00:00Z",
        completed: 7, total: 7, final_report: true
      })))
    }
  };
  const context = { subscriptions: [] };

  await activate(context, ui.vscode);

  assert.deepEqual(opened, [["markdown.showPreview", report]]);
  for (const subscription of context.subscriptions) subscription.dispose();
});

test("workspace and mirror copies of one run are shown once, and old mirrors are ignored", () => {
  // Arrange
  const now = Date.parse("2026-11-20T12:00:00Z");
  const older = { repo_root: "C:\\Repo", updated_at: "2026-11-20T11:00:00Z", tasks: [] };
  const newer = { repo_root: "c:\\repo", updated_at: "2026-11-20T11:59:00Z", tasks: [] };
  const abandoned = { repo_root: "C:\\Other", updated_at: "2026-11-18T00:00:00Z", tasks: [] };

  // Act
  const shown = newestPerRepository([
    { snapshot: older, mirror: false },
    { snapshot: newer, mirror: true },
    { snapshot: abandoned, mirror: true }
  ], now);

  // Assert
  assert.deepEqual(shown, [newer]);
});

test("a progress file without an ISO timestamp is rejected", () => {
  // Arrange
  const body = snapshot();
  delete body.updated_at;

  // Act
  const read = () => parseSnapshot(JSON.stringify(body));

  // Assert
  assert.throws(read, /timestamp/);
});

test("a mirror without an ISO timestamp is not shown", () => {
  // Arrange
  const now = Date.parse("2026-11-20T12:00:00Z");
  const broken = { repo_root: "C:\\Repo", updated_at: "not-a-time", tasks: [] };

  // Act
  const shown = newestPerRepository([{ snapshot: broken, mirror: true }], now);

  // Assert
  assert.deepEqual(shown, []);
});

test("an extended Windows path still matches the open checkout", () => {
  // Arrange
  if (process.platform !== "win32") return;
  const local = { repo_root: "\\\\?\\C:\\Repo", updated_at: "2026-11-20T11:00:00Z", tasks: [] };
  const folders = [{ uri: { fsPath: "C:\\Repo" } }];

  // Act
  const shown = snapshotsForWindow(
    [{ snapshot: local, mirror: false }],
    folders,
    Date.parse("2026-11-20T12:00:00Z")
  );

  // Assert
  assert.deepEqual(shown, [local]);
});

test("an extended network path matches the open share", () => {
  // Arrange
  if (process.platform !== "win32") return;
  const local = {
    repo_root: "\\\\?\\UNC\\server\\share\\repo",
    updated_at: "2026-11-20T11:00:00Z",
    tasks: []
  };
  const folders = [{ uri: { fsPath: "\\\\server\\share\\repo" } }];

  // Act
  const shown = snapshotsForWindow(
    [{ snapshot: local, mirror: false }],
    folders,
    Date.parse("2026-11-20T12:00:00Z")
  );

  // Assert
  assert.deepEqual(shown, [local]);
});

test("a network checkout stays visible without resolving the share", () => {
  // Arrange
  if (process.platform !== "win32") return;
  const root = "\\\\server\\share\\repo";
  const local = { repo_root: root, updated_at: "2026-11-20T11:00:00Z", tasks: [] };
  const folders = [{ uri: { fsPath: root } }];

  // Act
  const shown = snapshotsForWindow(
    [{ snapshot: local, mirror: false }],
    folders,
    Date.parse("2026-11-20T12:00:00Z")
  );

  // Assert
  assert.deepEqual(shown, [local]);
});

test("a progress path on another drive is not resolved", () => {
  // Arrange
  const offline = "Z:\\offline\\repo";
  const calls = [];
  const original = fs.realpathSync;
  fs.realpathSync = (value, ...args) => {
    calls.push(String(value));
    return original.call(fs, value, ...args);
  };
  const snapshot = { repo_root: offline, updated_at: "2026-11-20T11:00:00Z", tasks: [] };
  const folders = [{ uri: { fsPath: "C:\\Repo" } }];

  // Act
  try {
    snapshotsForWindow(
      [{ snapshot, mirror: true }],
      folders,
      Date.parse("2026-11-20T12:00:00Z")
    );
  } finally {
    fs.realpathSync = original;
  }

  // Assert
  assert.equal(calls.some(call => call.includes("offline")), false);
});

test("a trailing separator does not hide the open checkout", () => {
  // Arrange
  const local = { repo_root: "C:\\Repo\\", updated_at: "2026-11-20T11:00:00Z", tasks: [] };
  const folders = [{ uri: { fsPath: "C:\\Repo" } }];

  // Act
  const shown = snapshotsForWindow(
    [{ snapshot: local, mirror: false }],
    folders,
    Date.parse("2026-11-20T12:00:00Z")
  );

  // Assert
  assert.deepEqual(shown, [local]);
});

test("an open workspace does not display another repository's run", () => {
  // Arrange
  const local = { repo_root: "C:\\Repo", updated_at: "2026-11-20T11:00:00Z", tasks: [] };
  const other = { repo_root: "C:\\Other", updated_at: "2026-11-20T11:59:00Z", tasks: [] };
  const folders = [{ uri: { fsPath: "C:\\Repo" } }];

  // Act
  const shown = snapshotsForWindow([
    { snapshot: local, mirror: false },
    { snapshot: other, mirror: true }
  ], folders, Date.parse("2026-11-20T12:00:00Z"));

  // Assert
  assert.deepEqual(shown, [local]);
  const idle = snapshotsForWindow(
    [{ snapshot: other, mirror: true }], folders, Date.parse("2026-11-20T12:00:00Z")
  );
  assert.deepEqual(idle, []);
});

test("a stale mirror hides its run when the file is checked again", async () => {
  // Arrange
  const ui = harness();
  const disposable = { dispose() {} };
  let changed;
  let stale = false;
  const mirror = { toString: () => "file:///mirror/run.json" };
  ui.vscode.FileType = { File: 1 };
  ui.vscode.Uri = { file: () => mirror, joinPath: () => mirror };
  ui.vscode.commands = { registerCommand: () => disposable };
  ui.vscode.workspace = {
    workspaceFolders: [],
    getWorkspaceFolder: () => undefined,
    findFiles: async () => [],
    createFileSystemWatcher: () => ({
      ...disposable, onDidCreate: () => disposable,
      onDidChange: callback => { changed = callback; return disposable; },
      onDidDelete: () => disposable
    }),
    fs: {
      readDirectory: async () => [["run.json", 1]],
      stat: async () => ({
        size: 1000,
        mtime: stale ? Date.now() - 13 * 60 * 60 * 1000 : Date.now()
      }),
      readFile: async () => Buffer.from(JSON.stringify(snapshot()))
    }
  };
  const context = { subscriptions: [] };
  await activate(context, ui.vscode);
  assert.match(ui.bars.at(-1).text, /Waiting for AI/);
  let hidden = 0;
  ui.bars.at(-1).hide = () => { hidden += 1; };
  stale = true;

  // Act
  await changed(mirror);

  // Assert
  assert.equal(hidden, 1);
  for (const subscription of context.subscriptions) subscription.dispose();
});

test("stale mirror files are not reread on every poll", async () => {
  // Arrange
  const ui = harness();
  let reads = 0;
  const disposable = { dispose() {} };
  const uri = name => ({ name, toString: () => `file:///mirror/${name}` });
  ui.vscode.FileType = { File: 1 };
  ui.vscode.Uri = { file: () => uri(""), joinPath: (_base, name) => uri(name) };
  ui.vscode.commands = { registerCommand: () => disposable };
  ui.vscode.workspace = {
    workspaceFolders: [],
    getWorkspaceFolder: () => undefined,
    findFiles: async () => [],
    createFileSystemWatcher: () => ({
      ...disposable, onDidCreate: () => disposable,
      onDidChange: () => disposable, onDidDelete: () => disposable
    }),
    fs: {
      readDirectory: async () => [["old.json", 1]],
      stat: async () => ({ size: 1000, mtime: Date.now() - 13 * 60 * 60 * 1000 }),
      readFile: async () => { reads++; return Buffer.from(JSON.stringify(snapshot())); },
      delete: async file => { deleted.push(file.toString()); }
    }
  };
  const context = { subscriptions: [] };
  const deleted = [];

  // Act
  await activate(context, ui.vscode);

  // Assert
  assert.equal(reads, 0);
  assert.deepEqual(deleted, ["file:///mirror/old.json"]);
  for (const subscription of context.subscriptions) subscription.dispose();
});
