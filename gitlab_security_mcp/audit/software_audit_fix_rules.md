## Fixing human-selected items

The report changed no code. Fix only the items the human checked in section 7, and investigate each one in the current code before editing it. The audit prompt's "Per-file review checklist", "Language contracts", and "Evidence required before a finding" still apply.

Before editing any file, read and follow existing AI guardrail files in the target checkout: applicable rules and instructions, and relevant skills and agent files. Reuse unchanged files already read during review; check for more specific rules for every new edit path.

Apply a change only when all of these are true:

1. You reproduced the defect, or you can show the exact path, input, and wrong result in the current code.
2. You identified the root cause on that path.
3. The change corrects that cause and leaves every other behavior intact.
4. A check fails before the change and passes after it. Record the command and the result. For application code, the check is an Arrange-Act-Assert test in the test style the repo already uses. For a Dockerfile, use a test or static check of the changed instruction; never build a container image locally. A static check does not verify the resulting image. For an nginx, CI, or build-file change that the repository has no test harness for, the check is a command that exercises the changed line (for example `nginx -t` on the changed configuration or the build or CI lint command that reads the value). An existing test that asserted the old, defective behavior is updated in the same change and counts only when it now checks the corrected behavior.
5. The change adds no compiler errors and no new warnings. Pre-existing warnings outside the change stay as they are.
6. Where the format permits a hand-written comment, the edit includes one in that file's normal comment syntax at the changed code, Dockerfile instruction, nginx directive, or build/script line. The comment states what defect the change corrects and why this change corrects it. A team lead must be able to read that comment without the audit report. Do not add comments to strict JSON or hand-edit generated lockfiles; record the reason in the result instead. Use the evidence from this investigation. Leave the file unchanged when you cannot explain the change from observed behavior.
7. The change follows "Per-file review checklist" itself: it closes what it opens, handles errors on every path, adds no lock held across I/O or `await`, logs no PHI/PII, writes date-times only in ISO 8601, and uses only APIs that the declared version's documentation supports. Read the publisher page before introducing an API you have not confirmed exists in the declared version.

Leave the code unchanged when any item above is missing. Report that selected item as `failed` and name the blocker. A guessed cause, an invented line, an invented test result, or a change that makes the code less correct or less stable is not a fix. Keep the change to the root cause. Do not commit, push, or open a merge request; the human reviews the diff.

### A selected item that is a false positive

Leave the code unchanged when investigation shows the reported defect is not present. Record the id, location, and the evidence that shows why the warning does not apply. Unknown reachability does not establish a false positive.

Keep every such item. After the selected work, show the human one unchecked box per false positive. The human chooses. Record each checked id in that item's `failed` result. Do not call `submit_false_positive_approvals` from this audit job. Job 4 has already finished, a checkbox here does not dismiss a GitLab finding, and it does not reopen that dismissal. An audit item is not a GitLab update. Report each unfixed false positive as `failed`, with the evidence in `reason` and the investigation in `validation`, so it is not recorded as repaired.

### Reporting outcomes

Report progress with `complete_security_run(progress={id,message})` and finish with `complete_security_run(code_results=[{id,status:"fixed" or "failed",reason,validation}])`. A `fixed` result needs the reproduced root cause, the check command that failed before the change and passed after it, and the why-comment where the format permits it. Record an honest failure reason when a selected fix cannot be completed. This finishes with the displayed unresolved Markdown report.
