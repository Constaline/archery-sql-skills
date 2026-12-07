---
name: archery-review-sql
description: Inspect, approve, or reject pending SQL approval workflows through a configured Archery v1.14.0 service. Use when the user asks to list SQL review tasks, review a workflow/order, approve/pass a pending SQL workflow, or reject/deny one through Archery. Require a fresh detail preview and explicit confirmation of its fingerprint; never submit or execute SQL.
---

# Archery SQL Review

Run commands from the directory containing this `SKILL.md`. Use `scripts/archery_review.py` for every Archery review read and decision. Do not reproduce login, CSRF, workflow parsing, approval, or rejection with ad hoc requests.

## Configuration

Require `ARCHERY_CONFIG_FILE` to identify the external shared configuration file. If it is absent, the client uses `~/.config/archery-sql-skills/config.json`. Read only the `review` section.

## Credentials

Require dedicated reviewer credentials:

- `ARCHERY_REVIEW_USERNAME`
- `ARCHERY_REVIEW_PASSWORD`

Read them from the process environment; on macOS the client also accepts login-session environment values. Never print, persist, place in command arguments, or include credentials in an answer. Do not fall back to submitter or query credentials.

Archery answers `POST /authenticate/` with a 300-second challenge session key in `data` instead of a login session when the account has 2FA enabled or the site sets `enforce_2fa`. The client supports password-only login and fails closed before `/login/2fa/`; report the error and stop rather than attempting 2FA.

The reviewer must be a member of the Django permission group configured as the current approval node. Archery v1.14.0 enforces this in `Auditor.can_operate` (`用户不在当前节点的审核组内`), so having `sql.sql_review` and resource-group membership alone is no longer sufficient.

## Inspect

List only SQL workflows currently assigned to this reviewer:

```bash
python3 scripts/archery_review.py list
```

The detail summary is read through the "其他信息" table header, not a fixed cell count, so both the Archery v1.8.0 layout (12 cells, approval chain inline) and the v1.14.0 layout (10 cells, approval chain in its own block above the table) resolve to the same fields. Modal headings are skipped so the workflow title is the workflow name, not a page dialog title. A page that does not expose the target instance and database fails closed instead of guessing.

Inspect one workflow before any decision:

```bash
python3 scripts/archery_review.py show --workflow-id 16408
```

Report the workflow ID, title, submitter, approval chain, current approval group and reviewers, instance, database, resource group, SQL type, backup choice, execution window, exact SQL, review rows, warnings, errors, affected rows, logs, status, and fingerprint. Fail visibly if any portion is unavailable or inconsistent.

## Decision Gate

1. Always run `show` immediately before a decision.
2. Refuse either decision unless status is `workflow_manreviewing`, the account is the current reviewer, and the workflow was not submitted by this account. Additionally refuse approval when review errors are nonzero; rejection remains available for erroneous SQL.
3. Explain warnings, errors, and risks. Obtain an explicit approve or reject instruction after showing the fresh details and fingerprint. Earlier confirmation does not count.
4. Require a nonempty review remark for both decisions.
5. Pass the exact displayed fingerprint. Never invent or reuse an older fingerprint.

Approve:

```bash
python3 scripts/archery_review.py approve \
  --workflow-id 16408 \
  --remark '<review-remark>' \
  --confirmed-fingerprint '<fingerprint-from-show>'
```

Reject:

```bash
python3 scripts/archery_review.py reject \
  --workflow-id 16408 \
  --remark '<rejection-reason>' \
  --confirmed-fingerprint '<fingerprint-from-show>'
```

After approval, distinguish final approval from advancement to another approval group. After rejection, require `workflow_abort` plus a latest `审批不通过` log. Return the verified status, progress, latest log, and workflow URL.

The approval audit-log label differs by release: Archery v1.9.0 and later write `审核通过` (`WorkflowAction.PASS.label`), earlier releases wrote `审批通过`. The client accepts both when verifying the decision it just recorded. Since v1.14.0 the same log records the next approval group by name instead of its database id; the client only verifies the label and the remark, so both forms are accepted.

## Safety Boundary

- Review one workflow per command. Never batch approve or reject.
- Never review a workflow submitted by the authenticated reviewer.
- Never call SQL submission, execution, timing-task, rollback, manual-execution, permission-management, or arbitrary cancellation endpoints.
- Use `/cancel/` only through the guarded `reject` command while the workflow is pending and assigned to the reviewer.
- Never retry an approval or rejection after timeout, connection loss, or HTTP 5xx. The outcome may be unknown; inspect the workflow state and log before any further user decision.
- Do not persist SQL, review details, or logs unless the user explicitly requests it.
