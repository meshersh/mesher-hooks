# zoho-projects

Tasks, issues, phases (milestones), projects and comments from the
[webhooks of Zoho Projects](https://help.zoho.com/portal/en/kb/projects/settings-in-zoho-projects/automation/task-automation/articles/webhooks-for-tasks),
which its workflow rules and business rules call.

Zoho Projects signs a webhook that has **Security Settings** on: its
[`X-ZP-WEBHOOK-SIGNATURE`](https://help.zoho.com/portal/en/kb/projects/settings-in-zoho-projects/automation/project-automation/articles/webhook-security-hmac-signature)
header is the base64 HMAC-SHA256 of the body under the webhook's HMAC key. A webhook sends only the
parameters you choose, and none says what triggered it, so each webhook is for one event, which its
URL ends with.

## Set up

1. Register the intake with an HMAC key of 16 to 128 characters (generate one).
2. In Zoho Projects, go to **Settings › Automation › Webhooks**, select the tab (**Projects**,
   **Tasks**, **Phases**; for issues, **Settings › Issue Tracker › Webhooks**), then **Add Webhook**.
   Add one webhook for each event you want:
   - **URL to notify**: the intake's URL, then `&event=` and the event, as in the table below.
   - **Method**: `POST`.
   - **Security Settings**: on, with the same HMAC key.
   - **Append task parameters** (project, issue, ...): a name of your choice for each value your
     workflows need. Zoho's example for a task:

     | Parameter Name | Parameter Value |
     | --- | --- |
     | `portal_id` | Portal System ID |
     | `project_id` | Project System ID |
     | `project_name` | Project Name |
     | `task_id` | Task System ID |

3. Go to **Settings › Automation › Workflow Rules** (for issues, also **Issue Tracker › Business
   Rules**) and add a rule with the trigger in the table. Give it the action **Associate Webhook**
   (**Call Webhooks** in a business rule) with the webhook of that event, and save the rule.

A rule may have several triggers. Give each of these rules only one: whatever triggers a rule, it calls the
webhook of the same event.

## Events

| The rule executes when | URL ends with | Event |
| --- | --- | --- |
| a task is created | `&event=task.created` | `task.created` |
| a task is updated | `&event=task.updated` | `task.updated` |
| a task is updated, its status; criteria: the status is a closed one | `&event=task.completed` | `task.completed` |
| a task is deleted | `&event=task.deleted` | `task.deleted` |
| an issue is created | `&event=issue.created` | `issue.created` |
| an issue's field is updated | `&event=issue.updated` | `issue.updated` |
| an issue's status is updated; criteria: the status is a closed one | `&event=issue.closed` | `issue.closed` |
| a phase is created | `&event=phase.created` | `phase.created` |
| a phase is updated | `&event=phase.updated` | `phase.updated` |
| a phase is trashed | `&event=phase.deleted` | `phase.deleted` |
| a project is created | `&event=project.created` | `project.created` |
| a project is updated | `&event=project.updated` | `project.updated` |
| a project is deleted | `&event=project.deleted` | `project.deleted` |
| a task, a phase or a project is commented on | `&event=comment.created` | `comment.created` |

The event's payload is the body as Zoho Projects sent it. The delivery Zoho's docs show is
form-encoded, so the payload is that text:

```json
"task_status=Open&tasklist_name=General&task_priority=Medium&project_status=Active"
```

The form can also append one parameter in a format of yours, such as JSON, with `${...}` fields it
inserts. That parameter has a name too, and Zoho does not show how it is sent. If the whole body is
JSON, the payload is that JSON.

A request whose URL names no event, or one not in the table, is refused; so is an empty body.

## Limits

- The signature covers the body, not the URL, and so not `event`. The intake's URL is secret too: keep it so.
- The events have no key against duplicates: Zoho documents no delivery id. It says that an issue's
  webhook is not sent again when it fails; a request sent twice would start a workflow twice.
- Zoho does not document triggers for an issue deleted or commented on, so there are no events for them.
- By Zoho's docs, a rule does not run for the tasks of a project created from a template, for the
  trigger that they are created.
- Rules and webhooks depend on the plan. Zoho limits the webhook calls of a day, and turns a webhook
  off when too many fail.
