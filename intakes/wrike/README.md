# wrike

Changes to tasks, folders, projects, comments, attachments, approvals and time logs, from
[Wrike's webhooks](https://developers.wrike.com/docs/webhooks), one event per change. Each event's
payload is the array Wrike sent, cut down to that one change.

Wrike signs requests only for a webhook made with a `secret`, and makes such a webhook only when the
URL answers a first request with an `X-Hook-Secret` header computed from that secret. mesher answers
every webhook itself and cannot send that header. So make the webhook **without `secret`**: its URL
carries the registration's token as the query parameter `token`, and the intake takes a request only
when that parameter holds it. The token is only as private as that URL: anyone who has the URL can
post changes that did not happen, so keep it secret, as a password.

## Set up

1. Register the intake with a token (generate one). It goes in a URL: use letters and digits, or
   URL-encode it.
2. Create a webhook with Wrike's API. `hookUrl` is the intake's URL with `&token=<token>` added at its
   end. Send the parameters as JSON: in a form body the `&` of the URL would end it.

   ```sh
   curl -X POST "https://www.wrike.com/api/v4/webhooks" \
       -H "Authorization: Bearer <access_token>" \
       -H "Content-Type: application/json" \
       -d '{"hookUrl": "<intake URL>&token=<token>", "events": ["TaskCreated", "TaskStatusChanged"]}'
   ```

   - `/webhooks` watches the account, `/folders/{folderId}/webhooks` a folder or project,
     `/spaces/{spaceId}/webhooks` a space; for the last two, `"recursive": true` watches what is
     nested in it too.
   - Without `events`, Wrike sends every event.
   - `parameterisedEvents` and `customItemTypes` narrow what Wrike sends; the fields asked for there
     are in the payload's `fields`.

## Events

| `eventType` | Event |
| --- | --- |
| `TaskCreated` | `task.created` |
| `TaskDeleted` | `task.deleted` |
| `TaskTitleChanged` | `task.title_changed` |
| `TaskImportanceChanged` | `task.priority_changed` |
| `TaskStatusChanged` | `task.status_changed` |
| `TaskDatesChanged` | `task.dates_changed` |
| `TaskParentsAdded` | `task.parents_added` |
| `TaskParentsRemoved` | `task.parents_removed` |
| `TaskResponsiblesAdded` | `task.assigned` |
| `TaskResponsiblesRemoved` | `task.unassigned` |
| `TaskSharedsAdded` | `task.shared` |
| `TaskSharedsRemoved` | `task.unshared` |
| `TaskDescriptionChanged` | `task.description_changed` |
| `TaskCustomFieldChanged` | `task.custom_field_changed` |
| `AttachmentAdded` | `attachment.created` |
| `AttachmentDeleted` | `attachment.deleted` |
| `CommentAdded` | `comment.created` |
| `CommentDeleted` | `comment.deleted` |
| `CreateFromBlueprintCompleted` | `blueprint.completed` |
| `TimelogChanged` | `timelog.changed` |
| `FolderCreated` | `folder.created` |
| `FolderDeleted` | `folder.deleted` |
| `FolderTitleChanged` | `folder.title_changed` |
| `FolderParentsAdded` | `folder.parents_added` |
| `FolderParentsRemoved` | `folder.parents_removed` |
| `FolderSharedsAdded` | `folder.shared` |
| `FolderSharedsRemoved` | `folder.unshared` |
| `FolderDescriptionChanged` | `folder.description_changed` |
| `FolderCommentAdded` | `folder_comment.created` |
| `FolderCommentDeleted` | `folder_comment.deleted` |
| `FolderAttachmentAdded` | `folder_attachment.created` |
| `FolderAttachmentDeleted` | `folder_attachment.deleted` |
| `FolderCustomFieldChanged` | `folder.custom_field_changed` |
| `ProjectDatesChanged` | `project.dates_changed` |
| `ProjectOwnersAdded` | `project.owners_added` |
| `ProjectOwnersRemoved` | `project.owners_removed` |
| `ProjectStatusChanged` | `project.status_changed` |
| `TaskApprovalStatusChanged` | `task.approval_status_changed` |
| `TaskApprovalDecisionChanged` | `task.approval_decision_changed` |
| `TaskApprovalDecisionReset` | `task.approval_decision_reset` |
| `FolderApprovalStatusChanged` | `folder.approval_status_changed` |
| `FolderApprovalDecisionChanged` | `folder.approval_decision_changed` |
| `FolderApprovalDecisionReset` | `folder.approval_decision_reset` |
| `WorkItemTypeChanged` | `work_item.type_changed` |
| `ImportFromFileCompleted` | `import.completed` |

`Folder*` events are those of projects too, and most of them those of spaces. Any other `eventType`
is accepted and writes nothing.

The key against duplicates is the change's type, its place in the array and the request's
`Idempotency-Key` header, which Wrike sends to tell a repeat by; without the header, a hash of the
change stands in for it.

## Limits

- mesher takes at most 32 events from one request. Of a request with more changes only the first 32
  are written, and the delivery's reason in mesher says how many there were.
- Wrike sends nothing for mass actions, and a description's change about 5 minutes late.
- `task.parents_added` on a folder's webhook is not a task added to that folder: Wrike sends it when
  a task already there gets another parent. Wrike suggests `TaskCreated` for tasks added to a folder,
  whose request may then name `TaskParentsAdded`.
- mesher answers 202 before the intake checks the token, so Wrike does not learn of a wrong one: see
  the rejected delivery in mesher.
