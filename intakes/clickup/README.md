# clickup

Tasks, comments, lists, folders, spaces, goals and key results from ClickUp's
[webhooks](https://developer.clickup.com/docs/webhooks). The intake checks `X-Signature`, the hex
HMAC-SHA256 of the body under the webhook's secret.

## Set up

1. Create the webhook with [ClickUp's API](https://developer.clickup.com/reference/createwebhook):

   ```sh
   curl https://api.clickup.com/api/v2/team/<workspace id>/webhook \
     -H 'Authorization: <API token>' -H 'Content-Type: application/json' \
     -d '{"endpoint": "<intake URL>", "events": ["taskCreated", "taskStatusUpdated"]}'
   ```

   `"*"` subscribes to all events. Add one of `space_id`, `folder_id`, `list_id` or `task_id` to
   hear only about that place. The webhook is tied to the user whose token made it, and stops when
   that user is disabled.
2. Register the intake with `webhook.secret` from the answer.

## Events

| ClickUp's event | Event |
| --- | --- |
| `taskCreated` | `task.created` |
| `taskUpdated` | `task.updated` |
| `taskDeleted` | `task.deleted` |
| `taskStatusUpdated` | `task.status_changed` |
| `taskPriorityUpdated` | `task.priority_changed` |
| `taskAssigneeUpdated` that adds an assignee | `task.assigned` |
| `taskDueDateUpdated` | `task.due_date_changed` |
| `taskTagUpdated` that adds a tag | `task.labeled` |
| `taskMoved` | `task.moved` |
| `taskTimeEstimateUpdated` | `task.time_estimate_changed` |
| `taskTimeTrackedUpdated` (time added, changed or deleted) | `task.time_tracked` |
| `taskCommentPosted`, `taskCommentUpdated` | `comment.created`, `comment.updated` |
| `listCreated`, `listUpdated`, `listDeleted` | `list.created`, `list.updated`, `list.deleted` |
| `folderCreated`, `folderUpdated`, `folderDeleted` | `folder.created`, `folder.updated`, `folder.deleted` |
| `spaceCreated`, `spaceUpdated`, `spaceDeleted` | `space.created`, `space.updated`, `space.deleted` |
| `goalCreated`, `goalUpdated`, `goalDeleted` | `goal.created`, `goal.updated`, `goal.deleted` |
| `keyResultCreated`, `keyResultUpdated`, `keyResultDeleted` | `key_result.created`, `key_result.updated`, `key_result.deleted` |

Each event's payload is the body exactly as ClickUp sent it.

ClickUp sends one change as several requests, each an event of its own here:

- Nearly every task and comment event above comes with a `taskUpdated`. Subscribe to that one
  only when you route `task.updated`.
- A new task also sends `taskStatusUpdated`, with `before.status` `null`.
- A list or folder created, a folder deleted and a task moved also send `spaceUpdated`; a folder
  or space deleted also sends `listDeleted`; a space created also sends `listCreated`.

## Limits

- The dedup key is ClickUp's idempotency key, `{webhook_id}:{history_item_id}`, and the event's
  name. An edited comment keeps the history item of the comment posted, so its key also has a
  digest of the comment: an edit back to an earlier version of the comment writes nothing.
- Bodies of lists, folders, spaces, goals and key results mostly hold only ids. A creation or
  deletion is keyed by the id, so it fires once for each. An update without `history_items` has no
  key: should ClickUp send it again, it fires again.
- ClickUp documents how an assignee added looks (`assignee_add`), not one removed: a removal writes
  no `task.assigned`, only the `task.updated` that comes with it.
