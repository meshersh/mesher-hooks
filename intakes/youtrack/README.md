# youtrack

Issues, comments, work items and attachments of YouTrack projects, from YouTrack's
[Webhook Triggers app](https://www.jetbrains.com/help/youtrack/server/webhook-triggers.html).

The app does not sign its requests. It sends each endpoint's webhook token in a header,
`X-YouTrack-Token` by default, and the intake takes a request only when that header holds the
registration's token.

## Set up

1. Register the intake with a token of at least 32 characters, the fewest YouTrack takes (it recommends
   64 hexadecimal ones, such as `openssl rand -hex 32` prints), and optionally:
   - `tokenHeader`: the header's name, when the app's settings name another than `X-YouTrack-Token`.
   - `projects`: the short names of the projects to watch.
   - `fields`: an `issue.updated` must have changed one of these fields (`changedFields`); other
     events always pass.
2. In YouTrack, open **Administration > Apps > Webhook Triggers**, select the **Projects** tab, click
   **Manage projects**, select the projects and click **Save**.
3. In each project, open **Settings > Apps**, select **Webhook Triggers** and open its **Settings**
   tab.
4. Add a trigger for each event to receive, or one for **All Events**, and to each an endpoint with
   the intake's URL and the token.

## Events

| `event` | Event |
| --- | --- |
| `issueCreated` | `issue.created` |
| `issueUpdated` | `issue.updated` |
| `issueDeleted` | `issue.deleted` |
| `commentAdded` | `comment.created` |
| `commentUpdated` | `comment.updated` |
| `commentDeleted` | `comment.deleted` |
| `workItemAdded` | `work_item.created` |
| `workItemUpdated` | `work_item.updated` |
| `workItemDeleted` | `work_item.deleted` |
| `issueAttachmentAdded` | `attachment.created` |
| `issueAttachmentDeleted` | `attachment.deleted` |

An issue's payload is the body as YouTrack sent it. The body for comments, work items or attachments
carries a list of them (`comments`, `workItems`, `attachments`): each item is an event of its own,
its payload the whole body with that list cut down to the one item. Any other `event` is accepted and
writes nothing.

The app sends no delivery id: the key against duplicates is the `event`, the issue's `id`, the
`timestamp` and the item's id, or its place in the list when it has none (an attachment).

## Limits

- mesher takes at most 32 events from one request. Of a request with more items only the first 32 are
  written, and the delivery's reason in mesher says how many there were.
- The app [does not retry](https://github.com/JetBrains/youtrack-apps/tree/main/packages/webhook-triggers-app#delivery-is-not-retried):
  a request that fails or takes over 5 seconds is lost. It calls at most 10 endpoints per event.
