# basecamp

To-dos, cards, messages, comments and other content of a Basecamp project, from its
[webhooks](https://github.com/basecamp/bc3-api/blob/master/sections/webhooks.md).

Basecamp does not sign its webhooks and has no headers to set: a webhook is a payload URL and the
types it is about. So the payload URL carries the registration's token as the query parameter
`token`, and the hook takes a request only when that parameter holds it. The token is only as
private as that URL: anyone who has it can post events that did not happen, and everyone in the
project who can use webhooks can list them with their payload URLs. Keep it secret, as a password.

## Set up

1. Register the hook with a token (generate one). It goes in a URL: use letters and digits, or
   URL-encode it. Optionally name the `projects` to take, by name or id, when several share the URL.
2. In the project, open the **•••** menu at the top right and select **Set up webhooks**
   ([Building on Basecamp](https://5.basecamp-help.com/article/1151-building-on-basecamp)), and add
   a webhook. Its payload URL is the hook's URL with `&token=<token>` added at its end. Do this in
   each project to watch: a webhook is about one project.
3. Choose the types: `Todo`, `Kanban::Card`, `Message`, `Comment`, `Document`, `Upload`,
   `Todolist`, `Schedule::Entry` and `Question::Answer` have events here.

With the API: `POST /buckets/<project id>/webhooks.json` with `payload_url` and `types` (all types
when left out).

## Events

| `kind` | Event |
| --- | --- |
| `todo_created` | `todo.created` |
| `todo_title_updated`, `todo_content_updated` | `todo.updated` |
| `todo_completed` | `todo.completed` |
| `todo_uncompleted` | `todo.reopened` |
| `todo_assignment_changed` that adds someone | `todo.assigned` |
| `todo_archived` | `todo.archived` |
| `todo_trashed` | `todo.trashed` |
| `kanban_card_created` | `card.created` |
| `kanban_card_title_updated`, `kanban_card_content_updated` | `card.updated` |
| `kanban_card_assignment_changed` that adds someone | `card.assigned` |
| `kanban_card_archived` | `card.archived` |
| `kanban_card_trashed` | `card.trashed` |
| `message_created` | `message.created` |
| `comment_created` | `comment.created` |
| `document_created` | `document.created` |
| `upload_created` | `upload.created` |
| `todolist_created` | `todolist.created` |
| `schedule_entry_created` | `schedule_entry.created` |
| `question_answer_created` | `question_answer.created` |

Any other `kind` is accepted and writes nothing. Each event's payload is the body exactly as
Basecamp sent it; a to-do's `description`, `assignees` and `completed` are not in it (the API gives
them at `recording.url`). The dedup key is the event's `id`, the same in every attempt to deliver it.

## Limits

- Archiving or trashing a to-do list sends one event, for the list, not one for each to-do in it.
- Basecamp also has a `message_active` kind and does not say when it sends it. The hook does not
  read it, so a message first saved as a draft may write no `message.created` when it is posted.
