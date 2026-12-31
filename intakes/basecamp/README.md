# basecamp

To-dos, cards, messages, comments and other content of a Basecamp project, from its
[webhooks](https://github.com/basecamp/bc3-api/blob/master/sections/webhooks.md).

Basecamp does not sign its webhooks and has no headers to set: a webhook is a payload URL and the
types it is about. So the payload URL carries the registration's token as the query parameter
`token`, and the intake takes a request only when that parameter holds it. The token is only as
private as that URL: anyone who has it can post events that did not happen, and everyone in the
project who can use webhooks can list them with their payload URLs. Keep it secret, as a password.

## Set up

1. Register the intake with a token (generate one). It goes in a URL: use letters and digits, or
   URL-encode it. Optionally name the `projects` to take, by name or id, when several share the URL.
2. In the project, open the **•••** menu at the top right and select **Set up webhooks**
   ([Building on Basecamp](https://5.basecamp-help.com/article/1151-building-on-basecamp)), and add
   a webhook. Its payload URL is the intake's URL with `&token=<token>` added at its end. Do this in
   each project to watch: a webhook is about one project.
3. Choose the types to hear about. Every type has events here.

With the API: `POST /buckets/<project id>/webhooks.json` with `payload_url` and `types` (all types
when left out).

## Events

A `kind` is `<type>_<action>`. These types have events of their own:

| Type | `kind` starts with | Events |
| --- | --- | --- |
| `Todo` | `todo` | `todo.created`, `todo.updated`, `todo.archived`, `todo.trashed`, `todo.completed`, `todo.reopened`, `todo.assigned` |
| `Kanban::Card` | `kanban_card` | `card.created`, `card.updated`, `card.archived`, `card.trashed`, `card.assigned` |
| `Kanban::Step` | `kanban_step` | `step.created`, `step.updated`, `step.archived`, `step.trashed`, `step.assigned` |
| `Message` | `message` | `message.created`, `message.updated`, `message.archived`, `message.trashed` |
| `Comment` | `comment` | `comment.created`, `comment.updated`, `comment.archived`, `comment.trashed` |
| `Document` | `document` | `document.created`, `document.updated`, `document.archived`, `document.trashed` |
| `Upload` | `upload` | `upload.created`, `upload.updated`, `upload.archived`, `upload.trashed` |
| `Todolist` | `todolist` | `todolist.created`, `todolist.updated`, `todolist.archived`, `todolist.trashed` |
| `Schedule::Entry` | `schedule_entry` | `schedule_entry.created`, `schedule_entry.updated`, `schedule_entry.archived`, `schedule_entry.trashed` |
| `Question::Answer` | `question_answer` | `question_answer.created`, `question_answer.updated`, `question_answer.archived`, `question_answer.trashed` |
| `Question` | `question` | `question.paused`, `question.resumed` |

Everything else is an event of a "recording", Basecamp's word for any content. An intake may declare
only 64 events, so these are shared by all the types: the payload's `kind` and `recording.type` say
which one it is.

| `kind` ends with | Event |
| --- | --- |
| `_created`, of any other type (`Vault`, `Question`, `CloudFile`, `GoogleDocument`, `Inbox::Forward`, `Client::…`) | `recording.created` |
| `_title_updated`, `_content_updated`, of any other type | `recording.updated` |
| `_archived`, of any other type | `recording.archived` |
| `_trashed`, of any other type | `recording.trashed` |
| `_unarchived`, `_untrashed` | `recording.restored` |
| `_deleted` | `recording.deleted` |
| `_copied` | `recording.copied` |
| `_inserted` | `recording.inserted` |
| `_active` | `recording.activated` |
| `_assignment_changed` that only removes people | `recording.unassigned` |
| `_subscribers_changed` | `recording.subscribers_changed` |
| `_publicized` | `recording.publicized` |

An `_assignment_changed` that adds someone is `todo.assigned`, `card.assigned` or `step.assigned`.
Basecamp's SDK calls an edit `_changed`: that is `updated` too.

A `kind` with any other action is accepted and writes nothing. Each event's payload is the body
exactly as Basecamp sent it; a to-do's `description`, `assignees` and `completed` are not in it (the
API gives them at `recording.url`). The dedup key is the event's `id`, the same in every attempt to
deliver it.

## Limits

- Archiving or trashing a to-do list sends one event, for the list, not one for each to-do in it.
- Basecamp does not say when it sends `_active` or `_inserted`. A message first saved as a draft may
  come as `recording.activated`, not as `message.created`, when it is posted.
- Basecamp documents no event for a card's step being completed.
