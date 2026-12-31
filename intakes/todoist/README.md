# todoist

Tasks, comments, projects, sections, labels and filters added, changed or deleted, tasks completed,
and reminders, from the
[webhook](https://developer.todoist.com/api/v1/#tag/Webhooks) of a Todoist app. Each event's payload
is the notification as Todoist sent it.

Todoist signs its requests: `X-Todoist-Hmac-SHA256` is the base64 HMAC-SHA256 of the body under the
app's client secret, and the intake takes only a request that carries it.

**Every notification arrives more than once.** Todoist takes only an HTTP 200 for an answer; mesher
answers every webhook 202, so Todoist counts each delivery as failed and tries it again after 15
minutes, at most three times. Each attempt has the same `X-Todoist-Delivery-ID`, which is the key
against duplicates: the repeats show up in mesher's deliveries as duplicates and start nothing.

## Set up

1. In Todoist's App Management Console, create an app and give it an OAuth redirect URL, one of your
   own that you will read a code from (step 5).
2. Give the app the intake's URL as its webhook callback URL (Todoist takes only `https`, with no
   port), and choose the events to receive.
3. Register the intake with the app's Client Secret, and optionally:
   - `projects`: the ids of the projects to watch. An event that names no project (a comment on a
     task, a label, a filter, a reminder) then writes nothing.
   - `labels`: a task must have one of them. Events that are not a task's always pass.
4. The webhook sends nothing for a user, the one who made the app included, until that user
   completes the app's [OAuth flow](https://developer.todoist.com/api/v1/#tag/Authorization/OAuth).
   Once per user, open this URL in a browser, with the app's Client ID and a random text as the
   state, and agree:

   ```text
   https://app.todoist.com/oauth/authorize?client_id=CLIENT_ID&scope=data:read&state=STATE
   ```

5. Todoist sends the browser to the redirect URL with a `code` parameter. Exchange it for an access
   token, which completes the flow (the intake does not need the token):

   ```sh
   curl "https://api.todoist.com/oauth/access_token" \
       -d "client_id=CLIENT_ID" \
       -d "client_secret=CLIENT_SECRET" \
       -d "code=CODE"
   ```

## Events

| `event_name` | Event |
| --- | --- |
| `item:added` | `task.created` |
| `item:updated` | `task.updated` |
| `item:deleted` | `task.deleted` |
| `item:completed` | `task.completed` |
| `item:uncompleted` | `task.reopened` |
| `note:added` | `comment.created` |
| `note:updated` | `comment.updated` |
| `note:deleted` | `comment.deleted` |
| `project:added` | `project.created` |
| `project:updated` | `project.updated` |
| `project:deleted` | `project.deleted` |
| `project:archived` | `project.archived` |
| `project:unarchived` | `project.restored` |
| `section:added` | `section.created` |
| `section:updated` | `section.updated` |
| `section:deleted` | `section.deleted` |
| `section:archived` | `section.archived` |
| `section:unarchived` | `section.restored` |
| `label:added` | `label.created` |
| `label:updated` | `label.updated` |
| `label:deleted` | `label.deleted` |
| `filter:added` | `filter.created` |
| `filter:updated` | `filter.updated` |
| `filter:deleted` | `filter.deleted` |
| `reminder:fired` | `reminder.fired` |

Any other `event_name` is accepted and writes nothing.

## Limits

- Completing a recurring task moves its due date: `event_data_extra` in the payload tells such a
  change from an edit.
- When two users of a shared project both authorized the app, Todoist notifies for each (`user_id`
  says for whom), and each notification is an event of its own.
- Todoist says webhooks may come late, out of order or not at all, and that a reminder processed more
  than 50 minutes late sends none.
