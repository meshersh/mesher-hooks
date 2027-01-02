# agentrq

Events from an [AgentRQ webhook](https://agentrq.com/features/webhooks): tasks created, updated,
completed, approved or rejected, messages, workspace changes, Pano docs, skills, presets and agent
sessions, each under AgentRQ's event type in snake case (see [Event names](#event-names)). Each
event's payload is the delivery as AgentRQ sent it, `{"type", "timestamp", "data"}` (see
[Payload](#payload)). A workflow such as `task-completion-guard` starts from `task.completed`.

AgentRQ signs every delivery as the [Standard Webhooks](https://www.standardwebhooks.com/)
specification says: `webhook-signature` is `v1,` and the base64 HMAC-SHA256 of
`{webhook-id}.{webhook-timestamp}.{raw body}` under the webhook's signing secret (`whsec_` and
base64). While a secret rotates, the header holds several space-separated signatures, and any one
that matches is enough. The intake checks it, and that `webhook-timestamp` is within 5 minutes of now.
The dedup key is `webhook-id`, the same across AgentRQ's retries.

## The verification handshake

Before AgentRQ saves a webhook, it sends the URL a `webhook.verification` event and saves the webhook
only if the answer is 2xx and echoes `data.challenge`. The intake declares this as a `handshake` in
its manifest:

```json
{"when": {"pointer": "/type", "equals": "webhook.verification"},
 "respond": {"status": 200, "json": {"challenge": "/data/challenge"}}}
```

mesher answers it with `{"challenge": "…"}` without running the intake, and keeps no delivery for
it. If a verification reaches the intake anyway, it writes nothing.

## Set up

1. In AgentRQ, open the workspace's settings, choose **Webhooks** and add a webhook. You can also
   call the AgentRQ MCP `webhook` tool's `create` with `url` and `events`. Paste the intake's URL.
2. Tick the events to send. In `create`, `task.*` picks every event of a kind and `*` picks every
   one.
3. AgentRQ shows the signing secret (`whsec_…`) once, when the webhook is saved. The Webhooks tab
   can reveal it again. Paste it as the registration's `secret`.
4. Webhooks are per workspace, so repeat these steps in each workspace to watch, with the same
   URL. Each webhook has its own secret, so either give each workspace its own registration, or
   paste one secret everywhere.

## Events

| Kind | Events |
| --- | --- |
| Tasks | `task.created`, `task.updated`, `task.completed`, `task.approved`, `task.rejected`, `task.title_updated`, `task.allow_all_commands_toggled`, `task.blockers_updated`, `task.forked`, `task.scheduled_run_created`, `task.deleted` |
| Messages | `message.created`, `message.updated` |
| Workspaces | `workspace.updated`, `workspace.id_reset`, `workspace.forked`, `workspace.merged`, `workspace.shared`, `workspace.deleted`, `workspace.site_shared`, `workspace.site_unshared`, `workspace.git_sync_updated`, `workspace.git_sync_pushed` |
| Pano | `pano.created`, `pano.updated`, `pano.commented`, `pano.file_attached`, `pano.linked`, `pano.deleted` |
| Skills and presets | `skill.enabled`, `skill.disabled`, `preset.created`, `preset.updated`, `preset.deleted` |
| Agent sessions | `session.created`, `session.started`, `session.resumed`, `session.refused`, `session.input_requested`, `session.killed`, `session.ended` |
| Tests | `webhook.tested`, sent by the Webhooks tab's test or the `webhook` tool's `test` |

A type the intake does not know is accepted and writes nothing. A body that is not JSON, and any
request that fails the signature check, is refused.

## Payload

`data` says where the event happened and who did it, and holds the resource it is about under a
key named after its kind. A completed task's title is `payload.data.task.title`, not
`payload.data.title`:

```json
{
  "type": "task.completed",
  "timestamp": "2025-12-31T23:59:58Z",
  "data": {
    "actor": "agent",
    "origin": "mcp",
    "resourceId": "0exampleTk1",
    "task": {"id": "0exampleTk1", "title": "Add the agentrq hook", "status": "completed", "…": "…"},
    "workspaceId": "0exampleWs1"
  }
}
```

| Field of `data` | What it is |
| --- | --- |
| `workspaceId` | The workspace whose webhook it is. For an event in a fork, the fork's parent |
| `forkId` | The fork the event happened in; only for a fork's events |
| `actor` | Who did it: `human`, `agent`, `extension`, `hook` or `system` |
| `origin` | How it came in: `api`, `mcp`, `scheduler`, `slack`, or `invalid` when the server did it of its own accord |
| `resourceId` | The ID of what the event is about; absent when it names nothing |
| `task`, `message`, `workspace`, `panoDoc` or `session` | That resource, as AgentRQ's API returns it, without a task's conversation or a Pano doc's markdown |

- The resource is absent once it is gone, as after `task.deleted`: read `resourceId`.
- `skill.*` events carry only the skill's `resourceId`. `preset.*`, `workspace.siteShared`,
  `workspace.siteUnshared` and the Git Sync events are about the `workspace`, and do not say which
  preset or site.
- `webhook.tested` carries `workspaceId`, `webhookId` and a `message` text.

## Event names

A mesher host takes only event names of lowercase letters, digits, `.`, `_` and `-`, so the intake
writes each AgentRQ type in snake case: a capital letter becomes `_` and the lowercase letter. The
names AgentRQ already writes in lowercase stay as they are. These eleven change:

| AgentRQ sends `type` | The intake writes |
| --- | --- |
| `task.titleUpdated` | `task.title_updated` |
| `task.allowAllCommandsToggled` | `task.allow_all_commands_toggled` |
| `task.blockersUpdated` | `task.blockers_updated` |
| `task.scheduledRunCreated` | `task.scheduled_run_created` |
| `workspace.idReset` | `workspace.id_reset` |
| `workspace.siteShared` | `workspace.site_shared` |
| `workspace.siteUnshared` | `workspace.site_unshared` |
| `workspace.gitSyncUpdated` | `workspace.git_sync_updated` |
| `workspace.gitSyncPushed` | `workspace.git_sync_pushed` |
| `pano.fileAttached` | `pano.file_attached` |
| `session.inputRequested` | `session.input_requested` |

The payload keeps AgentRQ's `type` as sent, so `payload.type` of a `task.title_updated` event is
`task.titleUpdated`. A workflow starts from the event name, the right-hand column.
