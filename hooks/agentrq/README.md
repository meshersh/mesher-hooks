# agentrq

Events from an [AgentRQ webhook](https://agentrq.com/features/webhooks): tasks created, updated,
completed, approved or rejected, messages, workspace changes, Pano docs, skills, presets and agent
sessions, each under AgentRQ's own event type name. Each event's payload is the delivery as AgentRQ
sent it: `{"type", "timestamp", "data"}`, with `data` the task, message or session as AgentRQ's API
returns it. A workflow such as `task-completion-guard` starts from `task.completed`.

AgentRQ signs every delivery as the [Standard Webhooks](https://www.standardwebhooks.com/)
specification says: `webhook-signature` is `v1,` and the base64 HMAC-SHA256 of
`{webhook-id}.{webhook-timestamp}.{raw body}` under the webhook's signing secret (`whsec_` and
base64). While a secret rotates, the header holds several space-separated signatures, and any one
that matches is enough. The hook checks it, and that `webhook-timestamp` is within 5 minutes of now.
The dedup key is `webhook-id`, the same across AgentRQ's retries.

## The verification handshake

Before AgentRQ saves a webhook, it sends the URL a `webhook.verification` event and saves the webhook
only if the answer is 2xx and echoes `data.challenge`. The hook declares this as a `handshake` in
its manifest:

```json
{"when": {"pointer": "/type", "equals": "webhook.verification"},
 "respond": {"status": 200, "json": {"challenge": "/data/challenge"}}}
```

mesher answers it with `{"challenge": "…"}` without running the hook, and keeps no delivery for
it. If a verification reaches the hook anyway, it writes nothing.

## Set up

1. In AgentRQ, open the workspace's settings, choose **Webhooks** and add a webhook. You can also
   call the AgentRQ MCP `webhook` tool's `create` with `url` and `events`. Paste the hook's URL.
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
| Tasks | `task.created`, `task.updated`, `task.completed`, `task.approved`, `task.rejected`, `task.titleUpdated`, `task.allowAllCommandsToggled`, `task.forked`, `task.scheduledRunCreated`, `task.deleted` |
| Messages | `message.created`, `message.updated` |
| Workspaces | `workspace.updated`, `workspace.idReset`, `workspace.forked`, `workspace.merged`, `workspace.shared`, `workspace.deleted`, `workspace.siteShared`, `workspace.siteUnshared`, `workspace.gitSyncUpdated`, `workspace.gitSyncPushed` |
| Pano | `pano.created`, `pano.updated`, `pano.commented`, `pano.fileAttached`, `pano.linked`, `pano.deleted` |
| Skills and presets | `skill.enabled`, `skill.disabled`, `preset.created`, `preset.updated`, `preset.deleted` |
| Agent sessions | `session.created`, `session.started`, `session.resumed`, `session.refused`, `session.inputRequested`, `session.killed`, `session.ended` |
| Tests | `webhook.tested`, sent by the Webhooks tab's test or the `webhook` tool's `test` |

A type the hook does not declare is accepted and writes nothing. A body that is not JSON, and any
request that fails the signature check, is refused.
