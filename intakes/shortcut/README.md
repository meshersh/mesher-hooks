# shortcut

Stories and epics from Shortcut's [Outgoing Webhooks](https://developer.shortcut.com/api/webhook/v1).
The intake checks `Payload-Signature`, the hex HMAC-SHA256 of the body under the webhook's secret.

The webhooks of agents built with Shortcut Open Agents are another product (a `Shortcut-Signature`
header and another body): this intake does not take them.

## Set up

1. Register the intake with a secret (generate one, at most 128 characters).
2. In Shortcut, go to **Settings > Integrations > Webhooks** and click **+ Add New Webhook**
   ([Webhooks](https://www.shortcut.com/help/admin/webhooks)). Give it the intake's URL as its
   **Payload URL**, and the secret: without one Shortcut signs nothing, and the intake refuses it.

With the API: `POST https://api.app.shortcut.com/api/v3/integrations/webhook` with `webhook_url` and
`secret`. A webhook has no events to choose: it gets every change of a story or epic in the
workspace.

## Events

| Action of the primary entity | Event |
| --- | --- |
| `story` `create` | `story.created` |
| `story` `update` | `story.updated`, and with it: |
| … that changes `workflow_state_id` | `story.state_changed` |
| … that turns `completed` true | `story.completed` |
| … that adds to `owner_ids` | `story.assigned` |
| `story` `delete` | `story.deleted` |
| `epic` `create`, `update`, `delete` | `epic.created`, `epic.updated`, `epic.deleted` |

Each event's payload is the whole body exactly as Shortcut sent it. A story created with an owner
or in a later state writes `story.created` only.

A body is one change, and its `actions` list every entity it touched. The intake reads the action of
the entity the change was made on (`primary_id`), so what else it touched is in the payload but
writes no event. Shortcut leaves `primary_id` out when there is no single such entity: the intake then
reads every action and writes each event once, so several stories moved together write one
`story.state_changed`, whose payload lists them all.

The dedup key is the body's `id` and the event's name.

## Limits

- Changes of comments and tasks come to the webhook too, but Shortcut does not document how their
  actions are marked (`entity_type`), so there is no `comment.created`: they write nothing.
- The webhook cannot be narrowed to a team or project. Its body names workflow states and other
  entities in `references`.
