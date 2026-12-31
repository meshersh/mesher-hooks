# plane

Events from a [Plane webhook](https://developers.plane.so/dev-tools/intro-webhooks): work items with
their comments, links, votes, attachments, relations, dependencies and page links, and projects,
cycles, modules, milestones and pages with their comments.

Plane signs every request: `X-Plane-Signature` is the hex HMAC-SHA256 of the body under the
webhook's secret key. The intake refuses any request that does not match.

## Set up

1. As a workspace owner or admin, open **Workspace settings → Webhooks** and click **Add webhook**.
2. Enter a **Webhook title**, and the intake's URL as **Payload URL**.
3. Check the events to send: the V2 ones, not the deprecated V1.
4. Optionally, expand **Advanced configurations** and add a work item filter, by project, priority,
   state group, assignee, label or date. Plane applies it only to work item events, so events of
   projects, cycles, modules, milestones and pages always come from the whole workspace.
5. Click **Create webhook**. Plane downloads the secret key (`plane_wh_…`) as a CSV file. Paste it
   as the intake's `secret`. **Edit**, in the webhook's **···** menu, shows it again.

A webhook created before v2 (marked **deprecated**) still sends v1 requests, which write nothing:
create a new one. There is no upgrade in place.

## Events

Each is written under Plane's own name, and its payload is the request's body as Plane sent it.

| Kind | Events |
| --- | --- |
| Projects | `project.created`, `project.updated`, `project.archived`, `project.deleted` |
| Cycles | `cycle.created`, `cycle.updated`, `cycle.archived`, `cycle.deleted` |
| Modules | `module.created`, `module.updated`, `module.archived`, `module.deleted` |
| Milestones | `milestone.created`, `milestone.updated`, `milestone.deleted` |
| Pages | `page.created`, `page.updated`, `page.archived`, `page.deleted` |
| Page comments | `page.comment.created`, `page.comment.updated`, `page.comment.deleted` |
| Work items | `workitem.created`, `workitem.updated`, `workitem.archived`, `workitem.deleted` |
| Work item comments | `workitem.comment.created`, `workitem.comment.updated`, `workitem.comment.deleted` |
| Work item links | `workitem.link.created`, `workitem.link.updated`, `workitem.link.deleted` |
| Work item votes | `workitem.vote.created`, `workitem.vote.deleted` |
| Work item attachments | `workitem.attachment.created`, `workitem.attachment.updated`, `workitem.attachment.deleted` |
| Work item relations | `workitem.relation.created`, `workitem.relation.deleted` |
| Work item dependencies | `workitem.dependency.created`, `workitem.dependency.deleted` |
| Work item page links | `workitem.page_link.created`, `workitem.page_link.deleted` |

In an `updated` event, `previous_attributes` holds the old values of the fields that changed. In a
`deleted` one, `data` is empty and `previous_attributes` holds the whole record.

## Limits

- Plane's documented example of `workitem.updated` has
  `"event": "WebhookScope.ScopeChoices.WORK_ITEM_UPDATED"` in its body: the intake takes that as
  `workitem.updated` too. When the body's `event` is none of these names, the intake takes the
  `X-Plane-Event` header, which Plane documents to hold the event type. If that is not one either,
  the request writes nothing.
- The intake has no project filter: Plane's bodies do not always name the project (a comment's does
  not, a deletion's `data` is empty). Use Plane's own work item filter.
- `event_id`, the same over Plane's retries, keeps an event sent twice from firing twice.
- mesher takes at most 64 KiB of payload per event: the delivery of a larger body, such as a very
  long page's, fails and starts nothing.
