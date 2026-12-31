# openproject

Events from an [OpenProject webhook](https://www.openproject.org/docs/system-admin-guide/api-and-webhooks/):
work packages created and updated, comments on them, projects, logged time and attachments.

OpenProject signs a request only when its webhook has a **Signature secret**: `X-OP-Signature` is
`sha1=` and the hex HMAC-SHA1 of the body under it. The intake refuses a request without it, or with
a wrong one. OpenProject's documentation does not describe the requests, so the intake follows
[its public source](https://github.com/opf/openproject/tree/dev/modules/webhooks).

## Set up

1. As an administrator, open **Administration → API and webhooks** and press **+ Webhook**.
2. Give it a name, the intake's URL as **Payload URL**, and as **Signature secret** the same secret as
   the intake's `secret`.
3. Keep it **Enabled** and select the events under **Enabled events**.
4. Under **Enabled projects**, choose all projects or only some, then press **Create**. This is
   where events are narrowed by project; the intake has no filter of its own.

## Events

| Enabled event | `action` | Event |
| --- | --- | --- |
| Work packages: Created | `work_package:created` | `work_package.created` |
| Work packages: Updated | `work_package:updated` | `work_package.updated` |
| Work package comments: Comment | `work_package_comment:comment` | `comment.created` |
| Work package comments: Internal comment | `work_package_comment:internal_comment` | `comment.internal_created` |
| Projects: Created | `project:created` | `project.created` |
| Projects: Updated | `project:updated` | `project.updated` |
| Time entry: Created | `time_entry:created` | `time_entry.created` |
| Attachments: Created | `attachment:created` | `attachment.created` |

The event's payload is the body as OpenProject sent it: `action`, the resource as
[APIv3](https://www.openproject.org/docs/api/endpoints/) represents it (under `work_package`,
`activity` for a comment, `project`, `time_entry` or `attachment`), and for a work package the
`actor` who made the change, when known.

## Limits

- mesher takes at most 64 KiB of payload per event. OpenProject embeds other resources in the one it
  sends (a work package holds its whole project, for one), so a work package with a long description
  and many related resources may be over that: its delivery then fails and starts nothing.
- A work package's changes and comments are sent after OpenProject's aggregation period, not at
  once, and as the work package is when sent. An update does not say which fields changed.
- A comment is also a change of its work package: with both events enabled, both are sent.
- OpenProject sends no delivery id. The action, the resource's id, its `updatedAt` (`createdAt` for
  an attachment) and the actor's id keep a request sent twice from firing twice. OpenProject writes
  the body anew when it retries (up to three attempts, only after a timeout): a resource changed in
  between fires twice. Two changes by one person sent with the same `updatedAt` fire once.
