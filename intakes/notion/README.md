# notion

Events from a [Notion webhook subscription](https://developers.notion.com/reference/webhooks):
pages, databases, data sources, views, comments and file uploads created, changed or deleted.

Notion signs every event: `X-Notion-Signature` is `sha256=` and the hex HMAC-SHA256 of the body
under the subscription's verification token. The intake refuses any event that does not match.

## Set up

Notion makes the verification token itself, and only sends it to the intake's URL. So the intake starts
with a placeholder, and gets the real token on the way:

1. Register the intake with any generated value as its `verificationToken`.
2. In Notion's [connection settings](https://app.notion.com/developers/connections), create a
   connection or select one, open its **Webhooks** tab and click **+ Create a subscription**.
3. Paste the intake's URL as **Webhook URL**, and choose the event types to send.
4. Click **Create subscription**. Notion posts `{"verification_token": "secret_…"}` at once. The intake
   refuses it, as it cannot be signed with the placeholder, and the refused delivery's reason in
   mesher holds the token:
   `Notion's verification token is secret_…: paste it in Notion's Verify dialog and as this intake's verification token`.
5. Back in the **Webhooks** tab, click **Verify**, paste the token and click **Verify subscription**.
   If no delivery came, click **Resend token** there.
6. Right after, replace the intake's `verificationToken` with the same token. Until then the intake
   refuses Notion's events.

Notion sends events only for what the connection has access to, and comment events only when it has
the **comment read** capability. A new subscription does not include `page.permissions_updated`: it
is **Page permissions updated** in the list. After the subscription is verified its URL cannot
change (create a new one instead); its event types can.

### Why the reason holds the token

It is the only way to the person: mesher shows a refused delivery's reason, never its body. Only
who may see the intake's deliveries sees it.

The request itself proves nothing. Anyone who has the intake's URL could post a token of their own,
and could sign events with it if it became the intake's. So keep the URL secret, take the token only
from the delivery that comes right after your click on **Create subscription** or **Resend token**,
and give it to Notion before you save it in the intake. The intake repeats only what looks like Notion's
token: `secret_` and visible ASCII, at most 255 bytes.

If Notion sends the request again once the intake has the token, it is accepted and writes nothing.

## Events

Each is written under Notion's own type. Its payload is the request's body as Notion sent it.

| Kind | Events |
| --- | --- |
| Pages | `page.created`, `page.content_updated`, `page.properties_updated`, `page.permissions_updated`, `page.moved`, `page.locked`, `page.unlocked`, `page.deleted`, `page.undeleted`, `page.transcription_block.transcript_deleted` |
| Databases | `database.created`, `database.moved`, `database.deleted`, `database.undeleted`, `database.content_updated`, `database.schema_updated` |
| Data sources | `data_source.created`, `data_source.content_updated`, `data_source.schema_updated`, `data_source.moved`, `data_source.deleted`, `data_source.undeleted` |
| Comments | `comment.created`, `comment.updated`, `comment.deleted` |
| Views | `view.created`, `view.updated`, `view.deleted` |
| File uploads | `file_upload.created`, `file_upload.completed`, `file_upload.expired`, `file_upload.upload_failed` |

`database.content_updated` and `database.schema_updated` are deprecated since Notion's API version
2025-09-03, which sends `data_source.content_updated` and `data_source.schema_updated` instead.

## Limits

- An event says what changed by id (`entity`, `data`), not the new content: the workflow reads that
  from Notion's API.
- Notion groups frequent changes into one event, such as `page.content_updated`, about a minute
  later. Events may arrive out of order; `timestamp` gives it.
- The event's `id` keeps an event sent twice from firing twice.
