# trello

Cards and comments from [Trello Automation](https://support.atlassian.com/trello/docs/automation-overview/)
(Butler): an automation whose action
[posts to a URL](https://support.atlassian.com/trello/docs/issuing-http-requests/).

Trello does not sign that request. It sends the headers and the payload you write, with `{variables}`
filled in. So each automation carries the registration's token in a custom header. Nothing in the
request says what triggered it, so each automation is for one event, which its URL ends with.

Trello's [API webhooks](https://developer.atlassian.com/cloud/trello/guides/rest-api/webhooks/) do not
work with this intake: Trello first sends their URL a `HEAD` request and wants a 200, and a mesher intake
URL answers only `POST` and `PUT`.

## Set up

1. Register the intake with a token (generate one).
2. In Trello, open the board's menu, select **Automation**, then **Rule**, then **Create automation**.
   Make one automation for each event you want, with one of the triggers below. Where a trigger lets
   you choose who does it, choose anyone. For `card.due`, make a **Due Date** automation instead.
3. As its action, find the HTTP request action in the **Content** tab, choose **post to**, and give it
   the intake's URL, then the event:

   | Trigger, such as | URL |
   | --- | --- |
   | when a card is added to the board | the intake's URL, then `&event=card.created` |
   | when a card is moved into list "Done" | the intake's URL, then `&event=card.moved` |
   | when the card is marked as complete | the intake's URL, then `&event=card.completed` |
   | when a card is archived | the intake's URL, then `&event=card.archived` |
   | when a label is added to a card | the intake's URL, then `&event=card.labeled` |
   | when someone is added to a card | the intake's URL, then `&event=card.assigned` |
   | when a due date is added, or moved | the intake's URL, then `&event=card.due_date_changed` |
   | 1 days before a card is due (a **Due Date** automation) | the intake's URL, then `&event=card.due` |
   | when a comment is posted | the intake's URL, then `&event=comment.created` |
   | when a card is copied | the intake's URL, then `&event=card.copied` |
   | when the name or the description of a card starts with, or contains, some text | the intake's URL, then `&event=card.updated` |
   | when someone is removed from a card | the intake's URL, then `&event=card.unassigned` |
   | when a custom field is set | the intake's URL, then `&event=card.custom_field_changed` |
   | when a vote is added to a card | the intake's URL, then `&event=card.voted` |
   | when a card is mentioned | the intake's URL, then `&event=card.mentioned` |
   | when a member is mentioned | the intake's URL, then `&event=member.mentioned` |
   | when an attachment is added to a card | the intake's URL, then `&event=attachment.created` |
   | when a checklist is added | the intake's URL, then `&event=checklist.created` |
   | when all checklists are completed in a card, or when checklist "Steps" is completed | the intake's URL, then `&event=checklist.completed` |
   | when an item is added to checklist "Steps" | the intake's URL, then `&event=checklist_item.created` |
   | when a checklist item is checked | the intake's URL, then `&event=checklist_item.completed` |
   | when a checklist item is unchecked | the intake's URL, then `&event=checklist_item.reopened` |
   | when a list is created | the intake's URL, then `&event=list.created` |

4. Choose **with headers**, and give it this, with the token in place of `<token>`:

   ```json
   {"X-Hook-Token": "<token>"}
   ```

5. Give it this payload:

   ```json
   {
     "card_id": "{cardidlong}",
     "card_short_id": "{cardid}",
     "card_name": "{cardname}",
     "card_url": "{cardlink}",
     "card_description": "{carddescription}",
     "list_id": "{cardlistid}",
     "list_name": "{cardlistname}",
     "board_id": "{cardboardid}",
     "board_name": "{boardname}",
     "board_url": "{cardboardlink}",
     "labels": "{cardlabelnames}",
     "members": "{cardmemberusernames}",
     "due_date": "{cardduedateisodatetime}",
     "due_complete": "{cardduecomplete}",
     "username": "{username}"
   }
   ```

   For `comment.created`, this one:

   ```json
   {
     "comment_text": "{commenttext}",
     "comment_url": "{commentlink}",
     "card_id": "{cardidlong}",
     "card_short_id": "{cardid}",
     "card_name": "{cardname}",
     "card_url": "{cardlink}",
     "card_description": "{carddescription}",
     "list_id": "{cardlistid}",
     "list_name": "{cardlistname}",
     "board_id": "{cardboardid}",
     "board_name": "{boardname}",
     "board_url": "{cardboardlink}",
     "labels": "{cardlabelnames}",
     "members": "{cardmemberusernames}",
     "due_date": "{cardduedateisodatetime}",
     "due_complete": "{cardduecomplete}",
     "username": "{username}"
   }
   ```

   For `list.created`, which has no card, this one:

   ```json
   {
     "list_id": "{listid}",
     "list_name": "{listname}",
     "board_id": "{boardid}",
     "board_name": "{boardname}",
     "board_url": "{boardlink}",
     "username": "{username}"
   }
   ```

6. Select the plus button (**+**) next to the action, then **Save**.

The automation's log shows each run and its errors.

## Events

| URL ends with | Event |
| --- | --- |
| `&event=card.created` | `card.created` |
| `&event=card.copied` | `card.copied` |
| `&event=card.moved` | `card.moved` |
| `&event=card.updated` | `card.updated` |
| `&event=card.completed` | `card.completed` |
| `&event=card.archived` | `card.archived` |
| `&event=card.labeled` | `card.labeled` |
| `&event=card.assigned` | `card.assigned` |
| `&event=card.unassigned` | `card.unassigned` |
| `&event=card.due_date_changed` | `card.due_date_changed` |
| `&event=card.due` | `card.due` |
| `&event=card.custom_field_changed` | `card.custom_field_changed` |
| `&event=card.voted` | `card.voted` |
| `&event=card.mentioned` | `card.mentioned` |
| `&event=member.mentioned` | `member.mentioned` |
| `&event=comment.created` | `comment.created` |
| `&event=attachment.created` | `attachment.created` |
| `&event=checklist.created` | `checklist.created` |
| `&event=checklist.completed` | `checklist.completed` |
| `&event=checklist_item.created` | `checklist_item.created` |
| `&event=checklist_item.completed` | `checklist_item.completed` |
| `&event=checklist_item.reopened` | `checklist_item.reopened` |
| `&event=list.created` | `list.created` |

The event's payload is the body the template rendered, as Trello sent it. A request whose URL names no
event, or one not in this table, is refused; so is a body that is not a JSON object.

The intake reads no field of the payload, so you may add
[variables](https://support.atlassian.com/trello/docs/automation-variables/) that only the trigger
has, each as a line such as `"checklist_name": "{checklistname}",`:

| Event | Variables |
| --- | --- |
| `card.copied` | `{sourcecardname}`, `{sourcecardlink}` |
| `card.moved` | `{triggercardpreviouslistname}` |
| `card.updated` | `{changedfield}`, `{matchedtext}` |
| `card.labeled` | `{labelname}`, `{labelcolor}` |
| `card.assigned`, `card.unassigned` | `{addedusername}`, `{removedusername}` |
| `card.custom_field_changed` | `{customfieldname}`, `{customfieldvalue}`, `{customfieldvaluebefore}` |
| `card.mentioned`, `member.mentioned` | `{mentiontext}`, `{mentionbacklink}`, `{mentionedusername}` |
| `attachment.created` | `{attachmentname}`, `{attachmentlink}` |
| `checklist.created`, `checklist.completed` | `{checklistname}` |
| `checklist_item.completed`, `checklist_item.reopened` | `{checklistname}`, `{checklistitemname}`, `{checklistitemstate}` |

## Limits

- Trello publishes no full list of its triggers: these are the ones its documentation and blog name,
  and the automation builder may word them otherwise. It names none for a card being deleted or taken
  out of the archive. `card.updated` needs a trigger that looks for some text: there is none for any
  edit.
- `username` is who did what triggered a rule. Trello has that variable only in rules, so do not count
  on it in `card.due`. It also says that a card's description, list and due date are not always
  available, and not what it writes in their place.
- Which boards, lists and labels count is up to each automation: the intake has no filter.
- The events have no key against duplicates: Trello documents no delivery id and no retry. Two
  automations with the same trigger and event start the workflow twice.
- Each run counts against the Workspace's
  [automation quota](https://support.atlassian.com/trello/docs/butler-quotas-and-limits/).
