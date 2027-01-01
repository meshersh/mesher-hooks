// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Trello intake: for Trello's Automation (Butler), whose action **post
//! to** sends an HTTP request with the headers and the payload a person
//! writes, `{variables}` filled in. Trello does not sign that request. So
//! each automation carries the registration's token in a custom header,
//! [`TOKEN_HEADER`], sends the payload [`TEMPLATE`]
//! ([`COMMENT_TEMPLATE`] for a comment, [`LIST_TEMPLATE`] for a list), and posts to an intake URL ending with the event it
//! is for (`&event=card.created`, say): no variable says what triggered it.
//!
//! Trello's API webhooks do not work here: before it creates one, Trello
//! sends its URL a `HEAD` request and wants a 200, and an intake's URL answers
//! only `POST` and `PUT`.
//!
//! The intake takes a request only when the header holds the token and the
//! URL names one of the intake's events, and writes that one event. Its
//! payload is the body as Trello sent it, for the routes' tools and
//! workflows to read. The intake reads nothing in it: which boards, lists or
//! labels count is what the automation's trigger says.
//!
//! No dedup key: Trello documents no delivery id and no retry, and two
//! automations with the same trigger are two requests nothing tells apart.
//!
//! Trello's documentation:
//! - <https://support.atlassian.com/trello/docs/issuing-http-requests/>: the
//!   action, its headers (a JSON object), its payload (`application/json` by
//!   default, variables escaped to be part of a JSON string).
//! - <https://support.atlassian.com/trello/docs/automation-variables/>: the
//!   variables, and the triggers they come with: most of the events' (a card
//!   copied, a custom field, a mention, an attachment, a checklist, a list).
//! - <https://support.atlassian.com/trello/docs/create-and-manage-automations/>:
//!   rules and due date automations.
//! - <https://support.atlassian.com/trello/docs/mark-a-card-as-complete/>,
//!   <https://support.atlassian.com/trello/docs/creating-and-managing-task-dependencies/>
//!   and <https://www.atlassian.com/blog/trello/butler-power-up-trello-automation>:
//!   more triggers (a card marked as complete, all checklists completed, a
//!   due date moved, an item added to a checklist, a card archived or voted
//!   on).
//! - <https://developer.atlassian.com/cloud/trello/guides/rest-api/webhooks/>:
//!   the `HEAD` request of an API webhook.

use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, equal, svg_icon};
use serde_json::{Map, Value};

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// The payload to give each automation, as is, but those for a comment and
/// for a list.
pub const TEMPLATE: &str = r#"{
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
}"#;

/// The payload to give the automation for a comment, as is: [`TEMPLATE`]
/// with the comment's text and link, which only that trigger fills in.
pub const COMMENT_TEMPLATE: &str = r#"{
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
}"#;

/// The payload to give the automation for a new list, as is: that trigger
/// has a list, and no card.
pub const LIST_TEMPLATE: &str = r#"{
  "list_id": "{listid}",
  "list_name": "{listname}",
  "board_id": "{boardid}",
  "board_name": "{boardname}",
  "board_url": "{boardlink}",
  "username": "{username}"
}"#;

/// Why a request without the token is refused.
const NO_TOKEN: &str = "X-Hook-Token does not match the token";

/// Why a request is refused when its URL does not say which event it is.
const NO_EVENT: &str = "the intake URL needs &event= and one of the intake's events, such as &event=card.created: one automation per event";

/// Why a body that is not a JSON object is refused.
const NOT_JSON: &str =
    "the body is not a JSON object: give the automation the intake's payload (its README)";

/// The events, by the `event` query parameter that names them, with what
/// each is.
const EVENTS: [(&str, &str); 23] = [
    ("card.created", "A card was added to the board"),
    ("card.copied", "A card was copied"),
    ("card.moved", "A card was moved into a list"),
    (
        "card.updated",
        "A card's name or description was changed to what its automation looks for",
    ),
    ("card.completed", "A card was marked as complete"),
    ("card.archived", "A card was archived"),
    ("card.labeled", "A label was added to a card"),
    ("card.assigned", "Someone was added to a card"),
    ("card.unassigned", "Someone was removed from a card"),
    (
        "card.due_date_changed",
        "A card's due date was added or moved",
    ),
    (
        "card.due",
        "A card's due date is near, as its due date automation says",
    ),
    (
        "card.custom_field_changed",
        "A card's custom field was given a value",
    ),
    ("card.voted", "Someone voted on a card"),
    ("card.mentioned", "A card was mentioned"),
    ("member.mentioned", "A member was mentioned on a card"),
    ("comment.created", "A comment was posted on a card"),
    ("attachment.created", "An attachment was added to a card"),
    ("checklist.created", "A checklist was added to a card"),
    (
        "checklist.completed",
        "A checklist, or every checklist of a card, was completed",
    ),
    ("checklist_item.created", "An item was added to a checklist"),
    ("checklist_item.completed", "A checklist item was checked"),
    ("checklist_item.reopened", "A checklist item was unchecked"),
    ("list.created", "A list was created on the board"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("trello", env!("CARGO_PKG_VERSION"))
        .description(
            "Cards created, copied, moved, edited, completed, archived, labeled, assigned, voted on, mentioned and due, custom fields, comments, attachments, checklists and lists, from Trello Automation rules. Checks the X-Hook-Token custom header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: each automation's \"post to\" action sends it in the header X-Hook-Token, to a URL ending with &event= and the event",
            )
            .secret()
            .required(),
        );
    for (name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(NO_TOKEN);
    }
    let event = input.request.query("event").unwrap_or_default();
    if !EVENTS.iter().any(|(name, _)| *name == event) {
        return Output::reject(NO_EVENT);
    }
    let Ok(body) = serde_json::from_slice::<Map<String, Value>>(&input.request.body) else {
        return Output::reject(NOT_JSON);
    };
    Output::accept(vec![EventOut::new(event, Value::Object(body))])
}

#[cfg(test)]
mod tests;
