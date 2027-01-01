// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Plane intake, for a webhook of a Plane workspace. It takes a request
//! whose `X-Plane-Signature` is the hex HMAC-SHA256 of its body under the
//! webhook's secret key (`plane_wh_` and a random string), and writes one
//! event under Plane's own event name ([`EVENTS`]): a work item, a comment,
//! a link, a project, a cycle, a module, a milestone or a page created,
//! updated, archived or deleted. The event's payload is the delivery exactly
//! as Plane sent it.
//!
//! The dedup key is the body's `event_id`, which Plane documents as stable
//! over retries; `delivery_id` changes with each.
//!
//! The name is the body's `event`. Plane documents it as `workitem.updated`,
//! but its own example of that delivery holds [`UPDATED_IN_EXAMPLE`] there:
//! the intake takes both. When the body's `event` is neither that nor a name
//! of Plane's list, the intake takes the `X-Plane-Event` header, documented to
//! hold the event type; when that is none either, the delivery writes
//! nothing. The signature does not cover the header, so the body's name
//! always goes first.
//!
//! Only v2 deliveries (`"version": "v2"`) are read. A webhook created
//! before v2 (marked **deprecated** in Plane) still sends v1 bodies, with
//! neither these names nor an `event_id`: they are accepted and write
//! nothing.
//!
//! Everything the intake reads is in Plane's documentation:
//! <https://developers.plane.so/dev-tools/intro-webhooks>.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

/// What Plane's example of a `workitem.updated` delivery holds as `event`.
pub const UPDATED_IN_EXAMPLE: &str = "WebhookScope.ScopeChoices.WORK_ITEM_UPDATED";

/// Plane's v2 events, as its documentation lists them, and when each fires.
pub const EVENTS: [(&str, &str); 43] = [
    ("project.created", "A project is created"),
    ("project.updated", "A project is updated"),
    ("project.archived", "A project is archived"),
    ("project.deleted", "A project is deleted"),
    ("cycle.created", "A cycle is created"),
    ("cycle.updated", "A cycle is updated"),
    ("cycle.archived", "A cycle is archived"),
    ("cycle.deleted", "A cycle is deleted"),
    ("module.created", "A module is created"),
    ("module.updated", "A module is updated"),
    ("module.archived", "A module is archived"),
    ("module.deleted", "A module is deleted"),
    ("milestone.created", "A milestone is created"),
    ("milestone.updated", "A milestone is updated"),
    ("milestone.deleted", "A milestone is deleted"),
    ("page.created", "A page is created"),
    ("page.updated", "A page is updated"),
    ("page.archived", "A page is archived"),
    ("page.deleted", "A page is deleted"),
    ("page.comment.created", "A comment is added to a page"),
    ("page.comment.updated", "A page comment is edited"),
    ("page.comment.deleted", "A page comment is deleted"),
    ("workitem.created", "A work item is created"),
    ("workitem.updated", "A work item is updated"),
    ("workitem.archived", "A work item is archived"),
    ("workitem.deleted", "A work item is deleted"),
    (
        "workitem.comment.created",
        "A comment is added to a work item",
    ),
    ("workitem.comment.updated", "A work item comment is edited"),
    ("workitem.comment.deleted", "A work item comment is deleted"),
    ("workitem.link.created", "A link is added to a work item"),
    ("workitem.link.updated", "A work item link is updated"),
    ("workitem.link.deleted", "A work item link is removed"),
    ("workitem.vote.created", "A vote is cast on a work item"),
    ("workitem.vote.deleted", "A vote is removed"),
    (
        "workitem.attachment.created",
        "A file is attached to a work item",
    ),
    (
        "workitem.attachment.updated",
        "A work item attachment is updated",
    ),
    (
        "workitem.attachment.deleted",
        "A work item attachment is removed",
    ),
    (
        "workitem.relation.created",
        "A relation is added between work items",
    ),
    ("workitem.relation.deleted", "A relation is removed"),
    ("workitem.dependency.created", "A dependency is added"),
    ("workitem.dependency.deleted", "A dependency is removed"),
    (
        "workitem.page_link.created",
        "A page link is added to a work item",
    ),
    ("workitem.page_link.deleted", "A page link is removed"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("plane", env!("CARGO_PKG_VERSION"))
        .description(
            "Work items, their comments, links and relations, projects, cycles, modules, milestones and pages of a Plane workspace. Checks X-Plane-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret key (plane_wh_…) of the Plane webhook, from the CSV file Plane downloads when it is created",
            )
            .from_provider()
            .required(),
        );
    EVENTS.iter().fold(manifest, |manifest, (name, when)| {
        manifest.event(*name, *when)
    })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = request.header("x-plane-signature").unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature) {
        return Output::reject("X-Plane-Signature does not match the webhook's secret key");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let text = |key: &str| body.get(key).and_then(Value::as_str);
    if text("version") != Some("v2") {
        return Output::ignore("not a v2 delivery: recreate the deprecated webhook in Plane");
    }
    let Some(name) = text("event")
        .and_then(known)
        .or_else(|| request.header("x-plane-event").and_then(known))
    else {
        return Output::ignore(
            "neither the body's event nor X-Plane-Event is one the intake knows",
        );
    };
    let id = text("event_id").unwrap_or_default().to_owned();
    Output::accept(vec![EventOut::new(name, body).dedup_key(id)])
}

/// The one of [`EVENTS`] that `event` names, as [`UPDATED_IN_EXAMPLE`] too.
fn known(event: &str) -> Option<&'static str> {
    if event == UPDATED_IN_EXAMPLE {
        return Some("workitem.updated");
    }
    EVENTS
        .iter()
        .find_map(|(name, _)| (*name == event).then_some(*name))
}

#[cfg(test)]
mod tests;
