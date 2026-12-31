// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The `OpenProject` intake, for a webhook of an `OpenProject` instance
//! (Administration, API and webhooks). It takes a request whose
//! `X-OP-Signature` is `sha1=` and the hex HMAC-SHA1 of its body under the
//! webhook's **Signature secret**, and writes the event its `action` names:
//! a work package created or updated, a comment on one, a project created
//! or updated, time logged, a file attached ([`EVENTS`]). `OpenProject`
//! signs nothing for a webhook without a secret: such a request is refused.
//!
//! The body is `{"action", "<resource>", "actor"}`, the resource being the
//! `APIv3` representation of what the event is about, and `actor` the user
//! who made the change (only for work packages, and only when known). The
//! event's payload is that body exactly as `OpenProject` sent it.
//!
//! `OpenProject` sends no delivery id. The dedup key ([`dedup_key`]) is the
//! action, the resource's id, its `updatedAt` (an attachment has only
//! `createdAt`) and the actor's id. `OpenProject` writes the body when it
//! sends it, again on each of its up to three attempts (it retries only
//! after a timeout), so a resource that changed between two attempts has
//! another key and fires twice.
//!
//! `OpenProject`'s documentation says how to set a webhook up, but not what
//! it sends. That is read from its public source:
//! - <https://www.openproject.org/docs/system-admin-guide/api-and-webhooks/>:
//!   the webhook's settings
//! - <https://github.com/opf/openproject/tree/dev/modules/webhooks>:
//!   `app/workers/represented_webhook_job.rb` (the body and the signature),
//!   `app/workers/webhook_job.rb` (the retries) and
//!   `lib/open_project/webhooks/event_resources` (the actions)
//! - <https://www.openproject.org/docs/api/endpoints/>: the resources

use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, equal, svg_icon};
use serde_json::Value;
use sha1::Sha1;

/// One `action` of `OpenProject`'s webhooks and what the intake makes of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action {
    /// The body's `action`.
    pub action: &'static str,
    /// The body's key that holds the resource.
    pub resource: &'static str,
    /// The event the intake writes.
    pub event: &'static str,
    /// What the event means.
    pub description: &'static str,
}

/// Every `action` `OpenProject` sends.
pub const EVENTS: [Action; 8] = [
    Action {
        action: "work_package:created",
        resource: "work_package",
        event: "work_package.created",
        description: "A work package was created",
    },
    Action {
        action: "work_package:updated",
        resource: "work_package",
        event: "work_package.updated",
        description: "A work package changed, or was commented on",
    },
    Action {
        action: "work_package_comment:comment",
        resource: "activity",
        event: "comment.created",
        description: "A comment was added to a work package",
    },
    Action {
        action: "work_package_comment:internal_comment",
        resource: "activity",
        event: "comment.internal_created",
        description: "An internal comment was added to a work package",
    },
    Action {
        action: "project:created",
        resource: "project",
        event: "project.created",
        description: "A project was created",
    },
    Action {
        action: "project:updated",
        resource: "project",
        event: "project.updated",
        description: "A project changed",
    },
    Action {
        action: "time_entry:created",
        resource: "time_entry",
        event: "time_entry.created",
        description: "Time was logged",
    },
    Action {
        action: "attachment:created",
        resource: "attachment",
        event: "attachment.created",
        description: "A file was attached",
    },
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("openproject", env!("CARGO_PKG_VERSION"))
        .description(
            "Work packages created and updated, their comments, projects, logged time and attachments of an OpenProject instance. Checks X-OP-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signature secret: the same as the OpenProject webhook's, which must have one (without it OpenProject signs nothing)",
            )
            .secret()
            .required(),
        );
    EVENTS.iter().fold(manifest, |manifest, known| {
        manifest.event(known.event, known.description)
    })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let Some(header) = request.header("x-op-signature") else {
        return Output::reject(
            "X-OP-Signature is missing: give the OpenProject webhook a signature secret",
        );
    };
    let signed = header
        .strip_prefix("sha1=")
        .is_some_and(|signature| valid_hmac_sha1(secret.as_bytes(), &request.body, signature));
    if !signed {
        return Output::reject("X-OP-Signature does not match the signature secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let action = body
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(known) = EVENTS.iter().find(|known| known.action == action) else {
        return Output::ignore("the body's action is not an OpenProject event the intake writes");
    };
    let key = dedup_key(known, &body).unwrap_or_default();
    Output::accept(vec![EventOut::new(known.event, body).dedup_key(key)])
}

/// The key against duplicates of the request `body` for `known`: its
/// action, the resource's id and time, and the actor's id when the body
/// names one. Two people's changes `OpenProject` sends together carry the
/// same resource, as it was when sent, and differ only by the actor. None
/// when the resource has no id or time.
fn dedup_key(known: &Action, body: &Value) -> Option<String> {
    let resource = body.get(known.resource)?;
    let id = resource.get("id")?.as_u64()?;
    let time = ["updatedAt", "createdAt"]
        .iter()
        .find_map(|field| resource.get(field)?.as_str())?;
    let actor = body
        .pointer("/actor/id")
        .and_then(Value::as_u64)
        .map_or_default(|actor| format!("/{actor}"));
    Some(format!("{}/{id}/{time}{actor}", known.action))
}

/// Whether `signature` is the hex HMAC-SHA1 of `message` under `secret`,
/// in any case, compared in constant time. An empty secret never matches.
fn valid_hmac_sha1(secret: &[u8], message: &[u8], signature: &str) -> bool {
    !secret.is_empty()
        && <Hmac<Sha1> as KeyInit>::new_from_slice(secret).is_ok_and(|mut mac| {
            mac.update(message);
            let expected: String = mac
                .finalize()
                .into_bytes()
                .iter()
                .flat_map(|byte| [byte >> 4, byte & 0xf])
                .filter_map(|digit| char::from_digit(digit.into(), 16))
                .collect();
            equal(
                expected.as_bytes(),
                signature.to_ascii_lowercase().as_bytes(),
            )
        })
}

#[cfg(test)]
mod tests;
