// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Notion intake, for a webhook subscription of a Notion connection. It
//! takes a request whose `X-Notion-Signature` is `sha256=` and the hex
//! HMAC-SHA256 of its body under the subscription's `verification_token`,
//! and writes one event under Notion's own event type ([`EVENTS`]): a page,
//! a database, a data source, a view, a comment or a file upload created,
//! changed or deleted. The event's payload is the delivery exactly as Notion
//! sent it: ids and types, for the workflow to fetch the content with
//! Notion's API.
//!
//! The dedup key is the event's `id`, its unique id: a retry says which
//! attempt it is in `attempt_number`.
//!
//! # The verification token
//!
//! Notion makes the token, and only sends it to the webhook's URL: once a
//! subscription is created it posts `{"verification_token": "secret_…"}`,
//! and sends events only after a person pasted that token into its Verify
//! dialog. The intake cannot know the token yet, so it refuses that request,
//! and gives the token in the reason ([`token_reason`]), which mesher shows
//! with the refused delivery. It is the only way to the person: mesher keeps
//! no body of a refused request.
//!
//! - Only who may see the intake's deliveries sees the reason, the person who
//!   needs the token. It is a secret all the same: it signs the events.
//! - The request proves nothing: anyone who has the intake's URL can post a
//!   token of their own, and would sign events with it if it became the
//!   intake's. The URL carries mesher's own token, which keeps strangers out.
//!   Take the token only from the delivery that comes right after a click
//!   on Create subscription or Resend token, and give it to Notion first:
//!   Notion's dialog takes only the token Notion sent.
//! - A token goes into the reason only when it looks like Notion's:
//!   `secret_`, then visible ASCII, at most [`MAX_TOKEN`] bytes.
//!
//! When the request is signed with the intake's token, the person already has
//! it: it is accepted and writes nothing.
//!
//! Everything the intake reads is in Notion's documentation:
//! - <https://developers.notion.com/reference/webhooks>: creating and
//!   verifying a subscription, `X-Notion-Signature`
//! - <https://developers.notion.com/reference/webhooks-events-delivery>:
//!   the event types, the delivery, retries

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

/// The most bytes of a verification token the intake repeats: Notion's
/// documented one has 50, and a host takes a reason of at most 512.
pub const MAX_TOKEN: usize = 255;

/// Notion's event types, as its documentation lists them, and what each
/// means.
pub const EVENTS: [(&str, &str); 32] = [
    (
        "page.content_updated",
        "The content of a page changed, such as a block added or removed",
    ),
    ("page.created", "A page was created"),
    ("page.deleted", "A page was moved to the trash"),
    ("page.locked", "A page was locked from editing"),
    ("page.moved", "A page was moved to another location"),
    (
        "page.properties_updated",
        "A page's property changed, its title included",
    ),
    ("page.undeleted", "A page was restored from the trash"),
    ("page.unlocked", "A page was unlocked"),
    (
        "page.permissions_updated",
        "A page's sharing or access settings changed",
    ),
    (
        "page.transcription_block.transcript_deleted",
        "A transcript was deleted from a page's transcription block",
    ),
    (
        "database.content_updated",
        "A database's content changed (deprecated in API version 2025-09-03)",
    ),
    ("database.created", "A database was created"),
    ("database.deleted", "A database was moved to the trash"),
    ("database.moved", "A database was moved to another location"),
    (
        "database.schema_updated",
        "A database's schema changed (deprecated in API version 2025-09-03)",
    ),
    (
        "database.undeleted",
        "A database was restored from the trash",
    ),
    (
        "data_source.content_updated",
        "A data source's content changed, such as a child page added or removed",
    ),
    (
        "data_source.created",
        "A data source was created in an existing database",
    ),
    (
        "data_source.deleted",
        "A data source was moved to the trash",
    ),
    (
        "data_source.moved",
        "A data source was moved to another database",
    ),
    (
        "data_source.schema_updated",
        "A data source's schema changed, such as a property added or removed",
    ),
    (
        "data_source.undeleted",
        "A data source was restored from the trash",
    ),
    (
        "comment.created",
        "A comment or suggested edit was added to a page or block",
    ),
    ("comment.deleted", "A comment was deleted"),
    (
        "comment.updated",
        "A comment was edited, or a file attached to it finished uploading",
    ),
    ("view.created", "A database view was created"),
    ("view.updated", "A database view changed"),
    ("view.deleted", "A database view was deleted"),
    ("file_upload.created", "A file upload was created"),
    ("file_upload.completed", "A file upload completed"),
    ("file_upload.expired", "A file upload expired"),
    ("file_upload.upload_failed", "A file upload failed"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("notion", env!("CARGO_PKG_VERSION"))
        .description(
            "Pages, databases, data sources, views, comments and file uploads of a Notion workspace. Checks X-Notion-Signature, and shows the verification token Notion sends first.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "verificationToken",
                "Verification token: generate any value first, then replace it with the token Notion sends (secret_…), shown as the reason of the refused delivery",
            )
            .secret()
            .required(),
        );
    EVENTS.iter().fold(manifest, |manifest, (name, means)| {
        manifest.event(*name, *means)
    })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let token = input.input_str("verificationToken").unwrap_or_default();
    let signed = request
        .header("x-notion-signature")
        .and_then(|header| header.strip_prefix("sha256="))
        .is_some_and(|signature| valid_hmac_sha256(token.as_bytes(), &request.body, signature));
    let body = serde_json::from_slice::<Value>(&request.body);
    let offered = body.as_ref().ok().and_then(verification_token);
    if !signed {
        return Output::reject(offered.and_then(token_reason).unwrap_or_else(|| {
            "X-Notion-Signature does not match the verification token".to_owned()
        }));
    }
    if offered.is_some() {
        return Output::ignore("the verification request, signed with this intake's token");
    }
    let Ok(body) = body else {
        return Output::reject("the body is not JSON");
    };
    let text = |key: &str| body.get(key).and_then(Value::as_str).unwrap_or_default();
    let kind = text("type");
    let Some((name, _)) = EVENTS.iter().find(|(name, _)| *name == kind) else {
        return Output::ignore("the body's type is not a Notion event the intake knows");
    };
    let id = text("id").to_owned();
    Output::accept(vec![EventOut::new(*name, body).dedup_key(id)])
}

/// The token of a verification request: a body with a `verification_token`
/// and, unlike an event, no `type`.
fn verification_token(body: &Value) -> Option<&str> {
    if body.get("type").is_some() {
        return None;
    }
    body.get("verification_token")?.as_str()
}

/// Why a verification request is refused: a reason that gives the person
/// Notion's `token`, when it looks like one of Notion's.
fn token_reason(token: &str) -> Option<String> {
    let notions = token.starts_with("secret_")
        && token.len() <= MAX_TOKEN
        && token.bytes().all(|byte| byte.is_ascii_graphic());
    notions.then(|| {
        format!(
            "Notion's verification token is {token}: paste it in Notion's Verify dialog and as this intake's verification token"
        )
    })
}

#[cfg(test)]
mod tests;
