// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Stytch intake: for a webhook endpoint of a Stytch project, Consumer or
//! B2B. Stytch sends its webhooks through Svix, which signs each one
//! ([`auth`]).
//!
//! Stytch names an event type `source.object_type.action`
//! (`direct.member.update`), and says the same three in the body's `source`,
//! `object_type` and `action`. The intake writes one event per object and
//! action ([`EVENTS`]: `member.updated`), wherever it was done from; a
//! registration may take some sources only. The payload is the delivery
//! exactly as Stytch sent it, its `source` included. Its dedup key is
//! `svix-id`, the same on every attempt of a message. Any other object or
//! action is accepted and writes nothing.
//!
//! Stytch's documentation:
//! - <https://stytch.com/docs/resources/workspace-management/webhooks>: the
//!   event types' three parts, the payload, the endpoint.
//! - Its event catalogs, with an example of each type:
//!   <https://www.svix.com/event-types/us/org_2XtyUqbN4SKO3pqtd1Yp5eNLYas/>
//!   (B2B) and
//!   <https://www.svix.com/event-types/us/org_2olWIePjxAFYube1xW8DoQUEnyY/>
//!   (Consumer).

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

/// What Stytch sends events of: `object_type.action` in lowercase, the event
/// each is written as, and what it means.
pub const EVENTS: [(&str, &str, &str); 23] = [
    (
        "user.create",
        "user.created",
        "A user (Consumer project) was created",
    ),
    (
        "user.update",
        "user.updated",
        "A user (Consumer project) was updated",
    ),
    (
        "user.delete",
        "user.deleted",
        "A user (Consumer project) was deleted",
    ),
    (
        "user_device.new_device_attribute",
        "user.new_device",
        "A user was seen with a new device, IP address or country",
    ),
    (
        "member.create",
        "member.created",
        "A member (B2B project) was created",
    ),
    (
        "member.update",
        "member.updated",
        "A member (B2B project) was updated",
    ),
    (
        "member.delete",
        "member.deleted",
        "A member (B2B project) was deleted",
    ),
    (
        "member.impersonate",
        "member.impersonated",
        "Someone signed in as a member",
    ),
    (
        "member_device.new_device_attribute",
        "member.new_device",
        "A member was seen with a new device, IP address or country",
    ),
    (
        "organization.create",
        "organization.created",
        "An organization was created",
    ),
    (
        "organization.update",
        "organization.updated",
        "An organization was updated",
    ),
    (
        "organization.delete",
        "organization.deleted",
        "An organization was deleted",
    ),
    (
        "saml_connection.create",
        "saml_connection.created",
        "A SAML connection was created",
    ),
    (
        "saml_connection.update",
        "saml_connection.updated",
        "A SAML connection was updated",
    ),
    (
        "saml_connection.delete",
        "saml_connection.deleted",
        "A SAML connection was deleted",
    ),
    (
        "oidc_connection.create",
        "oidc_connection.created",
        "An OIDC connection was created",
    ),
    (
        "oidc_connection.update",
        "oidc_connection.updated",
        "An OIDC connection was updated",
    ),
    (
        "oidc_connection.delete",
        "oidc_connection.deleted",
        "An OIDC connection was deleted",
    ),
    (
        "scim_group.create",
        "scim_group.created",
        "A SCIM group was created",
    ),
    (
        "scim_group.update",
        "scim_group.updated",
        "A SCIM group was updated",
    ),
    (
        "scim_group.delete",
        "scim_group.deleted",
        "A SCIM group was deleted",
    ),
    (
        "scim_member_group.create",
        "scim_group.member_added",
        "A member was added to a SCIM group",
    ),
    (
        "scim_member_group.delete",
        "scim_group.member_removed",
        "A member was removed from a SCIM group",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("stytch", env!("CARGO_PKG_VERSION"))
        .description(
            "Users, members, organizations, SAML and OIDC connections and SCIM groups of a Stytch \
             project created, updated or deleted, and new devices. Checks svix-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Signing secret (whsec_…) of the Stytch webhook endpoint")
                .secret()
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "sources",
                "Where the change was made: DIRECT (API or SDK), DASHBOARD, SCIM (empty is every source)",
                InputType::String,
            )
            .placeholder("SCIM, DASHBOARD"),
        );
    EVENTS
        .into_iter()
        .fold(manifest, |manifest, (_, name, description)| {
            manifest.event(name, description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(why) = auth::check(secret, &input.request, &input.now) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let text = |key: &str| body[key].as_str().unwrap_or_default().to_ascii_lowercase();
    let kind = format!("{}.{}", text("object_type"), text("action"));
    let Some((_, name, _)) = EVENTS.into_iter().find(|(known, ..)| *known == kind) else {
        return Output::ignore(
            "the body's object_type and action are not a Stytch event the intake writes",
        );
    };
    let sources = input.input_strs("sources");
    let source = text("source");
    if !sources.is_empty()
        && !sources
            .iter()
            .any(|want| want.trim().eq_ignore_ascii_case(&source))
    {
        return Output::ignore("the event's source is not one of the registration's");
    }
    // `auth::check` took the request only with it.
    let id = auth::header(&input.request, "id").unwrap_or_default();
    Output::accept(vec![EventOut::new(name, body).dedup_key(id)])
}

#[cfg(test)]
mod tests;
